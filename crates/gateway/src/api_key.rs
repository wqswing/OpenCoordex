//! Virtual API keys: per-team keys mapped onto the same backend, with
//! per-key budget quota, rate limiting and audit.
//!
//! 企业用法：给不同团队发不同 key（`x-api-key`），多个 key 可指向同一个
//! `backend`（同一后端）。每次请求按 `key_id` 隔离计量，审计按 `team_id` 归属。
//!
//! Fail-closed 语义（绝不静默放行）：
//! - 缺 key / 未知 key -> `401`（`missing_api_key` / `invalid_api_key`）。
//! - 请求配额或 token 配额耗尽 -> `429`（`quota_exceeded`，带已用/上限）。
//! - 滑动窗口超限 -> `429`（`rate_limited`，带 `Retry-After`）。
//! - 策略面未配置或配置损坏 -> `503`（`key_policy_misconfigured`）。
//!
//! 配置来源：`GATEWAY_VIRTUAL_KEYS_FILE` 指向的 TOML 文件：
//! ```toml
//! [[keys]]
//! id = "team-a-key"          # 计量与审计用的公开 id
//! key = "vk-secret-a"        # 团队实际发送的 secret（MVP 明文存放，生产应存哈希）
//! team_id = "team-a"
//! backend = "default"          # 多个 key 可填同一个 backend
//! max_requests = 1000          # 可选，不填=不限
//! max_tokens = 1000000         # 可选，不填=不限
//! max_requests_per_minute = 60 # 可选，不填=不限
//! ```
//! 配额消耗与拒绝都会写入审计（`virtual_key.consume` /
//! `virtual_key.quota_exceeded` / `virtual_key.rate_limited`）。审计写失败只
//! 告警，不阻塞请求（计量本身不受影响）；配额拒绝不受审计影响，照样拦。

use std::collections::HashMap;
use std::sync::Arc;

use axum::{
    extract::State,
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use multi_agent_governance::{AuditEntry, AuditOutcome, KeyQuotaConfig, KeyQuotaManager};
use serde::Deserialize;

use crate::server::AppState;

/// 虚拟 key 的请求头。
pub const VIRTUAL_KEY_HEADER: &str = "x-api-key";
/// 虚拟 key 策略文件的环境变量。
pub const ENV_VIRTUAL_KEYS_FILE: &str = "GATEWAY_VIRTUAL_KEYS_FILE";

// =============================================================================
// Resolved identity
// =============================================================================

/// 通过虚拟 key 鉴权后解析出的身份，注入到请求扩展里供下游使用。
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct VirtualKeyIdentity {
    /// 计量键（配置里的 `id`）。
    pub key_id: String,
    /// 所属团队（审计归属）。
    pub team_id: String,
    /// 映射到的后端（多个 key 可相同）。
    pub backend: String,
}

// =============================================================================
// File config
// =============================================================================

/// TOML 策略文件里的单个 key 条目。
#[derive(Debug, Clone, Deserialize)]
pub struct VirtualKeyEntry {
    /// 计量与审计用的公开 id。
    pub id: String,
    /// 团队实际发送的 secret（`x-api-key` 的值）。
    pub key: String,
    /// 所属团队。
    pub team_id: String,
    /// 映射到的后端，缺省 `default`。
    #[serde(default = "default_backend")]
    pub backend: String,
    /// 请求数配额，缺省不限。
    #[serde(default)]
    pub max_requests: Option<u64>,
    /// token 配额，缺省不限。
    #[serde(default)]
    pub max_tokens: Option<u64>,
    /// 60 秒滑动窗口限流，缺省不限。
    #[serde(default)]
    pub max_requests_per_minute: Option<u64>,
}

fn default_backend() -> String {
    "default".to_string()
}

/// TOML 策略文件顶层。
#[derive(Debug, Deserialize)]
struct VirtualKeysFile {
    #[serde(default)]
    keys: Vec<VirtualKeyEntry>,
}

impl VirtualKeyEntry {
    fn into_config(self) -> Result<(String, KeyQuotaConfig), String> {
        if self.key.trim().is_empty() {
            return Err(format!(
                "virtual key '{}' has an empty secret",
                self.id.trim()
            ));
        }
        let config = KeyQuotaConfig {
            key_id: self.id.trim().to_string(),
            team_id: self.team_id.trim().to_string(),
            backend: if self.backend.trim().is_empty() {
                default_backend()
            } else {
                self.backend.trim().to_string()
            },
            max_requests: self.max_requests,
            max_tokens: self.max_tokens,
            max_requests_per_minute: self.max_requests_per_minute,
        };
        config.validate()?;
        Ok((self.key, config))
    }
}

// =============================================================================
// Policy store
// =============================================================================

/// 虚拟 key 策略：secret -> 配额策略 + 计量器。
pub struct VirtualKeyPolicy {
    secrets: HashMap<String, KeyQuotaConfig>,
    quota: KeyQuotaManager,
}

impl VirtualKeyPolicy {
    /// 从条目构建策略。非法条目 / 重复 secret / 重复 id 直接返回错误，
    /// 调用方必须 fail-closed（拒绝启动 keyed 路由或报 503）。
    pub fn from_entries(entries: Vec<VirtualKeyEntry>) -> Result<Self, String> {
        let mut policy = Self {
            secrets: HashMap::new(),
            quota: KeyQuotaManager::new(),
        };
        for entry in entries {
            let (secret, config) = entry.into_config()?;
            if policy.secrets.contains_key(&secret) {
                return Err("duplicate virtual key secret in policy file".to_string());
            }
            if policy.quota.policy(&config.key_id).is_some() {
                return Err(format!(
                    "duplicate virtual key id '{}' in policy file",
                    config.key_id
                ));
            }
            policy.quota.register(config.clone())?;
            policy.secrets.insert(secret, config);
        }
        Ok(policy)
    }

    /// 按 secret 解析策略。注意：返回前不做任何计量，计量由 `admit` 完成。
    pub fn resolve(&self, secret: &str) -> Option<KeyQuotaConfig> {
        self.secrets.get(secret.trim()).cloned()
    }

    /// 配额计量器。
    pub fn quota(&self) -> &KeyQuotaManager {
        &self.quota
    }

    /// 已加载的 key 数量。
    pub fn key_count(&self) -> usize {
        self.secrets.len()
    }
}

/// 从 `GATEWAY_VIRTUAL_KEYS_FILE` 加载策略。
/// - 变量未设/为空 -> `Ok(None)`（keyed 路由 fail-closed 为 503，网关其余照常）。
/// - 文件缺失/不可解析/条目非法 -> `Err`（调用方记录 init error，中间件报 503）。
pub fn load_virtual_keys_from_env() -> Result<Option<VirtualKeyPolicy>, String> {
    let path = std::env::var(ENV_VIRTUAL_KEYS_FILE)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let Some(path) = path else {
        return Ok(None);
    };
    let content = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read {ENV_VIRTUAL_KEYS_FILE}='{path}': {e}"))?;
    let file: VirtualKeysFile = toml::from_str(&content)
        .map_err(|e| format!("cannot parse {ENV_VIRTUAL_KEYS_FILE}='{path}': {e}"))?;
    if file.keys.is_empty() {
        return Err(format!(
            "{ENV_VIRTUAL_KEYS_FILE}='{path}' defines no [[keys]] entries"
        ));
    }
    VirtualKeyPolicy::from_entries(file.keys).map(Some)
}

// =============================================================================
// Middleware
// =============================================================================

fn key_failure(status: StatusCode, error: &str, message: String) -> Response {
    (
        status,
        Json(serde_json::json!({ "error": error, "message": message })),
    )
        .into_response()
}

/// 虚拟 key 准入中间件：鉴权 + 配额/限流（fail-closed）+ 审计。
///
/// 成功时把 [`VirtualKeyIdentity`] 插入请求扩展，并追加
/// `x-key-team` / `x-quota-remaining` 响应头。
pub(crate) async fn virtual_key_middleware(
    State(state): State<Arc<AppState>>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let Some(policy) = state.key_policy.as_ref() else {
        let reason = state.key_init_error.clone().unwrap_or_else(|| {
            format!("no virtual-key policy loaded (set {ENV_VIRTUAL_KEYS_FILE})")
        });
        return key_failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "key_policy_misconfigured",
            format!("virtual-key policy unavailable: {reason}"),
        );
    };

    let secret = req
        .headers()
        .get(VIRTUAL_KEY_HEADER)
        .and_then(|h| h.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let Some(secret) = secret else {
        return key_failure(
            StatusCode::UNAUTHORIZED,
            "missing_api_key",
            format!("missing or empty '{VIRTUAL_KEY_HEADER}' header"),
        );
    };

    let Some(config) = policy.resolve(&secret) else {
        return key_failure(
            StatusCode::UNAUTHORIZED,
            "invalid_api_key",
            "unknown virtual key".to_string(),
        );
    };
    let key_id = config.key_id.clone();

    let snapshot = match policy.quota.admit(&key_id) {
        Ok(snapshot) => snapshot,
        Err(multi_agent_governance::KeyQuotaError::QuotaExceeded {
            limit_type,
            used,
            limit,
            ..
        }) => {
            log_key_audit(
                &state,
                &config,
                "virtual_key.quota_exceeded",
                AuditOutcome::Denied,
                serde_json::json!({
                    "key_id": key_id,
                    "limit_type": limit_type,
                    "used": used,
                    "limit": limit,
                }),
            )
            .await;
            return key_failure(
                StatusCode::TOO_MANY_REQUESTS,
                "quota_exceeded",
                format!("quota exceeded for this key ({limit_type}: used {used} of {limit})"),
            );
        }
        Err(multi_agent_governance::KeyQuotaError::RateLimited {
            limit_per_minute,
            retry_after_secs,
            ..
        }) => {
            log_key_audit(
                &state,
                &config,
                "virtual_key.rate_limited",
                AuditOutcome::Denied,
                serde_json::json!({
                    "key_id": key_id,
                    "limit_per_minute": limit_per_minute,
                    "retry_after_secs": retry_after_secs,
                }),
            )
            .await;
            let mut resp = key_failure(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                format!(
                    "rate limited for this key ({limit_per_minute} req/min; retry after {retry_after_secs}s)"
                ),
            );
            resp.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                retry_after_secs
                    .to_string()
                    .parse()
                    .unwrap_or_else(|_| "60".parse().expect("static header value")),
            );
            return resp;
        }
        Err(multi_agent_governance::KeyQuotaError::UnknownKey { .. }) => {
            // 策略里有 secret 却无计量：配置不一致，fail-closed 为 503 并明说。
            return key_failure(
                StatusCode::SERVICE_UNAVAILABLE,
                "key_policy_misconfigured",
                format!("virtual key '{key_id}' has no quota policy; refusing to serve"),
            );
        }
    };

    log_key_audit(
        &state,
        &config,
        "virtual_key.consume",
        AuditOutcome::Success,
        serde_json::json!({
            "key_id": snapshot.key_id,
            "requests_used": snapshot.requests_used,
            "requests_limit": snapshot.requests_limit,
            "tokens_used": snapshot.tokens_used,
        }),
    )
    .await;

    let identity = VirtualKeyIdentity {
        key_id: snapshot.key_id.clone(),
        team_id: snapshot.team_id.clone(),
        backend: snapshot.backend.clone(),
    };
    let team_header = identity.team_id.clone();
    let remaining_header = snapshot.requests_remaining().map(|r| r.to_string());

    let mut req = req;
    req.extensions_mut().insert(identity);
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    if let Ok(v) = team_header.parse() {
        headers.insert("x-key-team", v);
    }
    if let Some(r) = remaining_header {
        if let Ok(v) = r.parse() {
            headers.insert("x-quota-remaining", v);
        }
    }
    resp
}

/// 配额审计：best-effort，写失败只告警（计量本身不受影响）。
async fn log_key_audit(
    state: &Arc<AppState>,
    config: &KeyQuotaConfig,
    action: &str,
    outcome: AuditOutcome,
    metadata: serde_json::Value,
) {
    let Some(admin) = state.admin_state.as_ref() else {
        return;
    };
    let entry = AuditEntry {
        id: uuid::Uuid::new_v4().to_string(),
        timestamp: chrono::Utc::now().to_rfc3339(),
        user_id: config.team_id.clone(),
        action: action.to_string(),
        resource: config.backend.clone(),
        outcome,
        metadata: Some(metadata),
        previous_hash: None,
        hash: None,
    };
    if let Err(e) = admin.audit_store.log(entry).await {
        tracing::warn!(action = action, error = %e, "Failed to log virtual-key audit entry");
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, routing::post, Router};
    use tower::ServiceExt;

    /// Serializes process-environment mutation.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn entry(secret: &str, id: &str, team: &str) -> VirtualKeyEntry {
        VirtualKeyEntry {
            id: id.to_string(),
            key: secret.to_string(),
            team_id: team.to_string(),
            backend: "default".to_string(),
            max_requests: Some(1),
            max_tokens: None,
            max_requests_per_minute: None,
        }
    }

    fn policy_state(entries: Vec<VirtualKeyEntry>, with_audit: bool) -> Arc<AppState> {
        let policy = VirtualKeyPolicy::from_entries(entries).expect("valid test policy");
        let admin_state = if with_audit {
            let rbac = Arc::new(multi_agent_governance::StaticTokenRbacConnector::new(
                "secret-token",
            ));
            Some(Arc::new(multi_agent_admin::AdminState {
                audit_store: Arc::new(multi_agent_governance::InMemoryAuditStore::new()),
                rbac: rbac.clone(),
                metrics: None,
                mcp_registry: Arc::new(multi_agent_skills::mcp_registry::McpRegistry::new()),
                providers: Arc::new(tokio::sync::RwLock::new(vec![])),
                provider_store: None,
                secrets: Arc::new(multi_agent_governance::AesGcmSecretsManager::new(None)),
                privacy_controller: None,
                artifact_store: None,
                session_store: None,
                app_config: multi_agent_core::config::AppConfig::default(),
                network_policy: Arc::new(tokio::sync::RwLock::new(
                    multi_agent_governance::network::NetworkPolicy::default(),
                )),
                llm_client: None,
                tool_registry: None,
                schedulers: Arc::new(multi_agent_admin::HarnessSchedulers::new()),
            }))
        } else {
            None
        };
        Arc::new(AppState {
            router: Arc::new(crate::DefaultRouter::new()),
            cache: Arc::new(crate::InMemorySemanticCache::new(Arc::new(
                multi_agent_model_gateway::MockLlmClient::new("dummy"),
            ))),
            controller: None,
            rate_limiter: None,
            approval_gate: None,
            logs_channel: None,
            policy_engine: None,
            admin_state,
            plugin_manager: None,
            app_config: multi_agent_core::config::AppConfig::default(),
            research_orchestrator: None,
            idempotency_store: Arc::new(crate::idempotency::IdempotencyStore::new()),
            controller_scheduler: Arc::new(crate::scheduler::ControllerScheduler::default()),
            routing_policy_store: None,
            tiered_client: None,
            auth_config: Arc::new(crate::auth::AuthConfig::disabled()),
            auth_init_error: None,
            key_policy: Some(Arc::new(policy)),
            key_init_error: None,
        })
    }

    fn keyed_app(state: Arc<AppState>) -> Router {
        async fn ok() -> &'static str {
            "ok"
        }
        Router::new()
            .route("/v1/key/chat", post(ok))
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                virtual_key_middleware,
            ))
            .with_state(state)
    }

    fn post_keyed(secret: Option<&str>) -> axum::extract::Request {
        let mut builder = axum::http::Request::builder()
            .method("POST")
            .uri("/v1/key/chat");
        if let Some(s) = secret {
            builder = builder.header(VIRTUAL_KEY_HEADER, s);
        }
        builder.body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn test_missing_key_is_401() {
        let app = keyed_app(policy_state(vec![entry("s-a", "k-a", "team-a")], false));
        let resp = app.oneshot(post_keyed(None)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "missing_api_key");
    }

    #[tokio::test]
    async fn test_unknown_key_is_401() {
        let app = keyed_app(policy_state(vec![entry("s-a", "k-a", "team-a")], false));
        let resp = app.oneshot(post_keyed(Some("wrong-secret"))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "invalid_api_key");
    }

    #[tokio::test]
    async fn test_quota_exceeded_is_429_and_keys_are_isolated() {
        let app = keyed_app(policy_state(
            vec![entry("s-a", "k-a", "team-a"), entry("s-b", "k-b", "team-b")],
            false,
        ));
        // k-a 配额 1：第一次放行，第二次 429。
        let resp = app.clone().oneshot(post_keyed(Some("s-a"))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("x-key-team").unwrap(),
            "team-a",
            "team header must identify the calling team"
        );
        let resp = app.clone().oneshot(post_keyed(Some("s-a"))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "quota_exceeded");
        assert!(
            json["message"].as_str().unwrap().contains("used 1 of 1"),
            "reason must state usage: {json}"
        );
        // k-b 不受影响：不同 key 隔离计量。
        let resp = app.oneshot(post_keyed(Some("s-b"))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_rate_limited_is_429_with_retry_after() {
        let mut limited = entry("s-a", "k-a", "team-a");
        limited.max_requests = None;
        limited.max_requests_per_minute = Some(1);
        let app = keyed_app(policy_state(vec![limited], false));
        let resp = app.clone().oneshot(post_keyed(Some("s-a"))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = app.oneshot(post_keyed(Some("s-a"))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(
            resp.headers().contains_key(axum::http::header::RETRY_AFTER),
            "rate limit must carry Retry-After"
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "rate_limited");
    }

    #[tokio::test]
    async fn test_unconfigured_policy_is_503_fail_closed() {
        let mut state = policy_state(vec![entry("s-a", "k-a", "team-a")], false);
        Arc::get_mut(&mut state).expect("sole owner").key_policy = None;
        let app = keyed_app(state);
        let resp = app.oneshot(post_keyed(Some("s-a"))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"], "key_policy_misconfigured");
    }

    #[tokio::test]
    async fn test_quota_consumption_and_rejection_are_audited() {
        let state = policy_state(vec![entry("s-a", "k-a", "team-a")], true);
        let app = keyed_app(state.clone());
        let resp = app.clone().oneshot(post_keyed(Some("s-a"))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let resp = app.oneshot(post_keyed(Some("s-a"))).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

        let admin = state.admin_state.as_ref().expect("audit store");
        let consumed = admin
            .audit_store
            .query(multi_agent_governance::AuditFilter {
                action: Some("virtual_key.consume".to_string()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(consumed.len(), 1, "each admitted request must be audited");
        assert_eq!(consumed[0].user_id, "team-a");
        assert_eq!(consumed[0].resource, "default");

        let denied = admin
            .audit_store
            .query(multi_agent_governance::AuditFilter {
                action: Some("virtual_key.quota_exceeded".to_string()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(denied.len(), 1, "rejections must be audited");
        assert!(matches!(
            denied[0].outcome,
            multi_agent_governance::AuditOutcome::Denied
        ));
    }

    #[test]
    fn test_policy_file_rejects_bad_entries() {
        // 重复 secret 与空 secret 都必须 fail-fast。
        let dup = vec![
            entry("same", "k-a", "team-a"),
            entry("same", "k-b", "team-b"),
        ];
        assert!(VirtualKeyPolicy::from_entries(dup).is_err());
        let mut bad = entry("s-a", "k-a", "team-a");
        bad.key = "  ".to_string();
        assert!(VirtualKeyPolicy::from_entries(vec![bad]).is_err());
    }

    #[test]
    fn test_load_from_env_file() {
        let _guard = ENV_LOCK.lock().unwrap();
        let dir = std::env::temp_dir();
        let path = dir.join(format!("ocx-vkeys-{}.toml", std::process::id()));
        std::fs::write(
            &path,
            r#"
[[keys]]
id = "k-a"
key = "vk-secret-a"
team_id = "team-a"
backend = "default"
max_requests = 10
max_requests_per_minute = 60
"#,
        )
        .unwrap();
        let saved = std::env::var(ENV_VIRTUAL_KEYS_FILE).ok();
        std::env::set_var(ENV_VIRTUAL_KEYS_FILE, &path);
        let loaded = load_virtual_keys_from_env();
        match saved {
            Some(v) => std::env::set_var(ENV_VIRTUAL_KEYS_FILE, v),
            None => std::env::remove_var(ENV_VIRTUAL_KEYS_FILE),
        }
        std::fs::remove_file(&path).ok();
        let policy = loaded.expect("load must succeed").expect("policy present");
        assert_eq!(policy.key_count(), 1);
        let cfg = policy.resolve("vk-secret-a").expect("resolvable");
        assert_eq!(cfg.team_id, "team-a");
        assert_eq!(cfg.max_requests, Some(10));
    }
}
