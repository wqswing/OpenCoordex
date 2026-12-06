//! Token budget controller.

use async_trait::async_trait;
use dashmap::DashMap;
use std::time::{Duration, Instant};

use multi_agent_core::{traits::BudgetController, types::TokenUsage, Error, Result};

/// Budget entry for a session.
#[derive(Debug, Clone)]
struct BudgetEntry {
    /// Token usage tracking.
    usage: TokenUsage,
    /// Reserved tokens (not yet consumed).
    reserved: u64,
    /// Last update time.
    last_update: Instant,
}

impl BudgetEntry {
    fn new(limit: u64) -> Self {
        Self {
            usage: TokenUsage::with_budget(limit),
            reserved: 0,
            last_update: Instant::now(),
        }
    }

    fn is_exceeded(&self) -> bool {
        self.usage.total_tokens + self.reserved >= self.usage.budget_limit
    }

    fn remaining(&self) -> u64 {
        self.usage
            .budget_limit
            .saturating_sub(self.usage.total_tokens + self.reserved)
    }
}

/// Token budget controller using in-memory storage.
pub struct TokenBudgetController {
    /// Budget entries by session ID.
    budgets: DashMap<String, BudgetEntry>,
    /// Default budget limit.
    default_limit: u64,
    /// Entry expiration time.
    expiration: Duration,
}

impl TokenBudgetController {
    /// Create a new budget controller.
    pub fn new(default_limit: u64) -> Self {
        Self {
            budgets: DashMap::new(),
            default_limit,
            expiration: Duration::from_secs(3600), // 1 hour
        }
    }

    /// Set the expiration time.
    pub fn with_expiration(mut self, expiration: Duration) -> Self {
        self.expiration = expiration;
        self
    }

    /// Get or create a budget entry.
    fn get_or_create(
        &self,
        session_id: &str,
    ) -> dashmap::mapref::one::RefMut<'_, String, BudgetEntry> {
        self.budgets
            .entry(session_id.to_string())
            .or_insert_with(|| BudgetEntry::new(self.default_limit))
    }

    /// Clean up expired entries.
    pub fn cleanup(&self) {
        self.budgets
            .retain(|_, v| v.last_update.elapsed() < self.expiration);
    }

    /// Get total active sessions.
    pub fn active_sessions(&self) -> usize {
        self.budgets.len()
    }
}

#[async_trait]
impl BudgetController for TokenBudgetController {
    async fn reserve(&self, session_id: &str, tokens: u64) -> Result<()> {
        let mut entry = self.get_or_create(session_id);

        if entry.remaining() < tokens {
            return Err(Error::BudgetExceeded {
                used: entry.usage.total_tokens + entry.reserved,
                limit: entry.usage.budget_limit,
            });
        }

        entry.reserved += tokens;
        entry.last_update = Instant::now();

        tracing::debug!(
            session_id = session_id,
            tokens = tokens,
            remaining = entry.remaining(),
            "Reserved tokens"
        );

        Ok(())
    }

    async fn release(&self, session_id: &str, tokens: u64) -> Result<()> {
        if let Some(mut entry) = self.budgets.get_mut(session_id) {
            entry.reserved = entry.reserved.saturating_sub(tokens);
            entry.last_update = Instant::now();

            tracing::debug!(
                session_id = session_id,
                tokens = tokens,
                reserved = entry.reserved,
                "Released tokens"
            );
        }

        Ok(())
    }

    async fn record_usage(&self, session_id: &str, prompt: u64, completion: u64) -> Result<()> {
        let mut entry = self.get_or_create(session_id);

        entry.usage.add(prompt, completion);
        // Release reserved tokens as they're consumed
        entry.reserved = entry.reserved.saturating_sub(prompt + completion);
        entry.last_update = Instant::now();

        tracing::debug!(
            session_id = session_id,
            prompt = prompt,
            completion = completion,
            total = entry.usage.total_tokens,
            "Recorded token usage"
        );

        Ok(())
    }

    async fn remaining(&self, session_id: &str) -> Result<u64> {
        Ok(self
            .budgets
            .get(session_id)
            .map(|e| e.remaining())
            .unwrap_or(self.default_limit))
    }

    async fn is_exceeded(&self, session_id: &str) -> Result<bool> {
        Ok(self
            .budgets
            .get(session_id)
            .map(|e| e.is_exceeded())
            .unwrap_or(false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_reserve_and_record() {
        let controller = TokenBudgetController::new(10000);

        // Reserve tokens
        controller.reserve("session1", 5000).await.unwrap();
        assert_eq!(controller.remaining("session1").await.unwrap(), 5000);

        // Record actual usage (4000 tokens used, 1000 of reservation remains)
        // Remaining = 10000 - 4000 used - 1000 reserved = 5000
        controller
            .record_usage("session1", 3000, 1000)
            .await
            .unwrap();
        assert_eq!(controller.remaining("session1").await.unwrap(), 5000);
    }

    #[tokio::test]
    async fn test_budget_exceeded() {
        let controller = TokenBudgetController::new(1000);

        // Try to reserve more than available
        let result = controller.reserve("session1", 2000).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_release() {
        let controller = TokenBudgetController::new(10000);

        controller.reserve("session1", 5000).await.unwrap();
        assert_eq!(controller.remaining("session1").await.unwrap(), 5000);

        controller.release("session1", 3000).await.unwrap();
        assert_eq!(controller.remaining("session1").await.unwrap(), 8000);
    }
}

// =============================================================================
// Team / virtual-key quota and rate limiting (policy-plane MVP)
// =============================================================================
//
// 现状说明（复用还是新建）：
// - 复用：token 记账沿用 core `TokenUsage`（`with_budget` / `add` / `remaining`），
//   与本文件既有 `TokenBudgetController` 同一套语义；按 key 聚合只是把原来按
//   session 聚合的键换成了虚拟 key id。
// - 新建：原来模块里没有的东西——(1) key/team 身份与配额策略 (`KeyQuotaConfig`)；
//   (2) 请求级配额计数 (`max_requests`)；(3) 滑动窗口限流
//   (`max_requests_per_minute`)；(4) 明确的 fail-closed 错误类型
//   (`KeyQuotaError`)，网关中间件直接映射为 401/429，绝不静默放行。
// - HTTP 状态码映射与审计落盘在网关 `api_key` 中间件里做，本模块只做纯计量。

use std::collections::VecDeque;

/// 配额窗口：限流按 60 秒滑动窗口计算。
pub const KEY_RATE_WINDOW: Duration = Duration::from_secs(60);

/// 单个虚拟 key 的配额策略。多个 key 可以指向同一个 `backend`（同一后端），
/// 计量按 `key_id` 隔离，审计按 `team_id` 归属。
#[derive(Debug, Clone)]
pub struct KeyQuotaConfig {
    /// 虚拟 key 的公开 id（计量键与审计键）。
    pub key_id: String,
    /// 所属团队（审计归属）。
    pub team_id: String,
    /// 后端名。不同团队的 key 可映射到同一后端。
    pub backend: String,
    /// 请求数配额（`None` = 不限）。
    pub max_requests: Option<u64>,
    /// token 配额（`None` = 不限）。
    pub max_tokens: Option<u64>,
    /// 滑动窗口限流：60 秒内最大请求数（`None` = 不限）。
    pub max_requests_per_minute: Option<u64>,
}

impl KeyQuotaConfig {
    /// 基本校验：三个身份字段不能为空（fail-fast，拒绝含糊配置）。
    pub fn validate(&self) -> std::result::Result<(), String> {
        if self.key_id.trim().is_empty() {
            return Err("key quota config requires a non-empty key_id".to_string());
        }
        if self.team_id.trim().is_empty() {
            return Err(format!(
                "key quota config for '{}' requires a non-empty team_id",
                self.key_id
            ));
        }
        if self.backend.trim().is_empty() {
            return Err(format!(
                "key quota config for '{}' requires a non-empty backend",
                self.key_id
            ));
        }
        Ok(())
    }
}

/// 配额计量快照（admit 成功时返回，网关拿它写审计与响应头）。
#[derive(Debug, Clone)]
pub struct KeyQuotaSnapshot {
    pub key_id: String,
    pub team_id: String,
    pub backend: String,
    pub requests_used: u64,
    pub requests_limit: Option<u64>,
    pub tokens_used: u64,
    pub tokens_limit: Option<u64>,
}

impl KeyQuotaSnapshot {
    /// 请求配额剩余（不限配额返回 `None`）。
    pub fn requests_remaining(&self) -> Option<u64> {
        self.requests_limit
            .map(|l| l.saturating_sub(self.requests_used))
    }
}

/// Fail-closed 的配额拒绝原因。网关中间件映射：
/// `UnknownKey` -> 401，`QuotaExceeded`/`RateLimited` -> 429，
/// 计量存储自身不可用（本模块无外部依赖，实际不会发生）由网关映射为 503。
#[derive(Debug, Clone)]
pub enum KeyQuotaError {
    /// 未知 key：永远拒绝，绝不放行。
    UnknownKey { key_id: String },
    /// 配额耗尽：请求数配额或 token 配额。
    QuotaExceeded {
        key_id: String,
        limit_type: &'static str,
        used: u64,
        limit: u64,
    },
    /// 限流：60 秒滑动窗口内请求过多。
    RateLimited {
        key_id: String,
        limit_per_minute: u64,
        retry_after_secs: u64,
    },
}

impl std::fmt::Display for KeyQuotaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownKey { key_id } => {
                write!(f, "unknown virtual key '{key_id}'")
            }
            Self::QuotaExceeded {
                key_id,
                limit_type,
                used,
                limit,
            } => write!(
                f,
                "quota exceeded for key '{key_id}' ({limit_type}: used {used} of {limit})"
            ),
            Self::RateLimited {
                key_id,
                limit_per_minute,
                retry_after_secs,
            } => write!(
                f,
                "rate limited for key '{key_id}' ({limit_per_minute} req/min; retry after {retry_after_secs}s)"
            ),
        }
    }
}

impl std::error::Error for KeyQuotaError {}

/// 单个 key 的计量状态。
#[derive(Debug)]
struct KeyUsageState {
    requests: u64,
    tokens: TokenUsage,
    /// 滑动窗口内的请求时间戳。
    window_hits: VecDeque<Instant>,
}

impl KeyUsageState {
    fn new(token_limit: Option<u64>) -> Self {
        Self {
            requests: 0,
            tokens: TokenUsage::with_budget(token_limit.unwrap_or(u64::MAX)),
            window_hits: VecDeque::new(),
        }
    }
}

/// 按虚拟 key 计量的配额与限流管理器（内存实现，线程安全）。
pub struct KeyQuotaManager {
    policies: DashMap<String, KeyQuotaConfig>,
    usage: DashMap<String, KeyUsageState>,
}

impl Default for KeyQuotaManager {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyQuotaManager {
    /// 空管理器：未注册任何 key。此时任何 admit 都是 `UnknownKey`（fail-closed）。
    pub fn new() -> Self {
        Self {
            policies: DashMap::new(),
            usage: DashMap::new(),
        }
    }

    /// 注册（或覆盖）一个 key 的配额策略。非法配置返回错误且不生效。
    /// 重复注册只更新策略与 token 上限，不清零已有计量。
    pub fn register(&self, config: KeyQuotaConfig) -> std::result::Result<(), String> {
        config.validate()?;
        let token_limit = config.max_tokens.unwrap_or(u64::MAX);
        let key_id = config.key_id.clone();
        self.policies.insert(key_id.clone(), config);
        let mut state = self
            .usage
            .entry(key_id)
            .or_insert_with(|| KeyUsageState::new(Some(token_limit)));
        state.tokens.budget_limit = token_limit;
        Ok(())
    }

    /// 移除一个 key 的策略与计量。返回是否真的存在。
    pub fn remove(&self, key_id: &str) -> bool {
        self.usage.remove(key_id);
        self.policies.remove(key_id).is_some()
    }

    /// 已注册的 key 数量。
    pub fn key_count(&self) -> usize {
        self.policies.len()
    }

    /// 取某 key 的策略。
    pub fn policy(&self, key_id: &str) -> Option<KeyQuotaConfig> {
        self.policies.get(key_id).map(|r| r.clone())
    }

    /// 准入检查并消费 1 次请求配额。成功返回计量快照；失败返回明确原因，
    /// 调用方必须拒绝请求（fail-closed），绝不能当成功处理。
    pub fn admit(&self, key_id: &str) -> std::result::Result<KeyQuotaSnapshot, KeyQuotaError> {
        let policy = self
            .policies
            .get(key_id)
            .map(|r| r.clone())
            .ok_or_else(|| KeyQuotaError::UnknownKey {
                key_id: key_id.to_string(),
            })?;
        let mut state = self
            .usage
            .entry(key_id.to_string())
            .or_insert_with(|| KeyUsageState::new(policy.max_tokens));

        let now = Instant::now();
        while state
            .window_hits
            .front()
            .is_some_and(|t| now.duration_since(*t) >= KEY_RATE_WINDOW)
        {
            state.window_hits.pop_front();
        }

        if let Some(per_min) = policy.max_requests_per_minute {
            if state.window_hits.len() as u64 >= per_min {
                let retry_after = state
                    .window_hits
                    .front()
                    .map(|t| {
                        KEY_RATE_WINDOW
                            .as_secs()
                            .saturating_sub(now.duration_since(*t).as_secs())
                            .max(1)
                    })
                    .unwrap_or(1);
                return Err(KeyQuotaError::RateLimited {
                    key_id: key_id.to_string(),
                    limit_per_minute: per_min,
                    retry_after_secs: retry_after,
                });
            }
        }

        if let Some(max) = policy.max_requests {
            if state.requests >= max {
                return Err(KeyQuotaError::QuotaExceeded {
                    key_id: key_id.to_string(),
                    limit_type: "requests",
                    used: state.requests,
                    limit: max,
                });
            }
        }

        state.requests += 1;
        state.window_hits.push_back(now);
        Ok(KeyQuotaSnapshot {
            key_id: policy.key_id.clone(),
            team_id: policy.team_id.clone(),
            backend: policy.backend.clone(),
            requests_used: state.requests,
            requests_limit: policy.max_requests,
            tokens_used: state.tokens.total_tokens,
            tokens_limit: policy.max_tokens,
        })
    }

    /// 记录一次 LLM 调用的 token 消耗。会触发 token 配额检查：超限则不记账
    /// 并返回 `QuotaExceeded`（调用方必须拒绝/中断，fail-closed）。
    pub fn record_token_usage(
        &self,
        key_id: &str,
        prompt_tokens: u64,
        completion_tokens: u64,
    ) -> std::result::Result<KeyQuotaSnapshot, KeyQuotaError> {
        let policy = self
            .policies
            .get(key_id)
            .map(|r| r.clone())
            .ok_or_else(|| KeyQuotaError::UnknownKey {
                key_id: key_id.to_string(),
            })?;
        let mut state = self
            .usage
            .entry(key_id.to_string())
            .or_insert_with(|| KeyUsageState::new(policy.max_tokens));

        if let Some(max) = policy.max_tokens {
            let incoming = prompt_tokens.saturating_add(completion_tokens);
            if state.tokens.total_tokens.saturating_add(incoming) > max {
                return Err(KeyQuotaError::QuotaExceeded {
                    key_id: key_id.to_string(),
                    limit_type: "tokens",
                    used: state.tokens.total_tokens,
                    limit: max,
                });
            }
        }

        state.tokens.add(prompt_tokens, completion_tokens);
        Ok(KeyQuotaSnapshot {
            key_id: policy.key_id.clone(),
            team_id: policy.team_id.clone(),
            backend: policy.backend.clone(),
            requests_used: state.requests,
            requests_limit: policy.max_requests,
            tokens_used: state.tokens.total_tokens,
            tokens_limit: policy.max_tokens,
        })
    }

    /// 只读快照（未知 key 返回 `None`）。
    pub fn snapshot(&self, key_id: &str) -> Option<KeyQuotaSnapshot> {
        let policy = self.policies.get(key_id).map(|r| r.clone())?;
        let usage = self.usage.get(key_id)?;
        Some(KeyQuotaSnapshot {
            key_id: policy.key_id.clone(),
            team_id: policy.team_id.clone(),
            backend: policy.backend.clone(),
            requests_used: usage.requests,
            requests_limit: policy.max_requests,
            tokens_used: usage.tokens.total_tokens,
            tokens_limit: policy.max_tokens,
        })
    }

    /// 清零某 key 的计量（配额轮换/人工重置用）。未知 key 返回 false。
    pub fn reset_usage(&self, key_id: &str) -> bool {
        if let Some(policy) = self.policies.get(key_id).map(|r| r.clone()) {
            self.usage
                .insert(key_id.to_string(), KeyUsageState::new(policy.max_tokens));
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod key_quota_tests {
    use super::*;

    fn cfg(key: &str, team: &str) -> KeyQuotaConfig {
        KeyQuotaConfig {
            key_id: key.to_string(),
            team_id: team.to_string(),
            backend: "default".to_string(),
            max_requests: Some(2),
            max_tokens: Some(1000),
            max_requests_per_minute: None,
        }
    }

    #[test]
    fn test_register_rejects_empty_identity() {
        let m = KeyQuotaManager::new();
        let mut bad = cfg("k", "t");
        bad.key_id = "  ".to_string();
        assert!(m.register(bad).is_err());
        assert_eq!(m.key_count(), 0);
    }

    #[test]
    fn test_unknown_key_is_rejected() {
        let m = KeyQuotaManager::new();
        assert!(matches!(
            m.admit("nope"),
            Err(KeyQuotaError::UnknownKey { .. })
        ));
        assert!(m.snapshot("nope").is_none());
    }

    #[test]
    fn test_request_quota_exceeded() {
        let m = KeyQuotaManager::new();
        m.register(cfg("k1", "team-a")).unwrap();
        assert!(m.admit("k1").is_ok());
        assert!(m.admit("k1").is_ok());
        let err = m.admit("k1").expect_err("third request must be rejected");
        assert!(
            matches!(&err, KeyQuotaError::QuotaExceeded { limit_type, .. } if *limit_type == "requests"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_rate_limited() {
        let m = KeyQuotaManager::new();
        let mut c = cfg("k1", "team-a");
        c.max_requests = None;
        c.max_requests_per_minute = Some(1);
        m.register(c).unwrap();
        assert!(m.admit("k1").is_ok());
        let err = m
            .admit("k1")
            .expect_err("second request in window must be limited");
        assert!(
            matches!(err, KeyQuotaError::RateLimited { .. }),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_token_quota_exceeded() {
        let m = KeyQuotaManager::new();
        m.register(cfg("k1", "team-a")).unwrap();
        assert!(m.record_token_usage("k1", 600, 0).is_ok());
        let err = m
            .record_token_usage("k1", 500, 0)
            .expect_err("over token budget must be rejected");
        assert!(
            matches!(&err, KeyQuotaError::QuotaExceeded { limit_type, .. } if *limit_type == "tokens"),
            "unexpected error: {err}"
        );
        // 超限那次不记账。
        assert_eq!(m.snapshot("k1").unwrap().tokens_used, 600);
    }

    #[test]
    fn test_keys_are_isolated() {
        let m = KeyQuotaManager::new();
        m.register(cfg("k-a", "team-a")).unwrap();
        m.register(cfg("k-b", "team-b")).unwrap();
        m.admit("k-a").unwrap();
        m.admit("k-a").unwrap();
        assert!(m.admit("k-a").is_err());
        // 另一个 key 不受影响。
        assert!(m.admit("k-b").is_ok());
        assert_eq!(m.snapshot("k-a").unwrap().requests_used, 2);
        assert_eq!(m.snapshot("k-b").unwrap().requests_used, 1);
    }

    #[test]
    fn test_reset_usage() {
        let m = KeyQuotaManager::new();
        m.register(cfg("k1", "team-a")).unwrap();
        m.admit("k1").unwrap();
        m.admit("k1").unwrap();
        assert!(m.admit("k1").is_err());
        assert!(m.reset_usage("k1"));
        assert!(m.admit("k1").is_ok());
        assert!(!m.reset_usage("ghost"));
    }
}
