//! 合成内容双标识（显式标识 + 隐式元数据），CN/EU AIGC 标记义务 MVP。
//!
//! - **显式标识**：[`AiContentLabel`] 随回复体返回，机器可读（含版本、生成方、
//!   模型、`trace_id`、时间、内容哈希、防篡改签名）。
//! - **隐式元数据**：[`audit_metadata`] / [`audit_entry_for_label`] 只记录
//!   `trace_id`、模型、时间、内容哈希与长度，绝不记录原文。
//! - **无标识特供内容走审批**：[`unlabeled_requires_approval`] 判定，
//!   [`unlabeled_approval_request`] 复用既有
//!   `multi_agent_core::types::ApprovalRequest` + `ChannelApprovalGate`，不新建门。
//! - **事件留存**：复用既有 `AuditStore` / `EventEnvelope`，见 [`audit_entry_for_label`]。

use multi_agent_core::types::{AgentResult, ApprovalRequest, ToolRiskLevel};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 显式标识版本号（CN 标识办法 + EU AI Act 宽限期后合规口径的本地实现版本）。
pub const LABEL_VERSION: &str = "ocx-aigc-v1";
/// 生成方标识。
pub const GENERATOR: &str = "OpenCoordex";
/// 无标识特供内容复用审批门时的工具名。
pub const UNLABELED_TOOL_NAME: &str = "synthetic_content_publish";

/// 合成内容显式标识：回复体里的机器可读 AI 生成标记。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiContentLabel {
    /// 标识版本，恒为 [`LABEL_VERSION`]。
    pub version: String,
    /// 生成方，恒为 [`GENERATOR`]。
    pub generator: String,
    /// 生成模型名。
    pub model: String,
    /// W3C trace id（32 位小写 hex，由 `trace` 模块透传而来）。
    pub trace_id: String,
    /// 生成时间（RFC3339）。
    pub created_at: String,
    /// 回复正文的 SHA-256 hex（绑定内容，防掉包）。
    pub content_hash: String,
    /// 防篡改签名：对上列字段的 SHA-256 hex，任一字段被改即验签失败。
    pub signature: String,
}

/// 标识校验失败原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelError {
    /// 缺标识。
    Missing,
    /// 版本不支持。
    UnsupportedVersion(String),
    /// 字段被篡改或与正文不一致（含 trace 形体非法）。
    Tampered(String),
}

impl std::fmt::Display for LabelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => write!(f, "missing AI content label"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported label version: {v}"),
            Self::Tampered(d) => write!(f, "label verification failed: {d}"),
        }
    }
}

impl std::error::Error for LabelError {}

/// 正文 SHA-256 hex。
pub fn content_hash(content: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content.as_bytes());
    hex::encode(hasher.finalize())
}

/// 签名输入的规范串（与 [`AiContentLabel::signature`] 口径一致）。
fn canonical_payload(
    version: &str,
    generator: &str,
    model: &str,
    trace_id: &str,
    created_at: &str,
    content_hash: &str,
) -> String {
    format!("{version}|{generator}|{model}|{trace_id}|{created_at}|{content_hash}")
}

/// 对规范串求签名。
fn compute_signature(canonical: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    hex::encode(hasher.finalize())
}

fn is_hex32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// 为正文生成显式标识（正常回复路径调用）。
pub fn generate_label(content: &str, trace_id: &str, model: &str) -> AiContentLabel {
    let created_at = now_rfc3339();
    let digest = content_hash(content);
    let signature = compute_signature(&canonical_payload(
        LABEL_VERSION,
        GENERATOR,
        model,
        trace_id,
        &created_at,
        &digest,
    ));
    AiContentLabel {
        version: LABEL_VERSION.to_string(),
        generator: GENERATOR.to_string(),
        model: model.to_string(),
        trace_id: trace_id.to_string(),
        created_at,
        content_hash: digest,
        signature,
    }
}

/// 校验标识与正文的绑定关系（任一字段/正文被改即 `Err(Tampered)`）。
pub fn verify_label(label: &AiContentLabel, content: &str) -> Result<(), LabelError> {
    if label.version != LABEL_VERSION {
        return Err(LabelError::UnsupportedVersion(label.version.clone()));
    }
    if label.generator != GENERATOR {
        return Err(LabelError::Tampered("generator mismatch".to_string()));
    }
    if !is_hex32(&label.trace_id) {
        return Err(LabelError::Tampered("trace_id shape invalid".to_string()));
    }
    let expected_hash = content_hash(content);
    if label.content_hash != expected_hash {
        return Err(LabelError::Tampered("content hash mismatch".to_string()));
    }
    let expected_sig = compute_signature(&canonical_payload(
        &label.version,
        &label.generator,
        &label.model,
        &label.trace_id,
        &label.created_at,
        &label.content_hash,
    ));
    if label.signature != expected_sig {
        return Err(LabelError::Tampered("signature mismatch".to_string()));
    }
    Ok(())
}

/// 从 `AgentResult` 提取正文并生成标识；非文本结果返回 `None`。
/// 供回复构造处单行调用：`ai_label: label_for_result_text(&result, &trace_id, "…")`。
pub fn label_for_result_text(
    result: &Option<AgentResult>,
    trace_id: &str,
    model: &str,
) -> Option<AiContentLabel> {
    match result {
        Some(AgentResult::Text(text)) => Some(generate_label(text, trace_id, model)),
        _ => None,
    }
}

/// 无显式标识的特供内容是否必须走审批。
/// 口径：仅当 `privileged == true` 且（缺标识或验签失败）时拦截；复用既有审批门。
pub fn unlabeled_requires_approval(
    label: Option<&AiContentLabel>,
    content: &str,
    privileged: bool,
) -> bool {
    if !privileged {
        return false;
    }
    match label {
        Some(l) => verify_label(l, content).is_err(),
        None => true,
    }
}

/// 为被拦截的无标识特供内容构造审批请求（复用既有类型，调用方直接送
/// `ChannelApprovalGate::request_approval`；`args` 只带哈希/长度，不带原文）。
pub fn unlabeled_approval_request(
    trace_id: &str,
    session_id: &str,
    content_len: usize,
    reason: &str,
) -> ApprovalRequest {
    ApprovalRequest {
        request_id: uuid::Uuid::new_v4().to_string(),
        session_id: session_id.to_string(),
        tool_name: UNLABELED_TOOL_NAME.to_string(),
        args: serde_json::json!({
            "trace_id": trace_id,
            "content_len": content_len,
            "content_hash": content_hash(&format!("{trace_id}:{content_len}")),
        }),
        risk_level: ToolRiskLevel::High,
        context: reason.to_string(),
        timeout_secs: None,
        nonce: uuid::Uuid::new_v4().simple().to_string(),
        expires_at: chrono::Utc::now().timestamp() + 300,
        agent_id: GENERATOR.to_string(),
        agent_type: "gateway".to_string(),
        system_prompt_hash: String::new(),
        model_name: String::new(),
    }
}

/// 隐式元数据：只含可追溯字段，绝不含原文（写日志/审计用）。
pub fn audit_metadata(label: &AiContentLabel, content_len: usize) -> serde_json::Value {
    serde_json::json!({
        "label_version": label.version,
        "generator": label.generator,
        "model": label.model,
        "trace_id": label.trace_id,
        "created_at": label.created_at,
        "content_hash": label.content_hash,
        "content_len": content_len,
    })
}

/// 标识相关审计条目（复用既有 `AuditEntry`，调用方直接送 `AuditStore::log`）。
pub fn audit_entry_for_label(
    action: &str,
    label: &AiContentLabel,
    content_len: usize,
    user_id: &str,
    outcome: multi_agent_governance::AuditOutcome,
) -> multi_agent_governance::AuditEntry {
    multi_agent_governance::AuditEntry {
        id: uuid::Uuid::new_v4().to_string(),
        timestamp: now_rfc3339(),
        user_id: user_id.to_string(),
        action: action.to_string(),
        resource: label.trace_id.clone(),
        outcome,
        metadata: Some(audit_metadata(label, content_len)),
        previous_hash: None,
        hash: None,
    }
}

/// 无标识特供内容被拦截的审计条目（同样只记哈希/长度，不记原文）。
pub fn audit_entry_for_unlabeled_block(
    trace_id: &str,
    content_len: usize,
    user_id: &str,
) -> multi_agent_governance::AuditEntry {
    multi_agent_governance::AuditEntry {
        id: uuid::Uuid::new_v4().to_string(),
        timestamp: now_rfc3339(),
        user_id: user_id.to_string(),
        action: "UNLABELED_CONTENT_BLOCKED".to_string(),
        resource: trace_id.to_string(),
        outcome: multi_agent_governance::AuditOutcome::Denied,
        metadata: Some(serde_json::json!({
            "trace_id": trace_id,
            "content_len": content_len,
            "tool": UNLABELED_TOOL_NAME,
        })),
        previous_hash: None,
        hash: None,
    }
}

/// Dashboard 徽标文案（纯函数，前端直接渲染）。
pub fn dashboard_badge(label: &AiContentLabel) -> String {
    let short: String = label.trace_id.chars().take(8).collect();
    format!(
        "AI生成 · {} · {} · trace {}… · {}",
        label.generator, label.model, short, label.created_at
    )
}

/// Dashboard 明细行（审计表/详情弹窗用，可直接 `JSON.stringify`）。
pub fn dashboard_detail(label: &AiContentLabel, content_len: usize) -> serde_json::Value {
    let mut v = audit_metadata(label, content_len);
    v["badge"] = serde_json::Value::String(dashboard_badge(label));
    v
}

// ============================================================================
// hex 小工具（避免新增依赖；gateway 已有 sha2，hex 用自实现）
// ============================================================================

mod hex {
    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        const LUT: &[u8; 16] = b"0123456789abcdef";
        let bytes = bytes.as_ref();
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            out.push(LUT[(b >> 4) as usize] as char);
            out.push(LUT[(b & 0xf) as usize] as char);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use multi_agent_governance::{AuditFilter, AuditStore, InMemoryAuditStore};

    const TRACE: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

    #[test]
    fn normal_reply_carries_verifiable_label() {
        // 正常回复：生成标识 → 随回复结构序列化 → 验签通过。
        let content = "Intent classified. Controller not available in Phase 1.";
        let label = generate_label(content, TRACE, "openai:gpt-4o-mini");
        assert_eq!(label.version, LABEL_VERSION);
        assert_eq!(label.generator, GENERATOR);
        assert!(verify_label(&label, content).is_ok());

        // 回复结构可选字段透出标识（机器可读）。
        let resp = crate::server::ChatResponse {
            ai_label: Some(label.clone()),
            trace_id: TRACE.to_string(),
            intent: multi_agent_core::types::UserIntent::FastAction {
                tool_name: "cache".to_string(),
                args: serde_json::json!({}),
                user_id: None,
            },
            result: Some(AgentResult::Text(content.to_string())),
            cached: false,
        };
        let json = serde_json::to_value(&resp).expect("ChatResponse serializes");
        assert_eq!(json["ai_label"]["version"], LABEL_VERSION);
        assert_eq!(json["ai_label"]["trace_id"], TRACE);
        assert!(verify_label(&label, content).is_ok());
    }

    #[test]
    fn tampered_label_is_detected() {
        let content = "original synthetic content";
        let mut label = generate_label(content, TRACE, "m");

        // 正文被改 → 检出。
        assert!(matches!(
            verify_label(&label, "tampered synthetic content"),
            Err(LabelError::Tampered(_))
        ));
        // 标识字段被改 → 检出。
        label.model = "another-model".to_string();
        assert!(matches!(
            verify_label(&label, content),
            Err(LabelError::Tampered(_))
        ));
        // 签名被改 → 检出。
        let mut label2 = generate_label(content, TRACE, "m");
        label2.signature = "0".repeat(64);
        assert!(matches!(
            verify_label(&label2, content),
            Err(LabelError::Tampered(_))
        ));
    }

    #[test]
    fn unlabeled_privileged_content_requires_approval() {
        let content = "privileged synthetic content";
        // 无标识特供内容 → 必须走审批。
        assert!(unlabeled_requires_approval(None, content, true));
        // 有合法标识 → 放行。
        let label = generate_label(content, TRACE, "m");
        assert!(!unlabeled_requires_approval(Some(&label), content, true));
        // 标识被篡改 → 重新拦截。
        let mut bad = label.clone();
        bad.model = "x".to_string();
        assert!(unlabeled_requires_approval(Some(&bad), content, true));
        // 非特供内容 → 不打扰。
        assert!(!unlabeled_requires_approval(None, content, false));

        // 审批请求复用既有类型与高风险口径。
        let req = unlabeled_approval_request(TRACE, "s1", content.len(), "unlabeled privileged");
        assert_eq!(req.tool_name, UNLABELED_TOOL_NAME);
        assert!(matches!(req.risk_level, ToolRiskLevel::High));
        assert_eq!(
            req.args["trace_id"],
            serde_json::Value::String(TRACE.to_string())
        );
    }

    #[tokio::test]
    async fn unlabeled_content_is_blocked_by_existing_gate() {
        // 复用既有 ChannelApprovalGate：无人审批 → 超时自动拒绝（被审批拦）。
        use multi_agent_core::traits::ApprovalGate;
        use multi_agent_governance::ChannelApprovalGate;

        let gate = ChannelApprovalGate::new(ToolRiskLevel::High)
            .with_timeout(std::time::Duration::from_millis(50));
        let content = "privileged synthetic content";
        assert!(unlabeled_requires_approval(None, content, true));

        let req = unlabeled_approval_request(TRACE, "s1", content.len(), "unlabeled privileged");
        let resp = gate.request_approval(&req).await.expect("gate responds");
        assert!(
            matches!(
                resp,
                multi_agent_core::types::ApprovalResponse::Denied { .. }
            ),
            "unlabeled privileged content must be denied without approval, got {resp:?}"
        );
    }

    #[tokio::test]
    async fn label_events_are_retained_in_existing_audit_store() {
        // 复用既有 InMemoryAuditStore：标识事件可写入、可按 action 查回，
        // 且元数据不含原文。
        let store = InMemoryAuditStore::new();
        let content = "synthetic reply";
        let label = generate_label(content, TRACE, "m");

        store
            .log(audit_entry_for_label(
                "AI_LABEL_ATTACHED",
                &label,
                content.len(),
                "u1",
                multi_agent_governance::AuditOutcome::Success,
            ))
            .await
            .expect("log attached");
        store
            .log(audit_entry_for_unlabeled_block(TRACE, 42, "u1"))
            .await
            .expect("log blocked");

        let attached = store
            .query(AuditFilter {
                action: Some("AI_LABEL_ATTACHED".to_string()),
                ..Default::default()
            })
            .await
            .expect("query attached");
        assert_eq!(attached.len(), 1);
        let meta = attached[0].metadata.as_ref().expect("metadata");
        assert_eq!(meta["trace_id"], TRACE);
        assert!(
            !meta.to_string().contains(content),
            "must not leak original"
        );

        let blocked = store
            .query(AuditFilter {
                action: Some("UNLABELED_CONTENT_BLOCKED".to_string()),
                ..Default::default()
            })
            .await
            .expect("query blocked");
        assert_eq!(blocked.len(), 1);
    }

    #[test]
    fn dashboard_badge_renders() {
        let label = generate_label("x", TRACE, "m");
        let badge = dashboard_badge(&label);
        assert!(badge.contains("AI生成"), "{badge}");
        assert!(badge.contains(&TRACE[..8]), "{badge}");
        let detail = dashboard_detail(&label, 1);
        assert!(detail.get("badge").is_some());
        assert_eq!(detail["content_hash"], label.content_hash);
    }
}
