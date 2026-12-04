//! 基于调用者角色的工具可见性（fail-closed）。
//!
//! 背景：网关鉴权已把 roles 透传进 RBAC（[`UserContext`]），但 ToolRegistry 选工具时
//! 不看身份——LLM 选中即执行，这是身份链上的断点。本模块补上该断点：
//!
//! - 工具注册时可声明 [`ToolAccessPolicy`]：可见角色白名单（`visible_roles`）与是否
//!   对无身份调用者公开（`public`）；
//! - 可见性同时受工具风险等级约束：调用者角色必须满足审批链的最低资格。语义复用
//!   现有六档角色（admin / security_officer / compliance / operator / user / service），
//!   映射与 `governance::approval` 的 clearance 一致：
//!   Critical→admin/security_officer，High→+compliance，Medium→+operator，Low→所有人；
//! - 无身份调用者（`None`）只能看到明确标为公开的工具（且同样受 Low 风险约束），
//!   其余一律 fail-closed；
//! - 每次过滤/拒绝都可写审计（谁被藏了什么），由调用方传入 [`AuditStore`]。
//!
//! 注意：[`check_visibility`] 是纯函数，不做审计；需要审计时由调用方在拒绝分支
//! 调用 [`log_access_denial`]。

use std::sync::Arc;

use dashmap::DashMap;
use serde::{Deserialize, Serialize};

use multi_agent_core::traits::ToolRegistry;
use multi_agent_core::types::ToolRiskLevel;
use multi_agent_governance::rbac::UserContext;
use multi_agent_governance::{AuditEntry, AuditOutcome, AuditStore};

/// 工具列表被过滤时的审计动作名（记录“谁被藏了什么”）。
pub const AUDIT_ACTION_TOOL_LIST_FILTERED: &str = "TOOL_LIST_FILTERED";
/// 工具执行被角色门禁拒绝时的审计动作名。
pub const AUDIT_ACTION_TOOL_EXECUTE_DENIED: &str = "TOOL_EXECUTE_DENIED";
/// 工具获取（get）被角色门禁拒绝时的审计动作名。
pub const AUDIT_ACTION_TOOL_GET_DENIED: &str = "TOOL_GET_DENIED";

/// 注册期声明的工具访问策略。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToolAccessPolicy {
    /// 可见角色白名单。`None` = 不限制（任何已认证身份都可见）；
    /// `Some(list)` = 仅当调用者角色与名单相交时可见。匹配大小写不敏感，
    /// `security` 视为 `security_officer` 的别名。
    #[serde(default)]
    pub visible_roles: Option<Vec<String>>,
    /// 是否对无身份调用者公开。`false`（默认）= 无身份调用者不可见（fail-closed）。
    #[serde(default)]
    pub public: bool,
}

impl ToolAccessPolicy {
    /// 公开策略：无身份调用者也可见（仍受 Low 风险约束）。
    pub fn public() -> Self {
        Self {
            visible_roles: None,
            public: true,
        }
    }

    /// 仅限指定角色可见（无身份调用者不可见）。
    pub fn roles(roles: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            visible_roles: Some(roles.into_iter().map(Into::into).collect()),
            public: false,
        }
    }

    /// 在现有策略上追加“对无身份调用者公开”。
    pub fn or_public(mut self) -> Self {
        self.public = true;
        self
    }
}

/// 共享的策略表：工具名 → 访问策略。
///
/// `DefaultToolRegistry::policy_table` 返回它的克隆，组合端（controller）可据此
/// 对 `Arc<dyn ToolRegistry>` 做同一套门禁，而无需修改 core trait。
pub type PolicyTable = Arc<DashMap<String, ToolAccessPolicy>>;

/// 角色名归一化：去空白、小写，`security` 视为 `security_officer` 别名。
pub fn normalize_role(role: &str) -> String {
    let lower = role.trim().to_lowercase();
    if lower == "security" {
        "security_officer".to_string()
    } else {
        lower
    }
}

/// 角色档位（数字越大资格越高），与审批链 clearance 对齐。
fn role_rank(normalized: &str) -> u8 {
    match normalized {
        "admin" => 4,
        "security_officer" => 3,
        "compliance" => 2,
        "operator" => 1,
        // user / service / 未知角色：最低档，仅可使用 Low 风险工具。
        _ => 0,
    }
}

/// 工具风险等级要求的最低档位。
fn required_rank(risk: ToolRiskLevel) -> u8 {
    match risk {
        ToolRiskLevel::Low => 0,
        ToolRiskLevel::Medium => 1,
        ToolRiskLevel::High => 2,
        ToolRiskLevel::Critical => 3,
    }
}

/// 调用者角色是否满足工具风险等级的最低审批资格。
///
/// 语义与 `governance::approval::ChannelApprovalGate` 的角色 clearance 一致
/// （取调用者最高档位比较），此处不引入新角色体系。
pub fn meets_clearance(risk: ToolRiskLevel, roles: &[String]) -> bool {
    let mut best = 0u8;
    for role in roles {
        best = best.max(role_rank(&normalize_role(role)));
        if best == 4 {
            break;
        }
    }
    best >= required_rank(risk)
}

/// 可见性拒绝原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VisibilityDenial {
    /// 无身份（或空角色）调用者请求了非公开工具。
    AnonymousNotPublic,
    /// 调用者角色不在工具白名单内。
    RoleNotAllowed,
    /// 白名单通过，但角色档位不满足工具风险等级的最低资格（低角色看高危工具）。
    InsufficientClearance,
}

impl VisibilityDenial {
    /// 稳定的审计/日志原因串。
    pub fn reason(&self) -> &'static str {
        match self {
            Self::AnonymousNotPublic => "anonymous_or_empty_roles_require_public_tool",
            Self::RoleNotAllowed => "caller_role_not_in_visible_roles",
            Self::InsufficientClearance => "insufficient_clearance_for_risk_level",
        }
    }

    /// 面向 agent 观察区的可读描述（不泄露策略细节，只讲结论）。
    pub fn describe(&self, risk: ToolRiskLevel) -> String {
        match self {
            Self::AnonymousNotPublic => "anonymous callers may only use public tools".to_string(),
            Self::RoleNotAllowed => "caller role is not allowed to see this tool".to_string(),
            Self::InsufficientClearance => {
                format!("caller clearance does not meet {risk:?} risk requirement")
            }
        }
    }
}

/// 调用者的角色切片（`None` = 无身份）。
pub fn caller_roles(caller: Option<&UserContext>) -> &[String] {
    match caller {
        Some(ctx) => ctx.roles.as_slice(),
        None => &[],
    }
}

/// 调用者的 user_id（审计用，无身份记为 `anonymous`）。
pub fn caller_user_id(caller: Option<&UserContext>) -> &str {
    match caller {
        Some(ctx) => ctx.user_id.as_str(),
        None => "anonymous",
    }
}

/// 检查工具对调用者是否可见。
///
/// 规则（全部满足才可见，fail-closed）：
/// 1. 名单门禁：无身份调用者仅当 `public == true` 可见；已认证但空角色视同无身份；
///    否则要求 `public` 或白名单（`None` = 不限制，`Some` = 相交）通过；
/// 2. 资格门禁：调用者角色档位必须满足工具风险等级（低角色看不到高危工具）。
pub fn check_visibility(
    policy: &ToolAccessPolicy,
    risk: ToolRiskLevel,
    caller: Option<&UserContext>,
) -> Result<(), VisibilityDenial> {
    let roles = caller_roles(caller);
    let authenticated = caller.is_some() && !roles.is_empty();

    let allowlisted = if authenticated {
        policy.public
            || policy.visible_roles.as_ref().is_none_or(|list| {
                list.iter().any(|allowed| {
                    let want = normalize_role(allowed);
                    roles.iter().any(|r| normalize_role(r) == want)
                })
            })
    } else {
        policy.public
    };
    if !allowlisted {
        return Err(if authenticated {
            VisibilityDenial::RoleNotAllowed
        } else {
            VisibilityDenial::AnonymousNotPublic
        });
    }

    if !meets_clearance(risk, roles) {
        return Err(VisibilityDenial::InsufficientClearance);
    }
    Ok(())
}

/// 对 `Arc<dyn ToolRegistry>`（仅 core trait 视图，无需具体类型）做角色门禁。
///
/// 未配置策略表时返回 `Ok(None)`——原有无角色调用路径不受影响（向后兼容）。
/// 风险等级通过 trait 自带的 `get_risk_level` 读取，策略从共享 [`PolicyTable`] 读取。
pub async fn denial_for_registry(
    registry: Option<&Arc<dyn ToolRegistry>>,
    policies: Option<&PolicyTable>,
    caller: Option<&UserContext>,
    tool_name: &str,
) -> multi_agent_core::Result<Option<VisibilityDenial>> {
    let policies = match policies {
        None => return Ok(None),
        Some(p) => p,
    };
    let risk = match registry {
        Some(r) => r.get_risk_level(tool_name).await,
        None => ToolRiskLevel::Low,
    };
    let policy = policies
        .get(tool_name)
        .map(|p| p.value().clone())
        .unwrap_or_default();
    Ok(check_visibility(&policy, risk, caller).err())
}

/// 记录一次可见性拒绝审计（“谁被藏了什么”）。
pub async fn log_access_denial(
    store: &Arc<dyn AuditStore>,
    action: &str,
    tool_name: &str,
    caller: Option<&UserContext>,
    denial: VisibilityDenial,
) -> multi_agent_core::Result<()> {
    let entry = AuditEntry {
        id: uuid::Uuid::new_v4().to_string(),
        timestamp: chrono::Utc::now().to_rfc3339(),
        user_id: caller_user_id(caller).to_string(),
        action: action.to_string(),
        resource: tool_name.to_string(),
        outcome: AuditOutcome::Denied,
        metadata: Some(serde_json::json!({
            "roles": caller_roles(caller),
            "denial": format!("{denial:?}"),
            "reason": denial.reason(),
        })),
        previous_hash: None,
        hash: None,
    };
    store.log(entry).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(user: &str, roles: &[&str]) -> UserContext {
        UserContext {
            user_id: user.to_string(),
            roles: roles.iter().map(|r| (*r).to_string()).collect(),
            permissions: vec![],
            session_id: None,
        }
    }

    #[test]
    fn test_normalize_role_alias_and_case() {
        assert_eq!(normalize_role("Admin"), "admin");
        assert_eq!(normalize_role("  SECURITY "), "security_officer");
        assert_eq!(normalize_role("security_officer"), "security_officer");
        assert_eq!(normalize_role("user"), "user");
    }

    #[test]
    fn test_meets_clearance_matrix() {
        let admin = vec!["admin".to_string()];
        let sec = vec!["security_officer".to_string()];
        let sec_alias = vec!["security".to_string()];
        let compliance = vec!["compliance".to_string()];
        let operator = vec!["operator".to_string()];
        let user = vec!["user".to_string()];
        let service = vec!["service".to_string()];
        let empty: Vec<String> = vec![];

        // Critical：仅 admin / security_officer。
        assert!(meets_clearance(ToolRiskLevel::Critical, &admin));
        assert!(meets_clearance(ToolRiskLevel::Critical, &sec));
        assert!(meets_clearance(ToolRiskLevel::Critical, &sec_alias));
        assert!(!meets_clearance(ToolRiskLevel::Critical, &compliance));
        assert!(!meets_clearance(ToolRiskLevel::Critical, &operator));
        assert!(!meets_clearance(ToolRiskLevel::Critical, &user));
        assert!(!meets_clearance(ToolRiskLevel::Critical, &service));
        assert!(!meets_clearance(ToolRiskLevel::Critical, &empty));

        // High：+compliance。
        assert!(meets_clearance(ToolRiskLevel::High, &compliance));
        assert!(!meets_clearance(ToolRiskLevel::High, &operator));
        assert!(!meets_clearance(ToolRiskLevel::High, &user));

        // Medium：+operator。
        assert!(meets_clearance(ToolRiskLevel::Medium, &operator));
        assert!(!meets_clearance(ToolRiskLevel::Medium, &user));
        assert!(!meets_clearance(ToolRiskLevel::Medium, &service));

        // Low：所有人（含无角色）。
        assert!(meets_clearance(ToolRiskLevel::Low, &user));
        assert!(meets_clearance(ToolRiskLevel::Low, &service));
        assert!(meets_clearance(ToolRiskLevel::Low, &empty));
    }

    #[test]
    fn test_check_visibility_allowlist() {
        let policy = ToolAccessPolicy::roles(["operator", "admin"]);
        let user_ctx = ctx("u1", &["user"]);
        let op_ctx = ctx("u2", &["operator"]);

        assert_eq!(
            check_visibility(&policy, ToolRiskLevel::Low, Some(&user_ctx)),
            Err(VisibilityDenial::RoleNotAllowed)
        );
        assert!(check_visibility(&policy, ToolRiskLevel::Low, Some(&op_ctx)).is_ok());
        // 无身份一律不可见（非公开）。
        assert_eq!(
            check_visibility(&policy, ToolRiskLevel::Low, None),
            Err(VisibilityDenial::AnonymousNotPublic)
        );
    }

    #[test]
    fn test_check_visibility_clearance_wins_over_allowlist() {
        // 白名单放行，但风险等级不够：低角色仍看不到高危工具。
        let policy = ToolAccessPolicy::roles(["user"]);
        let user_ctx = ctx("u1", &["user"]);
        assert_eq!(
            check_visibility(&policy, ToolRiskLevel::Critical, Some(&user_ctx)),
            Err(VisibilityDenial::InsufficientClearance)
        );
        assert_eq!(
            check_visibility(&policy, ToolRiskLevel::High, Some(&user_ctx)),
            Err(VisibilityDenial::InsufficientClearance)
        );
        assert!(check_visibility(&policy, ToolRiskLevel::Low, Some(&user_ctx)).is_ok());
    }

    #[test]
    fn test_check_visibility_default_policy_fail_closed_for_anonymous() {
        // 默认策略：已认证可见（Low），无身份不可见。
        let policy = ToolAccessPolicy::default();
        let user_ctx = ctx("u1", &["user"]);
        assert!(check_visibility(&policy, ToolRiskLevel::Low, Some(&user_ctx)).is_ok());
        assert_eq!(
            check_visibility(&policy, ToolRiskLevel::Low, None),
            Err(VisibilityDenial::AnonymousNotPublic)
        );
        // 空角色视同无身份。
        let empty_ctx = ctx("u2", &[]);
        assert_eq!(
            check_visibility(&policy, ToolRiskLevel::Low, Some(&empty_ctx)),
            Err(VisibilityDenial::AnonymousNotPublic)
        );
    }

    #[test]
    fn test_check_visibility_public() {
        let policy = ToolAccessPolicy::public();
        assert!(check_visibility(&policy, ToolRiskLevel::Low, None).is_ok());
        // 公开也不绕过风险资格：无身份调 Critical 照样拒绝。
        assert_eq!(
            check_visibility(&policy, ToolRiskLevel::Critical, None),
            Err(VisibilityDenial::InsufficientClearance)
        );
    }
}
