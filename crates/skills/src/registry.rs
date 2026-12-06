//! Tool registry implementation.
//!
//! 角色过滤：除 core [`ToolRegistry`] 兼容方法（无身份语义、行为不变）外，
//! 本文件另提供按调用者角色过滤的可见性 API（`list_visible` / `get_visible` /
//! `execute_visible`），规则见 [`crate::access`]。未声明策略的工具取默认策略
//! （已认证可见、无身份不可见），过滤/拒绝均可写审计。

use async_trait::async_trait;
use dashmap::DashMap;

use multi_agent_core::{
    traits::{Tool, ToolRegistry},
    types::{ToolDefinition, ToolOutput},
    Error, Result,
};
use multi_agent_governance::{rbac::UserContext, AuditStore};
use std::sync::Arc;

use crate::access::{
    caller_roles, caller_user_id, check_visibility, log_access_denial, PolicyTable,
    ToolAccessPolicy, AUDIT_ACTION_TOOL_EXECUTE_DENIED, AUDIT_ACTION_TOOL_GET_DENIED,
    AUDIT_ACTION_TOOL_LIST_FILTERED,
};

/// Thread-safe wrapper for tools.
struct ToolEntry {
    tool: Arc<dyn Tool>,
}

// Safety: Tool trait requires Send + Sync
unsafe impl Send for ToolEntry {}
unsafe impl Sync for ToolEntry {}

/// Default tool registry using DashMap.
pub struct DefaultToolRegistry {
    /// Registered tools.
    tools: DashMap<String, ToolEntry>,
    /// Per-tool access policies (tool name -> policy). Tools without an entry
    /// use [`ToolAccessPolicy::default`] (fail-closed for anonymous callers).
    policies: PolicyTable,
    /// Optional audit store for visibility filtering/denial records.
    audit_store: std::sync::RwLock<Option<Arc<dyn AuditStore>>>,
}

impl DefaultToolRegistry {
    /// Create a new tool registry.
    pub fn new() -> Self {
        Self {
            tools: DashMap::new(),
            policies: Arc::new(DashMap::new()),
            audit_store: std::sync::RwLock::new(None),
        }
    }

    /// Get the number of registered tools.
    pub fn len(&self) -> usize {
        self.tools.len()
    }

    /// Check if registry is empty.
    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    /// Shared policy table (tool name -> policy).
    ///
    /// 组合端可将其传给 controller（`with_access_policies`），让执行路径与注册表
    /// 共用同一套策略；策略后续变更对两侧同时生效。
    pub fn policy_table(&self) -> PolicyTable {
        Arc::clone(&self.policies)
    }

    /// Configure the audit store for filtering/denial records.
    pub fn set_audit_store(&self, store: Arc<dyn AuditStore>) {
        *self.audit_store.write().unwrap() = Some(store);
    }

    /// Builder-style variant of [`Self::set_audit_store`].
    pub fn with_audit_store(self, store: Arc<dyn AuditStore>) -> Self {
        self.set_audit_store(store);
        self
    }

    /// Register a tool with an explicit access policy.
    pub fn register_with_policy(
        &self,
        tool: Box<dyn Tool>,
        policy: ToolAccessPolicy,
    ) -> Result<()> {
        let name = tool.name().to_string();
        self.insert(tool)?;
        tracing::debug!(tool = %name, ?policy, "Tool access policy set at registration");
        self.policies.insert(name, policy);
        Ok(())
    }

    /// Replace the access policy of an already-registered tool.
    pub fn set_tool_policy(&self, name: &str, policy: ToolAccessPolicy) -> Result<()> {
        if !self.tools.contains_key(name) {
            return Err(Error::tool_not_found(name));
        }
        self.policies.insert(name.to_string(), policy);
        Ok(())
    }

    /// Get the access policy of a tool (`None` = not registered).
    pub fn tool_policy(&self, name: &str) -> Option<ToolAccessPolicy> {
        if !self.tools.contains_key(name) {
            return None;
        }
        Some(self.policy_for(name))
    }

    /// Effective policy of a tool (defaults when undeclared).
    fn policy_for(&self, name: &str) -> ToolAccessPolicy {
        self.policies
            .get(name)
            .map(|p| p.value().clone())
            .unwrap_or_default()
    }

    fn audit_store(&self) -> Option<Arc<dyn AuditStore>> {
        self.audit_store.read().unwrap().clone()
    }

    fn insert(&self, tool: Box<dyn Tool>) -> Result<String> {
        let name = tool.name().to_string();
        tracing::info!(tool = %name, "Registering tool");

        if self.tools.contains_key(&name) {
            return Err(Error::Internal(format!(
                "Tool '{name}' is already registered",
            )));
        }

        self.tools.insert(
            name.clone(),
            ToolEntry {
                tool: Arc::from(tool),
            },
        );
        Ok(name)
    }

    /// List tool definitions visible to `caller` (`None` = anonymous, fail-closed).
    ///
    /// Hidden tools are skipped (the LLM cannot select what it cannot see) and,
    /// when an audit store is configured, each hidden tool produces one
    /// [`AUDIT_ACTION_TOOL_LIST_FILTERED`] record.
    pub async fn list_visible(&self, caller: Option<&UserContext>) -> Result<Vec<ToolDefinition>> {
        // Snapshot first: no locks held across audit awaits.
        let snapshot: Vec<(
            String,
            String,
            serde_json::Value,
            multi_agent_core::types::ToolRiskLevel,
        )> = self
            .tools
            .iter()
            .map(|entry| {
                let tool = &entry.tool;
                (
                    entry.key().clone(),
                    tool.description().to_string(),
                    tool.parameters(),
                    tool.risk_level(),
                )
            })
            .collect();

        let mut visible = Vec::with_capacity(snapshot.len());
        for (name, description, parameters, risk) in snapshot {
            let policy = self.policy_for(&name);
            match check_visibility(&policy, risk, caller) {
                Ok(()) => visible.push(ToolDefinition {
                    name,
                    description,
                    parameters,
                    supports_streaming: false,
                }),
                Err(denial) => {
                    tracing::debug!(
                        tool = %name,
                        user = caller_user_id(caller),
                        roles = ?caller_roles(caller),
                        reason = denial.reason(),
                        "Tool hidden from caller by role filter"
                    );
                    if let Some(store) = self.audit_store() {
                        log_access_denial(
                            &store,
                            AUDIT_ACTION_TOOL_LIST_FILTERED,
                            &name,
                            caller,
                            denial,
                        )
                        .await?;
                    }
                }
            }
        }
        Ok(visible)
    }

    /// Get a tool only when it is visible to `caller`; otherwise `Ok(None)`
    /// (fail-closed, no existence oracle) plus an audit record.
    pub async fn get_visible(
        &self,
        name: &str,
        caller: Option<&UserContext>,
    ) -> Result<Option<Box<dyn Tool>>> {
        let tool = self.tools.get(name).map(|entry| entry.tool.clone());
        let Some(tool) = tool else {
            return Ok(None);
        };
        let risk = tool.risk_level();
        let policy = self.policy_for(name);
        match check_visibility(&policy, risk, caller) {
            Ok(()) => Ok(Some(Box::new(LocalToolWrapper { tool }) as Box<dyn Tool>)),
            Err(denial) => {
                tracing::warn!(
                    tool = %name,
                    user = caller_user_id(caller),
                    reason = denial.reason(),
                    "Tool get denied by role filter"
                );
                if let Some(store) = self.audit_store() {
                    log_access_denial(&store, AUDIT_ACTION_TOOL_GET_DENIED, name, caller, denial)
                        .await?;
                }
                Ok(None)
            }
        }
    }

    /// Execute a tool only when it is visible to `caller`.
    ///
    /// Denied (or unknown) tools fail with [`Error::tool_not_found`] (fail-closed,
    /// 不泄露存在性）并写一条 [`AUDIT_ACTION_TOOL_EXECUTE_DENIED`] 记录。
    pub async fn execute_visible(
        &self,
        name: &str,
        args: serde_json::Value,
        caller: Option<&UserContext>,
    ) -> Result<ToolOutput> {
        let tool = self
            .tools
            .get(name)
            .map(|entry| entry.tool.clone())
            .ok_or_else(|| Error::tool_not_found(name))?;

        let risk = tool.risk_level();
        let policy = self.policy_for(name);
        if let Err(denial) = check_visibility(&policy, risk, caller) {
            tracing::warn!(
                tool = %name,
                user = caller_user_id(caller),
                reason = denial.reason(),
                "Tool execute denied by role filter"
            );
            if let Some(store) = self.audit_store() {
                log_access_denial(
                    &store,
                    AUDIT_ACTION_TOOL_EXECUTE_DENIED,
                    name,
                    caller,
                    denial,
                )
                .await?;
            }
            return Err(Error::tool_not_found(name));
        }

        tracing::debug!(tool = %name, "Executing tool (role-checked)");
        tool.execute(args).await
    }
}

impl Default for DefaultToolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl ToolRegistry for DefaultToolRegistry {
    async fn register(&self, tool: Box<dyn Tool>) -> Result<()> {
        // 兼容路径：不声明策略，行为与此前完全一致（list/get/execute 不过滤）。
        self.insert(tool)?;
        Ok(())
    }

    async fn get(&self, name: &str) -> Result<Option<Box<dyn Tool>>> {
        if let Some(entry) = self.tools.get(name) {
            // Return a wrapper that holds the Arc
            let wrapper = LocalToolWrapper {
                tool: entry.tool.clone(),
            };
            return Ok(Some(Box::new(wrapper)));
        }
        Ok(None)
    }

    async fn list(&self) -> Result<Vec<ToolDefinition>> {
        let definitions: Vec<_> = self
            .tools
            .iter()
            .map(|entry| ToolDefinition {
                name: entry.tool.name().to_string(),
                description: entry.tool.description().to_string(),
                parameters: entry.tool.parameters(),
                supports_streaming: false,
            })
            .collect();

        Ok(definitions)
    }

    async fn execute(&self, name: &str, args: serde_json::Value) -> Result<ToolOutput> {
        let entry = self
            .tools
            .get(name)
            .ok_or_else(|| Error::tool_not_found(name))?;

        tracing::debug!(tool = %name, "Executing tool");

        entry.tool.execute(args).await
    }
}

/// Wrapper for Arc<dyn Tool> to allow returning Box<dyn Tool>
struct LocalToolWrapper {
    tool: Arc<dyn Tool>,
}

#[async_trait]
impl Tool for LocalToolWrapper {
    fn name(&self) -> &str {
        self.tool.name()
    }

    fn description(&self) -> &str {
        self.tool.description()
    }

    fn parameters(&self) -> serde_json::Value {
        self.tool.parameters()
    }

    async fn execute(&self, args: serde_json::Value) -> Result<ToolOutput> {
        self.tool.execute(args).await
    }

    fn risk_level(&self) -> multi_agent_core::types::ToolRiskLevel {
        self.tool.risk_level()
    }
}

/// Create a registry with built-in tools.
pub fn create_default_registry() -> DefaultToolRegistry {
    DefaultToolRegistry::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builtin::EchoTool;
    use multi_agent_core::types::ToolRiskLevel;
    use multi_agent_governance::rbac::UserContext;
    use multi_agent_governance::{AuditFilter, InMemoryAuditStore};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn user_ctx(user: &str, roles: &[&str]) -> UserContext {
        UserContext {
            user_id: user.to_string(),
            roles: roles.iter().map(|r| (*r).to_string()).collect(),
            permissions: vec![],
            session_id: None,
        }
    }

    /// 高危工具：Critical 风险 + 执行计数（证明拒绝时确实未执行）。
    struct CriticalTool {
        executions: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Tool for CriticalTool {
        fn name(&self) -> &str {
            "critical_tool"
        }

        fn description(&self) -> &str {
            "A critical tool"
        }

        fn parameters(&self) -> serde_json::Value {
            serde_json::json!({"type": "object", "properties": {}})
        }

        fn risk_level(&self) -> ToolRiskLevel {
            ToolRiskLevel::Critical
        }

        async fn execute(&self, _args: serde_json::Value) -> Result<ToolOutput> {
            self.executions.fetch_add(1, Ordering::SeqCst);
            Ok(ToolOutput::text("critical executed"))
        }
    }

    #[tokio::test]
    async fn test_register_and_list() {
        let registry = DefaultToolRegistry::new();

        registry.register(Box::new(EchoTool)).await.unwrap();

        let tools = registry.list().await.unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "echo");
    }

    #[tokio::test]
    async fn test_execute() {
        let registry = DefaultToolRegistry::new();

        registry.register(Box::new(EchoTool)).await.unwrap();

        let result = registry
            .execute("echo", serde_json::json!({"message": "Hello"}))
            .await
            .unwrap();

        assert!(result.success);
        assert!(result.content.contains("Hello"));
    }

    #[tokio::test]
    async fn test_execute_not_found() {
        let registry = DefaultToolRegistry::new();

        let result = registry.execute("nonexistent", serde_json::json!({})).await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_low_role_cannot_see_high_risk_tools() {
        let registry = DefaultToolRegistry::new();
        let executions = Arc::new(AtomicUsize::new(0));
        registry
            .register_with_policy(Box::new(EchoTool), ToolAccessPolicy::public())
            .unwrap();
        registry
            .register_with_policy(
                Box::new(CriticalTool {
                    executions: executions.clone(),
                }),
                ToolAccessPolicy::roles(["admin", "security_officer"]),
            )
            .unwrap();

        // 低角色只能看到公开的低风险工具。
        let user = user_ctx("user-1", &["user"]);
        let names: Vec<String> = registry
            .list_visible(Some(&user))
            .await
            .unwrap()
            .into_iter()
            .map(|d| d.name)
            .collect();
        assert_eq!(names, vec!["echo".to_string()]);

        // 低角色执行高危工具被拒绝（且工具本体未执行）。
        let err = registry
            .execute_visible("critical_tool", serde_json::json!({}), Some(&user))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::ToolNotFound(_)));
        assert_eq!(executions.load(Ordering::SeqCst), 0);
        assert!(registry
            .get_visible("critical_tool", Some(&user))
            .await
            .unwrap()
            .is_none());

        // 高角色两者都可见、可执行。
        let admin = user_ctx("admin-1", &["admin"]);
        let names: Vec<String> = registry
            .list_visible(Some(&admin))
            .await
            .unwrap()
            .into_iter()
            .map(|d| d.name)
            .collect();
        assert_eq!(names.len(), 2);
        let out = registry
            .execute_visible("critical_tool", serde_json::json!({}), Some(&admin))
            .await
            .unwrap();
        assert!(out.success);
        assert_eq!(executions.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_anonymous_only_sees_public_tools() {
        let registry = DefaultToolRegistry::new();
        registry
            .register_with_policy(Box::new(EchoTool), ToolAccessPolicy::public())
            .unwrap();
        let executions = Arc::new(AtomicUsize::new(0));
        // 未声明策略的工具：默认不对无身份公开。
        registry
            .register(Box::new(CriticalTool {
                executions: executions.clone(),
            }))
            .await
            .unwrap();

        let names: Vec<String> = registry
            .list_visible(None)
            .await
            .unwrap()
            .into_iter()
            .map(|d| d.name)
            .collect();
        assert_eq!(names, vec!["echo".to_string()]);

        // 无身份可执行公开工具。
        let out = registry
            .execute_visible("echo", serde_json::json!({"message": "hi"}), None)
            .await
            .unwrap();
        assert!(out.success);

        // 无身份执行非公开工具被拒绝，工具本体未执行。
        let err = registry
            .execute_visible("critical_tool", serde_json::json!({}), None)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::ToolNotFound(_)));
        assert_eq!(executions.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_filtering_writes_audit_records() {
        let audit = Arc::new(InMemoryAuditStore::new());
        let registry = DefaultToolRegistry::new();
        registry.set_audit_store(audit.clone());
        registry
            .register_with_policy(Box::new(EchoTool), ToolAccessPolicy::public())
            .unwrap();
        registry
            .register_with_policy(
                Box::new(CriticalTool {
                    executions: Arc::new(AtomicUsize::new(0)),
                }),
                ToolAccessPolicy::roles(["admin"]),
            )
            .unwrap();

        // 低角色触发一次列表过滤：critical_tool 被藏。
        let user = user_ctx("user-7", &["user"]);
        let names: Vec<String> = registry
            .list_visible(Some(&user))
            .await
            .unwrap()
            .into_iter()
            .map(|d| d.name)
            .collect();
        assert_eq!(names, vec!["echo".to_string()]);

        let filtered = audit
            .query(AuditFilter {
                action: Some(AUDIT_ACTION_TOOL_LIST_FILTERED.to_string()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].resource, "critical_tool");
        assert_eq!(filtered[0].user_id, "user-7");
        assert!(matches!(
            filtered[0].outcome,
            multi_agent_governance::AuditOutcome::Denied
        ));

        // 一次执行拒绝同样落审计。
        let _ = registry
            .execute_visible("critical_tool", serde_json::json!({}), Some(&user))
            .await
            .unwrap_err();
        let denied = audit
            .query(AuditFilter {
                action: Some(AUDIT_ACTION_TOOL_EXECUTE_DENIED.to_string()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(denied.len(), 1);
        assert_eq!(denied[0].resource, "critical_tool");
        assert_eq!(denied[0].user_id, "user-7");
    }

    #[tokio::test]
    async fn test_legacy_paths_unaffected_without_caller() {
        // 原有无角色调用路径：list/get/execute 均不过滤（向后兼容）。
        let registry = DefaultToolRegistry::new();
        let executions = Arc::new(AtomicUsize::new(0));
        registry
            .register_with_policy(
                Box::new(CriticalTool {
                    executions: executions.clone(),
                }),
                ToolAccessPolicy::roles(["admin"]),
            )
            .unwrap();

        assert_eq!(registry.list().await.unwrap().len(), 1);
        assert!(registry.get("critical_tool").await.unwrap().is_some());
        let out = registry
            .execute("critical_tool", serde_json::json!({}))
            .await
            .unwrap();
        assert!(out.success);
        assert_eq!(executions.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_set_tool_policy_and_tool_policy() {
        let registry = DefaultToolRegistry::new();
        registry.register(Box::new(EchoTool)).await.unwrap();

        // 默认策略：已认证可见、无身份不可见。
        let user = user_ctx("u", &["user"]);
        assert_eq!(registry.list_visible(Some(&user)).await.unwrap().len(), 1);
        assert_eq!(registry.list_visible(None).await.unwrap().len(), 0);

        // 改为公开后无身份也可见。
        registry
            .set_tool_policy("echo", ToolAccessPolicy::public())
            .unwrap();
        assert!(registry.tool_policy("echo").unwrap().public);
        assert_eq!(registry.list_visible(None).await.unwrap().len(), 1);

        // 未注册工具：查询 None、设置报错。
        assert!(registry.tool_policy("missing").is_none());
        assert!(registry
            .set_tool_policy("missing", ToolAccessPolicy::public())
            .is_err());
    }
}
