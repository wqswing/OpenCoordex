//! Tool executor for the ReAct controller.
//!
//! Handles the execution of tools and management of observations.
//!
//! 身份链门禁：当配置了访问策略表（`with_access_policies`，与
//! `DefaultToolRegistry::policy_table` 共享）时，执行前按调用者角色
//! （`with_caller_context`）做可见性检查——不可见工具直接拒绝（fail-closed，
//! 不执行、不泄露存在性）并写审计。未配置策略表时走原有路径（向后兼容）。

use crate::capability::AgentCapability;
use crate::tool_output;
use multi_agent_core::{
    traits::ToolRegistry,
    types::{HistoryEntry, Session, ToolCallInfo, ToolDefinition},
    Error, Result,
};
use multi_agent_governance::rbac::UserContext;
use multi_agent_skills::access::{
    denial_for_registry, log_access_denial, AUDIT_ACTION_TOOL_EXECUTE_DENIED,
};
use std::sync::Arc;

/// Tool executor that wraps registry access and observation management.
pub struct ToolExecutor {
    tools: Option<Arc<dyn ToolRegistry>>,
    capabilities: Vec<Arc<dyn AgentCapability>>,
    /// 拦截审计库（`TOOL_OUTPUT_BLOCKED` 记录落到此处，未配置则只拦截不记库）。
    audit_store: Option<Arc<dyn multi_agent_governance::AuditStore>>,
    /// 调用者身份（网关鉴权透传的 roles）。`None` = 无身份（fail-closed）。
    caller: Option<UserContext>,
    /// 与 ToolRegistry 共享的访问策略表。`None` = 不做角色过滤（向后兼容）。
    access_policies: Option<multi_agent_skills::access::PolicyTable>,
}

impl ToolExecutor {
    /// Create a new tool executor.
    pub fn new(
        tools: Option<Arc<dyn ToolRegistry>>,
        capabilities: Vec<Arc<dyn AgentCapability>>,
    ) -> Self {
        Self {
            tools,
            capabilities,
            audit_store: None,
            caller: None,
            access_policies: None,
        }
    }

    /// 配置拦截审计库后返回自身（构建器风格）。
    pub fn with_audit_store(mut self, store: Arc<dyn multi_agent_governance::AuditStore>) -> Self {
        self.audit_store = Some(store);
        self
    }

    /// 设置调用者身份（网关鉴权的 UserContext，含 roles）。
    pub fn with_caller_context(mut self, caller: UserContext) -> Self {
        self.caller = Some(caller);
        self
    }

    /// 设置访问策略表（与 `DefaultToolRegistry::policy_table` 共享同一份）。
    pub fn with_access_policies(
        mut self,
        policies: multi_agent_skills::access::PolicyTable,
    ) -> Self {
        self.access_policies = Some(policies);
        self
    }

    /// 调用者可见的工具定义（LLM 工具视图：看不见就选不中）。
    ///
    /// 未配置策略表时返回全量（向后兼容）；否则按调用者角色过滤。
    pub async fn list_visible_tools(&self) -> Result<Vec<ToolDefinition>> {
        let tools = match self.tools {
            Some(ref t) => t,
            None => return Ok(Vec::new()),
        };
        let policies = match self.access_policies {
            Some(ref p) => p,
            // 兼容路径：不过滤。
            None => return tools.list().await,
        };
        let mut visible = Vec::new();
        for def in tools.list().await? {
            let risk = tools.get_risk_level(&def.name).await;
            let policy = policies
                .get(&def.name)
                .map(|p| p.value().clone())
                .unwrap_or_default();
            if multi_agent_skills::access::check_visibility(&policy, risk, self.caller.as_ref())
                .is_ok()
            {
                visible.push(def);
            }
        }
        Ok(visible)
    }

    /// 角色门禁：返回拒绝原因（`None` = 放行或未配置策略表）。
    ///
    /// 拒绝时已写审计（`TOOL_EXECUTE_DENIED`，谁试图用什么工具）。
    async fn role_denial_reason(&self, name: &str) -> Result<Option<String>> {
        let denial = denial_for_registry(
            self.tools.as_ref(),
            self.access_policies.as_ref(),
            self.caller.as_ref(),
            name,
        )
        .await?;
        let Some(denial) = denial else {
            return Ok(None);
        };
        tracing::warn!(
            tool = %name,
            user = self.caller.as_ref().map(|c| c.user_id.as_str()).unwrap_or("anonymous"),
            reason = denial.reason(),
            "Tool call denied by role filter"
        );
        if let Some(ref store) = self.audit_store {
            log_access_denial(
                store,
                AUDIT_ACTION_TOOL_EXECUTE_DENIED,
                name,
                self.caller.as_ref(),
                denial,
            )
            .await?;
        }
        let risk = match self.tools {
            Some(ref tools) => tools.get_risk_level(name).await,
            None => multi_agent_core::types::ToolRiskLevel::Low,
        };
        Ok(Some(denial.describe(risk)))
    }

    /// Execute a tool and update the session with the observation.
    pub async fn execute(
        &self,
        session: &mut Session,
        name: String,
        args: serde_json::Value,
    ) -> Result<String> {
        tracing::info!(tool = %name, "Executing tool call");

        // 身份链门禁：不可见工具直接拒绝，不进入执行。
        let role_denied = self.role_denial_reason(&name).await?;
        let observation = match role_denied {
            Some(reason) => format!(
                "Tool '{name}' is not available to your role ({reason}). \
                 It is hidden from your tool list — do not retry it; \
                 use a visible tool or finish."
            ),
            None => {
                // 先拿到工具原始输出（不可信外部数据，严禁直接入史）。
                let raw_output = if let Some(ref tools) = self.tools {
                    match tools.execute(&name, args.clone()).await {
                        Ok(output) => {
                            if output.success {
                                format!("Tool '{}' succeeded:\n{}", name, output.content)
                            } else {
                                format!("Tool '{}' failed:\n{}", name, output.content)
                            }
                        }
                        Err(e) => format!("Tool '{}' error: {}", name, e),
                    }
                } else {
                    format!("Tool '{name}' not available (no tools configured)")
                };

                // 信任边界：入史前先跑注入复检，命中则拦截（原文永不入史）并记审计。
                match tool_output::screen_tool_output(&raw_output).await? {
                    Some(reason) => {
                        tracing::warn!(tool = %name, reason = %reason, "Tool output blocked: injection detected");
                        if let Some(ref store) = self.audit_store {
                            tool_output::log_blocked_tool_output(store, session, &name, &reason)
                                .await?;
                        }
                        tool_output::blocked_tool_output_notice(&name, &reason)
                    }
                    // 通过：定界为不可信数据区后再入史。
                    None => tool_output::delimit_tool_output(&name, &raw_output),
                }
            }
        };

        // Add observation to history
        session.history.push(HistoryEntry {
            role: "user".to_string(),
            content: Arc::new(format!("OBSERVATION: {observation}")),
            tool_call: Some(ToolCallInfo {
                name: name.clone(),
                arguments: args,
                result: Some(Arc::new(observation.clone())),
            }),
            timestamp: crate::react::chrono_timestamp(),
        });

        // Update task state
        if let Some(ref mut task_state) = session.task_state {
            task_state.observations.push(Arc::new(observation.clone()));
        }

        // Run post-execute hooks
        for cap in &self.capabilities {
            cap.on_post_execute(session)
                .await
                .map_err(|e| Error::controller(e.to_string()))?;
        }

        Ok(observation)
    }

    /// Validate security for a fast action before execution.
    pub async fn validate_fast_action_security(&self, args: &serde_json::Value) -> Result<()> {
        for cap in &self.capabilities {
            if cap.name() == "security_guardrails" {
                let mut temp_session = Session {
                    id: "security_check".to_string(),
                    trace_id: "security_check".to_string(),
                    user_id: None,
                    status: multi_agent_core::types::SessionStatus::Running,
                    history: vec![HistoryEntry {
                        role: "user".to_string(),
                        content: Arc::new(serde_json::to_string(args).unwrap_or_default()),
                        tool_call: None,
                        timestamp: crate::react::chrono_timestamp(),
                    }],
                    task_state: None,
                    token_usage: Default::default(),
                    created_at: crate::react::chrono_timestamp(),
                    updated_at: crate::react::chrono_timestamp(),
                };
                cap.on_pre_reasoning(&mut temp_session)
                    .await
                    .map_err(|e| Error::controller(e.to_string()))?;
            }
        }
        Ok(())
    }
}
