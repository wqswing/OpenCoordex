//! Tool executor for the ReAct controller.
//!
//! Handles the execution of tools and management of observations.

use crate::capability::AgentCapability;
use crate::tool_output;
use multi_agent_core::{
    traits::ToolRegistry,
    types::{HistoryEntry, Session, ToolCallInfo},
    Error, Result,
};
use std::sync::Arc;

/// Tool executor that wraps registry access and observation management.
pub struct ToolExecutor {
    tools: Option<Arc<dyn ToolRegistry>>,
    capabilities: Vec<Arc<dyn AgentCapability>>,
    /// 拦截审计库（`TOOL_OUTPUT_BLOCKED` 记录落到此处，未配置则只拦截不记库）。
    audit_store: Option<Arc<dyn multi_agent_governance::AuditStore>>,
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
        }
    }

    /// 配置拦截审计库后返回自身（构建器风格）。
    pub fn with_audit_store(mut self, store: Arc<dyn multi_agent_governance::AuditStore>) -> Self {
        self.audit_store = Some(store);
        self
    }

    /// Execute a tool and update the session with the observation.
    pub async fn execute(
        &self,
        session: &mut Session,
        name: String,
        args: serde_json::Value,
    ) -> Result<String> {
        tracing::info!(tool = %name, "Executing tool call");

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
            format!("Tool '{}' not available (no tools configured)", name)
        };

        // 信任边界：入史前先跑注入复检，命中则拦截（原文永不入史）并记审计。
        let observation = match tool_output::screen_tool_output(&raw_output).await? {
            Some(reason) => {
                tracing::warn!(tool = %name, reason = %reason, "Tool output blocked: injection detected");
                if let Some(ref store) = self.audit_store {
                    tool_output::log_blocked_tool_output(store, session, &name, &reason).await?;
                }
                tool_output::blocked_tool_output_notice(&name, &reason)
            }
            // 通过：定界为不可信数据区后再入史。
            None => tool_output::delimit_tool_output(&name, &raw_output),
        };

        // Add observation to history
        session.history.push(HistoryEntry {
            role: "user".to_string(),
            content: Arc::new(format!("OBSERVATION: {}", observation)),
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
