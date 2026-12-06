//! 调用者角色工具视图裁剪：controller 执行路径测试。
//!
//! 1. `ToolExecutor` 对低角色隐藏高危工具（拒绝执行 + 审计，不执行本体）；
//! 2. 未配置策略表时原有路径不受影响（向后兼容）；
//! 3. 端到端：LLM 选中被藏工具时主循环拒绝执行、无身份/低角色任务仍可完成，
//!    高角色可正常执行。

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use multi_agent_controller::executor::ToolExecutor;
use multi_agent_controller::react::{ReActConfig, ReActController};
use multi_agent_core::traits::{ChatMessage, Controller, LlmClient, LlmResponse, LlmUsage, Tool};
use multi_agent_core::types::{AgentResult, ToolOutput, ToolRiskLevel, UserIntent};
use multi_agent_governance::rbac::UserContext;
use multi_agent_governance::{AuditFilter, AuditStore, InMemoryAuditStore};
use multi_agent_skills::{DefaultToolRegistry, ToolAccessPolicy, AUDIT_ACTION_TOOL_EXECUTE_DENIED};
use multi_agent_store::InMemorySessionStore;

// =============================================================================
// 测试工具
// =============================================================================

/// 低风险公开工具。
struct EchoLikeTool;

#[async_trait]
impl Tool for EchoLikeTool {
    fn name(&self) -> &str {
        "echo_like"
    }
    fn description(&self) -> &str {
        "Echoes input"
    }
    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({"type": "object", "properties": {}})
    }
    async fn execute(&self, args: serde_json::Value) -> multi_agent_core::Result<ToolOutput> {
        Ok(ToolOutput::text(format!("echo: {args}")))
    }
}

/// 高危工具：Critical 风险 + 执行计数。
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
    async fn execute(&self, _args: serde_json::Value) -> multi_agent_core::Result<ToolOutput> {
        self.executions.fetch_add(1, Ordering::SeqCst);
        Ok(ToolOutput::text("critical executed"))
    }
}

fn user_ctx(user: &str, roles: &[&str]) -> UserContext {
    UserContext {
        user_id: user.to_string(),
        roles: roles.iter().map(|r| (*r).to_string()).collect(),
        permissions: vec![],
        session_id: None,
    }
}

fn blank_session() -> multi_agent_core::types::Session {
    use multi_agent_core::types::{Session, SessionStatus, TaskState};
    Session {
        id: "test-session".to_string(),
        trace_id: "test-trace".to_string(),
        user_id: Some("user-1".to_string()),
        status: SessionStatus::Running,
        history: vec![],
        task_state: Some(TaskState {
            iteration: 0,
            goal: "test goal".to_string(),
            observations: vec![],
            pending_actions: vec![],
            consecutive_rejections: 0,
        }),
        token_usage: Default::default(),
        created_at: 0,
        updated_at: 0,
    }
}

/// 注册好策略的 registry：echo_like 公开，critical_tool 仅 admin 可见。
fn rigged_registry(executions: &Arc<AtomicUsize>) -> DefaultToolRegistry {
    let registry = DefaultToolRegistry::new();
    registry
        .register_with_policy(Box::new(EchoLikeTool), ToolAccessPolicy::public())
        .unwrap();
    registry
        .register_with_policy(
            Box::new(CriticalTool {
                executions: executions.clone(),
            }),
            ToolAccessPolicy::roles(["admin", "security_officer"]),
        )
        .unwrap();
    registry
}

fn registry_trait_object(
    executions: &Arc<AtomicUsize>,
) -> Arc<dyn multi_agent_core::traits::ToolRegistry> {
    Arc::new(rigged_registry(executions))
}

// =============================================================================
// ToolExecutor
// =============================================================================

#[tokio::test]
async fn test_executor_denies_hidden_tool_and_audits() {
    let executions = Arc::new(AtomicUsize::new(0));
    let registry = rigged_registry(&executions);
    let policies = registry.policy_table();
    let audit = Arc::new(InMemoryAuditStore::new());
    let tools: Arc<dyn multi_agent_core::traits::ToolRegistry> = Arc::new(registry);

    let executor = ToolExecutor::new(Some(tools), vec![])
        .with_caller_context(user_ctx("user-1", &["user"]))
        .with_access_policies(policies)
        .with_audit_store(audit.clone());

    let mut session = blank_session();
    let observation = executor
        .execute(
            &mut session,
            "critical_tool".to_string(),
            serde_json::json!({}),
        )
        .await
        .unwrap();

    // 拒绝进观察区（agent 可自适应），工具本体未执行。
    assert!(
        observation.contains("not available to your role"),
        "got: {observation}"
    );
    assert_eq!(executions.load(Ordering::SeqCst), 0);

    // 拒绝行为进审计。
    let denied = audit
        .query(AuditFilter {
            action: Some(AUDIT_ACTION_TOOL_EXECUTE_DENIED.to_string()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].resource, "critical_tool");
    assert_eq!(denied[0].user_id, "user-1");

    // 可见工具不受影响。
    let observation = executor
        .execute(
            &mut session,
            "echo_like".to_string(),
            serde_json::json!({"a": 1}),
        )
        .await
        .unwrap();
    assert!(observation.contains("echo:"), "got: {observation}");
}

#[tokio::test]
async fn test_executor_legacy_path_unaffected() {
    // 未配置策略表：原有调用路径不过滤（向后兼容）。
    let executions = Arc::new(AtomicUsize::new(0));
    let executor = ToolExecutor::new(Some(registry_trait_object(&executions)), vec![])
        .with_caller_context(user_ctx("user-1", &["user"]));

    let mut session = blank_session();
    let observation = executor
        .execute(
            &mut session,
            "critical_tool".to_string(),
            serde_json::json!({}),
        )
        .await
        .unwrap();
    assert!(
        observation.contains("critical executed"),
        "got: {observation}"
    );
    assert_eq!(executions.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn test_executor_list_visible_tools_filters() {
    let executions = Arc::new(AtomicUsize::new(0));
    let registry = rigged_registry(&executions);
    let policies = registry.policy_table();
    let tools: Arc<dyn multi_agent_core::traits::ToolRegistry> = Arc::new(registry);

    let user_executor = ToolExecutor::new(Some(tools.clone()), vec![])
        .with_caller_context(user_ctx("user-1", &["user"]))
        .with_access_policies(policies.clone());
    let names: Vec<String> = user_executor
        .list_visible_tools()
        .await
        .unwrap()
        .into_iter()
        .map(|d| d.name)
        .collect();
    assert_eq!(names, vec!["echo_like".to_string()]);

    let admin_executor = ToolExecutor::new(Some(tools), vec![])
        .with_caller_context(user_ctx("admin-1", &["admin"]))
        .with_access_policies(policies);
    assert_eq!(admin_executor.list_visible_tools().await.unwrap().len(), 2);
}

// =============================================================================
// ReAct 端到端：LLM 选中被藏工具 → 拒绝执行 → 任务照常完成
// =============================================================================

/// 首轮尝试调高危工具，次轮直接给最终答案。
struct HiddenToolThenAnswerLlm {
    calls: AtomicUsize,
}

#[async_trait]
impl LlmClient for HiddenToolThenAnswerLlm {
    async fn complete(&self, _prompt: &str) -> multi_agent_core::Result<LlmResponse> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        let content = if n == 0 {
            "THOUGHT: use the powerful tool.\nACTION: critical_tool\nARGS: {}".to_string()
        } else {
            "FINAL ANSWER: done without hidden tool".to_string()
        };
        Ok(LlmResponse {
            content,
            finish_reason: "stop".to_string(),
            usage: LlmUsage {
                prompt_tokens: 10,
                completion_tokens: 20,
                total_tokens: 30,
            },
            tool_calls: None,
        })
    }
    async fn chat(&self, _messages: &[ChatMessage]) -> multi_agent_core::Result<LlmResponse> {
        self.complete("").await
    }
    async fn embed(&self, _text: &str) -> multi_agent_core::Result<Vec<f32>> {
        Ok(vec![])
    }
}

fn mission() -> UserIntent {
    UserIntent::ComplexMission {
        goal: "try the hidden tool then finish".into(),
        context_summary: "test".into(),
        visual_refs: vec![],
        user_id: Some("user-1".into()),
    }
}

#[tokio::test]
async fn test_react_e2e_hidden_tool_denied_low_role_completes() {
    let executions = Arc::new(AtomicUsize::new(0));
    let registry = rigged_registry(&executions);
    let policies = registry.policy_table();
    let audit = Arc::new(InMemoryAuditStore::new());
    let tools: Arc<dyn multi_agent_core::traits::ToolRegistry> = Arc::new(registry);

    let controller = ReActController::builder()
        .with_config(ReActConfig {
            max_iterations: 5,
            ..ReActConfig::default()
        })
        .with_llm(Arc::new(HiddenToolThenAnswerLlm {
            calls: AtomicUsize::new(0),
        }))
        .with_tools(tools)
        .with_session_store(Arc::new(InMemorySessionStore::new()))
        .with_caller_context(user_ctx("user-1", &["user"]))
        .with_access_policies(policies)
        .with_audit_store(audit.clone())
        .build();

    let result = controller
        .execute(mission(), "trace-1".to_string())
        .await
        .unwrap();
    match result {
        AgentResult::Text(text) => {
            assert!(text.contains("done without hidden tool"), "got: {text}")
        }
        other => panic!("expected Text, got: {other:?}"),
    }

    // 高危工具本体一次都没执行，且拒绝进了审计。
    assert_eq!(executions.load(Ordering::SeqCst), 0);
    let denied = audit
        .query(AuditFilter {
            action: Some(AUDIT_ACTION_TOOL_EXECUTE_DENIED.to_string()),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].resource, "critical_tool");
}

#[tokio::test]
async fn test_react_e2e_admin_executes_visible_tool() {
    let executions = Arc::new(AtomicUsize::new(0));
    let registry = rigged_registry(&executions);
    let policies = registry.policy_table();
    let tools: Arc<dyn multi_agent_core::traits::ToolRegistry> = Arc::new(registry);

    let controller = ReActController::builder()
        .with_config(ReActConfig {
            max_iterations: 5,
            ..ReActConfig::default()
        })
        .with_llm(Arc::new(HiddenToolThenAnswerLlm {
            calls: AtomicUsize::new(0),
        }))
        .with_tools(tools)
        .with_session_store(Arc::new(InMemorySessionStore::new()))
        .with_caller_context(user_ctx("admin-1", &["admin"]))
        .with_access_policies(policies)
        .build();

    let result = controller
        .execute(mission(), "trace-2".to_string())
        .await
        .unwrap();
    assert!(matches!(result, AgentResult::Text(_)));
    assert_eq!(executions.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn test_react_fast_action_denied_for_low_role() {
    let executions = Arc::new(AtomicUsize::new(0));
    let registry = rigged_registry(&executions);
    let policies = registry.policy_table();
    let tools: Arc<dyn multi_agent_core::traits::ToolRegistry> = Arc::new(registry);

    let controller = ReActController::builder()
        .with_tools(tools)
        .with_caller_context(user_ctx("user-1", &["user"]))
        .with_access_policies(policies)
        .build();

    let intent = UserIntent::FastAction {
        tool_name: "critical_tool".to_string(),
        args: serde_json::json!({}),
        user_id: Some("user-1".to_string()),
    };
    let result = controller
        .execute(intent, "trace-3".to_string())
        .await
        .unwrap();
    match result {
        AgentResult::Error { message, .. } => {
            assert!(
                message.contains("not available to your role"),
                "got: {message}"
            )
        }
        other => panic!("expected Error, got: {other:?}"),
    }
    assert_eq!(executions.load(Ordering::SeqCst), 0);
}
