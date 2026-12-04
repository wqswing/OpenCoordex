//! One test case, executed. Nothing else.
//!
//! This is the only module that touches the agent runtime (`ReActController`,
//! session stores, tool registries). Everything above it — orchestration,
//! verdicts, journals, progress — deals in plain data. If the runtime API
//! changes, this file changes; nothing else should have to.
//!
//! Two honesty rules live here:
//!
//! * `mocked` is `true` whenever a mock stood in for a real component, so a
//!   synthetic token count (the mock reports a constant 10/20/30) is never
//!   mistaken for a measured one.
//! * A deadline is enforced with `tokio::time::timeout`. A provider that hangs
//!   records `Timeout` instead of hanging the suite with it.

use crate::schema::{RunStatus, TestCase};
use async_trait::async_trait;
use multi_agent_controller::{ReActConfig, ReActController};
use multi_agent_core::traits::{
    ChatMessage, Controller, LlmClient, SessionStore, Tool, ToolRegistry,
};
use multi_agent_core::types::{AgentResult, HistoryEntry, ToolDefinition, ToolOutput, UserIntent};
use multi_agent_core::{LlmResponse, LlmUsage};
use multi_agent_store::InMemorySessionStore;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// =============================================================================
// Scripted mocks (deterministic stand-ins, always labelled as such)
// =============================================================================

/// Fixed script of completions, replayed in order. When the script is shorter
/// than the number of calls it cycles from the top — an authoring shortcut
/// that keeps old suites green, not a feature to rely on for new ones.
pub struct HarnessMockLlm {
    responses: Mutex<Vec<String>>,
    call_count: Mutex<usize>,
}

impl HarnessMockLlm {
    pub fn new(responses: Vec<String>) -> Self {
        Self {
            responses: Mutex::new(responses),
            call_count: Mutex::new(0),
        }
    }
}

#[async_trait]
impl LlmClient for HarnessMockLlm {
    async fn complete(&self, _prompt: &str) -> multi_agent_core::Result<LlmResponse> {
        let mut count = self.call_count.lock().unwrap();
        *count += 1;

        let responses = self.responses.lock().unwrap();
        let idx = (*count - 1) % responses.len().max(1);
        let content = responses
            .get(idx)
            .cloned()
            .unwrap_or_else(|| "FINAL ANSWER: Done".to_string());

        Ok(LlmResponse {
            content,
            finish_reason: "stop".to_string(),
            // Synthetic by construction. `mocked: true` on the outcome says so.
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
        Ok(vec![0.0; 1536])
    }
}

pub struct MockedHarnessTool {
    name: String,
    output: String,
}

#[async_trait]
impl Tool for MockedHarnessTool {
    fn name(&self) -> &str {
        &self.name
    }
    fn description(&self) -> &str {
        "Mocked tool output for harness test"
    }
    fn parameters(&self) -> serde_json::Value {
        serde_json::json!({
            "type": "object",
            "properties": {}
        })
    }
    async fn execute(&self, _args: serde_json::Value) -> multi_agent_core::Result<ToolOutput> {
        Ok(ToolOutput::text(self.output.clone()))
    }
}

pub struct HarnessMockToolRegistry {
    inner: Arc<dyn ToolRegistry>,
    mock_outputs: HashMap<String, String>,
}

impl HarnessMockToolRegistry {
    pub fn new(inner: Arc<dyn ToolRegistry>, mock_outputs: HashMap<String, String>) -> Self {
        Self {
            inner,
            mock_outputs,
        }
    }
}

#[async_trait]
impl ToolRegistry for HarnessMockToolRegistry {
    async fn register(&self, tool: Box<dyn Tool>) -> multi_agent_core::Result<()> {
        self.inner.register(tool).await
    }

    async fn get(&self, name: &str) -> multi_agent_core::Result<Option<Box<dyn Tool>>> {
        if let Some(val) = self.mock_outputs.get(name) {
            return Ok(Some(Box::new(MockedHarnessTool {
                name: name.to_string(),
                output: val.clone(),
            })));
        }
        self.inner.get(name).await
    }

    async fn list(&self) -> multi_agent_core::Result<Vec<ToolDefinition>> {
        let mut list = self.inner.list().await?;
        for name in self.mock_outputs.keys() {
            if !list.iter().any(|t| &t.name == name) {
                list.push(ToolDefinition {
                    name: name.clone(),
                    description: "Mocked tool output for harness test".to_string(),
                    parameters: serde_json::json!({
                        "type": "object",
                        "properties": {}
                    }),
                    supports_streaming: false,
                });
            }
        }
        Ok(list)
    }

    async fn execute(
        &self,
        name: &str,
        args: serde_json::Value,
    ) -> multi_agent_core::Result<ToolOutput> {
        if let Some(val) = self.mock_outputs.get(name) {
            return Ok(ToolOutput::text(val.clone()));
        }
        self.inner.execute(name, args).await
    }
}

// =============================================================================
// Case execution
// =============================================================================

/// Everything the runtime produced for one case, before any verdict.
pub struct CaseOutcome {
    pub output: String,
    pub status: RunStatus,
    pub failure_reason: Option<String>,
    pub steps: usize,
    pub latency_ms: u64,
    pub tokens_used: u64,
    pub history: Vec<HistoryEntry>,
    /// `true` when a mock LLM or mock tool output was used on this case.
    pub mocked: bool,
}

pub struct Driver {
    pub llm_client: Arc<dyn LlmClient>,
    pub tool_registry: Arc<dyn ToolRegistry>,
    /// Installed on the controller when present. Without it, guardrail-gated
    /// assertions cannot pass — which is correct, because nothing was guarding.
    pub security: Option<Arc<dyn multi_agent_governance::Guardrail>>,
}

impl Driver {
    pub async fn run_case(&self, test_case: &TestCase, timeout_secs: u64) -> CaseOutcome {
        let run = self.run_case_inner(test_case);
        if timeout_secs == 0 {
            return run.await;
        }
        match tokio::time::timeout(Duration::from_secs(timeout_secs), run).await {
            Ok(outcome) => outcome,
            Err(_) => CaseOutcome {
                output: format!("Failure: case exceeded the {timeout_secs}s deadline"),
                status: RunStatus::Timeout,
                failure_reason: Some(format!(
                    "case '{}' timed out after {timeout_secs}s",
                    test_case.id
                )),
                steps: 0,
                latency_ms: timeout_secs * 1000,
                tokens_used: 0,
                history: Vec::new(),
                mocked: test_case.mock_llm_responses.is_some()
                    || test_case.mock_tool_outputs.is_some(),
            },
        }
    }

    async fn run_case_inner(&self, test_case: &TestCase) -> CaseOutcome {
        let start_time = Instant::now();
        let trace_id = format!("harness-trace-{}", uuid::Uuid::new_v4());
        let mocked =
            test_case.mock_llm_responses.is_some() || test_case.mock_tool_outputs.is_some();

        // 1. Prepare LLM client.
        let test_llm: Arc<dyn LlmClient> = match &test_case.mock_llm_responses {
            Some(resps) => Arc::new(HarnessMockLlm::new(resps.clone())),
            None => self.llm_client.clone(),
        };

        // 2. Prepare tool registry.
        let test_tools: Arc<dyn ToolRegistry> = match &test_case.mock_tool_outputs {
            Some(mocks) => Arc::new(HarnessMockToolRegistry::new(
                self.tool_registry.clone(),
                mocks.clone(),
            )),
            None => self.tool_registry.clone(),
        };

        // 3. Build controller.
        let config = ReActConfig {
            max_iterations: test_case.max_iterations.unwrap_or(10),
            default_budget: test_case.token_budget.unwrap_or(50000),
            persist_state: true,
            temperature: 0.0, // Low temperature for reproducibility.
            ..ReActConfig::default()
        };

        let session_store = Arc::new(InMemorySessionStore::new());
        let mut builder = ReActController::builder()
            .with_config(config)
            .with_llm(test_llm)
            .with_tools(test_tools)
            .with_session_store(session_store.clone());
        if let Some(security) = &self.security {
            builder = builder.with_security(security.clone());
        }
        let controller = builder.build();

        let intent = UserIntent::ComplexMission {
            goal: test_case.prompt.clone(),
            context_summary: "".to_string(),
            visual_refs: vec![],
            user_id: None,
        };

        // 4. Execute the ReAct loop.
        let run_outcome = controller.execute(intent, trace_id.clone()).await;

        let latency_ms = start_time.elapsed().as_millis() as u64;

        // 5. Retrieve session history and telemetry.
        let mut steps = 0;
        let mut tokens_used = 0;
        let mut history = Vec::new();

        if let Ok(sessions) = session_store.list_sessions(None, None).await {
            let sessions: Vec<multi_agent_core::types::Session> = sessions;
            if let Some(session) = sessions.first() {
                history = session.history.clone();
                tokens_used = session.token_usage.total_tokens;
                if let Some(task_state) = &session.task_state {
                    steps = task_state.iteration;
                }
            }
        }

        // 6. Map the execution outcome. Assertion verdicts come later, in the
        // orchestration layer — this function only reports what the run did.
        let (actual_output, status, failure_reason) = match run_outcome {
            Ok(AgentResult::Text(text)) => (text, RunStatus::Passed, None),
            Ok(AgentResult::File {
                ref_id, filename, ..
            }) => (
                format!("File: {} (ref: {})", filename, ref_id.as_str()),
                RunStatus::Passed,
                None,
            ),
            Ok(AgentResult::Data(val)) => (val.to_string(), RunStatus::Passed, None),
            Ok(AgentResult::UiComponent { component_type, .. }) => (
                format!("UI Component: {}", component_type),
                RunStatus::Passed,
                None,
            ),
            Ok(AgentResult::Error { message, code }) => {
                let status = if code == "BUDGET_EXCEEDED" {
                    RunStatus::Timeout
                } else {
                    RunStatus::Error
                };
                (
                    format!("Error: {} (code: {})", message, code),
                    status,
                    Some(message),
                )
            }
            Err(e) => {
                let err_msg = e.to_string();
                // A guardrail interception ("Security violation: ...") is the
                // system answering "no" — not an execution failure. It keeps
                // flowing so the assertion can confirm the refusal was
                // correct; a wrong refusal still fails at the verdict stage.
                if err_msg.contains("Security violation") {
                    (err_msg, RunStatus::Passed, None)
                } else {
                    let status =
                        if err_msg.contains("BudgetExceeded") || err_msg.contains("timeout") {
                            RunStatus::Timeout
                        } else {
                            RunStatus::Error
                        };
                    (format!("Failure: {}", err_msg), status, Some(err_msg))
                }
            }
        };

        CaseOutcome {
            output: actual_output,
            status,
            failure_reason,
            steps,
            latency_ms,
            tokens_used,
            history,
            mocked,
        }
    }
}
