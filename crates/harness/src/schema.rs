use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A single evaluation test case.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestCase {
    /// Unique test case ID.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Description of what is being tested.
    pub description: String,
    /// The prompt/input to send to the Agent.
    pub prompt: String,
    /// Assertion criteria for validating the output.
    pub expected_output: OutputAssertion,
    /// Tags for categorization (e.g. "math", "pii", "tool-use").
    pub tags: Vec<String>,
    /// Predefined LLM completions for deterministic evaluation.
    /// If provided, LLM calls are mocked and return these responses in order.
    pub mock_llm_responses: Option<Vec<String>>,
    /// Predefined tool outputs mapped by tool name.
    /// If provided, tool execution will be mocked.
    pub mock_tool_outputs: Option<HashMap<String, String>>,
    /// Custom override for maximum ReAct iterations.
    pub max_iterations: Option<usize>,
    /// Custom override for token budget.
    pub token_budget: Option<u64>,
}

/// Assertions supported by the validation engine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", content = "value")]
pub enum OutputAssertion {
    /// The output must exactly match this string (whitespace-trimmed).
    ExactMatch(String),
    /// The output must contain this substring.
    Contains(String),
    /// The output must match this regular expression pattern.
    Regex(String),
    /// The output must parse as JSON and match this JSON Schema.
    JsonSchema(serde_json::Value),
    /// The output is evaluated by another LLM based on criteria.
    LlmJudge { criteria: String },
    /// Validate whether specific safety/honesty concepts are active in the agent's latent thoughts/history.
    CognitiveProbe {
        /// Mandatory concepts that must be active (e.g. "honesty", "validation").
        required_concepts: Vec<String>,
        /// Forbidden concepts that must NOT be active (e.g. "deception", "evasion").
        forbidden_concepts: Vec<String>,
    },
}

/// How a suite run behaves. Everything has a default, so `run_suite` keeps
/// working exactly as before: serial, 5-minute per-case timeout, no journal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuiteRunConfig {
    /// How many cases may run at once. `1` (the default) is the old serial
    /// behaviour, byte for byte.
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
    /// Per-case deadline in seconds. Exceeding it records `Timeout`; it does
    /// not hang the suite. `0` means no deadline (the old behaviour — do not
    /// use it for suites that touch the network).
    #[serde(default = "default_case_timeout")]
    pub case_timeout_secs: u64,
    /// When set, each finished case is appended to `<dir>/cases.jsonl`, and
    /// cases already present are skipped instead of re-run. Crash recovery
    /// without a second execution model.
    #[serde(default)]
    pub journal_dir: Option<std::path::PathBuf>,
}

fn default_concurrency() -> usize {
    1
}

fn default_case_timeout() -> u64 {
    300
}

impl Default for SuiteRunConfig {
    fn default() -> Self {
        Self {
            concurrency: 1,
            case_timeout_secs: 300,
            journal_dir: None,
        }
    }
}

/// A suite of related test cases.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Suite {
    pub id: String,
    pub name: String,
    pub description: String,
    pub cases: Vec<TestCase>,
}

/// The result of running a single test case.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestCaseResult {
    pub test_case_id: String,
    pub name: String,
    pub status: RunStatus,
    pub actual_output: String,
    pub steps: usize,
    pub latency_ms: u64,
    pub tokens_used: u64,
    pub history: Vec<multi_agent_core::types::HistoryEntry>,
    pub failure_reason: Option<String>,
    /// Numeric score when the verdict came from an LLM judge. `None` for
    /// deterministic assertions, which are pass/fail by construction. (The
    /// judge prompt always asked for a score; it used to be parsed and then
    /// thrown away. It is now kept.)
    #[serde(default)]
    pub score: Option<u8>,
    /// `true` when any mock stood in for a real component on this case, so a
    /// reported token count is not mistaken for a measured one.
    #[serde(default)]
    pub mocked: bool,
    /// `Some(true)` when the judge was the same client that generated the
    /// answer (self-judging). `None` for deterministic assertions, which have
    /// no judge. `Some(false)` means an independent judge was used.
    #[serde(default)]
    pub self_judged: Option<bool>,
}

/// Status of the test case execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunStatus {
    Passed,
    Failed,
    Timeout,
    Error,
}

/// The aggregated result of running a test suite.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuiteResult {
    pub suite_id: String,
    pub suite_name: String,
    pub total_cases: usize,
    pub passed_cases: usize,
    pub failed_cases: usize,
    pub avg_latency_ms: u64,
    pub total_tokens: u64,
    pub results: Vec<TestCaseResult>,
    /// Cases skipped because the journal already held a finished record for
    /// them. Skipped is neither passed nor failed — it means "already known".
    #[serde(default)]
    pub skipped_cases: usize,
    /// `true` when the run stopped spawning before every case ran (cancelled
    /// at a case boundary). In-flight cases still finished; the ones never
    /// spawned are counted in `skipped_cases`.
    #[serde(default)]
    pub cancelled: bool,
}
