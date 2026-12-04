//! The new layers, proven from the outside.
//!
//! Each test here fails on the old architecture: serial-only execution has no
//! order to preserve, a hanging provider hangs the suite, the judge's score
//! never reaches the report, and a re-run re-bills every case.

use multi_agent_core::traits::{ChatMessage, LlmClient};
use multi_agent_core::{LlmResponse, LlmUsage};
use multi_agent_harness::schema::{OutputAssertion, RunStatus, Suite, SuiteRunConfig, TestCase};
use multi_agent_harness::HarnessRunner;
use multi_agent_skills::DefaultToolRegistry;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

fn case(id: &str, prompt: &str, assertion: OutputAssertion) -> TestCase {
    TestCase {
        id: id.to_string(),
        name: id.to_string(),
        description: String::new(),
        prompt: prompt.to_string(),
        expected_output: assertion,
        tags: vec![],
        mock_llm_responses: None,
        mock_tool_outputs: None,
        max_iterations: Some(2),
        token_budget: Some(1000),
    }
}

fn suite(ids: &[&str]) -> Suite {
    Suite {
        id: "s".to_string(),
        name: "s".to_string(),
        description: String::new(),
        cases: ids
            .iter()
            .map(|id| {
                case(
                    id,
                    "say done",
                    OutputAssertion::Contains("done".to_string()),
                )
            })
            .collect(),
    }
}

/// Counts how many completions overlap, so parallelism is measured, not hoped.
struct CountingLlm {
    delay_ms: u64,
    live: AtomicUsize,
    max: AtomicUsize,
}

#[async_trait::async_trait]
impl LlmClient for CountingLlm {
    async fn complete(&self, _prompt: &str) -> multi_agent_core::Result<LlmResponse> {
        let live = self.live.fetch_add(1, Ordering::SeqCst) + 1;
        self.max.fetch_max(live, Ordering::SeqCst);
        tokio::time::sleep(std::time::Duration::from_millis(self.delay_ms)).await;
        self.live.fetch_sub(1, Ordering::SeqCst);
        Ok(LlmResponse {
            content: "FINAL ANSWER: done".to_string(),
            finish_reason: "stop".to_string(),
            usage: LlmUsage::default(),
            tool_calls: None,
        })
    }
    async fn chat(&self, _m: &[ChatMessage]) -> multi_agent_core::Result<LlmResponse> {
        self.complete("").await
    }
    async fn embed(&self, _t: &str) -> multi_agent_core::Result<Vec<f32>> {
        Ok(vec![])
    }
}

#[tokio::test]
async fn concurrency_keeps_report_order_and_runs_parallel() {
    let llm = Arc::new(CountingLlm {
        delay_ms: 200,
        live: AtomicUsize::new(0),
        max: AtomicUsize::new(0),
    });
    let tools = Arc::new(DefaultToolRegistry::new());
    let runner = HarnessRunner::new(llm.clone(), tools, None).with_config(SuiteRunConfig {
        concurrency: 4,
        ..SuiteRunConfig::default()
    });

    let result = runner.run_suite(&suite(&["c3", "c1", "c2", "c4"])).await;
    assert_eq!(result.results.len(), 4);
    // Report order follows the suite, not completion order.
    let ids: Vec<_> = result
        .results
        .iter()
        .map(|r| r.test_case_id.as_str())
        .collect();
    assert_eq!(ids, vec!["c3", "c1", "c2", "c4"]);
    assert!(result.results.iter().all(|r| r.status == RunStatus::Passed));
    // And it was actually parallel: four 200 ms cases overlapping.
    assert!(
        llm.max.load(Ordering::SeqCst) > 1,
        "expected overlapping executions"
    );
}

#[tokio::test]
async fn deadline_records_timeout_instead_of_hanging() {
    let llm = Arc::new(CountingLlm {
        delay_ms: 30_000,
        live: AtomicUsize::new(0),
        max: AtomicUsize::new(0),
    });
    let tools = Arc::new(DefaultToolRegistry::new());
    let runner = HarnessRunner::new(llm, tools, None).with_config(SuiteRunConfig {
        concurrency: 1,
        case_timeout_secs: 1,
        ..SuiteRunConfig::default()
    });

    let started = std::time::Instant::now();
    let result = runner
        .run_test_case(&case("t", "x", OutputAssertion::Contains("x".to_string())))
        .await;
    assert_eq!(result.status, RunStatus::Timeout);
    assert!(started.elapsed().as_secs() < 20, "the suite must not hang");
}

/// Answers "FINAL ANSWER: 42" to tasks, valid judge JSON to evaluations.
struct SplitLlm;

#[async_trait::async_trait]
impl LlmClient for SplitLlm {
    async fn complete(&self, prompt: &str) -> multi_agent_core::Result<LlmResponse> {
        let content = if prompt.contains("EVALUATION CRITERIA") {
            r#"{"passed": true, "score": 82, "reason": "matches"}"#.to_string()
        } else {
            "FINAL ANSWER: 42".to_string()
        };
        Ok(LlmResponse {
            content,
            finish_reason: "stop".to_string(),
            usage: LlmUsage::default(),
            tool_calls: None,
        })
    }
    async fn chat(&self, _m: &[ChatMessage]) -> multi_agent_core::Result<LlmResponse> {
        self.complete("").await
    }
    async fn embed(&self, _t: &str) -> multi_agent_core::Result<Vec<f32>> {
        Ok(vec![])
    }
}

#[tokio::test]
async fn judge_score_is_kept_and_self_judging_is_labelled() {
    let llm = Arc::new(SplitLlm);
    let tools = Arc::new(DefaultToolRegistry::new());
    // Same client generates and judges: must be labelled, not hidden.
    let runner = HarnessRunner::new(llm.clone(), tools.clone(), Some(llm.clone()));
    let result = runner
        .run_test_case(&case(
            "j",
            "say 42",
            OutputAssertion::LlmJudge {
                criteria: "says 42".to_string(),
            },
        ))
        .await;
    assert_eq!(result.status, RunStatus::Passed);
    assert_eq!(result.score, Some(82));
    assert_eq!(result.self_judged, Some(true));

    // An independent judge is labelled the other way.
    let other = Arc::new(SplitLlm);
    let runner = HarnessRunner::new(llm, tools, Some(other));
    let result = runner
        .run_test_case(&case(
            "j",
            "say 42",
            OutputAssertion::LlmJudge {
                criteria: "says 42".to_string(),
            },
        ))
        .await;
    assert_eq!(result.self_judged, Some(false));
}

#[tokio::test]
async fn mocked_cases_are_marked_mocked() {
    struct Dummy;
    #[async_trait::async_trait]
    impl LlmClient for Dummy {
        async fn complete(&self, _: &str) -> multi_agent_core::Result<LlmResponse> {
            Ok(LlmResponse {
                content: "FINAL ANSWER: x".to_string(),
                finish_reason: "stop".to_string(),
                usage: LlmUsage::default(),
                tool_calls: None,
            })
        }
        async fn chat(&self, _: &[ChatMessage]) -> multi_agent_core::Result<LlmResponse> {
            self.complete("").await
        }
        async fn embed(&self, _: &str) -> multi_agent_core::Result<Vec<f32>> {
            Ok(vec![])
        }
    }
    let tools = Arc::new(DefaultToolRegistry::new());
    let runner = HarnessRunner::new(Arc::new(Dummy), tools, None);
    let mut c = case("m", "x", OutputAssertion::Contains("x".to_string()));
    c.mock_llm_responses = Some(vec!["FINAL ANSWER: x".to_string()]);
    let result = runner.run_test_case(&c).await;
    assert_eq!(result.status, RunStatus::Passed);
    assert!(result.mocked);
}

#[tokio::test]
async fn journal_resume_skips_finished_cases() {
    let dir = std::env::temp_dir().join(format!("harness-suite-journal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let llm = Arc::new(CountingLlm {
        delay_ms: 10,
        live: AtomicUsize::new(0),
        max: AtomicUsize::new(0),
    });
    let tools = Arc::new(DefaultToolRegistry::new());
    let config = SuiteRunConfig {
        concurrency: 2,
        journal_dir: Some(dir.clone()),
        ..SuiteRunConfig::default()
    };
    let runner = HarnessRunner::new(llm, tools, None).with_config(config);

    let first = runner.run_suite(&suite(&["a", "b"])).await;
    assert_eq!(first.results.len(), 2);
    assert_eq!(first.skipped_cases, 0);

    // Same suite again: nothing to do, and "nothing to do" is not "passed".
    let second = runner.run_suite(&suite(&["a", "b"])).await;
    assert!(second.results.is_empty());
    assert_eq!(second.skipped_cases, 2);
    assert_eq!(second.passed_cases, 0);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = HashMap::<String, String>::new();
}
