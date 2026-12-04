//! Orchestration: many cases, one report, no lost work.
//!
//! The rules, in order of importance:
//!
//! 1. **Results stay in input order.** Concurrency changes timing, never the
//!    report: case N is always at index N.
//! 2. **Skipped is not passed.** A case the journal already holds is not
//!    re-run and not counted as a pass; `skipped_cases` says how many.
//! 3. **A verdict is data, not a second run.** Deterministic assertions go to
//!    [`crate::assert`], model opinions to [`crate::judge`]; neither can
//!    trigger another agent execution.
//! 4. **Every finished case hits the journal before the next line of the
//!    report is computed**, so a kill loses at most the in-flight cases.

use crate::drive::Driver;
use crate::progress::{HarnessEvent, ProgressCallback};
use crate::schema::{RunStatus, Suite, SuiteResult, SuiteRunConfig, TestCase, TestCaseResult};
use std::sync::Arc;

use multi_agent_core::traits::{LlmClient, ToolRegistry};

/// Everything a suite run needs that is not the suite itself.
#[derive(Clone)]
pub struct SuiteContext {
    pub llm_client: Arc<dyn LlmClient>,
    pub tool_registry: Arc<dyn ToolRegistry>,
    pub security: Option<Arc<dyn multi_agent_governance::Guardrail>>,
    pub judge_llm: Option<Arc<dyn LlmClient>>,
    /// `true` when the judge is the same client that generated the answers.
    /// Recorded on every model-based verdict; hiding it would be worse.
    pub judge_is_generator: bool,
}

/// Run every case in `suite` and aggregate. With the default config this is
/// the old serial loop; with `concurrency > 1` it is the same cases through a
/// semaphore, in the same report order.
pub async fn run_suite_with_config(
    suite: &Suite,
    ctx: &SuiteContext,
    config: &SuiteRunConfig,
    progress: Option<&ProgressCallback>,
) -> SuiteResult {
    let total = suite.cases.len();

    // Cases the journal already holds are known; re-running them would
    // duplicate billable work and lie about latency.
    let completed = match &config.journal_dir {
        Some(dir) => crate::journal::load_completed(dir),
        None => Default::default(),
    };

    let emit = |event: HarnessEvent| {
        if let Some(cb) = progress {
            cb(event);
        }
    };

    let concurrency = config.concurrency.max(1);
    let semaphore = Arc::new(tokio::sync::Semaphore::new(concurrency));
    let mut set = tokio::task::JoinSet::new();

    // (index, case, skipped?) — the report is rebuilt in input order below.
    let mut skipped = 0usize;
    for (index, case) in suite.cases.iter().enumerate() {
        if completed.contains(&case.id) {
            emit(HarnessEvent::CaseSkipped {
                case_id: case.id.clone(),
                index,
                total,
            });
            skipped += 1;
            continue;
        }
        emit(HarnessEvent::CaseStarted {
            case_id: case.id.clone(),
            index,
            total,
        });
        let permit_owner = semaphore.clone();
        let ctx = ctx.clone();
        let case = case.clone();
        let cfg_timeout = config.case_timeout_secs;
        let journal_dir = config.journal_dir.clone();
        let progress = progress.cloned();
        set.spawn(async move {
            let _permit = permit_owner
                .acquire_owned()
                .await
                .expect("semaphore closed");
            let result = run_one_case(&ctx, &case, cfg_timeout).await;
            if let Some(dir) = &journal_dir {
                // A journal failure must not fail the case: the result is
                // real, only its durable copy is missing. It is logged so the
                // gap is visible instead of silent.
                if let Err(e) = crate::journal::append(dir, &result) {
                    tracing::warn!(case_id = %case.id, error = %e, "journal append failed");
                }
            }
            if let Some(cb) = &progress {
                cb(HarnessEvent::CaseFinished {
                    case_id: result.test_case_id.clone(),
                    index,
                    total,
                    status: result.status,
                    latency_ms: result.latency_ms,
                });
            }
            (index, result)
        });
    }

    let mut ordered: Vec<Option<TestCaseResult>> = (0..total).map(|_| None).collect();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((index, result)) => ordered[index] = Some(result),
            Err(e) => {
                // A task only fails here if it panicked or was cancelled by
                // the runtime itself — both are bugs, recorded loudly rather
                // than as a quiet "failed case".
                tracing::error!(error = %e, "suite task join failed");
            }
        }
    }

    let mut results = Vec::new();
    let mut total_latency = 0u64;
    let mut total_tokens = 0u64;
    let mut passed_cases = 0usize;
    for slot in ordered.into_iter().flatten() {
        if slot.status == RunStatus::Passed {
            passed_cases += 1;
        }
        total_latency += slot.latency_ms;
        total_tokens += slot.tokens_used;
        results.push(slot);
    }

    let failed_cases = results.len() - passed_cases;
    let avg_latency_ms = if total > 0 {
        total_latency / total as u64
    } else {
        0
    };

    SuiteResult {
        suite_id: suite.id.clone(),
        suite_name: suite.name.clone(),
        total_cases: total,
        passed_cases,
        failed_cases,
        avg_latency_ms,
        total_tokens,
        results,
        skipped_cases: skipped,
    }
}

/// Drive one case to a verdict. Execution failures keep their status — a case
/// the runtime could not run is `Error`/`Timeout`, and no assertion can
/// promote it to `Passed`.
async fn run_one_case(ctx: &SuiteContext, case: &TestCase, timeout_secs: u64) -> TestCaseResult {
    let driver = Driver {
        llm_client: ctx.llm_client.clone(),
        tool_registry: ctx.tool_registry.clone(),
        security: ctx.security.clone(),
    };
    let outcome = driver.run_case(case, timeout_secs).await;

    let mut status = outcome.status;
    let mut failure_reason = outcome.failure_reason;
    let mut score: Option<u8> = None;
    let mut self_judged: Option<bool> = None;

    if status == RunStatus::Passed {
        if crate::assert::is_deterministic(&case.expected_output) {
            match crate::assert::evaluate(&outcome.output, &case.expected_output) {
                Ok((passed, reason)) => {
                    if !passed {
                        status = RunStatus::Failed;
                        failure_reason = reason;
                    }
                }
                Err(e) => {
                    status = RunStatus::Error;
                    failure_reason = Some(format!("Assertion compiler error: {e}"));
                }
            }
        } else {
            // Model-based verdicts are opinions: score kept, judge labelled.
            // History is serialized only on this path — the common case never
            // pays for it (the old code stringified it on every passing case).
            let history_json = serde_json::to_string(&outcome.history).ok();
            match crate::judge::evaluate(
                &outcome.output,
                &case.expected_output,
                ctx.judge_llm.as_ref().map(|x| x.as_ref()),
                history_json.as_deref(),
            )
            .await
            {
                Ok((passed, judge_score, reason)) => {
                    score = judge_score;
                    self_judged = Some(ctx.judge_is_generator);
                    if !passed {
                        status = RunStatus::Failed;
                        failure_reason = reason;
                    }
                }
                Err(e) => {
                    status = RunStatus::Error;
                    failure_reason = Some(format!("Assertion compiler error: {e}"));
                }
            }
        }
    }

    TestCaseResult {
        test_case_id: case.id.clone(),
        name: case.name.clone(),
        status,
        actual_output: outcome.output,
        steps: outcome.steps,
        latency_ms: outcome.latency_ms,
        tokens_used: outcome.tokens_used,
        history: outcome.history,
        failure_reason,
        score,
        mocked: outcome.mocked,
        self_judged,
    }
}
