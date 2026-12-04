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
//!
//! 5. **Pause and cancel happen at case boundaries, never mid-LLM-call.**
//!    When `SuiteContext.control` is set, a cancelled run stops spawning
//!    (cases never spawned count as skipped, `SuiteResult.cancelled` is set)
//!    and each spawned task waits out a pause before its case starts.
//!    In-flight cases always finish.

use crate::control::RunControl;
use crate::drive::Driver;
use crate::progress::{HarnessEvent, ProgressCallback};
use crate::schema::{RunStatus, Suite, SuiteResult, SuiteRunConfig, TestCase, TestCaseResult};
use std::collections::VecDeque;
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
    /// Case-boundary control: consulted before each case spawns (cancel) and
    /// at the top of each spawned task (pause). `None` runs to completion —
    /// the old behaviour, kept by the compat facade. The scheduler installs
    /// one per run on submit. Pause/cancel never kill an in-flight case; the
    /// case in the LLM call always finishes.
    pub control: Option<Arc<RunControl>>,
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
    // Control is only ever consulted here, between cases: before a spawn
    // (cancel) and at the top of a spawned task (pause). Nothing below
    // interrupts a case once it started.
    let is_cancelled = || ctx.control.as_ref().is_some_and(|c| c.is_cancelled());
    let mut set = tokio::task::JoinSet::new();

    // Pending work in input order. Spawning is lazy — a slot is filled only
    // when a previous case finishes — so a cancel actually stops work
    // instead of arriving after everything already spawned.
    let mut pending: VecDeque<(usize, TestCase)> = suite
        .cases
        .iter()
        .enumerate()
        .map(|(index, case)| (index, case.clone()))
        .collect();
    // (index, case, skipped?) — the report is rebuilt in input order below.
    let mut skipped = 0usize;
    let mut ordered: Vec<Option<TestCaseResult>> = (0..total).map(|_| None).collect();
    loop {
        while set.len() < concurrency {
            let Some((index, case)) = pending.pop_front() else {
                break;
            };
            if completed.contains(&case.id) {
                emit(HarnessEvent::CaseSkipped {
                    case_id: case.id.clone(),
                    index,
                    total,
                });
                skipped += 1;
                continue;
            }
            if is_cancelled() {
                // Cancelled before spawn: not an execution, not a pass.
                // Everything still pending shares the fate, so the report
                // still accounts for every case.
                emit(HarnessEvent::CaseSkipped {
                    case_id: case.id.clone(),
                    index,
                    total,
                });
                skipped += 1;
                for (index, case) in pending.drain(..) {
                    emit(HarnessEvent::CaseSkipped {
                        case_id: case.id.clone(),
                        index,
                        total,
                    });
                    skipped += 1;
                }
                break;
            }
            emit(HarnessEvent::CaseStarted {
                case_id: case.id.clone(),
                index,
                total,
            });
            let control = ctx.control.clone();
            let ctx = ctx.clone();
            let case_timeout = config.case_timeout_secs;
            let journal_dir = config.journal_dir.clone();
            let progress = progress.cloned();
            set.spawn(async move {
                // Case boundary: a paused run waits here, before any permit
                // or LLM call. `true` means cancelled while waiting — the
                // case never ran, so it is recorded nowhere.
                if let Some(control) = &control {
                    if control.wait_if_paused().await {
                        return None;
                    }
                }
                let result = run_one_case(&ctx, &case, case_timeout).await;
                if let Some(dir) = &journal_dir {
                    // A journal failure must not fail the case: the result is
                    // real, only its durable copy is missing. It is logged so
                    // the gap is visible instead of silent.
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
                Some((index, result))
            });
        }
        let Some(joined) = set.join_next().await else {
            break;
        };
        match joined {
            Ok(Some((index, result))) => ordered[index] = Some(result),
            Ok(None) => {
                // Cancelled while paused before the case started: no verdict,
                // no journal line, no progress event. The run-level
                // `cancelled` flag below is what records that this happened.
            }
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
        cancelled: is_cancelled(),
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
