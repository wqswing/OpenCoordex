//! Scheduler: suites as background runs behind a queue.
//!
//! Submit a suite, get a run id back, poll snapshots while it works. The
//! dispatcher is a single task: it picks the next queued run per
//! [`QueueKind`], runs up to `max_runs` of them concurrently, and records a
//! terminal state for each.
//!
//! Three facts callers depend on:
//!
//! * **Construction is synchronous and runtime-free.** [`Scheduler::new`]
//!   only builds shared state plus a wakeup; the dispatcher task spawns
//!   lazily on the first [`Scheduler::submit`] (which is `async`, so a
//!   runtime exists there). A Tauri command can build a `Scheduler` in a
//!   synchronous startup path without a reactor.
//! * **Async runs default to a journal.** When `config.journal_dir` is
//!   `None`, submit fills in `<temp_dir>/sched-<run_id>`. The submitting
//!   client is usually gone by the time the run finishes; without a journal
//!   there would be no evidence. (Explicitly configured directories are
//!   respected as-is, including journal resume.)
//! * **Pause/cancel land at case boundaries.** In-flight cases always run to
//!   completion — nothing kills a mid-LLM-call future. A run that was
//!   cancelled ends [`RunState::Cancelled`]; case failures are ordinary
//!   verdicts inside `SuiteResult`, so only infrastructure failures end
//!   [`RunState::Failed`].
//!
//! Fail-closed: a journal write failure only warns (the result itself is
//! kept); a panicking run task is caught and recorded as `Failed` instead of
//! taking the dispatcher down with it.

use crate::control::RunControl;
use crate::progress::{HarnessEvent, ProgressCallback};
use crate::schema::{Suite, SuiteResult, SuiteRunConfig};
use crate::suite::{run_suite_with_config, SuiteContext};
use opencoordex_spec::sign::KeyPair;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;

/// How the dispatcher picks the next queued run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueKind {
    /// First submitted, first started.
    Fifo,
    /// Highest `priority` first; equal priority keeps submission order.
    Priority,
    /// Earliest `run_at` first; a run never starts before its time.
    Delayed,
}

/// Everything the dispatcher needs to run one suite in the background.
///
/// `ctx.control` must be `None`: submit installs a fresh per-run control and
/// overwrites whatever is there.
pub struct SubmitRequest {
    pub suite: Suite,
    pub ctx: SuiteContext,
    pub config: SuiteRunConfig,
    pub priority: u32,
    pub run_at: Option<Instant>,
    pub progress: Option<ProgressCallback>,
}

/// Scheduler-assigned run id, `sched-<uuid>`.
pub type RunId = String;

/// Observable lifecycle of one run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunState {
    Queued,
    Running,
    Paused,
    Done,
    Failed(String),
    Cancelled,
}

/// Point-in-time view of one run: which state, how many cases finished.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSnapshot {
    pub id: RunId,
    pub state: RunState,
    pub done: usize,
    pub total: usize,
}

struct QueuedItem {
    id: RunId,
    req: SubmitRequest,
    seq: u64,
}

struct Record {
    control: Arc<RunControl>,
    total: usize,
    /// Kept so the finished run can be sealed without the suite itself:
    /// only digests, never prompts (memory holds no customer plaintext).
    suite_id: String,
    inputs: Vec<(String, String)>,
    body: Mutex<RecordBody>,
}

struct RecordBody {
    state: RunState,
    done: usize,
    result: Option<Arc<SuiteResult>>,
    sealed: Option<Arc<crate::sealed::SealedReport>>,
}

struct Inner {
    kind: QueueKind,
    max_runs: usize,
    seq: AtomicU64,
    started: AtomicBool,
    queue: Mutex<Vec<QueuedItem>>,
    records: Mutex<HashMap<RunId, Arc<Record>>>,
    notify: Notify,
    /// Ephemeral sealing key: generated per scheduler, memory-only, never
    /// persisted. Its public half is the trust root for every sealed report
    /// this scheduler produces (see `Scheduler::sealing_pubkey`).
    signing_key: KeyPair,
}

/// Background-run scheduler. Cheap to clone: clones share all state.
#[derive(Clone)]
pub struct Scheduler {
    inner: Arc<Inner>,
}

impl Scheduler {
    /// Synchronous constructor: builds shared state plus a wakeup, spawns
    /// nothing. The dispatcher task starts lazily on the first `submit`.
    /// A fresh ephemeral Ed25519 sealing key is generated here: it lives
    /// only in memory and is never written to disk or the journal.
    pub fn new(kind: QueueKind, max_runs: usize) -> Self {
        Self {
            inner: Arc::new(Inner {
                kind,
                max_runs: max_runs.max(1),
                seq: AtomicU64::new(0),
                started: AtomicBool::new(false),
                queue: Mutex::new(Vec::new()),
                records: Mutex::new(HashMap::new()),
                notify: Notify::new(),
                signing_key: KeyPair::generate(),
            }),
        }
    }

    /// Queue a suite for background execution. Installs a per-run control,
    /// defaults a journal directory when none is configured, and wakes the
    /// dispatcher (spawning it on first use).
    pub async fn submit(&self, mut req: SubmitRequest) -> RunId {
        if !self.inner.started.swap(true, Ordering::SeqCst) {
            let inner = self.inner.clone();
            tokio::spawn(async move { dispatcher(inner).await });
        }
        let id: RunId = format!("sched-{}", uuid::Uuid::new_v4());
        let control = RunControl::new();
        req.ctx.control = Some(control.clone());
        // Async clients have usually disconnected by the time the run
        // finishes; without a journal there would be no evidence.
        if req.config.journal_dir.is_none() {
            req.config.journal_dir = Some(std::env::temp_dir().join(format!("sched-{id}")));
        }
        let total = req.suite.cases.len();
        let seq = self.inner.seq.fetch_add(1, Ordering::SeqCst);
        let record = Arc::new(Record {
            control: control.clone(),
            total,
            suite_id: req.suite.id.clone(),
            inputs: req
                .suite
                .cases
                .iter()
                .map(|c| {
                    (
                        c.id.clone(),
                        crate::sealed::digest_bytes(c.prompt.as_bytes()),
                    )
                })
                .collect(),
            body: Mutex::new(RecordBody {
                state: RunState::Queued,
                done: 0,
                result: None,
                sealed: None,
            }),
        });
        {
            let mut records = self.inner.records.lock().unwrap_or_else(|p| p.into_inner());
            records.insert(id.clone(), record);
        }
        {
            let mut queue = self.inner.queue.lock().unwrap_or_else(|p| p.into_inner());
            queue.push(QueuedItem {
                id: id.clone(),
                req,
                seq,
            });
        }
        self.inner.notify.notify_one();
        id
    }

    /// Current view of a run, or `None` for an unknown id.
    pub fn snapshot(&self, id: &str) -> Option<RunSnapshot> {
        let record = get_record(&self.inner, id)?;
        let body = record.body.lock().unwrap_or_else(|p| p.into_inner());
        Some(RunSnapshot {
            id: id.to_string(),
            state: body.state.clone(),
            done: body.done,
            total: record.total,
        })
    }

    /// Pause a run. Running cases finish their boundary first; a run that
    /// has not started yet shows `Paused` instead of silently starting.
    /// `true` means the id exists (even if already terminal).
    pub fn pause(&self, id: &str) -> bool {
        let done = with_record(&self.inner, id, |record| record.control.pause());
        if done {
            // Queued runs never reach the reflector; mark them here so a
            // snapshot taken while queued shows the pause.
            if let Some(record) = get_record(&self.inner, id) {
                let mut body = record
                    .body
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if body.state == RunState::Queued {
                    body.state = RunState::Paused;
                }
            }
            self.inner.notify.notify_one();
        }
        done
    }

    /// Resume a paused run. `true` means the id exists.
    pub fn resume(&self, id: &str) -> bool {
        let done = with_record(&self.inner, id, |record| record.control.resume());
        if done {
            // A still-queued run goes back to Queued; a running one is
            // flipped back by the reflector (which owns Running↔Paused).
            if let Some(record) = get_record(&self.inner, id) {
                let queued = self
                    .inner
                    .queue
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .iter()
                    .any(|item| item.id == id);
                let mut body = record
                    .body
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if body.state == RunState::Paused && queued {
                    body.state = RunState::Queued;
                }
            }
            self.inner.notify.notify_one();
        }
        done
    }

    /// Cancel a run at the next case boundary. A run that has not started is
    /// removed from the queue and marked `Cancelled` immediately, so `GET`
    /// never shows a cancelled run as `Queued`. Cases never spawned count as
    /// skipped; `true` means the id exists.
    pub fn cancel(&self, id: &str) -> bool {
        let mut removed = false;
        {
            let mut queue = self
                .inner
                .queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(pos) = queue.iter().position(|item| item.id == id) {
                queue.remove(pos);
                removed = true;
            }
        }
        let done = with_record(&self.inner, id, |record| record.control.cancel());
        if done {
            if removed {
                if let Some(record) = get_record(&self.inner, id) {
                    let mut body = record
                        .body
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    if body.state == RunState::Queued || body.state == RunState::Paused {
                        body.state = RunState::Cancelled;
                    }
                }
            }
            // Wake the dispatcher: it may be sleeping until this run's time.
            self.inner.notify.notify_one();
        }
        done
    }

    /// The finished `SuiteResult`, once the run reached a terminal state.
    /// `None` while queued/running/paused, or for an unknown id.
    pub fn result(&self, id: &str) -> Option<Arc<SuiteResult>> {
        let record = get_record(&self.inner, id)?;
        let body = record
            .body
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        body.result.clone()
    }

    /// The sealed verdict report for a finished run: digests only, no raw
    /// prompts or outputs. `None` until the run is terminal (or when
    /// sealing failed — see `finish_ok`, which never drops the result).
    pub fn sealed_report(&self, id: &str) -> Option<Arc<crate::sealed::SealedReport>> {
        let record = get_record(&self.inner, id)?;
        let body = record
            .body
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        body.sealed.clone()
    }

    /// Hex Ed25519 public key this scheduler seals with. Distribute it out
    /// of band: a verifier pins this value and calls
    /// `sealed::verify_report_with_key(&report, trusted)` — offline, no
    /// network. The private half never leaves this process.
    pub fn sealing_pubkey(&self) -> String {
        self.inner.signing_key.public_hex()
    }
}

fn get_record(inner: &Arc<Inner>, id: &str) -> Option<Arc<Record>> {
    inner
        .records
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(id)
        .cloned()
}

fn with_record(inner: &Arc<Inner>, id: &str, f: impl FnOnce(&Arc<Record>)) -> bool {
    match get_record(inner, id) {
        Some(record) => {
            f(&record);
            true
        }
        None => false,
    }
}

/// Remove the next runnable item under the queue discipline. Items whose
/// `run_at` is still in the future stay queued, and so do paused items
/// (their run has been told to wait; popping them would show `Running`
/// while nothing moves). The second return value is the earliest future
/// time so the dispatcher can sleep until it instead of spinning.
fn pop_ready(inner: &Arc<Inner>) -> (Option<QueuedItem>, Option<Instant>) {
    let mut queue = inner
        .queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if queue.is_empty() {
        return (None, None);
    }
    let now = Instant::now();
    let mut best: Option<usize> = None;
    let mut earliest: Option<Instant> = None;
    for (index, item) in queue.iter().enumerate() {
        // Paused or cancelled items are never popped; resume/cancel wake the
        // dispatcher through `notify`, and cancel removes queued items
        // outright, so anything left here is only waiting on resume.
        let held = get_record(inner, &item.id)
            .is_some_and(|record| record.control.is_paused() || record.control.is_cancelled());
        if held {
            continue;
        }
        match item.req.run_at {
            Some(at) if at > now => {
                if earliest.is_none_or(|e| at < e) {
                    earliest = Some(at);
                }
            }
            _ => {
                let take = match best {
                    None => true,
                    Some(b) => precedes(inner.kind, item, &queue[b]),
                };
                if take {
                    best = Some(index);
                }
            }
        }
    }
    match best {
        Some(index) => (Some(queue.remove(index)), earliest),
        None => (None, earliest),
    }
}

/// `true` when `a` should start before `b` under `kind`.
fn precedes(kind: QueueKind, a: &QueuedItem, b: &QueuedItem) -> bool {
    match kind {
        QueueKind::Fifo => a.seq < b.seq,
        QueueKind::Priority => {
            if a.req.priority != b.req.priority {
                a.req.priority > b.req.priority
            } else {
                a.seq < b.seq
            }
        }
        // `None` run_at means "as soon as possible": it sorts before any
        // dated run, ties break by submission order.
        QueueKind::Delayed => match a.req.run_at.cmp(&b.req.run_at) {
            std::cmp::Ordering::Equal => a.seq < b.seq,
            std::cmp::Ordering::Less => true,
            std::cmp::Ordering::Greater => false,
        },
    }
}

/// Earliest future `run_at` still queued, if any.
fn earliest_run_at(inner: &Arc<Inner>) -> Option<Instant> {
    let now = Instant::now();
    inner
        .queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .filter_map(|item| item.req.run_at)
        .filter(|at| *at > now)
        .min()
}

fn queue_len(inner: &Arc<Inner>) -> usize {
    inner
        .queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .len()
}

/// Single dispatcher loop: fill up to `max_runs` concurrent runs, then park
/// until a run finishes, new work arrives, or a delayed run comes due.
async fn dispatcher(inner: Arc<Inner>) {
    let mut runs: tokio::task::JoinSet<(RunId, Result<SuiteResult, String>)> =
        tokio::task::JoinSet::new();
    loop {
        while runs.len() < inner.max_runs {
            let (next, _) = pop_ready(&inner);
            let Some(item) = next else {
                break;
            };
            if let Some(record) = get_record(&inner, &item.id) {
                record
                    .body
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .state = RunState::Running;
            }
            let inner2 = inner.clone();
            runs.spawn(async move { execute(inner2, item).await });
        }
        if runs.is_empty() {
            match earliest_run_at(&inner) {
                None => {
                    if queue_len(&inner) == 0 {
                        inner.notify.notified().await;
                    } else {
                        // Queue non-empty but nothing popped: every item is
                        // either paused or not yet due (earliest would be
                        // Some in the latter case... unless the clock moved
                        // under us). pause/resume/cancel/submit all notify,
                        // so waiting here cannot strand work; the timeout is
                        // only a backstop against a missed wakeup.
                        tokio::select! {
                            () = inner.notify.notified() => {}
                            () = tokio::time::sleep(Duration::from_millis(50)) => {}
                        }
                    }
                }
                Some(at) => {
                    tokio::select! {
                        () = tokio::time::sleep_until(at.into()) => {}
                        () = inner.notify.notified() => {}
                    }
                }
            }
        } else {
            let wake_at = earliest_run_at(&inner);
            tokio::select! {
                joined = runs.join_next() => {
                    match joined {
                        Some(Ok((id, Ok(result)))) => finish_ok(&inner, &id, result),
                        Some(Ok((id, Err(err)))) => finish_failed(&inner, &id, err),
                        Some(Err(e)) => {
                            // The task died without returning — the runtime
                            // cancelled it, since run tasks are never aborted
                            // here. No id can be attributed; log it loudly.
                            tracing::error!(error = %e, "scheduler run task join failed");
                        }
                        None => {}
                    }
                }
                () = inner.notify.notified() => {}
                () = async {
                    match wake_at {
                        Some(at) => tokio::time::sleep_until(at.into()).await,
                        None => std::future::pending().await,
                    }
                } => {}
            }
        }
    }
}

/// Run one queued item to a `SuiteResult`. Panics are caught and reported as
/// `Err` so one bad run records `Failed` instead of killing the dispatcher.
async fn execute(inner: Arc<Inner>, item: QueuedItem) -> (RunId, Result<SuiteResult, String>) {
    let id = item.id.clone();
    let outcome =
        futures::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(run_item(&inner, item)))
            .await;
    let outcome = match outcome {
        Ok(result) => result,
        Err(_) => Err("run task panicked".to_string()),
    };
    (id, outcome)
}

async fn run_item(inner: &Arc<Inner>, item: QueuedItem) -> Result<SuiteResult, String> {
    let Some(record) = get_record(inner, &item.id) else {
        return Err(format!("run {} vanished before start", item.id));
    };
    let total = record.total;
    // Per-run progress: count finished cases toward `done` (skipped cases
    // are resolved without running, so they don't advance `done`), then
    // forward to whoever submitted the run.
    let user_progress = item.req.progress.clone();
    let done_record = record.clone();
    let progress: ProgressCallback = Arc::new(move |event: HarnessEvent| {
        if matches!(event, HarnessEvent::CaseFinished { .. }) {
            let mut body = done_record
                .body
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            body.done = body.done.saturating_add(1).min(total);
        }
        if let Some(user) = &user_progress {
            user(event);
        }
    });
    // Suite workers block in `wait_if_paused` without touching scheduler
    // state; this reflector flips Running→Paused→Running so snapshots show
    // the pause while it lasts. It exits on terminal states (and is aborted
    // below as a backstop).
    let reflector = tokio::spawn(reflect_pause(record.clone()));
    let result = run_suite_with_config(
        &item.req.suite,
        &item.req.ctx,
        &item.req.config,
        Some(&progress),
    )
    .await;
    reflector.abort();
    Ok(result)
}

/// Mirror the control's paused flag onto the record while the run is live.
async fn reflect_pause(record: Arc<Record>) {
    loop {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let paused = record.control.is_paused() && !record.control.is_cancelled();
        let Ok(mut body) = record.body.lock() else {
            return;
        };
        match body.state {
            RunState::Done | RunState::Failed(_) | RunState::Cancelled => return,
            RunState::Running if paused => body.state = RunState::Paused,
            RunState::Paused if !paused => body.state = RunState::Running,
            _ => {}
        }
    }
}

fn finish_ok(inner: &Arc<Inner>, id: &str, result: SuiteResult) {
    let Some(record) = get_record(inner, id) else {
        return;
    };
    // A cancelled run still produces its partial report as evidence; the
    // state is what says it never ran to completion.
    let state = if record.control.is_cancelled() {
        RunState::Cancelled
    } else {
        RunState::Done
    };
    // Seal now, while the suite digests kept at submit are still here. A
    // seal failure must not drop the verdict: it is warned and the result
    // is kept unsealed (the plaintext guard only trips on a real leak).
    // The scheduler's ephemeral key signs; only its public half enters the
    // report.
    let sealed = match crate::sealed::seal_with_digests(
        id,
        &record.suite_id,
        &record.inputs,
        &result,
        &inner.signing_key,
    ) {
        Ok(report) => Some(Arc::new(report)),
        Err(e) => {
            tracing::warn!(run_id = %id, error = %e, "sealed report skipped");
            None
        }
    };
    let mut body = record
        .body
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    body.result = Some(Arc::new(result));
    body.sealed = sealed;
    body.state = state;
}

fn finish_failed(inner: &Arc<Inner>, id: &str, err: String) {
    let Some(record) = get_record(inner, id) else {
        return;
    };
    record
        .body
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .state = RunState::Failed(err);
}
