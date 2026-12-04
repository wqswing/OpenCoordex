//! Evaluation harness: run agent test suites, grade them, keep the evidence.
//!
//! Layer map — read top to bottom, depend only downwards:
//!
//! ```text
//! runner.rs    compat facade: HarnessRunner::new/run_test_case/run_suite
//! scheduler.rs background runs: queues, per-run control, snapshots
//! sealed.rs   sealed verdict reports: digests only, hash-bound, exportable
//! suite.rs     orchestration: bounded concurrency, resume-skip, aggregation
//! drive.rs     one case executed (the ONLY module touching the runtime)
//! assert.rs    deterministic verdicts: bytes, no model, no network, no clock
//! judge.rs     model verdicts: opinions, labelled (score kept, self-judge flagged)
//! journal.rs   cases.jsonl append + resume (crash recovery, no scheduler)
//! progress.rs  start/finish/skip events (default: silence)
//! control.rs   pause/cancel primitives consulted at case boundaries
//! schema.rs    pure data: Suite, TestCase, results, SuiteRunConfig
//! ```
//!
//! What this crate is not: a dashboard. Runs can be foreground values or
//! background jobs (see [`scheduler`); cancelling a run means dropping its
//! future at a case boundary, never killing mid-LLM-call. Durability comes
//! from the journal, not from a supervisor.

pub mod assert;
pub mod control;
pub mod drive;
pub mod journal;
pub mod judge;
pub mod progress;
pub mod runner;
pub mod scheduler;
pub mod schema;
pub mod sealed;
pub mod suite;

pub use runner::HarnessRunner;
pub use schema::{
    OutputAssertion, RunStatus, Suite, SuiteResult, SuiteRunConfig, TestCase, TestCaseResult,
};
