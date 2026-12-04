//! Progress: the operator can see "case 4 of 500" instead of silence.
//!
//! The suite runner calls the callback synchronously as cases start and
//! finish. The default is no callback — same silence as before, for callers
//! that never asked. HTTP callers (the admin plane) attach a `tracing`
//! callback; CI attaches a counter; nobody is forced to care.

use crate::schema::RunStatus;
use std::sync::Arc;

/// One observable moment in a suite run.
#[derive(Debug, Clone)]
pub enum HarnessEvent {
    CaseStarted {
        case_id: String,
        index: usize,
        total: usize,
    },
    CaseFinished {
        case_id: String,
        index: usize,
        total: usize,
        status: RunStatus,
        latency_ms: u64,
    },
    CaseSkipped {
        case_id: String,
        index: usize,
        total: usize,
    },
}

/// Called synchronously from the runner. Keep it cheap: logging and counters
/// are fine, network calls are not — a slow callback slows the suite.
pub type ProgressCallback = Arc<dyn Fn(HarnessEvent) + Send + Sync>;

/// A `tracing`-based callback for server-side use: one line per case at
/// `info`, so "stuck at case 4" is visible in the ordinary log stream.
pub fn tracing_callback() -> ProgressCallback {
    Arc::new(|event| match event {
        HarnessEvent::CaseStarted {
            case_id,
            index,
            total,
        } => {
            tracing::info!(case_id = %case_id, "{}/{} started", index + 1, total);
        }
        HarnessEvent::CaseFinished {
            case_id,
            index,
            total,
            status,
            latency_ms,
        } => {
            tracing::info!(
                case_id = %case_id,
                status = ?status,
                latency_ms,
                "{}/{} finished",
                index + 1,
                total
            );
        }
        HarnessEvent::CaseSkipped {
            case_id,
            index,
            total,
        } => {
            tracing::info!(case_id = %case_id, "{}/{} skipped (journal)", index + 1, total);
        }
    })
}
