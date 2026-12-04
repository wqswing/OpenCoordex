//! Replay verification (W4).
//!
//! An audit chain says a log is internally consistent. Replay answers the next
//! question an auditor actually asks: *would this workflow, run again with
//! these options, produce this log?*
//!
//! `exec::execute` is deterministic in `(workflow, seed)`; [`replay`] re-runs it
//! with the same [`RunOptions`] and walks the two logs in lockstep. Each slot is
//! checked on `node_id`, `status`, `tokens_in`, `tokens_out`, `cost_usd`
//! (absolute tolerance 1e-9) and `hash`. The first disagreement stops the walk:
//! a divergence is like a compile error — later ones are usually consequences
//! of the first, and a partial report invites cherry-picking.
//!
//! Why check the fields *and* the hash: the explicit field checks produce a
//! reason a human can act on ("tokens_in mismatch at index 4"), while `hash` is
//! a commitment over the whole event body — including `prev_hash`,
//! `outputs_digest`, `decision`, timestamps and `workflow_digest`. A body
//! tampered outside the five visible fields (and re-sealed) still fails the
//! hash check instead of slipping through.
//!
//! `sig` is deliberately not compared. It is computed over `hash` and excluded
//! from the hashed body (`audit::Event::compute_hash`), so a signed log must
//! replay against an unsigned re-run; otherwise every signed run would look
//! divergent. Signature *validity* is a separate question, answered by
//! `audit::verify_signatures`.
//!
//! Limits, stated plainly: replay proves the log matches this build's
//! deterministic mock of the workflow. It does not prove a real system
//! performed the work — anyone with the same code and options can produce the
//! same bytes. It complements, and does not replace, chain verification and
//! signature checks.

use crate::audit::Event;
use crate::exec::{execute, RunOptions};
use crate::Workflow;

/// The first place a recorded log stops matching a fresh run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Divergence {
    /// Zero-based position of the first differing event slot.
    pub index: usize,
    /// Human-readable, specific about the field and both values.
    pub reason: String,
    /// Node the fresh run produced (or expected) at `index`.
    pub expected_node: String,
    /// Node found in the recorded log at `index`, if the log reaches that far.
    pub actual_node: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayReport {
    /// Number of identical event slots before the first divergence.
    pub matched: usize,
    /// Slots compared: `max(replayed.len(), recorded.len())`.
    pub total: usize,
    /// `None` means the recorded log is exactly what the workflow produces.
    pub first: Option<Divergence>,
}

/// Absolute tolerance for `cost_usd`. Prices are per-million tokens, so one
/// cent sits around 1e-2; 1e-9 is small enough that any real price or token
/// change trips it, and large enough to absorb f64 round-off from the same
/// arithmetic being repeated in a different build.
const COST_EPSILON: f64 = 1e-9;

fn cost_differs(a: f64, b: f64) -> bool {
    // NaN (including `inf - inf`) means the two logs are not the same run;
    // check it explicitly instead of letting a `<=` comparison answer false.
    if a.is_nan() || b.is_nan() {
        return true;
    }
    (a - b).abs() > COST_EPSILON
}

/// Field-by-field comparison for two events already known to share a node id.
/// Returns a specific reason, or `None` if every compared field agrees.
fn field_mismatch(index: usize, expected: &Event, recorded: &Event) -> Option<String> {
    let node = expected.node_id.as_str();

    if expected.status != recorded.status {
        return Some(format!(
            "status mismatch at index {index} ({node}): expected {:?}, recorded {:?}",
            expected.status, recorded.status
        ));
    }
    if expected.tokens_in != recorded.tokens_in {
        return Some(format!(
            "tokens_in mismatch at index {index} ({node}): expected {}, recorded {}",
            expected.tokens_in, recorded.tokens_in
        ));
    }
    if expected.tokens_out != recorded.tokens_out {
        return Some(format!(
            "tokens_out mismatch at index {index} ({node}): expected {}, recorded {}",
            expected.tokens_out, recorded.tokens_out
        ));
    }
    if cost_differs(expected.cost_usd, recorded.cost_usd) {
        return Some(format!(
            "cost_usd mismatch at index {index} ({node}): expected {:.12}, recorded {:.12} \
             (tolerance {COST_EPSILON:e})",
            expected.cost_usd, recorded.cost_usd
        ));
    }
    if expected.hash != recorded.hash {
        return Some(format!(
            "hash mismatch at index {index} ({node}): expected {}, recorded {}",
            expected.hash, recorded.hash
        ));
    }
    None
}

fn divergence(
    index: usize,
    reason: String,
    expected_node: String,
    actual_node: Option<String>,
) -> Divergence {
    Divergence {
        index,
        reason,
        expected_node,
        actual_node,
    }
}

/// Re-run `(wf, opts)` and prove `recorded` is the log that run produces.
///
/// Returns `Err` only when the workflow itself cannot be executed (validation
/// failure, unsupported construct) — in that case there is nothing to replay.
/// A log that simply does not match yields `Ok(ReplayReport { first: Some(_) })`:
/// a mismatch is a finding, not a transport error.
///
/// Assumes `recorded` has already been read into [`Event`]s (see
/// `audit::from_jsonl`); chain and signature validity are separate checks.
pub fn replay(
    wf: &Workflow,
    opts: &RunOptions,
    recorded: &[Event],
) -> Result<ReplayReport, String> {
    let replayed = execute(wf, opts)?.events;
    let total = replayed.len().max(recorded.len());
    let mut matched = 0usize;

    for (index, (expected, actual)) in replayed.iter().zip(recorded).enumerate() {
        if expected.node_id != actual.node_id {
            // With unequal lengths the logs are shifted from here on: one
            // event was dropped or inserted and everything after it moved a
            // slot. Calling that a "node_id mismatch" would bury the cause.
            if recorded.len() < replayed.len() {
                return Ok(ReplayReport {
                    matched,
                    total,
                    first: Some(divergence(
                        index,
                        format!(
                            "event missing from recorded log at index {index} ({}): \
                             recorded has {} at this position; recorded has {} event(s), \
                             replay produced {}",
                            expected.node_id,
                            actual.node_id,
                            recorded.len(),
                            replayed.len()
                        ),
                        expected.node_id.clone(),
                        Some(actual.node_id.clone()),
                    )),
                });
            }
            if recorded.len() > replayed.len() {
                return Ok(ReplayReport {
                    matched,
                    total,
                    first: Some(divergence(
                        index,
                        format!(
                            "extra event in recorded log at index {index} ({}): \
                             replay expected {} at this position; recorded has {} event(s), \
                             replay produced {}",
                            actual.node_id,
                            expected.node_id,
                            recorded.len(),
                            replayed.len()
                        ),
                        expected.node_id.clone(),
                        Some(actual.node_id.clone()),
                    )),
                });
            }
            return Ok(ReplayReport {
                matched,
                total,
                first: Some(divergence(
                    index,
                    format!(
                        "node_id mismatch at index {index}: expected {:?}, recorded {:?}",
                        expected.node_id, actual.node_id
                    ),
                    expected.node_id.clone(),
                    Some(actual.node_id.clone()),
                )),
            });
        }

        if let Some(reason) = field_mismatch(index, expected, actual) {
            return Ok(ReplayReport {
                matched,
                total,
                first: Some(divergence(
                    index,
                    reason,
                    expected.node_id.clone(),
                    Some(actual.node_id.clone()),
                )),
            });
        }
        matched += 1;
    }

    // Every overlapping slot matched; only a tail can be missing or extra.
    if recorded.len() < replayed.len() {
        let index = recorded.len();
        let expected = &replayed[index];
        return Ok(ReplayReport {
            matched,
            total,
            first: Some(divergence(
                index,
                format!(
                    "event missing from recorded log at index {index} ({}): \
                     recorded has only {} event(s), replay produced {}",
                    expected.node_id,
                    recorded.len(),
                    replayed.len()
                ),
                expected.node_id.clone(),
                None,
            )),
        });
    }
    if recorded.len() > replayed.len() {
        let index = replayed.len();
        let actual = &recorded[index];
        return Ok(ReplayReport {
            matched,
            total,
            first: Some(divergence(
                index,
                format!(
                    "extra event in recorded log at index {index} ({}): \
                     replay produced only {} event(s), recorded has {}",
                    actual.node_id,
                    replayed.len(),
                    recorded.len()
                ),
                replayed
                    .last()
                    .map(|e| e.node_id.clone())
                    .unwrap_or_default(),
                Some(actual.node_id.clone()),
            )),
        });
    }

    Ok(ReplayReport {
        matched,
        total,
        first: None,
    })
}
