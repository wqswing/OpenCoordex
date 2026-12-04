//! Replay verification: same options must reproduce the log, any edit must not.

use opencoordex_spec::audit::{self, from_jsonl, to_jsonl, verify_signatures, Event, GENESIS};
use opencoordex_spec::exec::{execute, GatePolicy, RunOptions};
use opencoordex_spec::replay::replay;
use opencoordex_spec::sign::KeyPair;
use opencoordex_spec::{parse, Workflow};

fn load(name: &str) -> Workflow {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name);
    let text = std::fs::read_to_string(&path).unwrap();
    parse(&text).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn opts(seed: u64, gate_policy: GatePolicy) -> RunOptions {
    RunOptions {
        seed,
        gate_policy,
        base_time: "2026-01-01T00:00:00Z".to_string(),
        ..RunOptions::default()
    }
}

fn recorded(name: &str, seed: u64, gate_policy: GatePolicy) -> (Workflow, RunOptions, Vec<Event>) {
    let wf = load(name);
    let o = opts(seed, gate_policy);
    let events = execute(&wf, &o)
        .unwrap_or_else(|e| panic!("{name}: {e}"))
        .events;
    (wf, o, events)
}

/// Re-seal `events[from..]` so the whole file is an internally valid chain
/// again. Used to prove that replay catches a forgery that `verify_chain` by
/// itself cannot: the tamperer fixed up every hash.
fn reseal_from(events: &mut [Event], from: usize) {
    let mut prev = if from == 0 {
        GENESIS.to_string()
    } else {
        events[from - 1].hash.clone()
    };
    for e in &mut events[from..] {
        e.prev_hash = prev.clone();
        e.seal();
        prev = e.hash.clone();
    }
}

#[test]
fn same_seed_replays_cleanly() {
    let wf = load("vendor-onboarding.yaml");
    let o = opts(0, GatePolicy::Approve);
    let run = execute(&wf, &o).unwrap();

    let report = replay(&wf, &o, &run.events).unwrap();
    assert_eq!(report.first, None);
    assert_eq!(report.total, run.events.len());
    assert_eq!(report.matched, report.total);
    assert!(report.total > 0);
}

#[test]
fn replay_of_a_jsonl_file_from_disk_matches() {
    let (wf, o, events) = recorded("incident-response.yaml", 0, GatePolicy::Approve);
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let path = dir.join("replay-events.jsonl");
    std::fs::write(&path, to_jsonl(&events)).unwrap();

    let text = std::fs::read_to_string(&path).unwrap();
    let loaded = from_jsonl(&text).unwrap();
    assert_eq!(loaded, events);

    let report = replay(&wf, &o, &loaded).unwrap();
    assert_eq!(report.first, None);
    assert_eq!(report.matched, events.len());
}

#[test]
fn a_tampered_token_count_is_pinpointed_at_its_index() {
    let (wf, o, mut events) = recorded("vendor-onboarding.yaml", 0, GatePolicy::Approve);
    let index = events
        .iter()
        .position(|e| e.tokens_in > 0)
        .expect("fixture must contain a task with token usage");
    let node = events[index].node_id.clone();
    let original = events[index].tokens_in;

    events[index].tokens_in += 1;
    // Repair the chain so only replay can catch the edit.
    reseal_from(&mut events, index);
    assert_eq!(audit::verify_chain(&events), Ok(()));

    let report = replay(&wf, &o, &events).unwrap();
    let d = report.first.expect("a changed token count must diverge");
    assert_eq!(d.index, index);
    assert_eq!(d.expected_node, node);
    assert_eq!(d.actual_node.as_deref(), Some(node.as_str()));
    assert_eq!(report.matched, index);
    assert_eq!(report.total, events.len());
    assert_eq!(
        d.reason,
        format!(
            "tokens_in mismatch at index {index} ({node}): expected {original}, recorded {}",
            original + 1
        )
    );
}

#[test]
fn a_dropped_event_is_reported_as_missing() {
    let (wf, o, mut events) = recorded("invoice-exception.yaml", 0, GatePolicy::Approve);
    let total = events.len();
    assert!(total >= 4, "fixture too short: {total} events");
    let index = total / 2;
    let removed = events.remove(index);

    let report = replay(&wf, &o, &events).unwrap();
    let d = report.first.expect("a dropped event must diverge");
    assert_eq!(d.index, index);
    assert_eq!(d.expected_node, removed.node_id);
    assert_eq!(report.total, total);
    assert_eq!(report.matched, index);
    assert!(
        d.reason.starts_with(&format!(
            "event missing from recorded log at index {index} ({})",
            removed.node_id
        )),
        "unexpected reason: {}",
        d.reason
    );
}

#[test]
fn an_extra_event_is_reported_as_extra() {
    // Inserted in the middle: the log is shifted from that slot onwards.
    let (wf, o, events) = recorded("invoice-exception.yaml", 0, GatePolicy::Approve);
    let index = 1.min(events.len() - 1);
    let mut with_ghost = events.clone();
    let mut ghost = events[index].clone();
    ghost.node_id = "ghost_node".to_string();
    with_ghost.insert(index, ghost);

    let report = replay(&wf, &o, &with_ghost).unwrap();
    let d = report.first.expect("an inserted event must diverge");
    assert_eq!(d.index, index);
    assert_eq!(d.expected_node, events[index].node_id);
    assert_eq!(d.actual_node.as_deref(), Some("ghost_node"));
    assert!(
        d.reason.starts_with(&format!(
            "extra event in recorded log at index {index} (ghost_node)"
        )),
        "unexpected reason: {}",
        d.reason
    );

    // Appended at the tail: every overlapping slot matches, only the length is
    // wrong.
    let mut appended = events.clone();
    let mut tail = events.last().unwrap().clone();
    tail.node_id = "ghost_tail".to_string();
    appended.push(tail);

    let report = replay(&wf, &o, &appended).unwrap();
    let d = report.first.expect("an appended event must diverge");
    assert_eq!(d.index, events.len());
    assert_eq!(report.total, events.len() + 1);
    assert_eq!(report.matched, events.len());
    assert_eq!(d.actual_node.as_deref(), Some("ghost_tail"));
    assert!(
        d.reason.starts_with(&format!(
            "extra event in recorded log at index {} (ghost_tail)",
            events.len()
        )),
        "unexpected reason: {}",
        d.reason
    );
}

#[test]
fn a_different_seed_diverges() {
    let (wf, o, events) = recorded("vendor-onboarding.yaml", 0, GatePolicy::Approve);
    let mut other = o.clone();
    other.seed = 7;

    let report = replay(&wf, &other, &events).unwrap();
    let d = report.first.expect("a different seed must diverge");
    assert_eq!(d.index, 0);
    assert!(d.reason.contains("mismatch at index 0"), "{}", d.reason);
    assert!(report.matched < report.total);
}

#[test]
fn signed_events_replay_cleanly_because_sig_is_not_hashed() {
    let (wf, o, mut events) = recorded("vendor-onboarding.yaml", 0, GatePolicy::Approve);
    let kp = KeyPair::demo();
    for e in &mut events {
        e.sig = Some(kp.sign_bytes(e.hash.as_bytes()));
    }
    // Signing must not disturb either the chain or replay.
    assert_eq!(audit::verify_chain(&events), Ok(()));
    assert_eq!(verify_signatures(&events, &kp.public_hex()), Ok(()));

    let report = replay(&wf, &o, &events).unwrap();
    assert_eq!(report.first, None);
    assert_eq!(report.matched, report.total);
    assert_eq!(report.total, events.len());
}

#[test]
fn cost_comparison_has_a_1e9_tolerance_band() {
    let (wf, o, mut events) = recorded("vendor-onboarding.yaml", 0, GatePolicy::Approve);
    let index = events
        .iter()
        .position(|e| e.cost_usd > 0.0)
        .expect("fixture must contain a priced task");

    // Below the tolerance: treated as the same run. (The log's own hash is
    // left untouched here; replay's job is run equality, not chain integrity.)
    events[index].cost_usd += 1e-12;
    let report = replay(&wf, &o, &events).unwrap();
    assert_eq!(report.first, None);

    // Above the tolerance: a divergence, reported on cost, not on the hash.
    events[index].cost_usd += 1e-6;
    let report = replay(&wf, &o, &events).unwrap();
    let d = report
        .first
        .expect("cost change above tolerance must diverge");
    assert_eq!(d.index, index);
    assert!(
        d.reason
            .starts_with(&format!("cost_usd mismatch at index {index}")),
        "unexpected reason: {}",
        d.reason
    );
}

#[test]
fn a_different_gate_policy_diverges_even_though_decision_is_not_compared() {
    let (wf, reject, events) = recorded("invoice-exception.yaml", 0, GatePolicy::Reject);
    let approve = RunOptions {
        gate_policy: GatePolicy::Approve,
        ..reject
    };

    let report = replay(&wf, &approve, &events).unwrap();
    let d = report.first.expect("a different gate policy must diverge");
    // The gate's decision is hashed even though it is not one of the five
    // explicitly compared fields; the hash check is what catches it.
    assert_eq!(d.expected_node, "manager_review");
    assert!(
        d.reason.starts_with(&format!(
            "hash mismatch at index {} (manager_review)",
            d.index
        )),
        "unexpected reason: {}",
        d.reason
    );
}

#[test]
fn a_workflow_that_cannot_execute_returns_an_error_not_a_report() {
    // A loop with no iteration cap is still refused statically; the runtime
    // never gets to emit an event for a workflow that cannot be checked.
    let doc = r#"
apiVersion: opencoordex/v1
kind: Workflow
metadata: {id: looped, name: 循环, version: 1.0.0, owner: qa}
spec:
  start: it
  limits: {budget: {tokens: 1000}}
  nodes:
    - id: it
      type: loop
      title: 迭代
      over: "['a', 'b']"
      body: [body]
      maxIterations: 0
      next: [z]
    - {id: body, type: task, title: 体, uses: tool.x, effects: [read_local], next: [it]}
    - {id: z, type: terminal, title: 结束, outcome: success}
"#;
    let wf = parse(doc).unwrap();
    let err = replay(&wf, &opts(0, GatePolicy::Approve), &[]).expect_err("must refuse to replay");
    assert!(err.contains("validation"), "unexpected error: {err}");
}
