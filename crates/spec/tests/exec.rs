use opencoordex_spec::audit::{self, from_jsonl, to_jsonl};
use opencoordex_spec::exec::{execute, GatePolicy, RunOptions};
use opencoordex_spec::{parse, Workflow};

fn load(name: &str) -> Workflow {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name);
    let text = std::fs::read_to_string(&path).unwrap();
    parse(&text).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn opts(gate: GatePolicy) -> RunOptions {
    RunOptions {
        seed: 0,
        gate_policy: gate,
        base_time: "2026-01-01T00:00:00Z".to_string(),
        ..RunOptions::default()
    }
}

#[test]
fn run_reaches_a_terminal_and_seals_a_valid_chain() {
    for name in [
        "vendor-onboarding.yaml",
        "invoice-exception.yaml",
        "incident-response.yaml",
    ] {
        let wf = load(name);
        let report =
            execute(&wf, &opts(GatePolicy::Approve)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(!report.terminals.is_empty(), "{name} reached no terminal");
        assert_eq!(audit::verify_chain(&report.events), Ok(()));
        assert_eq!(report.events.last().unwrap().hash, report.head_hash);
    }
}

#[test]
fn same_seed_reproduces_identical_bytes() {
    let wf = load("vendor-onboarding.yaml");
    let a = execute(&wf, &opts(GatePolicy::Approve)).unwrap();
    let b = execute(&wf, &opts(GatePolicy::Approve)).unwrap();
    assert_eq!(to_jsonl(&a.events), to_jsonl(&b.events));
    assert_eq!(a.head_hash, b.head_hash);
    assert_eq!(a.run_id, b.run_id);
}

#[test]
fn different_seed_changes_the_trajectory() {
    let wf = load("vendor-onboarding.yaml");
    let mut o = opts(GatePolicy::Approve);
    let a = execute(&wf, &o).unwrap();
    o.seed = 7;
    let b = execute(&wf, &o).unwrap();
    assert_ne!(a.run_id, b.run_id);
}

#[test]
fn gate_rejection_takes_the_failure_branch() {
    let wf = load("invoice-exception.yaml");
    let rejected = execute(&wf, &opts(GatePolicy::Reject)).unwrap();
    // A rejected approval must never reach the success terminal.
    assert!(
        !rejected.terminals.iter().any(|t| t == "posted"),
        "rejected run must not post: {:?}",
        rejected.terminals
    );
    assert_eq!(audit::verify_chain(&rejected.events), Ok(()));
}

#[test]
fn every_event_belongs_to_the_same_run_and_workflow() {
    let wf = load("incident-response.yaml");
    let r = execute(&wf, &opts(GatePolicy::Approve)).unwrap();
    assert!(r.events.len() >= 5);
    for e in &r.events {
        assert_eq!(e.run_id, r.run_id);
        assert_eq!(e.workflow_digest, r.workflow_digest);
        assert_eq!(e.schema, "opencoordex.audit.node/v1");
    }
}

#[test]
fn tampering_with_serialised_events_is_detected_after_roundtrip() {
    let wf = load("vendor-onboarding.yaml");
    let r = execute(&wf, &opts(GatePolicy::Approve)).unwrap();
    let mut events = from_jsonl(&to_jsonl(&r.events)).unwrap();
    events[1].tokens_in += 1;
    assert!(audit::verify_chain(&events).is_err());
}

#[test]
fn loop_with_a_missing_list_fails_closed_instead_of_faking_iterations() {
    // The loop is executable, but `over` resolves to null: the runtime must
    // refuse to guess an iteration count.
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
      over: "inputs.items"
      body: [body]
      maxIterations: 3
      next: [z]
    - {id: body, type: task, title: 体, uses: tool.x, effects: [read_local], next: [it]}
    - {id: z, type: terminal, title: 结束, outcome: success}
"#;
    let wf = parse(doc).unwrap();
    let report = execute(&wf, &opts(GatePolicy::Approve)).expect("loop is executable now");
    let event = report
        .events
        .iter()
        .find(|e| e.node_id == "it")
        .expect("the loop node must still produce an event");
    assert_eq!(event.status, "failed");
    assert_eq!(event.note.as_deref(), Some("loop_over_not_a_list"));
    assert!(report.terminals.is_empty());
    assert_eq!(audit::verify_chain(&report.events), Ok(()));
}
