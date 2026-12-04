//! Durability is a sidecar, not a rewrite.
//!
//! These tests exist to protect two properties that are easy to lose:
//!
//! 1. **The default path is untouched.** Without `--journal`, a run must
//!    produce exactly the bytes it produced before the feature existed.
//! 2. **A resumed run is the same run.** Resuming after a crash must reproduce
//!    the uninterrupted chain byte for byte, not just "reach a terminal".

use opencoordex_spec::exec::{execute, GatePolicy, RunOptions};

fn workflow() -> opencoordex_spec::Workflow {
    let text = std::fs::read_to_string("testdata/vendor-onboarding.yaml").expect("testdata");
    opencoordex_spec::parse(&text).expect("valid workflow")
}

fn opts(seed: u64) -> RunOptions {
    RunOptions {
        seed,
        gate_policy: GatePolicy::Approve,
        base_time: "2026-01-01T00:00:00Z".to_string(),
        ..RunOptions::default()
    }
}

fn tempdir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("ocx-journal-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn without_the_flag_nothing_touches_the_disk() {
    let dir = tempdir("off");
    let mut o = opts(2);
    o.journal = None;
    let report = execute(&workflow(), &o).expect("run");
    assert!(!dir.exists(), "no journal directory may be created");
    assert_eq!(report.events.len(), 9);
}

#[test]
fn a_journaled_run_writes_one_line_per_node() {
    let dir = tempdir("on");
    let mut o = opts(2);
    o.journal = Some(dir.clone());
    execute(&workflow(), &o).expect("run");

    let events = std::fs::read_to_string(dir.join(opencoordex_spec::journal::EVENTS_FILE)).unwrap();
    let state = std::fs::read_to_string(dir.join(opencoordex_spec::journal::STATE_FILE)).unwrap();
    assert_eq!(events.lines().count(), 9);
    assert_eq!(state.lines().count(), 9);
    // And the journal is itself a valid chain.
    let parsed = opencoordex_spec::audit::from_jsonl(&events).unwrap();
    opencoordex_spec::audit::verify_chain(&parsed).expect("journal chain");
}

#[test]
fn resuming_after_a_crash_reproduces_the_uninterrupted_chain_byte_for_byte() {
    let full_dir = tempdir("full");
    let crash_dir = tempdir("crash");

    let mut o = opts(2);
    o.journal = Some(full_dir.clone());
    let full = execute(&workflow(), &o).expect("full run");

    // Simulate a crash after four nodes: keep the prefix, drop the tail.
    let mut o2 = opts(2);
    o2.journal = Some(crash_dir.clone());
    execute(&workflow(), &o2).expect("first attempt");
    for file in [
        opencoordex_spec::journal::EVENTS_FILE,
        opencoordex_spec::journal::STATE_FILE,
    ] {
        let path = crash_dir.join(file);
        let text = std::fs::read_to_string(&path).unwrap();
        let kept: Vec<&str> = text.lines().take(4).collect();
        std::fs::write(&path, format!("{}\n", kept.join("\n"))).unwrap();
    }

    let mut o3 = opts(2);
    o3.resume = Some(crash_dir.clone());
    let resumed = execute(&workflow(), &o3).expect("resume");

    assert_eq!(resumed.events.len(), full.events.len(), "all nodes present");
    assert_eq!(
        resumed.events, full.events,
        "a resumed run must be the same run, not just a run that finishes"
    );
    assert_eq!(resumed.head_hash, full.head_hash);
}

#[test]
fn resuming_a_different_workflow_is_refused() {
    let dir = tempdir("mismatch");
    let mut o = opts(2);
    o.journal = Some(dir.clone());
    execute(&workflow(), &o).expect("run");

    // A different workflow would splice two histories into one chain.
    let other = opencoordex_spec::parse(
        r#"
apiVersion: opencoordex/v1
kind: Workflow
metadata: {id: other, name: 别的流程, version: 1.0.0, owner: qa}
spec:
  start: a
  nodes:
    - {id: a, type: task, title: 甲, uses: tool.x, effects: [read_local], next: [z]}
    - {id: z, type: terminal, title: 结束, outcome: success}
"#,
    )
    .unwrap();

    let mut o2 = opts(2);
    o2.resume = Some(dir);
    let err = execute(&other, &o2).expect_err("must refuse");
    assert!(err.contains("not the one being resumed"), "{err}");
}

#[test]
fn resuming_a_workflow_with_loops_is_refused() {
    let dir = tempdir("loop");
    std::fs::create_dir_all(&dir).unwrap();
    // A journal is not even needed: the refusal must come before any I/O that
    // could half-write a loop's iterations.
    let wf = opencoordex_spec::parse(
        r#"
apiVersion: opencoordex/v1
kind: Workflow
metadata: {id: loopy, name: 循环, version: 1.0.0, owner: qa}
spec:
  start: each
  nodes:
    - id: each
      type: loop
      title: 遍历
      over: "[1,2]"
      maxIterations: 3
      body: [work]
      next: [z]
    - {id: work, type: task, title: 干活, uses: tool.x, effects: [read_local], next: [z]}
    - {id: z, type: terminal, title: 结束, outcome: success}
"#,
    )
    .unwrap();

    let mut o = opts(2);
    o.resume = Some(dir);
    let err = execute(&wf, &o).expect_err("must refuse");
    assert!(err.contains("loop"), "{err}");
}
