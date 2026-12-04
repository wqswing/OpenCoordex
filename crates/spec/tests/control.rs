//! Runtime control semantics: retries, compensation, loops, fault injection,
//! and budget enforcement.
//!
//! Every case is deterministic: no wall clock, no randomness beyond the seed.
//! The same `(seed, fail list)` must produce the same bytes, including the
//! events written for failed attempts.

use opencoordex_spec::audit::{self, to_jsonl};
use opencoordex_spec::exec::{execute, should_retry, FailureKind, GatePolicy, RunOptions};
use opencoordex_spec::{parse, Retries, Workflow};

fn load(doc: &str) -> Workflow {
    parse(doc).unwrap_or_else(|e| panic!("fixture does not parse: {e}"))
}

fn opts(seed: u64) -> RunOptions {
    RunOptions {
        seed,
        gate_policy: GatePolicy::Approve,
        base_time: "2026-01-01T00:00:00Z".to_string(),
        ..RunOptions::default()
    }
}

fn events_of<'a>(
    report: &'a opencoordex_spec::exec::RunReport,
    node: &'a str,
) -> Vec<&'a opencoordex_spec::audit::Event> {
    report.events.iter().filter(|e| e.node_id == node).collect()
}

const RETRY_FLOW: &str = r#"
apiVersion: opencoordex/v1
kind: Workflow
metadata: {id: retry_flow, name: 重试, version: 1.0.0, owner: qa}
spec:
  start: work
  limits: {budget: {usd: 1.0}}
  nodes:
    - id: work
      type: task
      title: 工作
      uses: tool.x
      effects: [read_local]
      retries: {max: 2, backoff: exponential, retryOn: [transient, timeout, rate_limited]}
      next: [done]
    - {id: done, type: terminal, title: 完成, outcome: success}
"#;

#[test]
fn retry_succeeds_after_a_transient_failure() {
    let wf = load(RETRY_FLOW);
    let mut o = opts(0);
    o.fail = vec!["work@1".to_string()];
    let report = execute(&wf, &o).unwrap();

    let work = events_of(&report, "work");
    assert_eq!(work.len(), 2, "one event per attempt");
    assert_eq!(work[0].attempt, 1);
    assert_eq!(work[0].status, "failed");
    assert!(work[0]
        .note
        .as_deref()
        .unwrap()
        .contains("injected failure"));
    assert_eq!(work[1].attempt, 2);
    assert_eq!(work[1].status, "completed");
    // The mock advances time by the backoff instead of sleeping.
    assert_ne!(work[0].started_at, work[1].started_at);

    assert_eq!(report.terminals, vec!["done".to_string()]);
    assert_eq!(audit::verify_chain(&report.events), Ok(()));
}

#[test]
fn retries_exhausted_is_a_failed_node_not_a_silent_success() {
    let wf = load(RETRY_FLOW);
    let mut o = opts(0);
    o.fail = vec!["work".to_string()];
    let report = execute(&wf, &o).unwrap();

    let work = events_of(&report, "work");
    assert_eq!(work.len(), 3, "max=2 means three attempts");
    for (i, event) in work.iter().enumerate() {
        assert_eq!(event.attempt, i as u32 + 1);
        assert_eq!(event.status, "failed");
    }
    assert!(events_of(&report, "done").is_empty());
    assert!(report.terminals.is_empty());
    assert!(
        report.head_hash.starts_with("sha256:"),
        "the failure itself must be sealed"
    );
}

#[test]
fn business_failures_are_never_retried() {
    let all = Retries {
        max: 5,
        backoff: None,
        retry_on: vec![
            "transient".to_string(),
            "timeout".to_string(),
            "rate_limited".to_string(),
        ],
    };
    assert!(should_retry(Some(&all), FailureKind::Transient));
    assert!(should_retry(Some(&all), FailureKind::Timeout));
    assert!(should_retry(Some(&all), FailureKind::RateLimited));
    // A business answer does not improve by asking again.
    assert!(!should_retry(Some(&all), FailureKind::Business));

    let empty = Retries {
        max: 5,
        backoff: None,
        retry_on: Vec::new(),
    };
    assert!(
        should_retry(Some(&empty), FailureKind::Transient),
        "empty retryOn means all retryable kinds"
    );
    assert!(!should_retry(Some(&empty), FailureKind::Business));

    let zero = Retries {
        max: 0,
        backoff: None,
        retry_on: vec!["transient".to_string()],
    };
    assert!(!should_retry(Some(&zero), FailureKind::Transient));
}

#[test]
fn transient_not_listed_in_retry_on_is_not_retried() {
    // The runtime must consult retryOn, not just max.
    let wf = load(
        r#"
apiVersion: opencoordex/v1
kind: Workflow
metadata: {id: narrow_retry, name: 窄重试, version: 1.0.0, owner: qa}
spec:
  start: work
  limits: {budget: {usd: 1.0}}
  nodes:
    - id: work
      type: task
      title: 工作
      uses: tool.x
      effects: [read_local]
      retries: {max: 3, backoff: fixed, retryOn: [timeout, rate_limited]}
      next: [done]
    - {id: done, type: terminal, title: 完成, outcome: success}
"#,
    );
    let mut o = opts(0);
    o.fail = vec!["work@1".to_string()];
    let report = execute(&wf, &o).unwrap();
    let work = events_of(&report, "work");
    assert_eq!(work.len(), 1, "transient is not in retryOn");
    assert_eq!(work[0].status, "failed");
    assert!(report.terminals.is_empty());
}

#[test]
fn compensation_runs_and_continues_from_the_compensation_node() {
    let wf = load(
        r#"
apiVersion: opencoordex/v1
kind: Workflow
metadata: {id: compensated, name: 补偿, version: 1.0.0, owner: qa}
spec:
  start: sign
  limits: {budget: {usd: 1.0}}
  nodes:
    - id: sign
      type: task
      title: 签署
      uses: tool.sign
      dataClass: restricted
      effects: [write_external]
      onError: "compensate:rollback"
      next:
        - {when: "nodes.sign.outputs.ok == true", to: approved}
        - {when: "nodes.sign.outputs.ok != true", to: rejected}
    - id: rollback
      type: task
      title: 回滚
      uses: tool.rollback
      effects: [write_local]
      next: [rejected]
    - {id: approved, type: terminal, title: 通过, outcome: success}
    - {id: rejected, type: terminal, title: 拒绝, outcome: failure}
"#,
    );
    let mut o = opts(0);
    o.fail = vec!["sign".to_string()];
    let report = execute(&wf, &o).unwrap();

    let sign = events_of(&report, "sign");
    assert_eq!(sign.len(), 2);
    assert_eq!(sign[0].status, "failed");
    assert_eq!(sign[0].attempt, 1);
    assert_eq!(sign[1].status, "compensated");
    assert_eq!(sign[1].attempt, 1);
    let note = sign[1].note.as_deref().unwrap();
    assert!(note.contains("compensated by rollback"), "note: {note}");
    assert!(note.contains("injected failure"), "note: {note}");

    // The compensation node ran for its effect; it does not get a second
    // event of its own.
    assert!(events_of(&report, "rollback").is_empty());
    // Continuation follows the compensation node's next edge.
    assert_eq!(events_of(&report, "rejected").len(), 1);
    assert_eq!(report.terminals, vec!["rejected".to_string()]);
    assert_eq!(audit::verify_chain(&report.events), Ok(()));
}

const LOOP_FLOW: &str = r#"
apiVersion: opencoordex/v1
kind: Workflow
metadata: {id: looped, name: 循环, version: 1.0.0, owner: qa}
spec:
  start: it
  limits: {budget: {usd: 1.0}}
  nodes:
    - id: it
      type: loop
      title: 迭代
      over: "['alpha', 'beta']"
      body: [work]
      maxIterations: 3
      next: [done]
    - id: work
      type: task
      title: 体
      uses: tool.x
      effects: [read_local]
      next: [it]
    - {id: done, type: terminal, title: 完成, outcome: success}
"#;

#[test]
fn loop_runs_the_body_once_per_element_then_takes_next() {
    let wf = load(LOOP_FLOW);
    let report = execute(&wf, &opts(0)).unwrap();

    let work = events_of(&report, "work");
    assert_eq!(work.len(), 2);
    assert_eq!(work[0].attempt, 1);
    assert_eq!(work[1].attempt, 2);
    assert!(work.iter().all(|e| e.status == "completed"));

    let it = events_of(&report, "it");
    assert_eq!(it.len(), 1);
    assert_eq!(it[0].status, "completed");
    assert_eq!(it[0].note.as_deref(), Some("iterations=2"));
    assert_eq!(report.terminals, vec!["done".to_string()]);
    assert_eq!(audit::verify_chain(&report.events), Ok(()));
}

#[test]
fn loop_binds_item_and_index_for_body_expressions() {
    let wf = load(
        r#"
apiVersion: opencoordex/v1
kind: Workflow
metadata: {id: loop_bind, name: 绑定, version: 1.0.0, owner: qa}
spec:
  start: it
  limits: {budget: {usd: 1.0}}
  nodes:
    - id: it
      type: loop
      title: 迭代
      over: "['alpha', 'beta']"
      body: [first, only_alpha, only_index_zero]
      maxIterations: 2
      next: [done]
    - id: first
      type: task
      title: 首
      uses: tool.x
      effects: [read_local]
      next:
        - {when: "item == 'alpha'", to: only_alpha}
        - {when: "item != 'alpha'", to: it}
    - id: only_alpha
      type: task
      title: 仅 alpha
      uses: tool.y
      effects: [read_local]
      next:
        - {when: "index == 0", to: only_index_zero}
        - {when: "index != 0", to: it}
    - id: only_index_zero
      type: task
      title: 仅第零次
      uses: tool.z
      effects: [read_local]
      next: [it]
    - {id: done, type: terminal, title: 完成, outcome: success}
"#,
    );
    let report = execute(&wf, &opts(0)).unwrap();

    assert_eq!(events_of(&report, "first").len(), 2);
    assert_eq!(
        events_of(&report, "only_alpha").len(),
        1,
        "item == 'alpha' only holds on the first iteration"
    );
    assert_eq!(
        events_of(&report, "only_index_zero").len(),
        1,
        "index is bound per iteration"
    );
    assert_eq!(events_of(&report, "only_index_zero")[0].attempt, 1);
}

#[test]
fn loop_over_more_items_than_max_iterations_fails_closed() {
    let wf = load(
        r#"
apiVersion: opencoordex/v1
kind: Workflow
metadata: {id: loop_cap, name: 上限, version: 1.0.0, owner: qa}
spec:
  start: it
  limits: {budget: {usd: 1.0}}
  nodes:
    - id: it
      type: loop
      title: 迭代
      over: "['a', 'b', 'c']"
      body: [work]
      maxIterations: 2
      next: [done]
    - id: work
      type: task
      title: 体
      uses: tool.x
      effects: [read_local]
      next: [it]
    - {id: done, type: terminal, title: 完成, outcome: success}
"#,
    );
    let report = execute(&wf, &opts(0)).unwrap();

    assert!(events_of(&report, "work").is_empty(), "no truncation");
    let it = events_of(&report, "it");
    assert_eq!(it.len(), 1);
    assert_eq!(it[0].status, "failed");
    assert!(
        it[0]
            .note
            .as_deref()
            .unwrap()
            .starts_with("loop_exceeds_max_iterations"),
        "note: {:?}",
        it[0].note
    );
    assert!(report.terminals.is_empty());
    assert_eq!(audit::verify_chain(&report.events), Ok(()));
}

#[test]
fn budget_overrun_fails_the_task_and_stops_the_run() {
    let wf = load(
        r#"
apiVersion: opencoordex/v1
kind: Workflow
metadata: {id: budgeted, name: 预算, version: 1.0.0, owner: qa}
spec:
  start: first
  limits: {budget: {usd: 1.0}}
  nodes:
    - {id: first, type: task, title: 一, uses: tool.x, effects: [read_local], next: [second]}
    - {id: second, type: task, title: 二, uses: tool.y, effects: [read_local], next: [done]}
    - {id: done, type: terminal, title: 完成, outcome: success}
"#,
    );
    let mut o = opts(0);
    o.max_usd = Some(0.0);
    let report = execute(&wf, &o).unwrap();

    let first = events_of(&report, "first");
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].status, "failed");
    assert_eq!(first[0].note.as_deref(), Some("budget_exhausted"));
    assert!(first[0].cost_usd > 0.0, "the spend is still recorded");
    assert!(events_of(&report, "second").is_empty());
    assert!(report.terminals.is_empty());
}

#[test]
fn compensation_failure_is_recorded_not_recursively_compensated() {
    let wf = load(
        r#"
apiVersion: opencoordex/v1
kind: Workflow
metadata: {id: comp_fail, name: 补偿失败, version: 1.0.0, owner: qa}
spec:
  start: sign
  limits: {budget: {usd: 1.0}}
  nodes:
    - id: sign
      type: task
      title: 签署
      uses: tool.sign
      effects: [write_external]
      onError: "compensate:rollback"
      next:
        - {when: "nodes.sign.outputs.ok == true", to: approved}
        - {when: "nodes.sign.outputs.ok != true", to: rejected}
    - id: rollback
      type: task
      title: 回滚
      uses: tool.rollback
      effects: [write_local]
      onError: "compensate:approved"
      next: [rejected]
    - {id: approved, type: terminal, title: 通过, outcome: success}
    - {id: rejected, type: terminal, title: 拒绝, outcome: failure}
"#,
    );
    let mut o = opts(0);
    o.fail = vec!["sign".to_string(), "rollback".to_string()];
    let report = execute(&wf, &o).unwrap();

    let sign = events_of(&report, "sign");
    assert_eq!(sign.len(), 2);
    assert_eq!(sign[1].status, "compensated");
    let note = sign[1].note.as_deref().unwrap();
    assert!(note.contains("compensation failed"), "note: {note}");
    // No recursion into `approved`, and no run continuation after a failed
    // compensation.
    assert!(events_of(&report, "approved").is_empty());
    assert!(report.terminals.is_empty());
    assert_eq!(audit::verify_chain(&report.events), Ok(()));
}

#[test]
fn loop_bound_does_not_reject_a_large_but_legal_iteration_count() {
    let items: Vec<String> = (0..100).map(|i| format!("'i{i}'")).collect();
    let doc = format!(
        r#"
apiVersion: opencoordex/v1
kind: Workflow
metadata: {{id: big_loop, name: 大循环, version: 1.0.0, owner: qa}}
spec:
  start: it
  limits: {{budget: {{usd: 1.0}}}}
  nodes:
    - id: it
      type: loop
      title: 迭代
      over: "[{}]"
      body: [work]
      maxIterations: 100
      next: [done]
    - id: work
      type: task
      title: 体
      uses: tool.x
      effects: [read_local]
      next: [it]
    - {{id: done, type: terminal, title: 完成, outcome: success}}
"#,
        items.join(", ")
    );
    let wf = load(&doc);
    let report = execute(&wf, &opts(0)).unwrap();
    let work = events_of(&report, "work");
    assert_eq!(work.len(), 100);
    assert_eq!(work.first().unwrap().attempt, 1);
    assert_eq!(work.last().unwrap().attempt, 100);
    assert_eq!(report.terminals, vec!["done".to_string()]);
}

#[test]
fn same_seed_and_fail_list_reproduce_identical_bytes() {
    let wf = load(RETRY_FLOW);
    let mut o = opts(7);
    o.fail = vec!["work@1".to_string()];
    let a = execute(&wf, &o).unwrap();
    let b = execute(&wf, &o).unwrap();
    assert_eq!(to_jsonl(&a.events), to_jsonl(&b.events));
    assert_eq!(a.head_hash, b.head_hash);
    assert_eq!(a.run_id, b.run_id);
}
