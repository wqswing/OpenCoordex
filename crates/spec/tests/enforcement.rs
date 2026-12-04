//! Enforcement, not declaration.
//!
//! `egress::decide` is unit-tested on its own; these tests check the thing
//! that actually matters: a workflow whose `effects` / `dataClass` exceed the
//! deployment policy **stops**, and the refusal is written into the audit
//! chain. If this file is green, `effects` is a control; if it is red,
//! `effects` is a comment.

use opencoordex_spec::audit;
use opencoordex_spec::egress::EgressPolicy;
use opencoordex_spec::exec::{execute, Denial, GatePolicy, RunOptions};
use opencoordex_spec::{parse, Workflow};

fn wf() -> Workflow {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/vendor-onboarding.yaml");
    parse(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn opts() -> RunOptions {
    RunOptions {
        seed: 0,
        gate_policy: GatePolicy::Approve,
        base_time: "2026-01-01T00:00:00Z".to_string(),
        ..RunOptions::default()
    }
}

fn deny_all_egress() -> EgressPolicy {
    EgressPolicy {
        allow_network: false,
        ..RunOptions::default().egress
    }
}

#[test]
fn network_egress_is_blocked_before_the_task_runs() {
    let mut o = opts();
    o.egress = deny_all_egress();

    let report = execute(&wf(), &o).unwrap();
    let denial: &Denial = report.denied.as_ref().expect("run must be denied");
    // collect_profile is the first task and declares network_egress.
    assert_eq!(denial.node_id, "collect_profile");

    let last = report.events.last().unwrap();
    assert_eq!(last.node_id, "collect_profile");
    assert_eq!(last.status, "denied");
    assert!(last
        .note
        .as_deref()
        .unwrap_or_default()
        .contains("network egress disabled"));
    // denied means nothing was spent and nothing executed
    assert_eq!(last.tokens_in, 0);
    assert_eq!(last.tokens_out, 0);
    assert_eq!(last.cost_usd, 0.0);
    // the refusal is still evidence
    audit::verify_chain(&report.events).expect("chain must stay valid");
}

#[test]
fn the_chain_stops_at_the_denial_and_reaches_no_terminal() {
    let mut o = opts();
    o.egress = deny_all_egress();
    let report = execute(&wf(), &o).unwrap();
    assert!(report.terminals.is_empty());
    assert_eq!(report.events.len(), 1, "nothing after the denial may run");
}

#[test]
fn a_data_class_outside_the_allowlist_is_denied() {
    let mut o = opts();
    o.egress.allowed_data_classes = vec!["public".to_string(), "internal".to_string()];

    let report = execute(&wf(), &o).unwrap();
    let denial = report
        .denied
        .as_ref()
        .expect("confidential data must be denied");
    // collect_profile is dataClass: internal (allowed); enrich_registry is
    // confidential and therefore the first refusal.
    assert_eq!(denial.node_id, "enrich_registry");
    assert!(denial.reason.contains("confidential"), "{}", denial.reason);
}

#[test]
fn approval_gated_effects_can_be_granted_or_refused() {
    // The workflow declares `requireApprovalFor: [write_external]`; the mock
    // gate policy decides the outcome.
    let mut approve = opts();
    approve.gate_policy = GatePolicy::Approve;
    let ok = execute(&wf(), &approve).unwrap();
    assert!(ok.denied.is_none());
    assert!(ok
        .steps
        .iter()
        .any(|s| s.status.eq("completed") && s.node_id == "sign_contract"));

    let mut reject = opts();
    reject.gate_policy = GatePolicy::Reject;
    let blocked = execute(&wf(), &reject).unwrap();
    let denial = blocked
        .denied
        .as_ref()
        .expect("rejected approval must deny");
    assert_eq!(denial.node_id, "sign_contract");
    assert!(denial.reason.contains("requires human approval"));
    audit::verify_chain(&blocked.events).unwrap();
}

#[test]
fn manifest_prices_flow_into_the_ledger() {
    // Whatever the run charged, the ledger must be able to reproduce it with
    // the same overlay. If these two ever disagree, `cost` is lying.
    let mut o = opts();
    o.prices.insert(
        "gpt-4o".to_string(),
        opencoordex_spec::pricing::Price::new(25.0, 100.0),
    );
    let report = execute(&wf(), &o).unwrap();

    let ledger = opencoordex_spec::pricing::ledger_with(&report.events, |m| {
        o.prices
            .get(m)
            .copied()
            .or_else(|| opencoordex_spec::pricing::lookup(m))
    });
    assert_eq!(ledger.drift_events, 0, "ledger disagrees with the run");
    assert_eq!(ledger.unpriced_events, 0);
    let stored: f64 = report.events.iter().map(|e| e.cost_usd).sum();
    assert!(
        (ledger.total_usd - stored).abs() < 1e-9,
        "recomputed {} vs stored {}",
        ledger.total_usd,
        stored
    );
    // And the override really did something: 10× the built-in gpt-4o price.
    let builtin = opencoordex_spec::pricing::ledger(&report.events);
    assert!(ledger.total_usd > builtin.total_usd * 5.0);
}

#[test]
fn default_options_are_permissive_so_examples_still_run() {
    // The default must not silently block the shipped examples: a runner that
    // only works when you disable its own safety controls is useless.
    for name in [
        "vendor-onboarding.yaml",
        "invoice-exception.yaml",
        "incident-response.yaml",
    ] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata")
            .join(name);
        let w = parse(&std::fs::read_to_string(path).unwrap()).unwrap();
        let report = execute(&w, &opts()).unwrap();
        assert!(
            report.denied.is_none(),
            "{name} denied under default policy"
        );
        assert!(!report.terminals.is_empty(), "{name} reached no terminal");
    }
}
