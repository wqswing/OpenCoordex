//! Residency routing: a declared region is a constraint, not a preference.
//!
//! The failure this guards against is the quiet one — "we asked for EU, the EU
//! endpoint was down, so the client failed over to us-east and nobody noticed
//! until the DPA review". Here there is no failover: if no declared provider
//! satisfies the requirement, the run stops and says so.

use opencoordex_spec::exec::{execute, GatePolicy, ModelRoute, RunOptions};
use opencoordex_spec::pricing::Price;
use opencoordex_spec::Workflow;

fn wf() -> Workflow {
    let text =
        std::fs::read_to_string("testdata/vendor-onboarding.yaml").expect("testdata/workflow");
    opencoordex_spec::parse(&text).expect("valid workflow")
}

fn opts() -> RunOptions {
    RunOptions {
        seed: 0,
        gate_policy: GatePolicy::Approve,
        base_time: "2026-01-01T00:00:00Z".to_string(),
        ..RunOptions::default()
    }
}

/// Both models the fixture workflow actually uses. Declaring only one is not
/// enough once an undeclared model is a refusal — that is the point.
fn eu_routes() -> Vec<ModelRoute> {
    vec![
        route("gpt-4o", "openai_eu", &["eu"]),
        route("claude-sonnet", "anthropic_eu", &["eu"]),
    ]
}

fn route(model: &str, provider: &str, residency: &[&str]) -> ModelRoute {
    ModelRoute {
        model: model.to_string(),
        provider: provider.to_string(),
        residency: residency.iter().map(|s| s.to_string()).collect(),
        price: Some(Price::new(1.0, 2.0)),
    }
}

#[test]
fn a_serving_region_is_accepted() {
    let mut o = opts();
    o.routes = eu_routes();
    o.required_residency = Some("eu".to_string());
    let report = execute(&wf(), &o).expect("should run");
    assert!(report.denied.is_none());
    assert!(report.events.iter().any(|e| {
        e.model.as_deref() == Some("gpt-4o") && e.provider.as_deref() == Some("openai_eu")
    }));
}

#[test]
fn a_model_in_the_wrong_region_is_refused_before_it_runs() {
    let mut o = opts();
    o.routes = vec![route("gpt-4o", "openai_us", &["us"])];
    o.required_residency = Some("eu".to_string());
    let report = execute(&wf(), &o).expect("execution returns a report");

    let denial = report.denied.expect("must be denied");
    assert!(
        denial.reason.contains("does not satisfy"),
        "reason should name the mismatch, got {:?}",
        denial.reason
    );
    // Nothing was spent: the refusal happens before the task runs.
    let tokens: u64 = report
        .events
        .iter()
        .map(|e| e.tokens_in + e.tokens_out)
        .sum();
    assert_eq!(tokens, 0);
    assert_eq!(report.events.len(), 1);
}

#[test]
fn local_providers_satisfy_any_region() {
    // "local" means the data never leaves the host — strictly stronger than
    // any country requirement, so it must not be rejected for asking eu.
    let mut o = opts();
    o.routes = vec![
        route("gpt-4o", "vllm_onprem", &["local"]),
        route("claude-sonnet", "vllm_onprem", &["local"]),
    ];
    o.required_residency = Some("eu".to_string());
    let report = execute(&wf(), &o).expect("should run");
    assert!(report.denied.is_none());
}

#[test]
fn a_wildcard_provider_satisfies_any_region() {
    let mut o = opts();
    o.routes = vec![
        route("gpt-4o", "multi_region", &["*"]),
        route("claude-sonnet", "multi_region", &["*"]),
    ];
    o.required_residency = Some("eu".to_string());
    let report = execute(&wf(), &o).expect("should run");
    assert!(report.denied.is_none());
}

#[test]
fn no_declaration_means_builtin_pricing_not_a_refusal() {
    // Manifests say nothing about this model; requiring a region must not turn
    // "we have no inventory" into a runtime failure for existing users.
    let mut o = opts();
    o.required_residency = Some("eu".to_string());
    let report = execute(&wf(), &o).expect("should run");
    assert!(report.denied.is_none());
}

#[test]
fn an_undeclared_model_is_refused_when_manifests_exist_and_a_region_is_required() {
    // The quiet hole: a deployment pins eu, declares only gpt-4o, and a task
    // silently falls back to an undeclared premium model. Silence is not
    // permission — we cannot prove where that model runs.
    let mut o = opts();
    o.routes = vec![route("gpt-4o", "openai_eu", &["eu"])];
    o.required_residency = Some("eu".to_string());
    let report = execute(&wf(), &o).expect("returns a report");

    let denial = report.denied.expect("must be denied");
    assert!(
        denial.reason.contains("not declared"),
        "expected an undeclared-model refusal, got {:?}",
        denial.reason
    );
}

#[test]
fn the_route_price_wins_over_the_builtin_table() {
    let mut o = opts();
    o.routes = vec![route("gpt-4o", "openai_eu", &["eu"])];
    let priced_from_route = execute(&wf(), &o).expect("should run");

    let mut builtin = opts();
    builtin.routes = Vec::new();
    let priced_from_table = execute(&wf(), &builtin).expect("should run");

    let route_cost: f64 = priced_from_route.events.iter().map(|e| e.cost_usd).sum();
    let table_cost: f64 = priced_from_table.events.iter().map(|e| e.cost_usd).sum();
    assert!(
        route_cost < table_cost,
        "route price 1/2 per Mtok must be cheaper than the built-in 2.5/10 ({route_cost} vs {table_cost})"
    );
}
