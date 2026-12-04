//! Behavioural tests for the egress / data-boundary decision module.
//!
//! One test per rule, plus the precedence cases that make the ordering
//! observable: deny beats approval, approval beats allow, and the network
//! switch beats everything.

use opencoordex_spec::egress::{decide, Decision, EgressPolicy, Intent};

fn strings(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_string()).collect()
}

/// Everything a well-behaved internal deployment might permit.
fn open_policy() -> EgressPolicy {
    EgressPolicy {
        allow_network: true,
        allowed_data_classes: strings(&["public", "internal", "confidential", "restricted"]),
        allowed_residency: strings(&["*"]),
        require_approval_for: Vec::new(),
    }
}

fn intent<'a>(data_class: &'a str, effects: &'a [String]) -> Intent<'a> {
    Intent {
        node_id: "export_report",
        data_class,
        effects,
        target: None,
        target_residency: None,
    }
}

#[test]
fn network_egress_is_denied_when_the_deployment_has_networking_off() {
    let mut policy = open_policy();
    policy.allow_network = false;
    let fx = strings(&["network_egress", "write_external"]);

    let (decision, reason): (Decision, &'static str) = decide(&policy, &intent("public", &fx));

    assert_eq!(decision, Decision::Deny);
    assert_eq!(reason, "network egress disabled for this deployment");
}

#[test]
fn network_switch_beats_data_class_and_approval() {
    let mut policy = open_policy();
    policy.allow_network = false;
    policy.allowed_data_classes = strings(&["public"]);
    policy.require_approval_for = strings(&["network_egress"]);
    let fx = strings(&["network_egress"]);

    let (decision, reason) = decide(&policy, &intent("restricted", &fx));

    assert_eq!(decision, Decision::Deny);
    assert_eq!(reason, "network egress disabled for this deployment");
}

#[test]
fn permitted_when_network_class_and_residency_all_line_up() {
    let mut policy = open_policy();
    policy.allowed_residency = strings(&["eu"]);
    let fx = strings(&["read_external", "network_egress"]);
    let mut request = intent("internal", &fx);
    request.target = Some("api.example.com");
    request.target_residency = Some("eu");

    assert_eq!(decide(&policy, &request), (Decision::Allow, "permitted"));
}

#[test]
fn unknown_data_class_is_denied() {
    let policy = open_policy();
    let fx = strings(&["read_local"]);

    let (decision, reason) = decide(&policy, &intent("cosmic", &fx));

    assert_eq!(decision, Decision::Deny);
    assert_eq!(reason, "data class cosmic may not leave this host");
}

#[test]
fn known_but_unlisted_data_class_is_denied() {
    let mut policy = open_policy();
    policy.allowed_data_classes = strings(&["public"]);
    let fx = strings(&["read_external"]);

    let (decision, reason) = decide(&policy, &intent("confidential", &fx));

    assert_eq!(decision, Decision::Deny);
    assert_eq!(reason, "data class confidential may not leave this host");
}

#[test]
fn an_empty_policy_denies_everything() {
    let policy = EgressPolicy::default();
    let fx = strings(&["read_local"]);

    let (decision, reason) = decide(&policy, &intent("public", &fx));

    assert_eq!(decision, Decision::Deny);
    assert_eq!(reason, "data class public may not leave this host");
}

#[test]
fn wildcard_residency_permits_any_target() {
    let policy = open_policy(); // allowed_residency = ["*"]
    let fx = strings(&["read_external", "network_egress"]);
    let mut request = intent("public", &fx);
    request.target = Some("api.example.com");
    request.target_residency = Some("us-east-1");

    assert_eq!(decide(&policy, &request), (Decision::Allow, "permitted"));
}

#[test]
fn unlisted_residency_is_denied() {
    let mut policy = open_policy();
    policy.allowed_residency = strings(&["eu"]);
    let fx = strings(&["read_external"]);
    let mut request = intent("internal", &fx);
    request.target = Some("api.example.com");
    request.target_residency = Some("us");

    let (decision, reason) = decide(&policy, &request);

    assert_eq!(decision, Decision::Deny);
    assert_eq!(reason, "residency us not permitted");
}

#[test]
fn missing_residency_skips_the_residency_check() {
    let mut policy = open_policy();
    policy.allowed_residency = Vec::new();
    let fx = strings(&["read_external"]);
    let mut request = intent("public", &fx);
    request.target = Some("api.example.com");
    request.target_residency = None;

    assert_eq!(decide(&policy, &request), (Decision::Allow, "permitted"));
}

#[test]
fn approval_gated_effect_requires_human_approval() {
    let mut policy = open_policy();
    policy.require_approval_for = strings(&["write_external"]);
    let fx = strings(&["read_external", "write_external"]);

    let (decision, reason) = decide(&policy, &intent("internal", &fx));

    assert_eq!(decision, Decision::RequireApproval);
    assert_eq!(reason, "effect write_external requires human approval");
}

#[test]
fn deny_takes_precedence_over_approval() {
    let mut policy = open_policy();
    policy.allowed_data_classes = strings(&["public"]);
    policy.require_approval_for = strings(&["write_external"]);
    let fx = strings(&["write_external"]);

    let (decision, reason) = decide(&policy, &intent("restricted", &fx));

    assert_eq!(decision, Decision::Deny);
    assert_eq!(reason, "data class restricted may not leave this host");
}

#[test]
fn residency_deny_takes_precedence_over_approval() {
    let mut policy = open_policy();
    policy.allowed_residency = strings(&["eu"]);
    policy.require_approval_for = strings(&["write_external"]);
    let fx = strings(&["write_external"]);
    let mut request = intent("internal", &fx);
    request.target_residency = Some("us");

    let (decision, reason) = decide(&policy, &request);

    assert_eq!(decision, Decision::Deny);
    assert_eq!(reason, "residency us not permitted");
}

#[test]
fn approval_takes_precedence_over_allow() {
    let mut policy = open_policy();
    policy.allowed_residency = strings(&["eu"]);
    policy.require_approval_for = strings(&["read_external"]);
    let fx = strings(&["read_external"]);
    let mut request = intent("internal", &fx);
    request.target_residency = Some("eu");

    let (decision, reason) = decide(&policy, &request);

    assert_eq!(decision, Decision::RequireApproval);
    assert_eq!(reason, "effect read_external requires human approval");
}

#[test]
fn approval_gate_applies_to_egress_when_network_is_enabled() {
    let mut policy = open_policy();
    policy.require_approval_for = strings(&["network_egress"]);
    let fx = strings(&["network_egress"]);

    let (decision, reason) = decide(&policy, &intent("public", &fx));

    assert_eq!(decision, Decision::RequireApproval);
    assert_eq!(reason, "effect network_egress requires human approval");
}

#[test]
fn an_intent_without_effects_is_permitted() {
    let policy = open_policy();
    let fx: Vec<String> = Vec::new();

    assert_eq!(
        decide(&policy, &intent("public", &fx)),
        (Decision::Allow, "permitted")
    );
}

#[test]
fn the_first_approval_gated_effect_is_reported() {
    let mut policy = open_policy();
    policy.require_approval_for = strings(&["write_external", "read_external"]);
    let fx = strings(&["read_external", "write_external"]);

    let (decision, reason) = decide(&policy, &intent("public", &fx));

    assert_eq!(decision, Decision::RequireApproval);
    assert_eq!(reason, "effect read_external requires human approval");
}

/// One row per rule, printed with `cargo test -- --nocapture decision_table`.
/// The individual assertions above are authoritative; this keeps the shape of
/// the policy visible in one place.
#[test]
fn decision_table() {
    let egress = strings(&["network_egress"]);
    let reads = strings(&["read_external", "write_external"]);

    let mut no_network = open_policy();
    no_network.allow_network = false;
    let network_off = Intent {
        node_id: "publish",
        data_class: "public",
        effects: &egress,
        target: Some("api.example.com"),
        target_residency: Some("eu"),
    };

    let unknown_class = intent("cosmic", &reads);

    let mut eu_only = open_policy();
    eu_only.allowed_residency = strings(&["eu"]);
    let wrong_residency = Intent {
        node_id: "export_report",
        data_class: "internal",
        effects: &reads,
        target: Some("api.example.com"),
        target_residency: Some("us"),
    };

    let mut gated = open_policy();
    gated.require_approval_for = strings(&["write_external"]);
    let gated_request = Intent {
        node_id: "export_report",
        data_class: "internal",
        effects: &reads,
        target: Some("api.example.com"),
        target_residency: Some("eu"),
    };

    let mut permissive = open_policy();
    permissive.allowed_residency = strings(&["eu"]);
    let within_policy = Intent {
        node_id: "export_report",
        data_class: "internal",
        effects: &reads,
        target: Some("api.example.com"),
        target_residency: Some("eu"),
    };

    let rows = [
        ("network enabled? no", decide(&no_network, &network_off)),
        ("unknown data class", decide(&open_policy(), &unknown_class)),
        ("unlisted residency", decide(&eu_only, &wrong_residency)),
        ("approval-gated effect", decide(&gated, &gated_request)),
        ("within policy", decide(&permissive, &within_policy)),
    ];

    assert_eq!(rows[0].1 .0, Decision::Deny);
    assert_eq!(rows[1].1 .0, Decision::Deny);
    assert_eq!(rows[2].1 .0, Decision::Deny);
    assert_eq!(rows[3].1 .0, Decision::RequireApproval);
    assert_eq!(rows[4].1 .0, Decision::Allow);

    println!("{:<24} {:<17} reason", "scenario", "decision");
    for (scenario, (decision, reason)) in &rows {
        println!("{scenario:<24} {:<17} {reason}", decision.as_str());
    }
}
