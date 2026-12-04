use opencoordex_spec::{check, digest, expression_node_refs, parse, plan, Severity, Workflow};

fn load(name: &str) -> Workflow {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    parse(&text).unwrap_or_else(|e| panic!("{path:?}: {e}"))
}

fn errors(wf: &Workflow) -> Vec<String> {
    check(wf)
        .into_iter()
        .filter(|d| d.severity == Severity::Error)
        .map(|d| format!("[{}] {}", d.code, d.message))
        .collect()
}

#[test]
fn examples_are_valid() {
    for name in [
        "vendor-onboarding.yaml",
        "invoice-exception.yaml",
        "incident-response.yaml",
    ] {
        let wf = load(name);
        let errs = errors(&wf);
        assert!(errs.is_empty(), "{name} should pass, got {errs:#?}");
    }
}

#[test]
fn parallel_fanout_is_not_truncated() {
    let wf = load("vendor-onboarding.yaml");
    let collect = wf
        .spec
        .nodes
        .iter()
        .find(|n| n.id() == "collect_profile")
        .expect("collect_profile");
    let targets: Vec<&str> = collect.edges().iter().map(|e| e.target()).collect();
    assert_eq!(targets, vec!["enrich_registry", "screen_sanctions"]);
}

#[test]
fn cycle_without_loop_is_rejected() {
    let wf = load("bad-cycle.yaml");
    let errs = errors(&wf);
    assert!(
        errs.iter().any(|e| e.contains("cycle")),
        "expected cycle error, got {errs:#?}"
    );
}

#[test]
fn gate_without_approvers_is_rejected() {
    // This file fails at parse time (missing required field) — that is a
    // legitimate rejection, so assert on the parse error instead.
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/bad-gate.yaml");
    let text = std::fs::read_to_string(path).unwrap();
    let err = parse(&text).expect_err("gate without approvers must not parse");
    assert!(err.to_string().contains("approvers"), "got {err}");
}

#[test]
fn typo_in_field_name_is_rejected() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/bad-typo.yaml");
    let text = std::fs::read_to_string(path).unwrap();
    let err = parse(&text).expect_err("unknown field must be rejected");
    assert!(err.to_string().contains("effetcs"), "got {err}");
}

#[test]
fn plan_orders_waves_and_respects_join() {
    let wf = load("vendor-onboarding.yaml");
    let waves = plan(&wf).expect("plan");
    let pos = |id: &str| {
        waves
            .iter()
            .position(|w| w.iter().any(|n| n == id))
            .unwrap_or_else(|| panic!("{id} missing from plan"))
    };
    assert_eq!(pos("collect_profile"), 0);
    // both diagnostics branches start after collect_profile
    assert!(pos("enrich_registry") > pos("collect_profile"));
    assert!(pos("screen_sanctions") > pos("collect_profile"));
    // join strictly after both branches
    assert!(pos("risk_profile") > pos("enrich_registry"));
    assert!(pos("risk_profile") > pos("screen_sanctions"));
    // terminals come last
    assert!(pos("approved") > pos("sign_contract"));
}

#[test]
fn digest_is_stable_and_version_sensitive() {
    let a = load("invoice-exception.yaml");
    let b = load("invoice-exception.yaml");
    assert_eq!(digest(&a), digest(&b));
    assert!(digest(&a).starts_with("sha256:"));
    assert_eq!(digest(&a).len(), "sha256:".len() + 64);

    let mut c = a.clone();
    c.metadata.version = "9.9.9".to_string();
    assert_ne!(
        digest(&a),
        digest(&c),
        "digest must change with the document"
    );
}

#[test]
fn expression_refs_are_extracted() {
    assert_eq!(
        expression_node_refs("nodes.assess.outputs.risk <= 0.3"),
        vec!["assess"]
    );
    assert_eq!(
        expression_node_refs("nodes.a.x == 1 and nodes.b.y == 2"),
        vec!["a", "b"]
    );
}

#[test]
fn bare_exponent_literals_are_rejected() {
    // YAML 1.1 (PyYAML) reads `1e21` as a string, YAML 1.2 (serde_yaml) as a
    // float. Letting it through would make the digest depend on the parser.
    let doc = r#"
apiVersion: opencoordex/v1
kind: Workflow
metadata: {id: exp, name: 指数, version: 1.0.0, owner: qa}
spec:
  start: a
  limits: {budget: {usd: 1e21}}
  nodes:
    - {id: a, type: task, title: 甲, uses: tool.x, effects: [read_local], next: [z]}
    - {id: z, type: terminal, title: 结束, outcome: success}
"#;
    let err = parse(doc).expect_err("must refuse exponent notation");
    assert!(
        err.to_string().contains("exponent"),
        "unexpected error: {err}"
    );
}

#[test]
fn exponent_looking_text_inside_strings_is_fine() {
    let doc = r#"
apiVersion: opencoordex/v1
kind: Workflow
metadata: {id: okexp, name: 说明, version: 1.0.0, owner: qa, description: "batch 1e21 handled"}
spec:
  start: a
  limits: {budget: {usd: 1.0}}
  nodes:
    - {id: a, type: task, title: 甲, uses: tool.x, effects: [read_local], next: [z]}
    - {id: z, type: terminal, title: 结束, outcome: success}
"#;
    parse(doc).expect("text inside quotes must not trip the lint");
}

/// The crate keeps its own copy of the three examples so tests do not depend on
/// the repository layout. Two copies drift silently; this makes the drift loud.
#[test]
fn testdata_mirrors_the_published_examples() {
    // This is a repository invariant, not a crate invariant: when the crate is
    // extracted (`cargo package`, a Docker build context, a tarball) there is
    // no published copy to compare against, and demanding one would make the
    // crate untestable on its own.
    if !std::path::Path::new("../../docs/spec").exists() {
        return;
    }
    for name in [
        "vendor-onboarding",
        "invoice-exception",
        "incident-response",
    ] {
        let local = std::fs::read_to_string(format!("testdata/{name}.yaml"))
            .unwrap_or_else(|e| panic!("testdata/{name}.yaml: {e}"));
        let published = std::fs::read_to_string(format!("../../docs/spec/examples/{name}.yaml"))
            .unwrap_or_else(|e| panic!("docs example {name}: {e}"));
        assert_eq!(
            local, published,
            "{name}: the crate copy and the published example have diverged"
        );
    }

    // Same rule for the integration manifests: the crate imports them (via
    // tests/manifest.rs) so it can be tested outside the repository, which
    // makes them a second copy that has to be kept honest.
    for name in ["openai", "mcp-filesystem", "siem-sink", "anthropic-eu"] {
        let local = std::fs::read_to_string(format!("testdata/integrations/{name}.yaml"))
            .unwrap_or_else(|e| panic!("testdata/integrations/{name}.yaml: {e}"));
        let published =
            std::fs::read_to_string(format!("../../docs/spec/integrations/examples/{name}.yaml"))
                .unwrap_or_else(|e| panic!("docs integration example {name}: {e}"));
        assert_eq!(
            local, published,
            "{name}: the crate copy and the published integration example have diverged"
        );
    }
}
