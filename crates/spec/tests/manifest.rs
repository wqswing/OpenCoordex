use opencoordex_spec::manifest::{check, parse, Manifest, ModelDecl, PriceDecl};

fn base(kind: &str, protocol: &str) -> Manifest {
    Manifest {
        kind: kind.into(),
        id: "acme_primary".into(),
        version: "1.0.0".into(),
        protocol: protocol.into(),
        endpoint: Some("https://api.example.com/v1".into()),
        residency: vec!["eu".into()],
        capabilities: vec!["chat.completions".into()],
        models: vec![],
        conformance: None,
    }
}

fn model(id: &str, unit: &str) -> ModelDecl {
    ModelDecl {
        id: id.into(),
        context: Some("128k".into()),
        price: Some(PriceDecl {
            input: 1.0,
            output: 2.0,
            unit: unit.into(),
        }),
        version: None,
        snapshot: None,
        parameters: None,
        effective_from: None,
    }
}

fn errors(m: &Manifest) -> Vec<String> {
    check(m)
}

fn assert_error(m: &Manifest, needle: &str) {
    let errs = errors(m);
    assert!(
        errs.iter().any(|e| e.contains(needle)),
        "expected an error containing {needle:?}, got {errs:#?}"
    );
}

fn example_path(name: &str) -> std::path::PathBuf {
    // In this isolated worktree the docs sit next to the crate; in the main
    // repository they live at the workspace root (`docs/spec`).
    // The crate keeps its own copy so it can be built and tested outside the
    // repository (`cargo package`, a merged workspace, a bare tarball). The
    // published copy under docs/ stays the human-facing one; `tests/spec.rs`
    // asserts the two are byte-identical.
    let local = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/integrations")
        .join(name);
    if local.exists() {
        local
    } else {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/spec/integrations/examples")
            .join(name)
    }
}

// 1. The three shipped examples parse and pass check() — this is the test that
//    keeps documentation and implementation from drifting apart.
#[test]
fn shipped_examples_are_valid() {
    for name in ["openai.yaml", "mcp-filesystem.yaml", "siem-sink.yaml"] {
        let path = example_path(name);
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        let manifest = parse(&text).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        let errs = check(&manifest);
        assert!(errs.is_empty(), "{name} must pass check(), got {errs:#?}");
    }

    let openai = parse(&std::fs::read_to_string(example_path("openai.yaml")).unwrap()).unwrap();
    assert_eq!(openai.kind, "model_provider");
    assert_eq!(openai.models.len(), 2);
    assert_eq!(
        openai.models[0].price.as_ref().unwrap().unit,
        "usd_per_mtok"
    );

    let mcp =
        parse(&std::fs::read_to_string(example_path("mcp-filesystem.yaml")).unwrap()).unwrap();
    assert_eq!(mcp.kind, "tool_server");
    assert_eq!(mcp.protocol, "mcp-stdio");
    assert!(mcp.conformance.is_some());

    let siem = parse(&std::fs::read_to_string(example_path("siem-sink.yaml")).unwrap()).unwrap();
    assert_eq!(siem.kind, "sink");
    assert_eq!(siem.protocol, "siem");
}

// 2. Happy-path model_provider with a full model catalogue.
#[test]
fn valid_model_provider_parses_and_checks() {
    let text = r#"
kind: model_provider
id: anthropic_eu
version: "2026.1.0"
protocol: anthropic
endpoint: https://api.anthropic.com
residency: ["eu", "*"]
capabilities: ["messages", "tools.use"]
models:
  - id: claude-sonnet
    context: 200k
    price: {input: 3.0, output: 15.0, unit: usd_per_mtok}
conformance: conformance/anthropic/messages.yaml
"#;
    let m = parse(text).expect("must parse");
    assert_eq!(m.kind, "model_provider");
    assert_eq!(m.models[0].id, "claude-sonnet");
    assert!(check(&m).is_empty(), "got {:#?}", check(&m));
}

// 3. Unknown kind.
#[test]
fn unknown_kind_is_rejected() {
    let mut m = base("llm", "openai-compatible");
    m.models.push(model("gpt-4o", "usd_per_mtok"));
    assert_error(&m, "kind:");
}

// 4. Illegal kind × protocol combinations.
#[test]
fn protocol_must_match_kind() {
    let mut m = base("model_provider", "mcp-stdio");
    m.models.push(model("gpt-4o", "usd_per_mtok"));
    assert_error(&m, "not allowed for kind");

    let trigger = base("trigger", "openai-compatible");
    assert_error(&trigger, "not allowed for kind");

    let mut ok = base("tool_server", "mcp-stdio");
    ok.conformance = Some("conformance/mcp/filesystem-suite.yaml".into());
    assert!(check(&ok).is_empty(), "got {:#?}", check(&ok));
}

// 5. Price unit must be exactly usd_per_mtok.
#[test]
fn price_unit_must_be_usd_per_mtok() {
    let mut m = base("model_provider", "openai-compatible");
    m.models.push(model("gpt-4o", "usd_per_1k"));
    assert_error(&m, "models[0].price.unit");
    assert_error(&m, "usd_per_mtok");

    let mut negative = base("model_provider", "openai-compatible");
    negative.models.push(ModelDecl {
        id: "gpt-4o".into(),
        context: None,
        price: Some(PriceDecl {
            input: -1.0,
            output: 2.0,
            unit: "usd_per_mtok".into(),
        }),
        version: None,
        snapshot: None,
        parameters: None,
        effective_from: None,
    });
    assert_error(&negative, "price.input");
}

// 6. tool_server must point at a conformance suite.
#[test]
fn tool_server_requires_conformance() {
    let mut m = base("tool_server", "mcp-sse");
    m.endpoint = Some("https://mcp.example.com/sse".into());
    assert_error(&m, "conformance");

    m.conformance = Some("../outside/suite.yaml".into());
    assert_error(&m, "conformance");

    m.conformance = Some("conformance/mcp/filesystem-suite.yaml".into());
    assert!(check(&m).is_empty(), "got {:#?}", check(&m));
}

// 7. id grammar: lowercase start, 1..=64 chars of [a-z0-9_].
#[test]
fn ids_must_match_the_identifier_grammar() {
    let long = "a".repeat(65);
    for bad in ["OpenAI", "1openai", "openai-eu", "", long.as_str()] {
        let mut m = base("model_provider", "openai-compatible");
        m.id = bad.to_string();
        m.models.push(model("gpt-4o", "usd_per_mtok"));
        assert_error(&m, "id:");
    }

    let mut good = base("model_provider", "openai-compatible");
    good.id = "openai_eu_2".into();
    good.models.push(model("gpt-4o", "usd_per_mtok"));
    assert!(check(&good).is_empty(), "got {:#?}", check(&good));
}

// 8. version must be semver 2.0.0.
#[test]
fn versions_must_be_semver() {
    for bad in [
        "1.0", "v1.0.0", "01.0.0", "1.0.0-", "1.0.0+", "1.0.0-01", " 1.0.0",
    ] {
        let mut m = base("model_provider", "openai-compatible");
        m.version = bad.into();
        m.models.push(model("gpt-4o", "usd_per_mtok"));
        assert_error(&m, "version:");
    }

    for good in ["0.0.1", "1.2.3-rc.1", "1.2.3-rc.1+build.7", "10.20.30"] {
        let mut m = base("model_provider", "openai-compatible");
        m.version = good.into();
        m.models.push(model("gpt-4o", "usd_per_mtok"));
        assert!(
            check(&m).is_empty(),
            "{good} should pass, got {:#?}",
            check(&m)
        );
    }
}

// 9. Strict deserialization: unknown fields are a parse error, not a warning.
#[test]
fn unknown_fields_are_rejected() {
    let text = r#"
kind: model_provider
id: openai_eu
version: "1.0.0"
protocol: openai-compatible
endpoint: https://api.example.com/v1
residency: ["eu"]
capabilities: []
models: []
conformance: null
owner: platform-team
"#;
    let err = parse(text).expect_err("unknown field must fail");
    assert!(err.contains("unknown field"), "got {err}");
    assert!(err.contains("owner"), "got {err}");

    let nested = r#"
kind: model_provider
id: openai_eu
version: "1.0.0"
protocol: openai-compatible
endpoint: https://api.example.com/v1
residency: ["eu"]
capabilities: []
models:
  - id: gpt-4o
    price: {input: 1.0, output: 2.0, unit: usd_per_mtok, currency: USD}
conformance: null
"#;
    let err = parse(nested).expect_err("unknown nested field must fail");
    assert!(err.contains("unknown field"), "got {err}");
}

// 10. Residency must be non-empty and use region codes.
#[test]
fn residency_must_be_declared_and_valid() {
    let mut empty = base("model_provider", "openai-compatible");
    empty.models.push(model("gpt-4o", "usd_per_mtok"));
    empty.residency.clear();
    assert_error(&empty, "residency");

    for bad in ["EU", "europe", "eu-west-1", ""] {
        let mut m = base("model_provider", "openai-compatible");
        m.models.push(model("gpt-4o", "usd_per_mtok"));
        m.residency = vec![bad.into()];
        assert_error(&m, "residency");
    }

    let mut duplicate = base("model_provider", "openai-compatible");
    duplicate.models.push(model("gpt-4o", "usd_per_mtok"));
    duplicate.residency = vec!["eu".into(), "eu".into()];
    assert_error(&duplicate, "duplicate region");

    let mut any = base("model_provider", "openai-compatible");
    any.models.push(model("gpt-4o", "usd_per_mtok"));
    any.residency = vec!["*".into()];
    assert!(check(&any).is_empty(), "got {:#?}", check(&any));
}

// 11. models is mandatory for model_provider and forbidden elsewhere.
#[test]
fn models_are_exclusive_to_model_providers() {
    let missing = base("model_provider", "openai-compatible");
    assert_error(&missing, "at least one model");

    let mut leaked = base("sink", "siem");
    leaked.models.push(model("gpt-4o", "usd_per_mtok"));
    assert_error(&leaked, "only model_provider");

    let mut duplicate = base("model_provider", "openai-compatible");
    duplicate.models.push(model("gpt-4o", "usd_per_mtok"));
    duplicate.models.push(model("gpt-4o", "usd_per_mtok"));
    assert_error(&duplicate, "duplicate model id");

    let mut bad_id = base("model_provider", "openai-compatible");
    bad_id.models.push(ModelDecl {
        id: "gpt 4o".into(),
        context: None,
        price: None,
        version: None,
        snapshot: None,
        parameters: None,
        effective_from: None,
    });
    assert_error(&bad_id, "models[0].id");
}

// 12. Endpoint: required for network protocols, scheme-checked for HTTP.
#[test]
fn endpoint_rules_follow_protocol() {
    let mut missing = base("model_provider", "openai-compatible");
    missing.models.push(model("gpt-4o", "usd_per_mtok"));
    missing.endpoint = None;
    assert_error(&missing, "endpoint: required");

    let mut plain = base("model_provider", "openai-compatible");
    plain.models.push(model("gpt-4o", "usd_per_mtok"));
    plain.endpoint = Some("api.example.com/v1".into());
    assert_error(&plain, "absolute http(s) URL");

    let mut stdio = base("tool_server", "mcp-stdio");
    stdio.endpoint = None;
    stdio.conformance = Some("conformance/mcp/filesystem-suite.yaml".into());
    assert!(check(&stdio).is_empty(), "got {:#?}", check(&stdio));

    let mut bad_ldap = base("identity_provider", "ldap");
    bad_ldap.endpoint = Some("https://ldap.example.com".into());
    assert_error(&bad_ldap, "ldap(s)");

    let mut ldap = base("identity_provider", "ldap");
    ldap.endpoint = Some("ldaps://ldap.example.com:636".into());
    assert!(check(&ldap).is_empty(), "got {:#?}", check(&ldap));
}

// 13. Capability names are constrained and unique.
#[test]
fn capabilities_are_constrained() {
    let mut m = base("tool_server", "mcp-sse");
    m.endpoint = Some("https://mcp.example.com/sse".into());
    m.capabilities = vec![
        "Files.Read".into(),
        "files.read".into(),
        "files.read".into(),
    ];
    m.conformance = Some("conformance/mcp/filesystem-suite.yaml".into());
    assert_error(&m, "capabilities:");
    assert_error(&m, "duplicate capability");
}

// 14. Missing required fields fail at parse time.
#[test]
fn missing_required_fields_are_parse_errors() {
    let text = r#"
kind: model_provider
id: openai_eu
protocol: openai-compatible
endpoint: https://api.example.com/v1
residency: ["eu"]
capabilities: []
models: []
"#;
    let err = parse(text).expect_err("missing version must fail");
    assert!(err.contains("version"), "got {err}");
}

// 15. All six kinds have at least one legal protocol spelling.
#[test]
fn every_kind_has_a_documented_wire_protocol() {
    let cases = [
        ("model_provider", "openai-compatible"),
        ("model_provider", "anthropic"),
        ("tool_server", "mcp-stdio"),
        ("tool_server", "mcp-sse"),
        ("data_source", "sql"),
        ("trigger", "http-webhook"),
        ("sink", "http-webhook"),
        ("sink", "siem"),
        ("identity_provider", "ldap"),
    ];
    for (kind, protocol) in cases {
        let mut m = base(kind, protocol);
        if protocol == "mcp-sse" || protocol == "http-webhook" {
            m.endpoint = Some("https://example.com/hook".into());
        }
        if protocol == "sql" {
            m.endpoint = Some("postgres://db.example.com:5432/app".into());
        }
        if protocol == "ldap" {
            m.endpoint = Some("ldaps://ldap.example.com:636".into());
        }
        if protocol == "mcp-stdio" {
            m.endpoint = Some("npx -y @modelcontextprotocol/server-filesystem".into());
        }
        if kind == "model_provider" {
            m.models.push(model("gpt-4o", "usd_per_mtok"));
        }
        if kind == "tool_server" {
            m.conformance = Some("conformance/mcp/filesystem-suite.yaml".into());
        }
        assert!(
            check(&m).is_empty(),
            "{kind}/{protocol} should pass, got {:#?}",
            check(&m)
        );
    }
}
