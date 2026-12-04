use opencoordex_spec::model_inventory::{
    append_decision, export_json, load_decisions, require_chain_models, ModelInventory,
    RoutingDecision, UNKNOWN,
};
use opencoordex_spec::registry::Registry;

const WITH_META: &str = r#"
kind: model_provider
id: openai_eu
version: "2.3.0"
protocol: openai-compatible
endpoint: https://eu.api.openai.com/v1
residency: [eu]
capabilities: [chat.completions]
models:
  - id: gpt-4o
    context: 128k
    version: "2026-01-15"
    snapshot: snap-20260115
    parameters: 70B
    effective_from: "2026-01-15"
    price: {input: 2.5, output: 10.0, unit: usd_per_mtok}
conformance: conformance/openai.yaml
"#;

const BARE: &str = r#"
kind: model_provider
id: local_lab
version: "0.1.0"
protocol: openai-compatible
endpoint: http://127.0.0.1:8080/v1
residency: [local]
capabilities: [chat.completions]
models:
  - id: tiny-mock
conformance: conformance/openai.yaml
"#;

// 1. 未知模型字段标 unknown，不编数。
#[test]
fn unknown_fields_export_as_unknown() {
    let reg = Registry::from_documents(&[("bare.yaml", BARE)]);
    assert!(reg.is_ok(), "{:?}", reg.errors);
    let inv = ModelInventory::build(&reg);
    let e = &inv.entries[0];
    assert_eq!(e.model_version, UNKNOWN);
    assert_eq!(e.snapshot, UNKNOWN);
    assert_eq!(e.parameters, UNKNOWN);
    assert_eq!(e.effective_from, UNKNOWN);
    assert_eq!(e.context, UNKNOWN);
    assert!(inv.to_json().contains("\"unknown\""));
}

// 2. 决策记录必带模型引用，缺失则报错（内存校验 + 落盘回读）。
#[test]
fn decision_requires_model_ref_on_disk() {
    let dir = std::env::temp_dir().join(format!("ocx-spec-inv-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let path = dir.join("decisions.jsonl");
    let _ = std::fs::remove_file(&path);

    let good = RoutingDecision::new("d1", "gpt-4o", "openai_eu");
    append_decision(&path, &good).unwrap();
    let back = load_decisions(&path).unwrap();
    assert_eq!(back, vec![good]);

    let mut bad = RoutingDecision::new("d2", "gpt-4o", "openai_eu");
    bad.model_ref.clear();
    assert!(append_decision(&path, &bad).is_err());

    // 直接写一条缺失引用的行，回读必须失败。
    std::fs::write(
        &path,
        "{\"schema\":\"opencoordex.routing-decision/v1\",\"decision_id\":\"x\",\"model\":\"\",\"provider\":\"openai_eu\",\"model_ref\":\"\"}\n",
    )
    .unwrap();
    assert!(load_decisions(&path).is_err());
    let _ = std::fs::remove_file(&path);
}

// 3. 导出格式稳定：同输入同字节，可回读，条目按 model_ref 排序。
#[test]
fn export_format_is_stable() {
    let reg = Registry::from_documents(&[("a.yaml", WITH_META), ("b.yaml", BARE)]);
    assert!(reg.is_ok(), "{:?}", reg.errors);
    let a = export_json(&reg);
    let b = export_json(&reg);
    assert_eq!(a, b);
    let inv = ModelInventory::from_json(&a).unwrap();
    assert_eq!(inv.to_json(), a);
    let refs: Vec<&str> = inv.entries.iter().map(|e| e.model_ref.as_str()).collect();
    assert_eq!(refs, vec!["gpt-4o@openai_eu", "tiny-mock@local_lab"]);
}

// 落盘事件链：花 token 的事件必须带模型引用。
#[test]
fn chain_without_model_ref_is_rejected() {
    use opencoordex_spec::audit::{Event, EVENT_SCHEMA};
    let event = Event {
        schema: EVENT_SCHEMA.to_string(),
        run_id: "run-1".into(),
        workflow_id: "wf".into(),
        workflow_version: "1.0.0".into(),
        workflow_digest: "sha256:abc".into(),
        node_id: "n1".into(),
        node_title: "t".into(),
        attempt: 1,
        status: "completed".into(),
        started_at: "2026-01-01T00:00:00Z".into(),
        ended_at: "2026-01-01T00:00:30Z".into(),
        inputs_digest: "sha256:in".into(),
        outputs_digest: "sha256:out".into(),
        model: None,
        provider: None,
        tokens_in: 10,
        tokens_out: 5,
        cost_usd: 0.0,
        price_version: "test".into(),
        approver: None,
        decision: None,
        note: None,
        prev_hash: String::new(),
        hash: String::new(),
        sig: None,
    };
    assert!(require_chain_models(std::slice::from_ref(&event)).is_err());
}
