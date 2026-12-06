//! OpenTelemetry mapping, in both directions.
//!
//! Inbound: an existing agent trace (OTLP JSON) becomes a tamper-evident chain,
//! so a team that already has spans does not have to rewrite its stack to get
//! an evidence bundle.
//!
//! Outbound: a chain becomes OTLP spans, so a run shows up in whatever the
//! customer already stares at (Jaeger, Tempo, Datadog).
//!
//! What import does **not** claim: it proves the file has not changed since it
//! was sealed, not that the trace is true. Events therefore carry
//! `price_version = "external"` and are excluded from cost reconciliation, and
//! the provenance is recorded in `note`. A tool that quietly pretended
//! imported traces were witnessed runs would destroy its own credibility on the
//! first audit.
//!
//! ## Pinned semantic-convention version
//!
//! Attribute names follow **`open-telemetry/semantic-conventions-genai`
//! v0.1.0** (released 2026-11-21; see [`GENAI_SEMCONV_VERSION`]). That is the
//! first standalone GenAI release after the GenAI conventions moved out of the
//! core `semantic-conventions` repository (v1.42.0, 2026-06-12); it depends on
//! core `semantic-conventions` v1.45.0.
//!
//! Why pin this exact version:
//!
//! 1. It is the first tag cut from the new standalone GenAI repository, so it
//!    is the earliest stable reference point after the move — anything older
//!    is a pre-move core-repo snapshot with deprecated names.
//! 2. Every GenAI-owned attribute in it is still `Development` (zero `Stable`;
//!    the stabilization wave in upstream issue #511 is open), which means
//!    names can still change. A pin plus the dual-read transform below makes
//!    the next upstream rename a mechanical update instead of a silent
//!    "same name, new meaning" corruption of sealed evidence.
//! 3. It already contains the renames that obsolete our old keys
//!    (`gen_ai.system` → [`attr::PROVIDER_NAME`]), so aligning now removes a
//!    known-wrong name instead of propagating it.
//!
//! Scope note: only the **inference** span layer is mapped here
//! (`gen_ai.operation.name = "chat"` plus request/response/usage attributes).
//! Agent-invocation and tool-execution spans are deliberately **not** frozen to
//! upstream names yet — they sit inside the open stabilization wave — and
//! audit-specific fields continue to use the reserved `opencoordex.*`
//! namespace (see `docs/otel-genai.md`).

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::audit::{digest_json, Event, EVENT_SCHEMA, GENESIS};

/// Basis string for imported events: they carry no price information, and
/// guessing one would make the ledger lie.
pub const EXTERNAL_BASIS: &str = "external";

/// Pinned GenAI semantic-convention version that the attribute names in this
/// module follow. Keep this in step with `docs/otel-genai.md`; any upgrade
/// must update the doc, the [`attr`] keys, and the dual-read transform in
/// [`import`] together.
pub const GENAI_SEMCONV_VERSION: &str = "v0.1.0";
/// Repository the pin above refers to.
pub const GENAI_SEMCONV_REPO: &str = "open-telemetry/semantic-conventions-genai";
/// Release date of the pinned version (upstream release page).
pub const GENAI_SEMCONV_RELEASE_DATE: &str = "2026-11-21";
/// Core `semantic-conventions` release the pinned GenAI version depends on.
pub const GENAI_CORE_SEMCONV_DEP: &str = "v1.45.0";

/// Canonical `semantic-conventions-genai` v0.1.0 attribute keys emitted on
/// exported inference spans.
pub mod attr {
    /// Required on inference spans: the operation being performed.
    pub const OPERATION_NAME: &str = "gen_ai.operation.name";
    /// Required on inference spans: the GenAI provider. Replaces the pre-move
    /// `gen_ai.system` key.
    pub const PROVIDER_NAME: &str = "gen_ai.provider.name";
    /// The model the request was made to.
    pub const REQUEST_MODEL: &str = "gen_ai.request.model";
    /// The model that generated the response (recommended; mirrors the
    /// request model when the provider echoes it back).
    pub const RESPONSE_MODEL: &str = "gen_ai.response.model";
    /// Input tokens reported by the provider for the inference operation.
    pub const USAGE_INPUT_TOKENS: &str = "gen_ai.usage.input_tokens";
    /// Output tokens reported by the provider for the inference operation.
    pub const USAGE_OUTPUT_TOKENS: &str = "gen_ai.usage.output_tokens";
    /// Conversation/session identifier, when the instrumented call has one
    /// readily available. Our `run_id` is that key.
    pub const CONVERSATION_ID: &str = "gen_ai.conversation.id";
    /// Pre-move legacy key for the provider. Still emitted as a deprecated
    /// duplicate (and accepted on import) so existing dashboards and archived
    /// trace files keep working through the transition.
    pub const LEGACY_SYSTEM: &str = "gen_ai.system";
}

/// `gen_ai.operation.name` value used for audit-node inference spans: each
/// audited node is a single model call, which is what `chat` covers.
pub const OPERATION_CHAT: &str = "chat";

#[derive(Debug)]
pub struct Imported {
    pub events: Vec<Event>,
    pub spans: usize,
}

/// Convert OTLP JSON (resourceSpans or a bare span array) into a sealed chain.
pub fn import(json_text: &str) -> Result<Imported, String> {
    let doc: Value = serde_json::from_str(json_text).map_err(|e| format!("invalid JSON: {e}"))?;
    let spans = collect_spans(&doc)?;
    if spans.is_empty() {
        return Err("no spans found (expected OTLP resourceSpans or an array of spans)".into());
    }

    let source_digest = crate::audit::digest_bytes(json_text.as_bytes());
    let run_id = format!("imported-{}", &source_digest[7..15]);
    let workflow_digest = source_digest.clone();

    let mut prev = GENESIS.to_string();
    let mut events = Vec::with_capacity(spans.len());

    for (i, span) in spans.iter().enumerate() {
        let attrs = attributes(span);
        let name = span
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unnamed")
            .trim_start_matches("opencoordex.")
            .to_string();

        let status = status_of(span);
        let start = nanos_to_iso(time_of(span, "startTimeUnixNano").unwrap_or(0));
        let end = nanos_to_iso(time_of(span, "endTimeUnixNano").unwrap_or(0));

        let mut event = Event {
            schema: EVENT_SCHEMA.to_string(),
            run_id: run_id.clone(),
            workflow_id: "imported_trace".to_string(),
            workflow_version: "0.0.0".to_string(),
            workflow_digest: workflow_digest.clone(),
            node_id: name.clone(),
            node_title: name.clone(),
            attempt: 1,
            status,
            started_at: start,
            ended_at: end,
            // The digests cover the span itself, so the chain binds the exact
            // bytes that were imported rather than a paraphrase of them.
            inputs_digest: digest_json(&serde_json::to_value(&attrs).unwrap_or(Value::Null)),
            outputs_digest: digest_json(span),
            model: attr_str(&attrs, attr::REQUEST_MODEL)
                .or_else(|| attr_str(&attrs, attr::RESPONSE_MODEL)),
            // Canonical v0.1.0 `gen_ai.provider.name` first, pre-move
            // `gen_ai.system` as fallback so archived traces keep importing.
            provider: attr_str(&attrs, attr::PROVIDER_NAME)
                .or_else(|| attr_str(&attrs, attr::LEGACY_SYSTEM)),
            tokens_in: attr_u64(&attrs, attr::USAGE_INPUT_TOKENS).unwrap_or(0),
            tokens_out: attr_u64(&attrs, attr::USAGE_OUTPUT_TOKENS).unwrap_or(0),
            cost_usd: attr_f64(&attrs, "opencoordex.cost_usd").unwrap_or(0.0),
            price_version: EXTERNAL_BASIS.to_string(),
            approver: attr_str(&attrs, "opencoordex.approver"),
            decision: attr_str(&attrs, "opencoordex.decision"),
            note: Some(format!("imported:span[{i}]")),
            prev_hash: prev.clone(),
            hash: String::new(),
            sig: None,
        };
        event.seal();
        prev = event.hash.clone();
        events.push(event);
    }

    Ok(Imported {
        spans: events.len(),
        events,
    })
}

/// Render a chain as OTLP JSON, one span per event, ordered as recorded.
pub fn export(events: &[Event]) -> Result<String, String> {
    if events.is_empty() {
        return Err("nothing to export".into());
    }

    let trace_id = {
        let d = crate::audit::digest_bytes(events[0].run_id.as_bytes());
        d[7..39].to_string()
    };

    let mut spans = Vec::with_capacity(events.len());
    for e in events {
        let span_id = crate::audit::digest_bytes(e.hash.as_bytes())[7..23].to_string();
        let mut attrs = vec![
            json!({"key": "opencoordex.node_id", "value": {"stringValue": e.node_id}}),
            json!({"key": "opencoordex.status", "value": {"stringValue": e.status}}),
            json!({"key": "opencoordex.hash", "value": {"stringValue": e.hash}}),
            json!({"key": "opencoordex.workflow_id", "value": {"stringValue": e.workflow_id}}),
            json!({"key": "opencoordex.workflow_digest", "value": {"stringValue": e.workflow_digest}}),
            // Required on v0.1.0 inference spans: every audited node is a
            // single model call (`chat`).
            json!({"key": attr::OPERATION_NAME, "value": {"stringValue": OPERATION_CHAT}}),
            // Conversation key: the run is the session these calls belong to.
            json!({"key": attr::CONVERSATION_ID, "value": {"stringValue": e.run_id}}),
        ];
        if let Some(m) = &e.model {
            attrs.push(json!({"key": attr::REQUEST_MODEL, "value": {"stringValue": m}}));
            // Recommended mirror: the provider echoed this model back.
            attrs.push(json!({"key": attr::RESPONSE_MODEL, "value": {"stringValue": m}}));
        }
        if let Some(p) = &e.provider {
            // Canonical v0.1.0 key ...
            attrs.push(json!({"key": attr::PROVIDER_NAME, "value": {"stringValue": p}}));
            // ... plus the pre-move key as a deprecated duplicate so existing
            // dashboards and archived import files keep working.
            attrs.push(json!({"key": attr::LEGACY_SYSTEM, "value": {"stringValue": p}}));
        }
        if e.tokens_in > 0 {
            attrs.push(json!({"key": attr::USAGE_INPUT_TOKENS, "value": {"intValue": e.tokens_in.to_string()}}));
        }
        if e.tokens_out > 0 {
            attrs.push(json!({"key": attr::USAGE_OUTPUT_TOKENS, "value": {"intValue": e.tokens_out.to_string()}}));
        }
        if let Some(d) = &e.decision {
            attrs.push(json!({"key": "opencoordex.decision", "value": {"stringValue": d}}));
        }

        spans.push(json!({
            "traceId": trace_id,
            "spanId": span_id,
            "name": format!("opencoordex.{}", e.node_id),
            // CLIENT: inference spans SHOULD be CLIENT kind per v0.1.0. The
            // span name keeps the `opencoordex.` prefix (rather than the
            // recommended `{operation} {model}`) so the audit timeline stays
            // node-addressable; operation and model ride as attributes.
            "kind": 3,
            "startTimeUnixNano": iso_to_nanos(&e.started_at),
            "endTimeUnixNano": iso_to_nanos(&e.ended_at),
            "attributes": attrs,
            "status": {
                "code": if e.status == "completed" || e.status.starts_with("terminal:success") { 1 } else { 2 }
            }
        }));
    }

    serde_json::to_string_pretty(&json!({
        "resourceSpans": [{
            "resource": {"attributes": [
                {"key": "service.name", "value": {"stringValue": "opencoordex"}}
            ]},
            "scopeSpans": [{
                "scope": {"name": "opencoordex.audit", "version": "v1"},
                "spans": spans
            }]
        }]
    }))
    .map_err(|e| e.to_string())
}

// --- helpers ---------------------------------------------------------------

fn collect_spans(doc: &Value) -> Result<Vec<Value>, String> {
    if let Some(arr) = doc.as_array() {
        return Ok(arr.clone());
    }
    if let Some(spans) = doc.get("spans").and_then(Value::as_array) {
        return Ok(spans.clone());
    }
    let mut out = Vec::new();
    if let Some(resources) = doc.get("resourceSpans").and_then(Value::as_array) {
        for r in resources {
            if let Some(scopes) = r.get("scopeSpans").and_then(Value::as_array) {
                for s in scopes {
                    if let Some(spans) = s.get("spans").and_then(Value::as_array) {
                        out.extend(spans.iter().cloned());
                    }
                }
            }
        }
        return Ok(out);
    }
    Err(
        "unrecognised trace format: expected OTLP resourceSpans, {\"spans\": [...]} or an array"
            .into(),
    )
}

fn attributes(span: &Value) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    if let Some(list) = span.get("attributes").and_then(Value::as_array) {
        for item in list {
            let Some(key) = item.get("key").and_then(Value::as_str) else {
                continue;
            };
            let value = item.get("value").cloned().unwrap_or(Value::Null);
            map.insert(key.to_string(), value);
        }
    }
    map
}

fn attr_str(attrs: &BTreeMap<String, Value>, key: &str) -> Option<String> {
    let v = attrs.get(key)?;
    v.get("stringValue")
        .and_then(Value::as_str)
        .map(|s| s.to_string())
}

fn attr_u64(attrs: &BTreeMap<String, Value>, key: &str) -> Option<u64> {
    let v = attrs.get(key)?;
    if let Some(s) = v.get("intValue").and_then(Value::as_str) {
        return s.parse().ok();
    }
    v.get("intValue").and_then(Value::as_u64)
}

fn attr_f64(attrs: &BTreeMap<String, Value>, key: &str) -> Option<f64> {
    let v = attrs.get(key)?;
    v.get("doubleValue").and_then(Value::as_f64)
}

fn status_of(span: &Value) -> String {
    let code = span
        .get("status")
        .and_then(|s| s.get("code"))
        .and_then(Value::as_i64)
        .unwrap_or(1);
    if code == 2 {
        "failed".to_string()
    } else {
        "completed".to_string()
    }
}

fn time_of(span: &Value, key: &str) -> Option<i64> {
    span.get(key).and_then(|v| {
        v.as_str()
            .and_then(|s| s.parse::<i64>().ok())
            .or_else(|| v.as_i64().map(|n| n.saturating_mul(1))) // already nanos
    })
}

/// Nanoseconds since the Unix epoch → `YYYY-MM-DDTHH:MM:SSZ`.
pub fn nanos_to_iso(nanos: i64) -> String {
    let secs = nanos.div_euclid(1_000_000_000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// `YYYY-MM-DDTHH:MM:SSZ` → nanoseconds since the Unix epoch.
pub fn iso_to_nanos(iso: &str) -> i64 {
    let bytes = iso.as_bytes();
    if bytes.len() < 20 {
        return 0;
    }
    let num = |a: usize, b: usize| -> i64 { iso[a..b].parse().unwrap_or(0) };
    let y = num(0, 4);
    let m = num(5, 7) as u32;
    let d = num(8, 10) as u32;
    let hh = num(11, 13);
    let mm = num(14, 16);
    let ss = num(17, 19);
    let days = days_from_civil(y, m, d);
    (days * 86_400 + hh * 3600 + mm * 60 + ss) * 1_000_000_000
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRACE: &str = r#"{
      "resourceSpans": [{
        "scopeSpans": [{
          "spans": [
            {"name": "opencoordex.collect_profile", "startTimeUnixNano": "1767225600000000000",
             "endTimeUnixNano": "1767225607000000000", "status": {"code": 1},
             "attributes": [
               {"key": "gen_ai.request.model", "value": {"stringValue": "gpt-4o"}},
               {"key": "gen_ai.system", "value": {"stringValue": "openai_eu"}},
               {"key": "gen_ai.usage.input_tokens", "value": {"intValue": "548"}},
               {"key": "gen_ai.usage.output_tokens", "value": {"intValue": "127"}}
             ]},
            {"name": "opencoordex.assess", "startTimeUnixNano": "1767225607000000000",
             "endTimeUnixNano": "1767225614000000000", "status": {"code": 2},
             "attributes": []}
          ]
        }]
      }]
    }"#;

    #[test]
    fn imports_spans_as_a_verifiable_chain() {
        let imported = import(TRACE).expect("import");
        assert_eq!(imported.spans, 2);
        assert_eq!(imported.events[0].node_id, "collect_profile");
        assert_eq!(imported.events[0].model.as_deref(), Some("gpt-4o"));
        assert_eq!(imported.events[0].tokens_in, 548);
        assert_eq!(imported.events[1].status, "failed");
        assert_eq!(imported.events[0].price_version, EXTERNAL_BASIS);
        crate::audit::verify_chain(&imported.events).expect("chain must verify");
    }

    #[test]
    fn imported_events_are_marked_as_external_not_witnessed() {
        let imported = import(TRACE).unwrap();
        for e in &imported.events {
            assert_eq!(e.price_version, "external");
            assert!(e.note.as_deref().unwrap_or("").starts_with("imported:"));
            assert!(e.sig.is_none(), "import cannot produce a signature");
        }
    }

    #[test]
    fn export_then_import_round_trips_the_node_sequence() {
        let original = import(TRACE).unwrap();
        let otlp = export(&original.events).expect("export");
        let again = import(&otlp).expect("re-import");

        let before: Vec<_> = original
            .events
            .iter()
            .map(|e| (&e.node_id, &e.status))
            .collect();
        let after: Vec<_> = again
            .events
            .iter()
            .map(|e| (&e.node_id, &e.status))
            .collect();
        assert_eq!(before, after);
        assert_eq!(again.events[0].tokens_in, 548);
        assert_eq!(again.events[0].model.as_deref(), Some("gpt-4o"));
    }

    #[test]
    fn timestamp_conversion_survives_a_round_trip() {
        for iso in [
            "2026-01-01T00:00:00Z",
            "2024-02-29T23:59:59Z",
            "1999-12-31T12:34:56Z",
        ] {
            assert_eq!(nanos_to_iso(iso_to_nanos(iso)), iso);
        }
    }

    #[test]
    fn unknown_shapes_are_rejected_with_a_readable_error() {
        let err = import(r#"{"foo": 1}"#).unwrap_err();
        assert!(err.contains("unrecognised trace format"), "{err}");
    }

    #[test]
    fn a_bare_span_array_is_accepted() {
        let doc = r#"[{"name":"a","startTimeUnixNano":"0","endTimeUnixNano":"1000000000"}]"#;
        let imported = import(doc).unwrap();
        assert_eq!(imported.spans, 1);
    }

    #[test]
    fn semconv_version_pin_is_declared() {
        assert_eq!(super::GENAI_SEMCONV_VERSION, "v0.1.0");
        assert_eq!(
            super::GENAI_SEMCONV_REPO,
            "open-telemetry/semantic-conventions-genai"
        );
        assert_eq!(super::attr::PROVIDER_NAME, "gen_ai.provider.name");
        assert_eq!(super::attr::OPERATION_NAME, "gen_ai.operation.name");
        assert_eq!(super::attr::REQUEST_MODEL, "gen_ai.request.model");
        assert_eq!(super::attr::RESPONSE_MODEL, "gen_ai.response.model");
        assert_eq!(super::attr::USAGE_INPUT_TOKENS, "gen_ai.usage.input_tokens");
        assert_eq!(
            super::attr::USAGE_OUTPUT_TOKENS,
            "gen_ai.usage.output_tokens"
        );
        assert_eq!(super::attr::CONVERSATION_ID, "gen_ai.conversation.id");
    }

    #[test]
    fn export_uses_genai_v0_1_0_attribute_names() {
        let imported = import(TRACE).unwrap();
        let otlp = export(&imported.events).expect("export");
        let doc: Value = serde_json::from_str(&otlp).expect("valid JSON");
        let spans = doc["resourceSpans"][0]["scopeSpans"][0]["spans"]
            .as_array()
            .expect("spans array");
        assert!(!spans.is_empty());
        for span in spans {
            let keys: Vec<&str> = span["attributes"]
                .as_array()
                .expect("attributes array")
                .iter()
                .filter_map(|a| a["key"].as_str())
                .collect();
            // Present on every span, whether or not the call carried a model.
            for required in [super::attr::OPERATION_NAME, super::attr::CONVERSATION_ID] {
                assert!(keys.contains(&required), "missing {required} in {keys:?}");
            }
            // A standard collector can ingest the span: 32-hex trace id,
            // non-empty span id, CLIENT kind.
            let trace_id = span["traceId"].as_str().expect("traceId");
            assert_eq!(trace_id.len(), 32, "{trace_id}");
            assert!(trace_id.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(!span["spanId"].as_str().unwrap_or("").is_empty());
            assert_eq!(span["kind"], 3);
        }
        // The model-carrying span bears the full v0.1.0 inference set.
        let keys: Vec<&str> = spans[0]["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|a| a["key"].as_str())
            .collect();
        for required in [
            super::attr::PROVIDER_NAME,
            super::attr::REQUEST_MODEL,
            super::attr::RESPONSE_MODEL,
            super::attr::USAGE_INPUT_TOKENS,
            super::attr::USAGE_OUTPUT_TOKENS,
        ] {
            assert!(keys.contains(&required), "missing {required} in {keys:?}");
        }
        // No stale pre-move-only output: the canonical provider key must be
        // present, not just the legacy duplicate.
        assert!(keys.contains(&super::attr::PROVIDER_NAME));
        // Operation and conversation bindings are exact.
        let first_keys: std::collections::BTreeMap<&str, &Value> = spans[0]["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| (a["key"].as_str().unwrap(), &a["value"]))
            .collect();
        assert_eq!(
            first_keys[super::attr::OPERATION_NAME]["stringValue"],
            Value::String(super::OPERATION_CHAT.to_string())
        );
        assert_eq!(
            first_keys[super::attr::CONVERSATION_ID]["stringValue"],
            Value::String(imported.events[0].run_id.clone())
        );
    }

    #[test]
    fn provider_prefers_new_name_but_still_reads_legacy_system() {
        let legacy = r#"[{"name":"opencoordex.n","startTimeUnixNano":"0","endTimeUnixNano":"1000000000","attributes":[{"key":"gen_ai.system","value":{"stringValue":"eu"}}]}]"#;
        let imported = import(legacy).unwrap();
        assert_eq!(imported.events[0].provider.as_deref(), Some("eu"));

        let modern = r#"[{"name":"opencoordex.n","startTimeUnixNano":"0","endTimeUnixNano":"1000000000","attributes":[{"key":"gen_ai.system","value":{"stringValue":"legacy"}},{"key":"gen_ai.provider.name","value":{"stringValue":"modern"}}]}]"#;
        let imported = import(modern).unwrap();
        // Canonical v0.1.0 name wins when both are present.
        assert_eq!(imported.events[0].provider.as_deref(), Some("modern"));
    }
}
