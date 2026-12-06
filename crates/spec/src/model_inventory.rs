//! Model inventory MVP: `model@provider` registry + routing-decision log.
//!
//! Compliance needs three things that the old `pricing::TABLE` could not
//! provide:
//!
//! 1. **A registry** of every `model@provider` pair: model id, provider,
//!    provider version, model version/snapshot, parameters, effective date.
//!    Anything undeclared is exported as `"unknown"` — never invented.
//! 2. **A decision record** for every routing/call decision that names the
//!    model reference it used. A record without a model reference is
//!    rejected, so a missing reference fails loudly instead of landing as
//!    an unattributed row in the ledger.
//! 3. **A stable JSON export** of the registry for the filing package
//!    (备案包): sorted entries, sorted keys, no timestamps.
//!
//! The registry reuses [`crate::manifest`] / [`crate::registry`]: manifests
//! stay the source of truth, this module only normalises and exports them.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::audit::Event;
use crate::pricing::Price;
use crate::registry::Registry;

/// Marker for undeclared metadata. Exported verbatim; never replaced by a
/// guess about the model, its version, or its parameters.
pub const UNKNOWN: &str = "unknown";

/// Schema tag for the inventory export.
pub const INVENTORY_SCHEMA: &str = "opencoordex.model-inventory/v1";

/// Schema tag for one routing-decision record.
pub const DECISION_SCHEMA: &str = "opencoordex.routing-decision/v1";

fn or_unknown(value: &Option<String>) -> String {
    match value {
        Some(v) if !v.trim().is_empty() => v.clone(),
        _ => UNKNOWN.to_string(),
    }
}

/// Canonical `model@provider` reference.
pub fn model_ref(model: &str, provider: &str) -> String {
    format!("{model}@{provider}")
}

/// Split a `model@provider` reference. `None` means the reference is
/// malformed (empty side, missing `@`, or extra `@`).
pub fn parse_model_ref(value: &str) -> Option<(String, String)> {
    let (model, provider) = value.split_once('@')?;
    if model.is_empty() || provider.is_empty() || provider.contains('@') {
        return None;
    }
    Some((model.to_string(), provider.to_string()))
}

// ---------------------------------------------------------------------------
// Inventory
// ---------------------------------------------------------------------------

/// One auditable row of the model inventory.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InventoryEntry {
    /// Canonical reference, `model@provider`.
    pub model_ref: String,
    pub model: String,
    pub provider: String,
    /// Integration version that declares the model.
    pub provider_version: String,
    /// Model-level metadata; `"unknown"` when the manifest says nothing.
    pub model_version: String,
    pub snapshot: String,
    pub parameters: String,
    pub effective_from: String,
    pub context: String,
    pub residency: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub price: Option<Price>,
}

/// The exportable inventory: sorted entries, no timestamps, stable bytes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelInventory {
    pub schema: String,
    pub entries: Vec<InventoryEntry>,
}

impl ModelInventory {
    /// Build from a loaded [`Registry`]. Entries are sorted by `model_ref`
    /// so two builds over the same manifests produce identical JSON.
    pub fn build(registry: &Registry) -> Self {
        let mut entries: Vec<InventoryEntry> = registry
            .models()
            .into_iter()
            .map(|e| {
                let context = or_unknown(&e.context);
                InventoryEntry {
                    model_ref: model_ref(&e.model, &e.provider),
                    model: e.model,
                    provider: e.provider,
                    provider_version: e.provider_version,
                    model_version: or_unknown(&e.model_version),
                    snapshot: or_unknown(&e.snapshot),
                    parameters: or_unknown(&e.parameters),
                    effective_from: or_unknown(&e.effective_from),
                    context,
                    residency: e.residency,
                    price: e.price,
                }
            })
            .collect();
        entries.sort_by(|a, b| a.model_ref.cmp(&b.model_ref));
        Self {
            schema: INVENTORY_SCHEMA.to_string(),
            entries,
        }
    }

    /// Stable pretty JSON for the filing package.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }

    pub fn from_json(text: &str) -> Result<Self, String> {
        let inv: Self = serde_json::from_str(text).map_err(|e| format!("model inventory: {e}"))?;
        if inv.schema != INVENTORY_SCHEMA {
            return Err(format!(
                "model inventory: unexpected schema {:?}",
                inv.schema
            ));
        }
        for entry in &inv.entries {
            if parse_model_ref(&entry.model_ref).is_none() {
                return Err(format!(
                    "model inventory: bad model_ref {:?}",
                    entry.model_ref
                ));
            }
        }
        Ok(inv)
    }

    pub fn write_to(&self, path: &Path) -> Result<(), String> {
        std::fs::write(path, self.to_json()).map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn load_from(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::from_json(&text)
    }
}

/// Convenience: build + serialise in one call for the filing package.
pub fn export_json(registry: &Registry) -> String {
    ModelInventory::build(registry).to_json()
}

// ---------------------------------------------------------------------------
// Routing decisions (落盘可查)
// ---------------------------------------------------------------------------

/// One routing/call decision. `model_ref` (`model@provider`) is mandatory:
/// a decision that does not name the model it routed to is rejected.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoutingDecision {
    pub schema: String,
    pub decision_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    pub model: String,
    pub provider: String,
    pub model_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl RoutingDecision {
    pub fn new(
        decision_id: impl Into<String>,
        model: impl Into<String>,
        provider: impl Into<String>,
    ) -> Self {
        let model = model.into();
        let provider = provider.into();
        let model_ref = model_ref(&model, &provider);
        Self {
            schema: DECISION_SCHEMA.to_string(),
            decision_id: decision_id.into(),
            tier: None,
            model,
            provider,
            model_ref,
            reason: None,
        }
    }

    pub fn with_tier(mut self, tier: impl Into<String>) -> Self {
        self.tier = Some(tier.into());
        self
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// Fail when the record does not name a model reference.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != DECISION_SCHEMA {
            return Err(format!("decision: unexpected schema {:?}", self.schema));
        }
        if self.decision_id.trim().is_empty() {
            return Err("decision: missing decision_id".to_string());
        }
        if self.model.trim().is_empty() {
            return Err(format!(
                "decision {}: missing model reference",
                self.decision_id
            ));
        }
        if self.provider.trim().is_empty() {
            return Err(format!(
                "decision {}: missing model reference",
                self.decision_id
            ));
        }
        if self.model_ref.trim().is_empty() {
            return Err(format!(
                "decision {}: missing model reference",
                self.decision_id
            ));
        }
        match parse_model_ref(&self.model_ref) {
            Some((m, p)) if m == self.model && p == self.provider => Ok(()),
            _ => Err(format!(
                "decision {}: model_ref {:?} does not match model {:?} + provider {:?}",
                self.decision_id, self.model_ref, self.model, self.provider
            )),
        }
    }
}

/// Append one validated decision as a single JSON line. Missing model
/// references are rejected before anything touches disk.
pub fn append_decision(path: &Path, decision: &RoutingDecision) -> Result<(), String> {
    decision.validate()?;
    let mut line = serde_json::to_string(decision).map_err(|e| format!("decision: {e}"))?;
    line.push('\n');
    append_line(path, &line)
}

/// Read back a decision log written by [`append_decision`]. Every line is
/// validated; a line without a model reference fails the whole load.
pub fn load_decisions(path: &Path) -> Result<Vec<RoutingDecision>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let d: RoutingDecision = serde_json::from_str(line)
            .map_err(|e| format!("{} line {}: {e}", path.display(), i + 1))?;
        d.validate()
            .map_err(|e| format!("{} line {}: {e}", path.display(), i + 1))?;
        out.push(d);
    }
    Ok(out)
}

fn append_line(path: &Path, line: &str) -> Result<(), String> {
    use std::fs::OpenOptions;
    use std::io::Write;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(line.as_bytes())
        .and_then(|_| f.flush())
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Every event that spent tokens must name the model that spent them.
/// Events without token usage (gates, joins, terminals) are exempt.
pub fn require_event_model(event: &Event) -> Result<(), String> {
    if event.tokens_in == 0 && event.tokens_out == 0 {
        return Ok(());
    }
    match &event.model {
        Some(m) if !m.trim().is_empty() => Ok(()),
        _ => Err(format!(
            "event {}: missing model reference (tokens_in={} tokens_out={})",
            event.node_id, event.tokens_in, event.tokens_out
        )),
    }
}

/// Check a whole落盘 chain: every token-spending event names a model.
pub fn require_chain_models(events: &[Event]) -> Result<(), String> {
    for (i, e) in events.iter().enumerate() {
        require_event_model(e).map_err(|err| format!("event {i}: {err}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::EVENT_SCHEMA;

    const OPENAI: &str = r#"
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

    fn sample_event(node: &str, model: Option<&str>, tin: u64, tout: u64) -> Event {
        Event {
            schema: EVENT_SCHEMA.to_string(),
            run_id: "run-1".into(),
            workflow_id: "wf".into(),
            workflow_version: "1.0.0".into(),
            workflow_digest: "sha256:abc".into(),
            node_id: node.into(),
            node_title: "节点".into(),
            attempt: 1,
            status: "completed".into(),
            started_at: "2026-01-01T00:00:00Z".into(),
            ended_at: "2026-01-01T00:00:30Z".into(),
            inputs_digest: "sha256:in".into(),
            outputs_digest: "sha256:out".into(),
            model: model.map(str::to_string),
            provider: Some("openai_eu".into()),
            tokens_in: tin,
            tokens_out: tout,
            cost_usd: 0.0,
            price_version: "test".into(),
            approver: None,
            decision: None,
            note: None,
            prev_hash: String::new(),
            hash: String::new(),
            sig: None,
        }
    }

    #[test]
    fn unknown_fields_are_unknown_not_invented() {
        let reg = Registry::from_documents(&[("bare.yaml", BARE)]);
        assert!(reg.is_ok(), "{:?}", reg.errors);
        let inv = ModelInventory::build(&reg);
        assert_eq!(inv.entries.len(), 1);
        let e = &inv.entries[0];
        assert_eq!(e.model_ref, "tiny-mock@local_lab");
        assert_eq!(e.model_version, UNKNOWN);
        assert_eq!(e.snapshot, UNKNOWN);
        assert_eq!(e.parameters, UNKNOWN);
        assert_eq!(e.effective_from, UNKNOWN);
        assert_eq!(e.context, UNKNOWN);
        // No fabrication: nothing may be an empty string or a guessed number.
        for v in [
            &e.model_version,
            &e.snapshot,
            &e.parameters,
            &e.effective_from,
        ] {
            assert!(!v.is_empty(), "must be explicit unknown, not blank");
        }
        assert!(e.price.is_none());
    }

    #[test]
    fn declared_fields_survive_the_export() {
        let reg = Registry::from_documents(&[("openai.yaml", OPENAI)]);
        assert!(reg.is_ok(), "{:?}", reg.errors);
        let inv = ModelInventory::build(&reg);
        let e = &inv.entries[0];
        assert_eq!(e.model_ref, "gpt-4o@openai_eu");
        assert_eq!(e.provider_version, "2.3.0");
        assert_eq!(e.model_version, "2026-01-15");
        assert_eq!(e.snapshot, "snap-20260115");
        assert_eq!(e.parameters, "70B");
        assert_eq!(e.effective_from, "2026-01-15");
    }

    #[test]
    fn decision_without_model_ref_is_rejected() {
        let mut d = RoutingDecision::new("d1", "gpt-4o", "openai_eu");
        d.model_ref = String::new();
        assert!(d.validate().is_err());
        let mut d2 = RoutingDecision::new("d2", "", "openai_eu");
        // constructor built model_ref "@openai_eu"; validation must fail
        assert!(d2.validate().is_err());
        d2.model = String::new();
        assert!(d2.validate().is_err());
    }

    #[test]
    fn event_without_model_but_with_tokens_is_rejected() {
        let bad = sample_event("n1", None, 10, 5);
        assert!(require_event_model(&bad).is_err());
        let ok_gate = sample_event("g1", None, 0, 0);
        assert!(require_event_model(&ok_gate).is_ok());
        let ok_llm = sample_event("n2", Some("gpt-4o"), 10, 5);
        assert!(require_event_model(&ok_llm).is_ok());
    }

    #[test]
    fn export_is_stable() {
        let reg = Registry::from_documents(&[("openai.yaml", OPENAI), ("bare.yaml", BARE)]);
        assert!(reg.is_ok(), "{:?}", reg.errors);
        let a = ModelInventory::build(&reg).to_json();
        let b = ModelInventory::build(&reg).to_json();
        assert_eq!(a, b);
        let back = ModelInventory::from_json(&a).unwrap();
        assert_eq!(back.to_json(), a);
        // Sorted by model_ref so the filing package diffs cleanly.
        let refs: Vec<&str> = back.entries.iter().map(|e| e.model_ref.as_str()).collect();
        let mut sorted = refs.clone();
        sorted.sort_unstable();
        assert_eq!(refs, sorted);
    }
}
