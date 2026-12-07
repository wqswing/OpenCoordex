//! Runtime `model@provider` catalog + routing-decision log.
//!
//! The static manifests in `opencoordex-spec` are the source of truth for
//! filing; this module is the runtime mirror built from [`ProviderConfig`]:
//! which `model@provider` pairs the gateway may route to, with version /
//! snapshot / parameters / effective date. Anything undeclared is exported
//! as `"unknown"` — never invented.
//!
//! Every routing decision is recorded with its `model_ref` and can be
//! appended to a JSONL file ([`DecisionLog`]). A record without a model
//! reference is rejected before anything touches disk, and the log loader
//! rejects such lines on read as well.
//!
//! JSON shapes intentionally match `opencoordex-spec::model_inventory`
//! (`opencoordex.model-inventory/v1`, `opencoordex.routing-decision/v1`)
//! so the filing package can merge both sources.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::ProviderConfig;

/// Marker for undeclared metadata. Exported verbatim; never guessed.
pub const UNKNOWN: &str = "unknown";

/// Schema tag for the catalog export (mirrors the spec inventory schema).
pub const CATALOG_SCHEMA: &str = "opencoordex.model-inventory/v1";

/// Schema tag for one routing-decision record (mirrors the spec schema).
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

/// Split a `model@provider` reference. Accepts the legacy `provider:model`
/// key form on input and normalises it; returns `None` when neither shape
/// parses.
pub fn parse_model_ref(value: &str) -> Option<(String, String)> {
    if let Some((model, provider)) = value.split_once('@') {
        if !model.is_empty() && !provider.is_empty() && !provider.contains('@') {
            return Some((model.to_string(), provider.to_string()));
        }
        return None;
    }
    if let Some((provider, model)) = value.split_once(':') {
        if !model.is_empty() && !provider.is_empty() && !model.contains(':') {
            return Some((model.to_string(), provider.to_string()));
        }
    }
    None
}

/// Canonicalise a routing key to `model@provider`. Legacy `provider:model`
/// keys are converted; anything unparseable is returned unchanged so the
/// caller — not this helper — decides how to fail.
pub fn canonical_ref(key: &str) -> String {
    match parse_model_ref(key) {
        Some((model, provider)) => model_ref(&model, &provider),
        None => key.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------

/// One auditable row of the runtime catalog.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CatalogEntry {
    /// Canonical reference, `model@provider`.
    pub model_ref: String,
    pub model: String,
    pub provider: String,
    /// Model-level metadata; `"unknown"` when the config says nothing.
    pub model_version: String,
    pub snapshot: String,
    pub parameters: String,
    pub effective_from: String,
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
}

/// Runtime registry of every routable `model@provider` pair.
#[derive(Debug, Clone, Default)]
pub struct ModelCatalog {
    entries: BTreeMap<String, CatalogEntry>,
}

impl ModelCatalog {
    /// Build from a gateway provider config. Entries are keyed by
    /// `model@provider`, so two providers serving the same model id stay
    /// distinct rows instead of collapsing into one ambiguous name.
    pub fn from_config(config: &ProviderConfig) -> Self {
        let mut entries = BTreeMap::new();
        for provider in &config.providers {
            for model in &provider.models {
                let entry = CatalogEntry {
                    model_ref: model_ref(&model.id, &provider.name),
                    model: model.id.clone(),
                    provider: provider.name.clone(),
                    model_version: or_unknown(&model.version),
                    snapshot: or_unknown(&model.snapshot),
                    parameters: or_unknown(&model.parameters),
                    effective_from: or_unknown(&model.effective_from),
                    capabilities: model.capabilities.clone(),
                    max_tokens: model.max_tokens,
                };
                entries.insert(entry.model_ref.clone(), entry);
            }
        }
        Self { entries }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, model_ref: &str) -> Option<&CatalogEntry> {
        let key = canonical_ref(model_ref);
        self.entries
            .get(&key)
            .or_else(|| self.entries.get(model_ref))
    }

    pub fn entries(&self) -> Vec<&CatalogEntry> {
        self.entries.values().collect()
    }

    /// Stable pretty JSON for the filing package (sorted keys, sorted rows).
    pub fn to_json(&self) -> String {
        let payload = serde_json::json!({
            "schema": CATALOG_SCHEMA,
            "entries": self.entries.values().collect::<Vec<_>>(),
        });
        serde_json::to_string_pretty(&payload).unwrap_or_default()
    }

    pub fn write_to(&self, path: &Path) -> Result<(), String> {
        std::fs::write(path, self.to_json()).map_err(|e| format!("{}: {e}", path.display()))
    }
}

// ---------------------------------------------------------------------------
// Routing decisions (落盘可查)
// ---------------------------------------------------------------------------

/// One routing/call decision. `model_ref` (`model@provider`) is mandatory.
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

    /// Build from a legacy `provider:model` routing key (e.g. the tier
    /// mapping); the stored `model_ref` is always the canonical
    /// `model@provider` form.
    pub fn from_routing_key(
        decision_id: impl Into<String>,
        routing_key: &str,
    ) -> Result<Self, String> {
        match parse_model_ref(routing_key) {
            Some((model, provider)) => Ok(Self::new(decision_id, model, provider)),
            None => Err(format!("decision: bad model reference {routing_key:?}")),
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
        if self.model.trim().is_empty()
            || self.provider.trim().is_empty()
            || self.model_ref.trim().is_empty()
        {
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

/// Append-only JSONL log of routing decisions on disk.
#[derive(Debug, Clone)]
pub struct DecisionLog {
    path: PathBuf,
}

impl DecisionLog {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Validate then append one decision as a single JSON line.
    pub fn append(&self, decision: &RoutingDecision) -> Result<(), String> {
        decision.validate()?;
        let mut line = serde_json::to_string(decision).map_err(|e| format!("decision: {e}"))?;
        line.push('\n');
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("{}: {e}", self.path.display()))?;
            }
        }
        use std::fs::OpenOptions;
        use std::io::Write;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        f.write_all(line.as_bytes())
            .and_then(|_| f.flush())
            .map_err(|e| format!("{}: {e}", self.path.display()))
    }

    /// Read back every decision. A line without a model reference fails the
    /// whole load — an unattributed routing decision must not slip through.
    pub fn load(&self) -> Result<Vec<RoutingDecision>, String> {
        let text = std::fs::read_to_string(&self.path)
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        let mut out = Vec::new();
        for (i, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let d: RoutingDecision = serde_json::from_str(line)
                .map_err(|e| format!("{} line {}: {e}", self.path.display(), i + 1))?;
            d.validate()
                .map_err(|e| format!("{} line {}: {e}", self.path.display(), i + 1))?;
            out.push(d);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ModelDefinition, ProviderDefinition};

    fn sample_config() -> ProviderConfig {
        ProviderConfig {
            providers: vec![ProviderDefinition {
                name: "openai".to_string(),
                base_url: None,
                api_key: None,
                models: vec![
                    ModelDefinition {
                        id: "gpt-4o".to_string(),
                        cost_in: None,
                        cost_out: None,
                        capabilities: vec!["chat".to_string()],
                        max_tokens: Some(128_000),
                        version: Some("2026-01-15".to_string()),
                        snapshot: Some("snap-20260115".to_string()),
                        parameters: Some("70B".to_string()),
                        effective_from: Some("2026-01-15".to_string()),
                    },
                    ModelDefinition {
                        id: "tiny-mock".to_string(),
                        cost_in: None,
                        cost_out: None,
                        capabilities: vec![],
                        max_tokens: None,
                        version: None,
                        snapshot: None,
                        parameters: None,
                        effective_from: None,
                    },
                ],
            }],
            ..Default::default()
        }
    }

    #[test]
    fn unknown_fields_are_unknown_not_invented() {
        let catalog = ModelCatalog::from_config(&sample_config());
        assert_eq!(catalog.len(), 2);
        let bare = catalog.get("tiny-mock@openai").expect("bare entry");
        assert_eq!(bare.model_version, UNKNOWN);
        assert_eq!(bare.snapshot, UNKNOWN);
        assert_eq!(bare.parameters, UNKNOWN);
        assert_eq!(bare.effective_from, UNKNOWN);
        for v in [
            &bare.model_version,
            &bare.snapshot,
            &bare.parameters,
            &bare.effective_from,
        ] {
            assert!(!v.is_empty(), "must be explicit unknown, not blank");
        }
    }

    #[test]
    fn decision_without_model_ref_is_rejected() {
        let mut d = RoutingDecision::new("d1", "gpt-4o", "openai");
        d.model_ref = String::new();
        assert!(d.validate().is_err());
        let bad = RoutingDecision::from_routing_key("d2", "");
        assert!(bad.is_err());
        // legacy provider:model keys are accepted and canonicalised
        let legacy = RoutingDecision::from_routing_key("d3", "openai:gpt-4o").unwrap();
        assert_eq!(legacy.model_ref, "gpt-4o@openai");
        assert!(legacy.validate().is_ok());
    }

    #[test]
    fn decision_log_roundtrip_and_missing_ref_fails() {
        let dir =
            std::env::temp_dir().join(format!("ocx-model-catalog-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("decisions.jsonl");
        let _ = std::fs::remove_file(&path);
        let log = DecisionLog::new(&path);
        let d = RoutingDecision::new("d1", "gpt-4o", "openai").with_tier("standard");
        log.append(&d).unwrap();
        let back = log.load().unwrap();
        assert_eq!(back, vec![d]);

        // A line without a model reference must fail the load.
        std::fs::write(&path, "{\"schema\":\"opencoordex.routing-decision/v1\",\"decision_id\":\"x\",\"model\":\"\",\"provider\":\"openai\",\"model_ref\":\"\"}\n")
            .unwrap();
        assert!(log.load().is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn export_is_stable() {
        let catalog = ModelCatalog::from_config(&sample_config());
        let a = catalog.to_json();
        let b = ModelCatalog::from_config(&sample_config()).to_json();
        assert_eq!(a, b);
        let value: serde_json::Value = serde_json::from_str(&a).unwrap();
        assert_eq!(value["schema"], CATALOG_SCHEMA);
        let refs: Vec<&str> = value["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["model_ref"].as_str().unwrap())
            .collect();
        let mut sorted = refs.clone();
        sorted.sort_unstable();
        assert_eq!(refs, sorted);
        assert!(a.contains("\"unknown\""));
    }
}
