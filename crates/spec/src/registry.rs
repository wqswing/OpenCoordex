//! Integration registry: the declared catalogue of models, tools, data
//! sources, triggers, sinks and identity providers.
//!
//! Before this module, "which models do we support and what do they cost" was
//! a hardcoded table in `pricing.rs` plus a paragraph of README. That is a
//! policy that cannot be reviewed, diffed, or owned by anyone but the
//! developer. Now it is a directory of manifests: parse, validate, and the
//! resulting catalogue is what the runner prices against.
//!
//! Design rules:
//!
//! * **Duplicates are errors, not last-wins.** Two manifests claiming the same
//!   `id` means the deployment is ambiguous; refuse to guess.
//! * **A broken manifest fails the whole load.** Silently skipping it would
//!   mean the model you think you configured is not there.
//! * **Nothing is implied.** A model with no `price` has no price; it is not
//!   "free" and it is not "the built-in default".

use std::collections::BTreeMap;
use std::path::Path;

use crate::manifest::{self, Manifest};
use crate::pricing::Price;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadError {
    pub source: String,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
pub struct Registry {
    pub manifests: Vec<Manifest>,
    /// Parse and validation failures, kept so a caller can print them all
    /// instead of dying on the first bad file.
    pub errors: Vec<LoadError>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ModelEntry {
    pub provider: String,
    pub model: String,
    pub residency: Vec<String>,
    pub price: Option<Price>,
    /// Integration version that declares this model.
    pub provider_version: String,
    /// Model-level metadata, `None` means unknown (never guessed).
    pub model_version: Option<String>,
    pub snapshot: Option<String>,
    pub parameters: Option<String>,
    pub effective_from: Option<String>,
    pub context: Option<String>,
}

impl Registry {
    /// Load every `*.yaml` / `*.yml` / `*.json` in `dir`.
    pub fn load_dir(dir: &Path) -> Self {
        let mut registry = Registry::default();
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(e) => {
                registry.errors.push(LoadError {
                    source: dir.display().to_string(),
                    message: e.to_string(),
                });
                return registry;
            }
        };

        let mut paths: Vec<_> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                matches!(
                    p.extension().and_then(|e| e.to_str()),
                    Some("yaml") | Some("yml") | Some("json")
                )
            })
            .collect();
        paths.sort();

        for path in paths {
            let source = path.display().to_string();
            match std::fs::read_to_string(&path) {
                Ok(text) => match manifest::parse(&text) {
                    Ok(m) => registry.manifests.push(m),
                    Err(e) => registry.errors.push(LoadError { source, message: e }),
                },
                Err(e) => registry.errors.push(LoadError {
                    source,
                    message: e.to_string(),
                }),
            }
        }

        registry.manifests.sort_by(|a, b| {
            a.kind
                .cmp(&b.kind)
                .then_with(|| a.id.cmp(&b.id))
                .then_with(|| a.version.cmp(&b.version))
        });

        for m in &registry.manifests {
            for err in manifest::check(m) {
                registry.errors.push(LoadError {
                    source: format!("{}@{}", m.id, m.version),
                    message: err,
                });
            }
        }
        for dup in registry.duplicates() {
            registry.errors.push(LoadError {
                source: dup.clone(),
                message: format!("duplicate integration id {dup:?}"),
            });
        }

        registry
    }

    /// Build a registry from in-memory documents (tests, embedding).
    pub fn from_documents(docs: &[(&str, &str)]) -> Self {
        let mut registry = Registry::default();
        for (source, text) in docs {
            match manifest::parse(text) {
                Ok(m) => registry.manifests.push(m),
                Err(e) => registry.errors.push(LoadError {
                    source: (*source).to_string(),
                    message: e,
                }),
            }
        }
        for m in &registry.manifests {
            for err in manifest::check(m) {
                registry.errors.push(LoadError {
                    source: format!("{}@{}", m.id, m.version),
                    message: err,
                });
            }
        }
        for dup in registry.duplicates() {
            registry.errors.push(LoadError {
                source: dup.clone(),
                message: format!("duplicate integration id {dup:?}"),
            });
        }
        registry
    }

    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }

    pub fn by_kind(&self, kind: &str) -> Vec<&Manifest> {
        self.manifests.iter().filter(|m| m.kind == kind).collect()
    }

    /// Every declared model, in manifest order.
    pub fn models(&self) -> Vec<ModelEntry> {
        let mut out = Vec::new();
        for m in self.manifests.iter().filter(|m| m.kind == "model_provider") {
            for model in &m.models {
                let price = model.price.as_ref().and_then(|p| {
                    if p.unit == "usd_per_mtok" {
                        Some(Price {
                            input_per_mtok: p.input,
                            output_per_mtok: p.output,
                        })
                    } else {
                        None
                    }
                });
                out.push(ModelEntry {
                    provider: m.id.clone(),
                    model: model.id.clone(),
                    residency: m.residency.clone(),
                    price,
                    provider_version: m.version.clone(),
                    model_version: model.version.clone(),
                    snapshot: model.snapshot.clone(),
                    parameters: model.parameters.clone(),
                    effective_from: model.effective_from.clone(),
                    context: model.context.clone(),
                });
            }
        }
        out
    }

    /// Price for a model id, first declaration wins (duplicates are errors).
    pub fn price(&self, model_id: &str) -> Option<Price> {
        self.models()
            .into_iter()
            .find(|e| e.model == model_id)
            .and_then(|e| e.price)
    }

    /// Model id → price, for the runner and the ledger.
    pub fn price_map(&self) -> BTreeMap<String, Price> {
        let mut map = BTreeMap::new();
        for entry in self.models() {
            if let Some(price) = entry.price {
                map.entry(entry.model).or_insert(price);
            }
        }
        map
    }

    /// Which providers declare this model.
    pub fn providers_for(&self, model_id: &str) -> Vec<String> {
        let mut out: Vec<String> = self
            .models()
            .into_iter()
            .filter(|e| e.model == model_id)
            .map(|e| e.provider)
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// Integration ids declared more than once.
    pub fn duplicates(&self) -> Vec<String> {
        let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
        for m in &self.manifests {
            *seen.entry(m.id.as_str()).or_insert(0) += 1;
        }
        seen.into_iter()
            .filter(|(_, n)| *n > 1)
            .map(|(id, _)| id.to_string())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    price: {input: 2.5, output: 10.0, unit: usd_per_mtok}
conformance: conformance/openai.yaml
"#;

    const MCP: &str = r#"
kind: tool_server
id: fs_tools
version: "1.0.0"
protocol: mcp-stdio
residency: [local]
capabilities: [tools.list]
conformance: conformance/mcp.yaml
"#;

    #[test]
    fn loads_and_indexes_models() {
        let reg = Registry::from_documents(&[("openai.yaml", OPENAI), ("mcp.yaml", MCP)]);
        assert!(reg.is_ok(), "{:?}", reg.errors);
        assert_eq!(reg.by_kind("model_provider").len(), 1);
        assert_eq!(reg.by_kind("tool_server").len(), 1);
        let price = reg.price("gpt-4o").expect("gpt-4o price");
        assert_eq!(price.input_per_mtok, 2.5);
        assert_eq!(reg.providers_for("gpt-4o"), vec!["openai_eu"]);
    }

    #[test]
    fn duplicate_ids_are_errors_not_last_wins() {
        let reg = Registry::from_documents(&[("a.yaml", OPENAI), ("b.yaml", OPENAI)]);
        assert!(!reg.is_ok());
        assert!(reg
            .errors
            .iter()
            .any(|e| e.message.contains("duplicate integration id")));
    }

    #[test]
    fn a_broken_manifest_fails_the_load() {
        let reg = Registry::from_documents(&[("bad.yaml", "kind: nope\n")]);
        assert!(!reg.is_ok());
    }

    #[test]
    fn unknown_price_unit_is_not_guessed() {
        let doc = OPENAI.replace("usd_per_mtok", "usd_per_ktok");
        let reg = Registry::from_documents(&[("openai.yaml", &doc)]);
        // manifest::check rejects the unit outright
        assert!(!reg.is_ok());
        assert!(reg.price("gpt-4o").is_none());
    }

    #[test]
    fn price_map_is_stable() {
        let reg = Registry::from_documents(&[("openai.yaml", OPENAI)]);
        let map = reg.price_map();
        assert_eq!(map.len(), 1);
        assert_eq!(map["gpt-4o"].output_per_mtok, 10.0);
    }
}
