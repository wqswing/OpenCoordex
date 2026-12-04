//! Integration manifest (A4): the declarative support matrix.
//!
//! A workflow spec says *what* an agent may do; an integration manifest says
//! *which outside systems* it may do it against. Keeping that list in YAML
//! instead of an `if kind == "openai"` ladder gives compliance, sales and
//! engineering one artifact to diff, sign and audit.
//!
//! Two stages, deliberately separate:
//!
//! 1. [`parse`] enforces **shape**. Unknown fields are rejected, so a typo
//!    (`residancy`) fails loudly instead of silently widening the residency
//!    boundary to "unspecified".
//! 2. [`check`] enforces **semantics**: enumerated kinds/protocols, legal
//!    kind × protocol pairs, id and semver grammar, residency, model prices
//!    and the conformance suite a `tool_server` must point at.
//!
//! `check` returns every error it finds as a plain `String`; an empty vector
//! means the manifest is acceptable. Errors are prefixed with the offending
//! field (`kind:`, `models[0].price.unit:`) so a CI log is actionable without
//! re-reading the document.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Integration kinds accepted by integrations-v1.
pub const KINDS: [&str; 6] = [
    "model_provider",
    "tool_server",
    "data_source",
    "trigger",
    "sink",
    "identity_provider",
];

/// Protocol families accepted by integrations-v1.
pub const PROTOCOLS: [&str; 8] = [
    "openai-compatible",
    "anthropic",
    "mcp-stdio",
    "mcp-sse",
    "http-webhook",
    "sql",
    "ldap",
    "siem",
];

/// The only legal `price.unit` in v1.
pub const PRICE_UNIT: &str = "usd_per_mtok";

const ID_RULE: &str = "^[a-z][a-z0-9_]{0,63}$";
const CAPABILITY_RULE: &str = "^[a-z][a-z0-9_.:-]{0,63}$";

/// A declared integration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// One of [`KINDS`].
    pub kind: String,
    /// Stable machine identifier, `^[a-z][a-z0-9_]{0,63}$`.
    pub id: String,
    /// Semver of this integration declaration.
    pub version: String,
    /// One of [`PROTOCOLS`], constrained by `kind`.
    pub protocol: String,
    /// HTTP(S)/LDAP URL, SQL connection string, or stdio command.
    pub endpoint: Option<String>,
    /// Data-residency regions: lowercase ISO 3166-1 alpha-2, or `*`.
    pub residency: Vec<String>,
    /// Capabilities exposed by this integration (tool names, event types…).
    pub capabilities: Vec<String>,
    /// Model catalogue; mandatory only for `model_provider`. Other kinds omit
    /// it entirely rather than being forced to write `models: []`.
    #[serde(default)]
    pub models: Vec<ModelDecl>,
    /// Relative path to the conformance suite; mandatory for `tool_server`.
    pub conformance: Option<String>,
}

/// One model offered by a `model_provider`.
///
/// `version` / `snapshot` / `parameters` / `effective_from` are optional so
/// manifests written before the model-inventory MVP keep parsing. Anything
/// absent is reported as `"unknown"` by the inventory export — never guessed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelDecl {
    pub id: String,
    /// Human-facing context window, e.g. `128k`.
    pub context: Option<String>,
    /// Cost declaration; absent means "price not published".
    pub price: Option<PriceDecl>,
    /// Model version (e.g. `2026-01-15`). Absent means unknown.
    #[serde(default)]
    pub version: Option<String>,
    /// Deployment snapshot / checkpoint id. Absent means unknown.
    #[serde(default)]
    pub snapshot: Option<String>,
    /// Parameter scale or inference profile (e.g. `70B`). Absent means unknown.
    #[serde(default)]
    pub parameters: Option<String>,
    /// Effective date `YYYY-MM-DD`. Absent means unknown.
    #[serde(default)]
    pub effective_from: Option<String>,
}

/// Price in USD per one million tokens.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriceDecl {
    pub input: f64,
    pub output: f64,
    /// Must be `usd_per_mtok`.
    pub unit: String,
}

/// Parse a manifest. Shape only; call [`check`] for semantic validation.
pub fn parse(text: &str) -> Result<Manifest, String> {
    serde_yaml::from_str::<Manifest>(text).map_err(|e| format!("manifest: invalid document: {e}"))
}

/// Validate a parsed manifest. Returns only errors; empty means accepted.
pub fn check(m: &Manifest) -> Vec<String> {
    let mut errs = Vec::new();

    let kind_ok = KINDS.contains(&m.kind.as_str());
    if !kind_ok {
        errs.push(format!(
            "kind: {:?} is not a known integration kind (expected one of: {})",
            m.kind,
            KINDS.join(", ")
        ));
    }

    let protocol_ok = PROTOCOLS.contains(&m.protocol.as_str());
    if !protocol_ok {
        errs.push(format!(
            "protocol: {:?} is not a known protocol (expected one of: {})",
            m.protocol,
            PROTOCOLS.join(", ")
        ));
    }

    if kind_ok && protocol_ok {
        let allowed = allowed_protocols(&m.kind);
        if !allowed.contains(&m.protocol.as_str()) {
            errs.push(format!(
                "protocol: {:?} is not allowed for kind {:?} (allowed: {})",
                m.protocol,
                m.kind,
                allowed.join(", ")
            ));
        }
    }

    if !is_manifest_id(&m.id) {
        errs.push(format!("id: {:?} must match {ID_RULE}", m.id));
    }

    if !is_semver(&m.version) {
        errs.push(format!(
            "version: {:?} is not valid semver (MAJOR.MINOR.PATCH[-pre][+build])",
            m.version
        ));
    }

    check_endpoint(m, protocol_ok, &mut errs);
    check_residency(m, &mut errs);
    check_capabilities(m, &mut errs);
    check_models(m, kind_ok, &mut errs);
    check_conformance(m, &mut errs);

    errs
}

fn allowed_protocols(kind: &str) -> &'static [&'static str] {
    match kind {
        "model_provider" => &["openai-compatible", "anthropic"],
        "tool_server" => &["mcp-stdio", "mcp-sse"],
        "data_source" => &["sql"],
        "trigger" => &["http-webhook"],
        "sink" => &["http-webhook", "siem"],
        "identity_provider" => &["ldap"],
        _ => &[],
    }
}

fn check_endpoint(m: &Manifest, protocol_ok: bool, errs: &mut Vec<String>) {
    if protocol_ok && m.protocol != "mcp-stdio" && m.endpoint.is_none() {
        errs.push(format!("endpoint: required for protocol {:?}", m.protocol));
    }

    let Some(endpoint) = &m.endpoint else {
        return;
    };

    if endpoint.trim().is_empty() || endpoint.trim() != endpoint {
        errs.push("endpoint: must be a non-empty string without surrounding whitespace".into());
        return;
    }

    let wants_http = matches!(
        m.protocol.as_str(),
        "openai-compatible" | "anthropic" | "mcp-sse" | "http-webhook"
    );
    if wants_http && !is_http_url(endpoint) {
        errs.push(format!(
            "endpoint: {:?} must be an absolute http(s) URL for protocol {:?}",
            endpoint, m.protocol
        ));
    }

    if m.protocol == "ldap" && !is_ldap_url(endpoint) {
        errs.push(format!(
            "endpoint: {:?} must be an absolute ldap(s) URL for protocol \"ldap\"",
            endpoint
        ));
    }
}

fn check_residency(m: &Manifest, errs: &mut Vec<String>) {
    if m.residency.is_empty() {
        errs.push("residency: must declare at least one region (or \"*\" for any)".into());
    }

    let mut seen = BTreeSet::new();
    for region in &m.residency {
        if !is_region(region) {
            errs.push(format!(
                "residency: {:?} is not a region code (lowercase ISO 3166-1 alpha-2, or \"*\")",
                region
            ));
        }
        if !seen.insert(region.as_str()) {
            errs.push(format!("residency: duplicate region {:?}", region));
        }
    }
}

fn check_capabilities(m: &Manifest, errs: &mut Vec<String>) {
    let mut seen = BTreeSet::new();
    for capability in &m.capabilities {
        if !is_capability(capability) {
            errs.push(format!(
                "capabilities: {:?} must match {CAPABILITY_RULE}",
                capability
            ));
        }
        if !seen.insert(capability.as_str()) {
            errs.push(format!(
                "capabilities: duplicate capability {:?}",
                capability
            ));
        }
    }
}

fn check_models(m: &Manifest, kind_ok: bool, errs: &mut Vec<String>) {
    if kind_ok {
        if m.kind == "model_provider" && m.models.is_empty() {
            errs.push("models: model_provider must declare at least one model".into());
        }
        if m.kind != "model_provider" && !m.models.is_empty() {
            errs.push(format!(
                "models: only model_provider may declare models (kind is {:?})",
                m.kind
            ));
        }
    }

    let mut seen = BTreeSet::new();
    for (i, model) in m.models.iter().enumerate() {
        if !is_model_id(&model.id) {
            errs.push(format!(
                "models[{i}].id: {:?} must be non-empty, at most 128 chars, without whitespace",
                model.id
            ));
        }
        if !seen.insert(model.id.as_str()) {
            errs.push(format!("models: duplicate model id {:?}", model.id));
        }

        if let Some(context) = &model.context {
            if context.trim().is_empty() || context.trim() != context {
                errs.push(format!(
                    "models[{i}].context: must be a non-empty string without surrounding whitespace"
                ));
            }
        }

        check_model_meta(&model.version, &format!("models[{i}].version"), errs);
        check_model_meta(&model.snapshot, &format!("models[{i}].snapshot"), errs);
        check_model_meta(&model.parameters, &format!("models[{i}].parameters"), errs);
        if let Some(date) = &model.effective_from {
            if !is_effective_date(date) {
                errs.push(format!(
                    "models[{i}].effective_from: {date:?} must be YYYY-MM-DD"
                ));
            }
        }

        let Some(price) = &model.price else {
            continue;
        };
        if price.unit != PRICE_UNIT {
            errs.push(format!(
                "models[{i}].price.unit: must be {PRICE_UNIT:?}, got {:?}",
                price.unit
            ));
        }
        if !price.input.is_finite() || price.input < 0.0 {
            errs.push(format!(
                "models[{i}].price.input: must be a finite non-negative number"
            ));
        }
        if !price.output.is_finite() || price.output < 0.0 {
            errs.push(format!(
                "models[{i}].price.output: must be a finite non-negative number"
            ));
        }
    }
}

fn check_conformance(m: &Manifest, errs: &mut Vec<String>) {
    match &m.conformance {
        None => {
            if m.kind == "tool_server" {
                errs.push("conformance: tool_server must declare a conformance suite path".into());
            }
        }
        Some(path) => {
            if !is_conformance_path(path) {
                errs.push(format!(
                    "conformance: {:?} must be a repository-relative path without \".\" or \"..\" segments",
                    path
                ));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Grammar helpers
// ---------------------------------------------------------------------------

fn is_manifest_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    matches!(bytes.first(), Some(b) if b.is_ascii_lowercase())
        && (1..=64).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

/// A residency is an ISO 3166-1 alpha-2 region, `*` for "anywhere", or
/// `local` for integrations that never leave the host (stdio tools, embedded
/// databases). `local` is not a country; it is a stronger claim than any
/// region, and conflating it with "unspecified" would be a downgrade.
fn is_region(region: &str) -> bool {
    region == "*"
        || region == "local"
        || (region.len() == 2 && region.bytes().all(|b| b.is_ascii_lowercase()))
}

fn is_capability(capability: &str) -> bool {
    let mut chars = capability.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase())
        && capability.len() <= 64
        && chars.all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-' | '.' | ':')
        })
}

fn is_model_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && !id.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Optional model metadata: absent is fine (inventory reports `unknown`),
/// present must be a non-empty token without surrounding whitespace.
fn check_model_meta(value: &Option<String>, field: &str, errs: &mut Vec<String>) {
    if let Some(v) = value {
        if v.is_empty() || v.len() > 128 || v.trim() != v {
            errs.push(format!(
                "{field}: must be a non-empty string without surrounding whitespace"
            ));
        }
    }
}

/// Effective date `YYYY-MM-DD` with a basic month/day range check.
fn is_effective_date(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    for (i, c) in b.iter().enumerate() {
        if i == 4 || i == 7 {
            continue;
        }
        if !c.is_ascii_digit() {
            return false;
        }
    }
    let month: u32 = value[5..7].parse().unwrap_or(0);
    let day: u32 = value[8..10].parse().unwrap_or(0);
    (1..=12).contains(&month) && (1..=31).contains(&day)
}

fn is_conformance_path(path: &str) -> bool {
    !path.is_empty()
        && path.trim() == path
        && !path.starts_with('/')
        && !path.contains('\\')
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

fn is_http_url(value: &str) -> bool {
    let rest = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"));
    matches!(rest, Some(r) if !r.is_empty() && !r.chars().any(char::is_whitespace))
}

fn is_ldap_url(value: &str) -> bool {
    let rest = value
        .strip_prefix("ldaps://")
        .or_else(|| value.strip_prefix("ldap://"));
    matches!(rest, Some(r) if !r.is_empty() && !r.chars().any(char::is_whitespace))
}

/// Semver 2.0.0: three numeric components, optional prerelease and build.
fn is_semver(version: &str) -> bool {
    if version.is_empty() || version.trim() != version {
        return false;
    }

    let without_build = match version.split_once('+') {
        Some((head, build)) => {
            if !valid_identifiers(build, true) {
                return false;
            }
            head
        }
        None => version,
    };

    let core = match without_build.split_once('-') {
        Some((head, prerelease)) => {
            if !valid_identifiers(prerelease, false) {
                return false;
            }
            head
        }
        None => without_build,
    };

    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3 && parts.iter().all(|part| is_numeric_identifier(part))
}

fn is_numeric_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|b| b.is_ascii_digit())
        && (value.len() == 1 || !value.starts_with('0'))
}

fn valid_identifiers(value: &str, allow_numeric_leading_zero: bool) -> bool {
    if value.is_empty() {
        return false;
    }
    value.split('.').all(|ident| {
        !ident.is_empty()
            && ident
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && (allow_numeric_leading_zero
                || !ident.bytes().all(|b| b.is_ascii_digit())
                || ident.len() == 1
                || !ident.starts_with('0'))
    })
}
