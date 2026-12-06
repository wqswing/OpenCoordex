//! `opencoordex/v1` workflow spec — parser, static validator, planner, digest.
//!
//! This crate is the reference implementation of `docs/spec/workflow-v1.md`.
//! It is deliberately dependency-light and has no async runtime: a workflow
//! definition must be checkable in CI and on an air-gapped laptop, long before
//! any agent executes it.
//!
//! Three guarantees are enforced here (see spec §7):
//!
//! 1. **Shape** — typed parse; unknown fields are rejected so a typo like
//!    `effetcs` fails loudly instead of silently dropping a security control.
//! 2. **Graph** — dangling edges, unreachable nodes, missing terminals,
//!    unbounded cycles, parallel branches that never converge.
//! 3. **Control** — every `gate` has approvers and a timeout policy, every
//!    `task` declares effects, every `loop` has a hard iteration cap.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub mod anchor;
pub mod audit;
pub mod canonical;
pub mod diff;
pub mod egress;
pub mod exec;
pub mod expr;
pub mod journal;
pub mod manifest;
pub mod model_inventory;
pub mod otel;
pub mod pricing;
pub mod provider;
pub mod registry;
pub mod replay;
pub mod sign;

pub const API_VERSION: &str = "opencoordex/v1";

// ---------------------------------------------------------------------------
// Document
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Workflow {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub kind: String,
    pub metadata: Metadata,
    pub spec: Spec,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub id: String,
    pub name: String,
    pub version: String,
    pub owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    pub start: String,
    pub nodes: Vec<Node>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<InputSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<Limits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<Policy>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct InputSpec {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<String>,
    #[serde(
        rename = "maxParallel",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub max_parallel: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget: Option<Budget>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usd: Option<f64>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(
        rename = "defaultLlmTier",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub default_llm_tier: Option<String>,
    #[serde(rename = "dataScope", default, skip_serializing_if = "Vec::is_empty")]
    pub data_scope: Vec<String>,
    #[serde(
        rename = "requireApprovalFor",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub require_approval_for: Vec<String>,
    #[serde(
        rename = "allowedModels",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub allowed_models: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Retries {
    pub max: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backoff: Option<String>,
    #[serde(rename = "retryOn", default, skip_serializing_if = "Vec::is_empty")]
    pub retry_on: Vec<String>,
}

// ---------------------------------------------------------------------------
// Edges
// ---------------------------------------------------------------------------

/// An edge is either a bare node id or a mapping with `to`.
///
/// Deserialization is written by hand on purpose: `#[serde(untagged)]` on a
/// struct will happily accept a *sequence* and bind its elements to fields
/// positionally, so `next: [a, b]` silently becomes `{to: a, when: b}`.
/// That bug is invisible until a branch disappears from the graph.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(untagged)]
pub enum Edge {
    Target(String),
    Conditional(ConditionalEdge),
}

impl<'de> Deserialize<'de> for Edge {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        match value {
            serde_json::Value::String(s) => Ok(Edge::Target(s)),
            value @ serde_json::Value::Object(_) => serde_json::from_value(value)
                .map(Edge::Conditional)
                .map_err(serde::de::Error::custom),
            other => Err(serde::de::Error::custom(format!(
                "edge must be a node id or a mapping with `to`, got {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ConditionalEdge {
    pub to: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl Edge {
    pub fn target(&self) -> &str {
        match self {
            Edge::Target(t) => t,
            Edge::Conditional(c) => &c.to,
        }
    }
    pub fn condition(&self) -> Option<&str> {
        match self {
            Edge::Target(_) => None,
            Edge::Conditional(c) => c.when.as_deref(),
        }
    }
    pub fn label(&self) -> Option<&str> {
        match self {
            Edge::Target(_) => None,
            Edge::Conditional(c) => c.label.as_deref(),
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(untagged)]
pub enum Next {
    Single(Edge),
    Many(Vec<Edge>),
}

impl<'de> Deserialize<'de> for Next {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = serde_json::Value::deserialize(deserializer)?;
        match value {
            serde_json::Value::Array(items) => items
                .into_iter()
                .map(|item| serde_json::from_value::<Edge>(item).map_err(serde::de::Error::custom))
                .collect::<Result<Vec<_>, _>>()
                .map(Next::Many),
            other => serde_json::from_value::<Edge>(other)
                .map(Next::Single)
                .map_err(serde::de::Error::custom),
        }
    }
}

impl Next {
    pub fn edges(&self) -> Vec<&Edge> {
        match self {
            Next::Single(e) => vec![e],
            Next::Many(v) => v.iter().collect(),
        }
    }
}

// ---------------------------------------------------------------------------
// Nodes
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Node {
    Task(TaskNode),
    Gate(GateNode),
    Join(JoinNode),
    Loop(LoopNode),
    Terminal(TerminalNode),
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TaskNode {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retries: Option<Retries>,
    #[serde(rename = "dataClass", default, skip_serializing_if = "Option::is_none")]
    pub data_class: Option<String>,
    pub next: Next,
    pub uses: String,
    #[serde(rename = "with", default, skip_serializing_if = "Option::is_none")]
    pub with: Option<BTreeMap<String, serde_json::Value>>,
    pub effects: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability: Option<BTreeMap<String, String>>,
    #[serde(rename = "onError", default, skip_serializing_if = "Option::is_none")]
    pub on_error: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GateNode {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retries: Option<Retries>,
    #[serde(rename = "dataClass", default, skip_serializing_if = "Option::is_none")]
    pub data_class: Option<String>,
    pub next: Next,
    pub approvers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quorum: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sla: Option<String>,
    #[serde(rename = "onTimeout")]
    pub on_timeout: String,
    #[serde(
        rename = "separationOfDuty",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub separation_of_duty: Option<bool>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct JoinNode {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retries: Option<Retries>,
    #[serde(rename = "dataClass", default, skip_serializing_if = "Option::is_none")]
    pub data_class: Option<String>,
    pub next: Next,
    #[serde(rename = "waitFor")]
    pub wait_for: Vec<String>,
    #[serde(
        rename = "joinPolicy",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub join_policy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub k: Option<u32>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LoopNode {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retries: Option<Retries>,
    #[serde(rename = "dataClass", default, skip_serializing_if = "Option::is_none")]
    pub data_class: Option<String>,
    pub next: Next,
    pub over: String,
    pub body: Vec<String>,
    #[serde(rename = "maxIterations")]
    pub max_iterations: u32,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TerminalNode {
    pub id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retries: Option<Retries>,
    #[serde(rename = "dataClass", default, skip_serializing_if = "Option::is_none")]
    pub data_class: Option<String>,
    pub outcome: String,
}

impl Node {
    pub fn id(&self) -> &str {
        match self {
            Node::Task(n) => &n.id,
            Node::Gate(n) => &n.id,
            Node::Join(n) => &n.id,
            Node::Loop(n) => &n.id,
            Node::Terminal(n) => &n.id,
        }
    }

    pub fn title(&self) -> &str {
        match self {
            Node::Task(n) => &n.title,
            Node::Gate(n) => &n.title,
            Node::Join(n) => &n.title,
            Node::Loop(n) => &n.title,
            Node::Terminal(n) => &n.title,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Node::Task(_) => "task",
            Node::Gate(_) => "gate",
            Node::Join(_) => "join",
            Node::Loop(_) => "loop",
            Node::Terminal(_) => "terminal",
        }
    }

    pub fn next(&self) -> Option<&Next> {
        match self {
            Node::Task(n) => Some(&n.next),
            Node::Gate(n) => Some(&n.next),
            Node::Join(n) => Some(&n.next),
            Node::Loop(n) => Some(&n.next),
            Node::Terminal(_) => None,
        }
    }

    pub fn edges(&self) -> Vec<&Edge> {
        self.next().map(|n| n.edges()).unwrap_or_default()
    }

    pub fn retries(&self) -> Option<&Retries> {
        match self {
            Node::Task(n) => n.retries.as_ref(),
            Node::Gate(n) => n.retries.as_ref(),
            Node::Join(n) => n.retries.as_ref(),
            Node::Loop(n) => n.retries.as_ref(),
            Node::Terminal(n) => n.retries.as_ref(),
        }
    }

    pub fn data_class(&self) -> Option<&str> {
        match self {
            Node::Task(n) => n.data_class.as_deref(),
            Node::Gate(n) => n.data_class.as_deref(),
            Node::Join(n) => n.data_class.as_deref(),
            Node::Loop(n) => n.data_class.as_deref(),
            Node::Terminal(n) => n.data_class.as_deref(),
        }
    }
}

// ---------------------------------------------------------------------------
// Diagnostics
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Debug, Clone, Serialize)]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: &'static str,
    pub node: Option<String>,
    pub message: String,
}

impl Diagnostic {
    fn error(code: &'static str, node: Option<&str>, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Error,
            code,
            node: node.map(str::to_string),
            message: message.into(),
        }
    }
    fn warn(code: &'static str, node: Option<&str>, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Warning,
            code,
            node: node.map(str::to_string),
            message: message.into(),
        }
    }
}

// ---------------------------------------------------------------------------
// Parsing & digest
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct ParseError(pub String);

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for ParseError {}

/// Parse a workflow from YAML or JSON (auto-detected by first non-space byte).
pub fn parse(text: &str) -> Result<Workflow, ParseError> {
    if let Some(lit) = find_exponent_literal(text) {
        return Err(ParseError(format!(
            "numeric exponent notation `{lit}` is not allowed: YAML 1.1 parsers read it as a \
             string and YAML 1.2 parsers read it as a float, so the digest would depend on the \
             parser. Write the full decimal (e.g. 1000000) or quote it as a string."
        )));
    }
    let trimmed = text.trim_start();
    let parsed = if trimmed.starts_with('{') {
        serde_json::from_str::<Workflow>(text).map_err(|e| ParseError(e.to_string()))?
    } else {
        serde_yaml::from_str::<Workflow>(text).map_err(|e| ParseError(e.to_string()))?
    };
    Ok(parsed)
}

/// Detect `1e21`, `2E-3`, … outside string literals.
///
/// This exists because a workflow's digest must not depend on which YAML
/// implementation read it. Bare exponent literals are the one numeric spelling
/// where the two major parsers disagree about the type.
fn find_exponent_literal(text: &str) -> Option<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        if in_single {
            if c == '\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if c == '"' && chars.get(i.wrapping_sub(1)) != Some(&'\\') {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match c {
            '\'' => {
                in_single = true;
                i += 1;
                continue;
            }
            '"' => {
                in_double = true;
                i += 1;
                continue;
            }
            _ => {}
        }
        if c.is_ascii_digit() {
            let start = i;
            let mut j = i;
            while j < chars.len() && chars[j].is_ascii_digit() {
                j += 1;
            }
            if j < chars.len() && (chars[j] == 'e' || chars[j] == 'E') {
                let mut k = j + 1;
                if k < chars.len() && (chars[k] == '+' || chars[k] == '-') {
                    k += 1;
                }
                if k < chars.len() && chars[k].is_ascii_digit() {
                    let mut end = k;
                    while end < chars.len() && chars[end].is_ascii_digit() {
                        end += 1;
                    }
                    return Some(chars[start..end].iter().collect());
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }
    None
}

/// Canonical digest of the workflow definition.
///
/// `metadata.version` is human-facing; this digest is what audit events bind
/// to (spec §1). JSON object keys are sorted by `serde_json`'s BTreeMap, which
/// gives us a stable encoding for the subset the spec allows.
pub fn digest(wf: &Workflow) -> String {
    // Canonical JSON (OCJ-1, see `canonical.rs`): sorted keys, compact
    // separators, numbers as fixed-point decimals. A digest that two
    // implementations spell differently is not a digest.
    let value = serde_json::to_value(wf).unwrap_or(serde_json::Value::Null);
    let bytes = crate::canonical::to_string(&value);
    let mut hasher = Sha256::new();
    hasher.update(bytes.as_bytes());
    format!("sha256:{:x}", hasher.finalize())
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

const EFFECTS: [&str; 6] = [
    "read_local",
    "read_external",
    "write_local",
    "write_external",
    "execute",
    "network_egress",
];
const DATA_CLASSES: [&str; 4] = ["public", "internal", "confidential", "restricted"];
const TIERS: [&str; 3] = ["fast", "standard", "premium"];
const RETRY_ON: [&str; 3] = ["transient", "timeout", "rate_limited"];

fn is_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() => {}
        _ => return false,
    }
    let count = 1 + chars.clone().count();
    count <= 64 && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn is_duration(s: &str) -> bool {
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return false;
    }
    let unit = &s[digits.len()..];
    matches!(unit, "ms" | "s" | "m" | "h" | "d")
}

fn is_semver(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.chars().all(|c| c.is_ascii_digit())
                && (*p == "0" || !p.starts_with('0'))
        })
}

/// Extract `nodes.<id>` references from a condition expression.
pub fn expression_node_refs(expr: &str) -> Vec<String> {
    const NEEDLE: &str = "nodes.";
    let mut out = Vec::new();
    let mut search_from = 0;
    while let Some(pos) = expr[search_from..].find(NEEDLE) {
        let start = search_from + pos + NEEDLE.len();
        let mut end = start;
        for (off, ch) in expr[start..].char_indices() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                end = start + off + ch.len_utf8();
            } else {
                break;
            }
        }
        if end > start {
            out.push(expr[start..end].to_string());
        }
        search_from = end.max(start).max(search_from + pos + 1);
    }
    out
}

pub fn check(wf: &Workflow) -> Vec<Diagnostic> {
    let mut d: Vec<Diagnostic> = Vec::new();

    if wf.api_version != API_VERSION {
        d.push(Diagnostic::error(
            "api_version",
            None,
            format!("apiVersion must be {API_VERSION}, got {:?}", wf.api_version),
        ));
    }
    if wf.kind != "Workflow" {
        d.push(Diagnostic::error(
            "kind",
            None,
            format!("kind must be \"Workflow\", got {:?}", wf.kind),
        ));
    }

    let m = &wf.metadata;
    if m.id.is_empty() || !is_identifier(&m.id) {
        d.push(Diagnostic::error(
            "metadata_id",
            None,
            "metadata.id invalid",
        ));
    }
    if !is_semver(&m.version) {
        d.push(Diagnostic::error(
            "metadata_version",
            None,
            format!("metadata.version {:?} is not semver", m.version),
        ));
    }
    if m.name.trim().is_empty() {
        d.push(Diagnostic::error(
            "metadata_name",
            None,
            "metadata.name is empty",
        ));
    }
    if m.owner.trim().is_empty() {
        d.push(Diagnostic::error(
            "metadata_owner",
            None,
            "metadata.owner is empty",
        ));
    }

    // ---- limits / policy ----
    if let Some(limits) = &wf.spec.limits {
        if let Some(dl) = &limits.deadline {
            if !is_duration(dl) {
                d.push(Diagnostic::error(
                    "limits_deadline",
                    None,
                    format!("limits.deadline {dl:?} is not a duration"),
                ));
            }
        }
        match &limits.budget {
            None => d.push(Diagnostic::warn(
                "no_budget",
                None,
                "limits.budget not set — runaway cost is unbounded",
            )),
            Some(b) => {
                if b.tokens.is_none() && b.usd.is_none() {
                    d.push(Diagnostic::warn(
                        "empty_budget",
                        None,
                        "limits.budget is present but empty",
                    ));
                }
            }
        }
    } else {
        d.push(Diagnostic::warn(
            "no_limits",
            None,
            "spec.limits not set — no deadline, no budget, no concurrency cap",
        ));
    }

    if let Some(p) = &wf.spec.policy {
        if let Some(tier) = &p.default_llm_tier {
            if !TIERS.contains(&tier.as_str()) {
                d.push(Diagnostic::error(
                    "policy_tier",
                    None,
                    format!("policy.defaultLlmTier {tier:?} invalid"),
                ));
            }
        }
        for e in &p.require_approval_for {
            if !EFFECTS.contains(&e.as_str()) {
                d.push(Diagnostic::error(
                    "policy_effect",
                    None,
                    format!("policy.requireApprovalFor unknown effect {e:?}"),
                ));
            }
        }
    }

    // ---- node table ----
    // Pass 1 registers every id before any node is validated: otherwise a
    // forward reference (e.g. a loop whose `body` is declared later) would be
    // reported as "does not exist".
    let mut index: BTreeMap<&str, &Node> = BTreeMap::new();
    for node in &wf.spec.nodes {
        let id = node.id();
        if !is_identifier(id) {
            d.push(Diagnostic::error(
                "node_id",
                Some(id),
                format!("id {id:?} must match ^[a-z][a-z0-9_]{{0,63}}$"),
            ));
        }
        if index.insert(id, node).is_some() {
            d.push(Diagnostic::error(
                "duplicate_node",
                Some(id),
                "duplicate node id",
            ));
        }
    }

    // Pass 2: per-node field and reference checks.
    for node in &wf.spec.nodes {
        let id = node.id();
        if node.title().trim().is_empty() {
            d.push(Diagnostic::error(
                "node_title",
                Some(id),
                "title is required (it appears verbatim in audit reports)",
            ));
        }
        if let Some(dc) = node.data_class() {
            if !DATA_CLASSES.contains(&dc) {
                d.push(Diagnostic::error(
                    "data_class",
                    Some(id),
                    format!("dataClass {dc:?} invalid"),
                ));
            }
        }
        if let Some(r) = node.retries() {
            if r.max > 5 {
                d.push(Diagnostic::error(
                    "retries_max",
                    Some(id),
                    format!("retries.max {} exceeds 5", r.max),
                ));
            }
            for kind in &r.retry_on {
                if !RETRY_ON.contains(&kind.as_str()) {
                    d.push(Diagnostic::error(
                        "retries_on",
                        Some(id),
                        format!("retries.retryOn unknown {kind:?}"),
                    ));
                }
            }
        }
        match node {
            Node::Task(t) => {
                if t.uses.trim().is_empty() {
                    d.push(Diagnostic::error(
                        "task_uses",
                        Some(id),
                        "task requires uses",
                    ));
                }
                if t.effects.is_empty() {
                    d.push(Diagnostic::error(
                        "task_effects",
                        Some(id),
                        "task requires non-empty effects",
                    ));
                }
                for e in &t.effects {
                    if !EFFECTS.contains(&e.as_str()) {
                        d.push(Diagnostic::error(
                            "task_effect",
                            Some(id),
                            format!("unknown effect {e:?}"),
                        ));
                    }
                }
                if t.effects.iter().any(|e| e == "network_egress")
                    && !t
                        .effects
                        .iter()
                        .any(|e| e == "read_external" || e == "write_external")
                {
                    d.push(Diagnostic::warn(
                        "egress_without_io",
                        Some(id),
                        "network_egress without read_external/write_external",
                    ));
                }
                if let Some(oe) = &t.on_error {
                    if oe != "fail" && oe != "continue" {
                        if let Some(t) = oe.strip_prefix("compensate:") {
                            if !is_identifier(t) {
                                d.push(Diagnostic::error(
                                    "compensate_target",
                                    Some(id),
                                    format!("bad compensate target {t:?}"),
                                ));
                            }
                        } else {
                            d.push(Diagnostic::error(
                                "on_error",
                                Some(id),
                                format!("onError {oe:?} invalid"),
                            ));
                        }
                    }
                }
            }
            Node::Gate(g) => {
                if g.approvers.is_empty() {
                    d.push(Diagnostic::error(
                        "gate_approvers",
                        Some(id),
                        "gate requires approvers",
                    ));
                }
                for a in &g.approvers {
                    let ok = ["role:", "user:", "group:"]
                        .iter()
                        .any(|p| a.strip_prefix(p).map(|r| !r.is_empty()).unwrap_or(false));
                    if !ok {
                        d.push(Diagnostic::error(
                            "gate_approver_format",
                            Some(id),
                            format!("approver {a:?} must be role:/user:/group:"),
                        ));
                    }
                }
                if !["escalate", "reject", "auto_approve"].contains(&g.on_timeout.as_str()) {
                    d.push(Diagnostic::error(
                        "gate_on_timeout",
                        Some(id),
                        format!("onTimeout {:?} invalid", g.on_timeout),
                    ));
                }
                if g.on_timeout == "auto_approve"
                    && m.labels.get("auto_approve").map(String::as_str) != Some("allowed")
                {
                    d.push(Diagnostic::warn(
                        "auto_approve_unlabelled",
                        Some(id),
                        "onTimeout=auto_approve requires metadata.labels.auto_approve=allowed",
                    ));
                }
                if let Some(sla) = &g.sla {
                    if !is_duration(sla) {
                        d.push(Diagnostic::error(
                            "gate_sla",
                            Some(id),
                            format!("sla {sla:?} is not a duration"),
                        ));
                    }
                }
            }
            Node::Join(j) => {
                if j.wait_for.is_empty() {
                    d.push(Diagnostic::error(
                        "join_wait_for",
                        Some(id),
                        "join requires waitFor",
                    ));
                }
                for w in &j.wait_for {
                    if !index.contains_key(w.as_str()) && w != id {
                        d.push(Diagnostic::error(
                            "join_wait_for_missing",
                            Some(id),
                            format!("waitFor {w:?} does not exist"),
                        ));
                    }
                }
                if j.join_policy.as_deref() == Some("n_of_k") && j.k.is_none() {
                    d.push(Diagnostic::error(
                        "join_k",
                        Some(id),
                        "joinPolicy=n_of_k requires k",
                    ));
                }
            }
            Node::Loop(l) => {
                if l.body.is_empty() {
                    d.push(Diagnostic::error(
                        "loop_body",
                        Some(id),
                        "loop requires body",
                    ));
                }
                if l.max_iterations == 0 {
                    d.push(Diagnostic::error(
                        "loop_max_iterations",
                        Some(id),
                        "loop requires maxIterations ≥ 1 (no default)",
                    ));
                }
                for b in &l.body {
                    if !index.contains_key(b.as_str()) && b != id {
                        d.push(Diagnostic::error(
                            "loop_body_missing",
                            Some(id),
                            format!("body member {b:?} does not exist"),
                        ));
                    }
                }
            }
            Node::Terminal(t) => {
                if !["success", "failure", "cancelled"].contains(&t.outcome.as_str()) {
                    d.push(Diagnostic::error(
                        "terminal_outcome",
                        Some(id),
                        format!("outcome {:?} invalid", t.outcome),
                    ));
                }
            }
        }
    }

    // ---- start ----
    let start = wf.spec.start.as_str();
    if !index.contains_key(start) {
        d.push(Diagnostic::error(
            "start_missing",
            None,
            format!("spec.start {start:?} does not exist"),
        ));
    }

    // ---- edges ----
    let mut graph: BTreeMap<&str, Vec<&Edge>> = BTreeMap::new();
    let mut compensate_targets: BTreeSet<&str> = BTreeSet::new();
    for node in &wf.spec.nodes {
        let id = node.id();
        let edges = node.edges();
        for e in &edges {
            let target = e.target();
            if !index.contains_key(target) {
                d.push(Diagnostic::error(
                    "dangling_edge",
                    Some(id),
                    format!("edge points to unknown node {target:?}"),
                ));
            }
            if let Some(cond) = e.condition() {
                for r in expression_node_refs(cond) {
                    if !index.contains_key(r.as_str()) {
                        d.push(Diagnostic::error(
                            "expression_ref",
                            Some(id),
                            format!("expression references unknown node {r:?}"),
                        ));
                    }
                }
            }
        }
        if edges.is_empty() && node.kind() != "terminal" {
            d.push(Diagnostic::error(
                "no_next",
                Some(id),
                "non-terminal node has no next",
            ));
        }
        if let Node::Task(t) = node {
            if let Some(oe) = &t.on_error {
                if let Some(tgt) = oe.strip_prefix("compensate:") {
                    compensate_targets.insert(tgt);
                }
            }
        }
        graph.insert(id, edges);
    }

    // ---- reachability ----
    // Loop body members are reachable through the loop node itself, not only
    // through edges, so the traversal uses an augmented adjacency.
    let mut reach: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for node in &wf.spec.nodes {
        let mut succ: Vec<&str> = node.edges().iter().map(|e| e.target()).collect();
        if let Node::Loop(l) = node {
            succ.extend(l.body.iter().map(String::as_str));
        }
        reach.insert(node.id(), succ);
    }

    if index.contains_key(start) {
        let mut seen: HashSet<&str> = HashSet::new();
        let mut stack = vec![start];
        while let Some(cur) = stack.pop() {
            if !seen.insert(cur) {
                continue;
            }
            if let Some(succ) = reach.get(cur) {
                for t in succ {
                    stack.push(t);
                }
            }
        }
        for id in index.keys() {
            if !seen.contains(id) && !compensate_targets.contains(id) {
                d.push(Diagnostic::error(
                    "unreachable",
                    Some(id),
                    format!("unreachable from spec.start {start:?}"),
                ));
            }
        }
        let terminals: Vec<&&str> = index
            .iter()
            .filter(|(_, n)| n.kind() == "terminal")
            .map(|(id, _)| id)
            .collect();
        if terminals.is_empty() {
            d.push(Diagnostic::error(
                "no_terminal",
                None,
                "workflow has no terminal node",
            ));
        } else if !terminals.iter().any(|t| seen.contains(**t)) {
            d.push(Diagnostic::error(
                "no_reachable_terminal",
                None,
                "no terminal node is reachable from start",
            ));
        }
    }

    for t in &compensate_targets {
        if !index.contains_key(t) {
            d.push(Diagnostic::error(
                "compensate_missing",
                None,
                format!("compensate target {t:?} does not exist"),
            ));
        }
    }

    // ---- parallel convergence ----
    let loop_bodies: HashSet<&str> = wf
        .spec
        .nodes
        .iter()
        .filter_map(|n| match n {
            Node::Loop(l) => Some(l.body.iter().map(String::as_str)),
            _ => None,
        })
        .flatten()
        .collect();
    let loop_ids: HashSet<&str> = wf
        .spec
        .nodes
        .iter()
        .filter(|n| matches!(n, Node::Loop(_)))
        .map(|n| n.id())
        .collect();

    fn reaches_join<'a>(
        from: &'a str,
        graph: &BTreeMap<&'a str, Vec<&'a Edge>>,
        index: &BTreeMap<&'a str, &'a Node>,
    ) -> bool {
        let mut seen: HashSet<&str> = HashSet::new();
        let mut stack = vec![from];
        while let Some(cur) = stack.pop() {
            if !seen.insert(cur) {
                continue;
            }
            if index.get(cur).map(|n| n.kind()) == Some("join") {
                return true;
            }
            if let Some(edges) = graph.get(cur) {
                for e in edges {
                    stack.push(e.target());
                }
            }
        }
        false
    }

    for node in &wf.spec.nodes {
        let id = node.id();
        let fan_out: Vec<&str> = node
            .edges()
            .into_iter()
            .filter(|e| e.condition().is_none())
            .map(|e| e.target())
            .collect();
        if fan_out.len() > 1 && !fan_out.iter().all(|t| reaches_join(t, &graph, &index)) {
            d.push(Diagnostic::warn(
                "parallel_no_join",
                Some(id),
                "parallel successors do not all converge to a join",
            ));
        }
    }

    // ---- cycles (loop bodies are legitimate) ----
    let mut color: BTreeMap<&str, u8> = BTreeMap::new();
    let mut stack: Vec<&str> = Vec::new();
    let mut cycles: Vec<Vec<String>> = Vec::new();

    fn dfs<'a>(
        u: &'a str,
        graph: &BTreeMap<&'a str, Vec<&'a Edge>>,
        color: &mut BTreeMap<&'a str, u8>,
        stack: &mut Vec<&'a str>,
        cycles: &mut Vec<Vec<String>>,
    ) {
        color.insert(u, 1);
        stack.push(u);
        if let Some(edges) = graph.get(u) {
            for e in edges {
                let v = e.target();
                match color.get(v).copied().unwrap_or(0) {
                    0 => dfs(v, graph, color, stack, cycles),
                    1 => {
                        if let Some(pos) = stack.iter().position(|x| *x == v) {
                            let mut cyc: Vec<String> =
                                stack[pos..].iter().map(|s| s.to_string()).collect();
                            cyc.push(v.to_string());
                            cycles.push(cyc);
                        }
                    }
                    _ => {}
                }
            }
        }
        stack.pop();
        color.insert(u, 2);
    }

    for id in index.keys() {
        if color.get(id).copied().unwrap_or(0) == 0 {
            dfs(id, &graph, &mut color, &mut stack, &mut cycles);
        }
    }

    for cyc in cycles {
        // A legitimate loop is: body nodes plus the loop control node that
        // owns the back edge. Anything else is an unbounded cycle.
        let members: Vec<&str> = cyc
            .iter()
            .take(cyc.len().saturating_sub(1))
            .map(String::as_str)
            .collect();
        let all_declared = members
            .iter()
            .all(|n| loop_bodies.contains(n) || loop_ids.contains(n));
        let has_loop_owner = members.iter().any(|n| loop_ids.contains(n));
        if !(all_declared && has_loop_owner) {
            d.push(Diagnostic::error(
                "cycle",
                Some(&cyc[0]),
                format!("cycle without loop: {}", cyc.join(" -> ")),
            ));
        }
    }

    d
}

// ---------------------------------------------------------------------------
// Plan (execution waves)
// ---------------------------------------------------------------------------

/// Split the DAG into sequential waves. Nodes in the same wave may run in
/// parallel; a `join` is scheduled only after every node in `waitFor`.
pub fn plan(wf: &Workflow) -> Result<Vec<Vec<String>>, String> {
    let nodes: BTreeMap<&str, &Node> = wf.spec.nodes.iter().map(|n| (n.id(), n)).collect();

    if !nodes.contains_key(wf.spec.start.as_str()) {
        return Err(format!("start node {:?} missing", wf.spec.start));
    }

    let mut level: BTreeMap<&str, usize> = BTreeMap::new();
    let mut visiting: HashSet<&str> = HashSet::new();

    // Iterative depth computation with memoisation; cycle-guarded.
    fn level_of<'a>(
        id: &'a str,
        nodes: &BTreeMap<&'a str, &'a Node>,
        level: &mut BTreeMap<&'a str, usize>,
        visiting: &mut HashSet<&'a str>,
    ) -> Result<usize, String> {
        if let Some(v) = level.get(id) {
            return Ok(*v);
        }
        if !visiting.insert(id) {
            return Err(format!("cycle at {id:?}"));
        }
        let node = nodes
            .get(id)
            .ok_or_else(|| format!("unknown node {id:?}"))?;
        let mut preds: Vec<&str> = nodes
            .values()
            .filter(|n| n.edges().iter().any(|e| e.target() == id))
            .map(|n| n.id())
            .collect();
        if let Node::Join(j) = node {
            for w in &j.wait_for {
                if !preds.contains(&w.as_str()) {
                    preds.push(w.as_str());
                }
            }
        }
        let mut max = 0usize;
        for p in preds {
            max = max.max(level_of(p, nodes, level, visiting)? + 1);
        }
        visiting.remove(id);
        level.insert(id, max);
        Ok(max)
    }

    for id in nodes.keys() {
        level_of(id, &nodes, &mut level, &mut visiting)?;
    }

    let depth = level.values().copied().max().unwrap_or(0) + 1;
    let mut waves: Vec<Vec<String>> = vec![Vec::new(); depth];
    for (id, lvl) in level {
        waves[lvl].push(id.to_string());
    }
    for w in &mut waves {
        w.sort();
    }
    Ok(waves)
}
