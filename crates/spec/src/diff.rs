//! Semantic diff between two versions of a workflow.
//!
//! A workflow is a policy document. "We changed the SOP" is not a reviewable
//! statement; "we removed the compliance gate's second approver and added a
//! network egress effect" is. This module produces the latter.
//!
//! Changes are classified, not just listed, because a reviewer needs to know
//! which ones need re-approval:
//!
//! * **breaking** — changes that weaken a control (removed node that something
//!   still references, fewer approvers, added egress, dropped approval rule).
//! * **normal** — everything else.
//!
//! `ocx-spec diff --check` exits non-zero on any change, so it can gate a PR.

use serde_json::Value;
use std::collections::BTreeMap;

use crate::{check, digest, Node, Severity, Workflow};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Clone)]
pub struct NodeChange {
    pub id: String,
    pub kind: String,
    pub change: Change,
    pub details: Vec<String>,
    pub breaking: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SpecDiff {
    pub version_before: String,
    pub version_after: String,
    pub digest_before: String,
    pub digest_after: String,
    pub nodes: Vec<NodeChange>,
    pub policy: Vec<String>,
    pub limits: Vec<String>,
    pub metadata: Vec<String>,
}

impl SpecDiff {
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
            && self.policy.is_empty()
            && self.limits.is_empty()
            && self.metadata.is_empty()
    }

    pub fn breaking(&self) -> Vec<&NodeChange> {
        self.nodes.iter().filter(|c| c.breaking).collect()
    }
}

fn node_json(n: &Node) -> Value {
    serde_json::to_value(n).unwrap_or(Value::Null)
}

fn field_names(a: &Value, b: &Value) -> Vec<String> {
    let mut out = Vec::new();
    if let (Value::Object(x), Value::Object(y)) = (a, b) {
        for k in x.keys() {
            if x.get(k) != y.get(k) {
                out.push(k.clone());
            }
        }
        for k in y.keys() {
            if !x.contains_key(k) {
                out.push(k.clone());
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Everything that references `target` via an edge.
fn referrers(wf: &Workflow, target: &str) -> Vec<String> {
    wf.spec
        .nodes
        .iter()
        .filter(|n| n.edges().iter().any(|e| e.target() == target))
        .map(|n| n.id().to_string())
        .collect()
}

pub fn diff(before: &Workflow, after: &Workflow) -> SpecDiff {
    let mut d = SpecDiff {
        version_before: before.metadata.version.clone(),
        version_after: after.metadata.version.clone(),
        digest_before: digest(before),
        digest_after: digest(after),
        ..Default::default()
    };

    if before.metadata.name != after.metadata.name {
        d.metadata.push(format!(
            "name: {} -> {}",
            before.metadata.name, after.metadata.name
        ));
    }
    if before.metadata.owner != after.metadata.owner {
        d.metadata.push(format!(
            "owner: {} -> {}",
            before.metadata.owner, after.metadata.owner
        ));
    }
    if before.metadata.version != after.metadata.version {
        d.metadata.push(format!(
            "version: {} -> {}",
            before.metadata.version, after.metadata.version
        ));
    }

    let b_index: BTreeMap<&str, &Node> = before.spec.nodes.iter().map(|n| (n.id(), n)).collect();
    let a_index: BTreeMap<&str, &Node> = after.spec.nodes.iter().map(|n| (n.id(), n)).collect();

    for (id, node) in &b_index {
        if !a_index.contains_key(id) {
            let refs = referrers(after, id);
            // A node removed while something still points at it would fail
            // validation; if validation passed, the reference is gone too.
            let refs_before = referrers(before, id);
            let mut details = vec![format!("kind={}", node.kind())];
            if !refs_before.is_empty() {
                details.push(format!("was referenced by {}", refs_before.join(", ")));
            }
            if !refs.is_empty() {
                details.push(format!("still referenced by {}", refs.join(", ")));
            }
            d.nodes.push(NodeChange {
                id: id.to_string(),
                kind: node.kind().to_string(),
                change: Change::Removed,
                details,
                breaking: true,
            });
        }
    }

    for (id, node) in &a_index {
        if !b_index.contains_key(id) {
            d.nodes.push(NodeChange {
                id: id.to_string(),
                kind: node.kind().to_string(),
                change: Change::Added,
                details: vec![format!("kind={}", node.kind())],
                breaking: false,
            });
            continue;
        }

        let old = b_index[id];
        let (ja, jb) = (node_json(old), node_json(node));
        let changed = field_names(&ja, &jb);
        if changed.is_empty() {
            continue;
        }

        let mut breaking = false;
        let mut details = Vec::new();

        for field in &changed {
            match field.as_str() {
                "approvers" => {
                    breaking = true;
                    details.push(format!(
                        "approvers: {} -> {}",
                        fmt(ja.get("approvers")),
                        fmt(jb.get("approvers"))
                    ));
                }
                "onTimeout" => details.push(format!(
                    "onTimeout: {} -> {}",
                    fmt(ja.get("onTimeout")),
                    fmt(jb.get("onTimeout"))
                )),
                "effects" => {
                    let old_e = effects(&ja);
                    let new_e = effects(&jb);
                    let gained_egress = !old_e.contains(&"network_egress".to_string())
                        && new_e.contains(&"network_egress".to_string());
                    let gained_write = new_e
                        .iter()
                        .any(|e| e.starts_with("write_") && !old_e.contains(e));
                    if gained_egress || gained_write {
                        breaking = true;
                    }
                    details.push(format!(
                        "effects: [{}] -> [{}]{}",
                        old_e.join(", "),
                        new_e.join(", "),
                        if breaking { "  (widened)" } else { "" }
                    ));
                }
                "dataClass" => {
                    let before_rank = rank(ja.get("dataClass"));
                    let after_rank = rank(jb.get("dataClass"));
                    if after_rank > before_rank {
                        breaking = true;
                    }
                    details.push(format!(
                        "dataClass: {} -> {}",
                        fmt(ja.get("dataClass")),
                        fmt(jb.get("dataClass"))
                    ));
                }
                "next" => details.push("edges changed".to_string()),
                "uses" => details.push(format!(
                    "uses: {} -> {}",
                    fmt(ja.get("uses")),
                    fmt(jb.get("uses"))
                )),
                other => details.push(format!("{other} changed")),
            }
        }

        d.nodes.push(NodeChange {
            id: id.to_string(),
            kind: node.kind().to_string(),
            change: Change::Modified,
            details,
            breaking,
        });
    }

    // ---- policy ----
    let (bp, ap) = (before.spec.policy.as_ref(), after.spec.policy.as_ref());
    if let Some(bp) = bp {
        if let Some(ap) = ap {
            for removed in bp
                .require_approval_for
                .iter()
                .filter(|e| !ap.require_approval_for.contains(e))
            {
                d.nodes.push(NodeChange {
                    id: "policy".to_string(),
                    kind: "policy".to_string(),
                    change: Change::Modified,
                    details: vec![format!("approval no longer required for {removed}")],
                    breaking: true,
                });
            }
            if bp.allowed_models != ap.allowed_models {
                d.policy.push(format!(
                    "allowedModels: [{}] -> [{}]",
                    bp.allowed_models.join(", "),
                    ap.allowed_models.join(", ")
                ));
            }
            if bp.data_scope != ap.data_scope {
                d.policy.push(format!(
                    "dataScope: [{}] -> [{}]",
                    bp.data_scope.join(", "),
                    ap.data_scope.join(", ")
                ));
            }
        }
    } else if ap.is_some() {
        d.policy.push("policy added".to_string());
    }

    // ---- limits ----
    let (bl, al) = (before.spec.limits.as_ref(), after.spec.limits.as_ref());
    if let (Some(bl), Some(al)) = (bl, al) {
        if bl.deadline != al.deadline {
            d.limits
                .push(format!("deadline: {:?} -> {:?}", bl.deadline, al.deadline));
        }
        if bl.budget.as_ref().map(|b| b.tokens) != al.budget.as_ref().map(|b| b.tokens) {
            d.limits.push(format!(
                "budget.tokens: {:?} -> {:?}",
                bl.budget.as_ref().and_then(|b| b.tokens),
                al.budget.as_ref().and_then(|b| b.tokens)
            ));
        }
    } else if bl.is_some() && al.is_none() {
        d.limits
            .push("limits removed (no deadline, no budget)".to_string());
    }

    // ---- added required inputs ----
    let b_inputs: BTreeMap<&str, bool> = before
        .spec
        .inputs
        .iter()
        .map(|i| (i.name.as_str(), i.required.unwrap_or(false)))
        .collect();
    for i in &after.spec.inputs {
        if i.required.unwrap_or(false) && !b_inputs.contains_key(i.name.as_str()) {
            d.nodes.push(NodeChange {
                id: i.name.clone(),
                kind: "input".to_string(),
                change: Change::Added,
                details: vec!["new required input".to_string()],
                breaking: true,
            });
        }
    }

    d
}

fn effects(v: &Value) -> Vec<String> {
    v.get("effects")
        .and_then(|e| e.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn rank(v: Option<&Value>) -> u8 {
    match v.and_then(|x| x.as_str()) {
        Some("public") => 1,
        Some("internal") => 2,
        Some("confidential") => 3,
        Some("restricted") => 4,
        _ => 0,
    }
}

fn fmt(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "∅".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

/// Convenience for CI: parse both, validate both, diff.
pub fn check_pair(before: &Workflow, after: &Workflow) -> Result<SpecDiff, String> {
    for (label, wf) in [("before", before), ("after", after)] {
        let errs: Vec<String> = check(wf)
            .into_iter()
            .filter(|d| d.severity == Severity::Error)
            .map(|d| d.message)
            .collect();
        if !errs.is_empty() {
            return Err(format!("{label} workflow invalid: {}", errs.join("; ")));
        }
    }
    Ok(diff(before, after))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse;

    const BASE: &str = r#"
apiVersion: opencoordex/v1
kind: Workflow
metadata: {id: demo, name: 演示, version: 1.0.0, owner: qa}
spec:
  start: a
  limits: {budget: {tokens: 1000}}
  policy: {requireApprovalFor: [write_external]}
  nodes:
    - {id: a, type: task, title: 甲, uses: tool.x, effects: [read_local], next: [g]}
    - id: g
      type: gate
      title: 复核
      approvers: [role:admin, role:compliance_officer]
      onTimeout: escalate
      next: [z]
    - {id: z, type: terminal, title: 结束, outcome: success}
"#;

    fn wf(text: &str) -> Workflow {
        parse(text).unwrap()
    }

    #[test]
    fn identical_is_empty() {
        let d = diff(&wf(BASE), &wf(BASE));
        assert!(d.is_empty());
    }

    #[test]
    fn version_bump_is_metadata_only() {
        let after = BASE.replace("version: 1.0.0", "version: 1.0.1");
        let d = diff(&wf(BASE), &wf(&after));
        assert!(d.nodes.is_empty());
        assert_eq!(d.metadata.len(), 1);
        assert!(d.metadata[0].contains("1.0.0 -> 1.0.1"));
    }

    #[test]
    fn fewer_approvers_is_breaking() {
        let after = BASE.replace("[role:admin, role:compliance_officer]", "[role:admin]");
        let d = diff(&wf(BASE), &wf(&after));
        assert_eq!(d.nodes.len(), 1);
        assert!(d.nodes[0].breaking, "removing an approver must be breaking");
        assert_eq!(d.nodes[0].id, "g");
    }

    #[test]
    fn adding_network_egress_is_breaking() {
        let after = BASE.replace(
            "effects: [read_local]",
            "effects: [read_local, network_egress]",
        );
        let d = diff(&wf(BASE), &wf(&after));
        assert!(d.nodes[0].breaking);
        assert!(d.nodes[0].details.iter().any(|s| s.contains("widened")));
    }

    #[test]
    fn removing_a_node_is_breaking() {
        let after = BASE.replace(
            "    - {id: a, type: task, title: 甲, uses: tool.x, effects: [read_local], next: [g]}\n",
            "",
        )
        .replace("start: a", "start: g");
        let d = diff(&wf(BASE), &wf(&after));
        let removed = d
            .nodes
            .iter()
            .find(|c| c.change == Change::Removed)
            .unwrap();
        assert_eq!(removed.id, "a");
        assert!(removed.breaking);
    }

    #[test]
    fn dropping_an_approval_rule_is_breaking() {
        let after = BASE.replace(
            "policy: {requireApprovalFor: [write_external]}",
            "policy: {}",
        );
        let d = diff(&wf(BASE), &wf(&after));
        assert!(d.breaking().iter().any(|c| c.id == "policy"));
    }

    #[test]
    fn raising_the_data_class_is_breaking() {
        let with_class = BASE.replace("uses: tool.x,", "uses: tool.x, dataClass: internal,");
        let raised = with_class.replace("dataClass: internal", "dataClass: restricted");
        let d = diff(&wf(&with_class), &wf(&raised));
        assert!(d.nodes[0].breaking);
    }
}
