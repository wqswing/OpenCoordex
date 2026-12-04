//! Egress and data-boundary decisions.
//!
//! A workflow's `effects` and `dataClass` are declarations; this module is
//! where they become an executable check. Every outbound action is evaluated
//! against a deployment [`EgressPolicy`] before it runs, and anything the
//! policy does not explicitly permit is denied.
//!
//! The order is deliberate and fail-closed:
//!
//! 1. `network_egress` while the deployment has networking off -> [`Decision::Deny`];
//! 2. a data class the policy does not list -> [`Decision::Deny`] (unknown
//!    classes included);
//! 3. a target residency the policy does not list -> [`Decision::Deny`]
//!    (`"*"` in `allowed_residency` means any residency is acceptable);
//! 4. an effect listed in `require_approval_for` -> [`Decision::RequireApproval`];
//! 5. otherwise -> [`Decision::Allow`].
//!
//! Denials beat approvals: a request that is both out of scope and
//! approval-gated is denied, not queued for a human who is not allowed to
//! approve it in the first place. The only wildcard in this module is
//! `"*"` for residency; data classes are matched literally, so a policy that
//! forgets to list a class fails closed instead of guessing.
//!
//! The hostname in [`Intent::target`] is carried for the audit record but
//! deliberately not used to decide anything: hostnames are attacker-supplied
//! strings, while residency is the property the policy actually constrains.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

/// The effect that marks traffic leaving this host.
pub const NETWORK_EGRESS: &str = "network_egress";

/// Residency wildcard: any target location is acceptable.
pub const ANY_RESIDENCY: &str = "*";

/// Outcome of an egress check.
///
/// `Deny` is the safe default: a request with no matching permit never reaches
/// `Allow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The action may proceed.
    Allow,
    /// The action may proceed only after a human approval is recorded.
    RequireApproval,
    /// The action must not proceed.
    Deny,
}

impl Decision {
    /// Stable lower-case label, suitable for audit events and reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Allow => "allow",
            Decision::RequireApproval => "require_approval",
            Decision::Deny => "deny",
        }
    }
}

/// Deployment-level boundary policy.
///
/// An empty policy (see [`EgressPolicy::default`]) denies everything: network
/// egress is off and no data class is allowed to leave the host.
#[derive(Debug, Clone, Default)]
pub struct EgressPolicy {
    /// Whether this deployment permits any network egress at all.
    pub allow_network: bool,
    /// Data classes that may leave this host, matched literally.
    pub allowed_data_classes: Vec<String>,
    /// Target residencies that are acceptable; `"*"` accepts any residency.
    pub allowed_residency: Vec<String>,
    /// Effects that require a recorded human approval before they run.
    pub require_approval_for: Vec<String>,
}

/// One proposed outbound action, as declared by a node in the workflow.
#[derive(Debug, Clone)]
pub struct Intent<'a> {
    /// Node that wants to act; kept for audit correlation, not for the check.
    pub node_id: &'a str,
    /// Declared `dataClass` of the payload.
    pub data_class: &'a str,
    /// Declared side effects of the action.
    pub effects: &'a [String],
    /// Declared destination, if any; informational only.
    pub target: Option<&'a str>,
    /// Declared residency of the destination, if known.
    pub target_residency: Option<&'a str>,
}

/// Decide whether `intent` may proceed under `policy`.
///
/// Returns the decision together with a human-readable reason. The reason is
/// stable for a given input so it can be asserted and written to an audit log.
pub fn decide(policy: &EgressPolicy, intent: &Intent<'_>) -> (Decision, &'static str) {
    let declares = |effect: &str| intent.effects.iter().any(|e| e == effect);

    // 1. Network off is absolute: no payload and no approval changes that.
    if declares(NETWORK_EGRESS) && !policy.allow_network {
        return (
            Decision::Deny,
            "network egress disabled for this deployment",
        );
    }

    // 2. Explicit allowlist of data classes. Anything else — including a
    //    class this build has never heard of — is denied.
    if !policy
        .allowed_data_classes
        .iter()
        .any(|c| c == intent.data_class)
    {
        return (
            Decision::Deny,
            intern(format!(
                "data class {} may not leave this host",
                intent.data_class
            )),
        );
    }

    // 3. Residency applies only when the caller knows the destination's
    //    location; an unlisted residency is denied.
    if let Some(residency) = intent.target_residency {
        let permitted = policy
            .allowed_residency
            .iter()
            .any(|r| r == ANY_RESIDENCY || r == residency);
        if !permitted {
            return (
                Decision::Deny,
                intern(format!("residency {residency} not permitted")),
            );
        }
    }

    // 4. First approval-gated effect in the node's own declaration order is
    //    the one reported, so the reason is deterministic.
    if let Some(effect) = intent
        .effects
        .iter()
        .find(|effect| policy.require_approval_for.iter().any(|e| e == *effect))
    {
        return (
            Decision::RequireApproval,
            intern(format!("effect {effect} requires human approval")),
        );
    }

    (Decision::Allow, "permitted")
}

/// Materialise a formatted reason as `&'static str`, once per distinct text.
///
/// The API hands callers a static reason (it outlives the call and can be
/// stored in an event). Leaking on every denial would grow without bound, so
/// repeated messages are interned; the retained set is bounded by the number
/// of distinct data classes/residencies/effects seen, all of which come from
/// a small validated vocabulary.
fn intern(reason: String) -> &'static str {
    static CACHE: OnceLock<Mutex<BTreeMap<String, &'static str>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut cache = cache
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    if let Some(existing) = cache.get(reason.as_str()) {
        return existing;
    }

    let leaked: &'static str = Box::leak(reason.clone().into_boxed_str());
    cache.insert(reason, leaked);
    leaked
}
