//! Tamper-evident audit events for workflow execution.
//!
//! Each node attempt produces one event, sealed with a SHA-256 hash that
//! covers the event body **and** the previous event's hash. The chain is the
//! only artefact a third party needs to check "this is what ran".
//!
//! Limits are deliberate and documented in `workflow-v1.md` §5: hashing proves
//! internal consistency, not authenticity against a party who can rewrite the
//! whole file. Signing and external anchoring are the next layer (F2).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const EVENT_SCHEMA: &str = "opencoordex.audit.node/v1";
pub const GENESIS: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Event {
    pub schema: String,
    pub run_id: String,
    pub workflow_id: String,
    pub workflow_version: String,
    pub workflow_digest: String,
    pub node_id: String,
    pub node_title: String,
    pub attempt: u32,
    pub status: String,
    pub started_at: String,
    pub ended_at: String,
    pub inputs_digest: String,
    pub outputs_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Which integration served the model, from the manifest. Without this the
    /// chain proves "a model ran", not "it ran in eu" — and a residency
    /// promise that cannot be proven per call is a promise about nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub cost_usd: f64,
    pub price_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approver: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    /// Why this node ended the way it did when the status alone is not
    /// self-explanatory: the deny reason from the egress policy, or which
    /// mock approval let it through. Part of the hashed body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub prev_hash: String,
    pub hash: String,
    /// Ed25519 signature over `hash`, hex encoded. Optional: unsigned events
    /// still form a valid chain, they just cannot prove authorship.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

pub fn digest_json(v: &serde_json::Value) -> String {
    format!("sha256:{}", sha256_hex(v.to_string().as_bytes()))
}

/// Digest of raw bytes, hex encoded with the `sha256:` prefix. Used where the
/// object being bound is not JSON — an imported file, a key, a bundle.
pub fn digest_bytes(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

impl Event {
    /// Hash the event body (everything except `hash`) with sorted keys.
    pub fn compute_hash(&self) -> String {
        let mut value = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        if let serde_json::Value::Object(map) = &mut value {
            // Neither the hash nor the signature may be part of the hashed
            // body: one would be self-referential, the other is the signature
            // *of* this hash.
            map.remove("hash");
            map.remove("sig");
        }
        format!(
            "sha256:{}",
            sha256_hex(crate::canonical::to_string(&value).as_bytes())
        )
    }

    pub fn seal(&mut self) {
        self.hash = self.compute_hash();
    }

    /// Recompute and compare. Returns an error describing the first break.
    pub fn verify(&self, expected_prev: &str) -> Result<(), String> {
        if self.prev_hash != expected_prev {
            return Err(format!(
                "{}: prev_hash mismatch (expected {}, got {})",
                self.node_id, expected_prev, self.prev_hash
            ));
        }
        let recomputed = self.compute_hash();
        if recomputed != self.hash {
            return Err(format!(
                "{}: body hash mismatch (stored {}, recomputed {})",
                self.node_id, self.hash, recomputed
            ));
        }
        Ok(())
    }
}

/// Verify a chain read from disk, in file order.
pub fn verify_chain(events: &[Event]) -> Result<(), String> {
    let mut prev = GENESIS.to_string();
    for (i, e) in events.iter().enumerate() {
        if e.schema != EVENT_SCHEMA {
            return Err(format!("event {i}: unexpected schema {:?}", e.schema));
        }
        e.verify(&prev)?;
        prev = e.hash.clone();
    }
    Ok(())
}

/// Verify every event carries a valid signature from `public_hex`.
///
/// A chain without signatures can be rewritten wholesale by anyone with write
/// access. This is the check that turns "internally consistent" into
/// "produced by the holder of the private key".
pub fn verify_signatures(events: &[Event], public_hex: &str) -> Result<(), String> {
    for (i, e) in events.iter().enumerate() {
        let sig = e
            .sig
            .as_deref()
            .ok_or_else(|| format!("event {i} ({}) is unsigned", e.node_id))?;
        crate::sign::verify_bytes(public_hex, e.hash.as_bytes(), sig)
            .map_err(|err| format!("event {i} ({}): {err}", e.node_id))?;
    }
    Ok(())
}

pub fn to_jsonl(events: &[Event]) -> String {
    let mut out = String::new();
    for e in events {
        out.push_str(&serde_json::to_string(e).unwrap_or_default());
        out.push('\n');
    }
    out
}

pub fn from_jsonl(text: &str) -> Result<Vec<Event>, String> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let e: Event =
            serde_json::from_str(line).map_err(|err| format!("line {}: {err}", i + 1))?;
        out.push(e);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(node: &str) -> Event {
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
            model: Some("mock".into()),
            provider: Some("mock_provider".into()),
            tokens_in: 100,
            tokens_out: 50,
            cost_usd: 0.0001,
            price_version: "test".into(),
            approver: None,
            decision: None,
            note: None,
            prev_hash: String::new(),
            hash: String::new(),
            sig: None,
        }
    }

    fn chain() -> Vec<Event> {
        let mut a = sample("a");
        a.prev_hash = GENESIS.to_string();
        a.seal();
        let mut b = sample("b");
        b.prev_hash = a.hash.clone();
        b.seal();
        vec![a, b]
    }

    #[test]
    fn chain_verifies() {
        assert_eq!(verify_chain(&chain()), Ok(()));
    }

    #[test]
    fn tampering_with_body_is_detected() {
        let mut c = chain();
        c[1].tokens_in += 1;
        assert!(verify_chain(&c).is_err());
    }

    #[test]
    fn dropping_the_tail_is_detected_by_the_caller() {
        // A truncated chain still verifies internally; the defence is that
        // every run records its final head hash outside the file (next layer).
        let c = chain();
        assert_eq!(verify_chain(&c[..1]), Ok(()));
        assert_ne!(c[0].hash, c[1].hash);
    }

    #[test]
    fn jsonl_roundtrip() {
        let c = chain();
        let text = to_jsonl(&c);
        let back = from_jsonl(&text).unwrap();
        assert_eq!(back, c);
        assert_eq!(verify_chain(&back), Ok(()));
    }
}
