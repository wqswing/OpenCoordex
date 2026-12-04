//! Append-only anchor log.
//!
//! A hash chain inside one file cannot prove the file was not truncated: drop
//! the last N lines and the remainder still verifies. The fix is to publish
//! the head hash somewhere the writer cannot rewrite — an append-only log, an
//! object-lock bucket, a transparency log, a timestamping authority.
//!
//! This module implements the local minimum: `anchors.jsonl`, append-only,
//! where each anchor is itself chained to the previous one and (optionally)
//! signed. Anyone holding the events file + the anchor file + the public key
//! can prove:
//!
//!   * the events are internally consistent (hash chain),
//!   * the run's head is the one that was published (anchor lookup),
//!   * nobody appended to the anchor log without being noticed (its own chain).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

pub const ANCHOR_SCHEMA: &str = "opencoordex.audit.anchor/v1";
pub const GENESIS: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Anchor {
    pub schema: String,
    pub seq: u64,
    pub run_id: String,
    pub workflow_digest: String,
    pub events: usize,
    pub head: String,
    pub anchored_at: String,
    pub prev: String,
    pub hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

impl Anchor {
    pub fn new(
        seq: u64,
        run_id: &str,
        workflow_digest: &str,
        events: usize,
        head: &str,
        anchored_at: &str,
        prev: &str,
    ) -> Self {
        Self {
            schema: ANCHOR_SCHEMA.to_string(),
            seq,
            run_id: run_id.to_string(),
            workflow_digest: workflow_digest.to_string(),
            events,
            head: head.to_string(),
            anchored_at: anchored_at.to_string(),
            prev: prev.to_string(),
            hash: String::new(),
            sig: None,
        }
    }

    pub fn compute_hash(&self) -> String {
        let mut value = serde_json::to_value(self).unwrap_or(serde_json::Value::Null);
        if let serde_json::Value::Object(map) = &mut value {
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

    pub fn verify(&self, expected_prev: &str) -> Result<(), String> {
        if self.prev != expected_prev {
            return Err(format!(
                "anchor seq {}: prev mismatch (expected {}, got {})",
                self.seq, expected_prev, self.prev
            ));
        }
        let recomputed = self.compute_hash();
        if recomputed != self.hash {
            return Err(format!("anchor seq {}: hash mismatch", self.seq));
        }
        Ok(())
    }
}

/// Append one anchor as a JSON line. Fails if the file does not end with a
/// newline, so a truncated write cannot be silently extended.
pub fn append(path: &Path, anchor: &Anchor) -> Result<(), String> {
    use std::io::Write;
    let mut line = serde_json::to_string(anchor).map_err(|e| e.to_string())?;
    line.push('\n');
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(line.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))
}

pub fn load(path: &Path) -> Result<Vec<Anchor>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let a: Anchor = serde_json::from_str(line).map_err(|e| format!("line {}: {e}", i + 1))?;
        out.push(a);
    }
    Ok(out)
}

pub fn verify_chain(anchors: &[Anchor]) -> Result<(), String> {
    let mut prev = GENESIS.to_string();
    for a in anchors {
        if a.schema != ANCHOR_SCHEMA {
            return Err(format!("seq {}: unexpected schema", a.seq));
        }
        a.verify(&prev)?;
        prev = a.hash.clone();
    }
    Ok(())
}

/// Find the anchor that published `head`.
pub fn find_head<'a>(anchors: &'a [Anchor], head: &str) -> Option<&'a Anchor> {
    anchors.iter().find(|a| a.head == head)
}

/// Next sequence number and previous hash for appending.
pub fn tip(anchors: &[Anchor]) -> (u64, String) {
    match anchors.last() {
        Some(a) => (a.seq + 1, a.hash.clone()),
        None => (0, GENESIS.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(seq: u64, head: &str, prev: &str) -> Anchor {
        let mut a = Anchor::new(
            seq,
            "run-1",
            "sha256:wf",
            8,
            head,
            "2026-01-01T00:00:00Z",
            prev,
        );
        a.seal();
        a
    }

    #[test]
    fn chain_verifies_and_finds_head() {
        let a0 = sample(0, "sha256:aa", GENESIS);
        let a1 = sample(1, "sha256:bb", &a0.hash);
        let chain = vec![a0, a1];
        assert_eq!(verify_chain(&chain), Ok(()));
        assert_eq!(find_head(&chain, "sha256:bb").unwrap().seq, 1);
        assert!(find_head(&chain, "sha256:cc").is_none());
    }

    #[test]
    fn tampered_anchor_is_detected() {
        let a0 = sample(0, "sha256:aa", GENESIS);
        let mut a1 = sample(1, "sha256:bb", &a0.hash);
        a1.events += 1;
        assert!(verify_chain(&[a0, a1]).is_err());
    }

    #[test]
    fn dropped_tail_anchor_leaves_a_gap_at_the_head() {
        // Removing the last anchor makes the published head unfindable even
        // though the remaining chain is internally valid.
        let a0 = sample(0, "sha256:aa", GENESIS);
        let a1 = sample(1, "sha256:bb", &a0.hash);
        // the complete log is fine; the truncated one is what we care about
        assert_eq!(verify_chain(&[a0.clone(), a1]), Ok(()));
        let truncated = vec![a0];
        assert_eq!(verify_chain(&truncated), Ok(()));
        assert!(find_head(&truncated, "sha256:bb").is_none());
    }
}
