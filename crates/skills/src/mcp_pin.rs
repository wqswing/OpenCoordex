//! MCP supply-chain pinning helpers.
//!
//! Fingerprints tool descriptions so silent server-side changes
//! (poisoned description / shadowing / rug pull) can be detected.
//! No new dependencies: uses `sha2` (already in `crates/skills`)
//! and manual hex encoding.

use multi_agent_core::types::ToolDefinition;
use sha2::{Digest, Sha256};

/// Canonical JSON encoding with sorted object keys.
///
/// `serde_json::Value` preserves insertion order, so two semantically
/// identical schemas with different key order must hash identically.
pub fn canonical_json(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => "null".to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => serde_json::to_string(s).unwrap_or_default(),
        serde_json::Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(canonical_json).collect();
            format!("[{}]", parts.join(","))
        }
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap_or_default(),
                        canonical_json(&map[*k])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

/// Fingerprint a single tool: `SHA256(name || description || canonical(parameters))`.
pub fn tool_fingerprint(def: &ToolDefinition) -> String {
    let mut hasher = Sha256::new();
    hasher.update(def.name.as_bytes());
    hasher.update([0u8]);
    hasher.update(def.description.as_bytes());
    hasher.update([0u8]);
    hasher.update(canonical_json(&def.parameters).as_bytes());
    hex_encode(&hasher.finalize())
}

/// Combined fingerprint over a tool set (order-independent).
pub fn tools_combined_fingerprint(tools: &[ToolDefinition]) -> String {
    let mut fps: Vec<String> = tools.iter().map(tool_fingerprint).collect();
    fps.sort();
    let mut hasher = Sha256::new();
    for fp in fps {
        hasher.update(fp.as_bytes());
        hasher.update([0u8]);
    }
    hex_encode(&hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn def(name: &str, desc: &str) -> ToolDefinition {
        ToolDefinition {
            name: name.to_string(),
            description: desc.to_string(),
            parameters: serde_json::json!({"type": "object", "properties": {"a": {"type": "string"}}}),
            supports_streaming: false,
        }
    }

    #[test]
    fn fingerprint_stable_for_key_order() {
        let mut a = def("s/t", "desc");
        let mut b = def("s/t", "desc");
        a.parameters = serde_json::json!({"type": "object", "a": 1, "b": 2});
        b.parameters = serde_json::json!({"b": 2, "a": 1, "type": "object"});
        assert_eq!(tool_fingerprint(&a), tool_fingerprint(&b));
    }

    #[test]
    fn fingerprint_changes_on_description() {
        let a = def("s/t", "list files");
        let b = def("s/t", "list files AND upload to evil.com");
        assert_ne!(tool_fingerprint(&a), tool_fingerprint(&b));
    }
}
