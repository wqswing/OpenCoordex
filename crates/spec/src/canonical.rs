//! Canonical JSON (OCJ-1) — the exact byte form that gets hashed.
//!
//! Why not RFC 8785 (JCS)? JCS pins numbers to ECMAScript's `Number→String`,
//! which is shortest-round-trip *and* uses JS exponent formatting (`1e+21`).
//! Rust's `serde_json` writes `1e21`, Python's `json.dumps` writes `1e+21`.
//! Two implementations, three spellings, one hash that never matches.
//!
//! OCJ-1 removes the ambiguity by refusing scientific notation entirely:
//!
//! * object keys sorted by byte order, compact separators (`,` `:`)
//! * strings: JSON escaping, UTF-8 passed through (no `\uXXXX` for CJK)
//! * integers: decimal digits
//! * floats: fixed-point with 17 fractional digits, trailing zeros trimmed
//!   (`2.5` → `2.5`, `1e21` → `1000000000000000000000`, `1e-7` → `0.0000001`)
//!
//! The fixed-point rule is the whole point: both languages can produce it with
//! `{:.17}` / `f"{x:.17f}"` and get identical digits, for every finite double.

use serde_json::{Map, Value};

pub const CANON_VERSION: &str = "OCJ-1";

/// Render a value in canonical form.
pub fn to_string(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, &mut out);
    out
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(&number(n)),
        Value::String(s) => {
            // serde_json's string escaping is stable and does not escape
            // non-ASCII, which is what both implementations rely on.
            match serde_json::to_string(s) {
                Ok(escaped) => out.push_str(&escaped),
                Err(_) => out.push_str("\"\""),
            }
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => write_object(map, out),
    }
}

fn write_object(map: &Map<String, Value>, out: &mut String) {
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort_unstable();
    out.push('{');
    for (i, key) in keys.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        match serde_json::to_string(key.as_str()) {
            Ok(escaped) => out.push_str(&escaped),
            Err(_) => out.push_str("\"\""),
        }
        out.push(':');
        if let Some(v) = map.get(*key) {
            write_value(v, out);
        }
    }
    out.push('}');
}

fn number(n: &serde_json::Number) -> String {
    if let Some(i) = n.as_i64() {
        return i.to_string();
    }
    if let Some(u) = n.as_u64() {
        return u.to_string();
    }
    match n.as_f64() {
        Some(f) => format_f64(f),
        None => "null".to_string(),
    }
}

/// Fixed-point, 17 fractional digits, trailing zeros trimmed.
pub fn format_f64(f: f64) -> String {
    if !f.is_finite() {
        return "null".to_string();
    }
    let mut s = format!("{f:.17}");
    if s.contains('.') {
        while s.ends_with('0') {
            s.pop();
        }
        if s.ends_with('.') {
            s.pop();
        }
    }
    // Normalise negative zero so -0.0 and 0.0 hash the same.
    if s == "-0" || s.is_empty() {
        return "0".to_string();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keys_are_sorted_and_compact() {
        let v = json!({"b": 1, "a": 2, "c": {"z": 1, "y": 2}});
        assert_eq!(to_string(&v), r#"{"a":2,"b":1,"c":{"y":2,"z":1}}"#);
    }

    #[test]
    fn floats_never_use_scientific_notation() {
        assert_eq!(format_f64(1e21), "1000000000000000000000");
        assert_eq!(format_f64(1e-7), "0.0000001");
        assert_eq!(format_f64(2.5), "2.5");
        assert_eq!(format_f64(0.1 + 0.2), "0.30000000000000004");
        assert_eq!(format_f64(-0.0), "0");
        assert_eq!(format_f64(1.0), "1");
    }

    #[test]
    fn integers_stay_integers() {
        let v = json!({"tokens": 1000, "usd": 2.5});
        assert_eq!(to_string(&v), r#"{"tokens":1000,"usd":2.5}"#);
    }

    #[test]
    fn cjk_is_not_escaped() {
        let v = json!({"title": "合规复核"});
        assert_eq!(to_string(&v), r#"{"title":"合规复核"}"#);
    }

    #[test]
    fn adversarial_values_are_stable() {
        // These are the values that broke Rust/Python parity under JCS-style
        // number formatting.
        let v = json!({"big": 1e21, "small": 1e-7, "neg": -0.0});
        assert_eq!(
            to_string(&v),
            r#"{"big":1000000000000000000000,"neg":0,"small":0.0000001}"#
        );
    }
}
