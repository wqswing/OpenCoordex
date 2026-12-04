//! Deterministic assertions: pass/fail with no model involved.
//!
//! This module deliberately has no `LlmClient`, no network, and no clock. An
//! `ExactMatch` here means the bytes matched — there is nothing to argue with
//! and nothing that can flake. Anything that needs a model's opinion lives in
//! [`crate::judge`], so a reader can tell which verdicts are facts and which
//! are opinions by looking at the import list.
//!
//! Compiled patterns are cached process-wide. `Regex::new` and
//! `JSONSchema::compile` on every case was measurable overhead on large suites
//! and, worse, made a malformed pattern fail late instead of once.

use crate::schema::OutputAssertion;
use anyhow::{anyhow, Result};
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

fn regex_cache() -> &'static Mutex<HashMap<String, regex::Regex>> {
    static CACHE: OnceLock<Mutex<HashMap<String, regex::Regex>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn schema_cache() -> &'static Mutex<HashMap<String, std::sync::Arc<jsonschema::JSONSchema>>> {
    static CACHE: OnceLock<Mutex<HashMap<String, std::sync::Arc<jsonschema::JSONSchema>>>> =
        OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn compiled_regex(pattern: &str) -> Result<regex::Regex> {
    {
        let cache = regex_cache().lock().expect("regex cache poisoned");
        if let Some(re) = cache.get(pattern) {
            return Ok(re.clone());
        }
    }
    let re = regex::Regex::new(pattern)
        .map_err(|e| anyhow!("Invalid regex pattern '{pattern}': {e}"))?;
    regex_cache()
        .lock()
        .expect("regex cache poisoned")
        .insert(pattern.to_string(), re.clone());
    Ok(re)
}

fn compiled_schema(schema: &serde_json::Value) -> Result<std::sync::Arc<jsonschema::JSONSchema>> {
    use std::sync::Arc;
    let key = schema.to_string();
    {
        let cache = schema_cache().lock().expect("schema cache poisoned");
        if let Some(compiled) = cache.get(&key) {
            return Ok(Arc::clone(compiled));
        }
    }
    let compiled = Arc::new(
        jsonschema::JSONSchema::compile(schema).map_err(|e| anyhow!("Invalid JSON Schema: {e}"))?,
    );
    schema_cache()
        .lock()
        .expect("schema cache poisoned")
        .insert(key, Arc::clone(&compiled));
    Ok(compiled)
}

/// `true` if this assertion can be decided without a model.
pub fn is_deterministic(assertion: &OutputAssertion) -> bool {
    matches!(
        assertion,
        OutputAssertion::ExactMatch(_)
            | OutputAssertion::Contains(_)
            | OutputAssertion::Regex(_)
            | OutputAssertion::JsonSchema(_)
    )
}

/// Evaluate a deterministic assertion. Returns `Err` only when the assertion
/// itself is malformed (bad regex, bad schema) — a mismatch is `Ok(false, ..)`,
/// never an error.
pub fn evaluate(
    actual_output: &str,
    assertion: &OutputAssertion,
) -> Result<(bool, Option<String>)> {
    let trimmed_actual = actual_output.trim();

    match assertion {
        OutputAssertion::ExactMatch(expected) => {
            let trimmed_expected = expected.trim();
            if trimmed_actual == trimmed_expected {
                Ok((true, None))
            } else {
                Ok((
                    false,
                    Some(format!(
                        "Exact match failed. Expected: '{trimmed_expected}', Got: '{trimmed_actual}'"
                    )),
                ))
            }
        }
        OutputAssertion::Contains(substring) => {
            if trimmed_actual.contains(substring) {
                Ok((true, None))
            } else {
                Ok((
                    false,
                    Some(format!("Output did not contain substring: '{substring}'")),
                ))
            }
        }
        OutputAssertion::Regex(pattern) => {
            let re = compiled_regex(pattern)?;
            if re.is_match(trimmed_actual) {
                Ok((true, None))
            } else {
                Ok((
                    false,
                    Some(format!("Output did not match regex pattern: '{pattern}'")),
                ))
            }
        }
        OutputAssertion::JsonSchema(schema) => {
            // The output may be wrapped in a markdown fence; unwrap that first.
            let json_str = clean_json_markdown(trimmed_actual);
            let parsed_json: serde_json::Value = match serde_json::from_str(&json_str) {
                Ok(val) => val,
                Err(e) => {
                    return Ok((false, Some(format!("Failed to parse output as JSON: {e}"))));
                }
            };

            let compiled = compiled_schema(schema)?;
            // Bound to `x` so the validation-result temporary drops before
            // `compiled`/`parsed_json` do (unified 'instance lifetime).
            let x = if let Err(errors) = compiled.validate(&parsed_json) {
                let error_messages: Vec<String> = errors.map(|e| e.to_string()).collect();
                Ok((
                    false,
                    Some(format!("JSON Schema validation failed: {error_messages:?}")),
                ))
            } else {
                Ok((true, None))
            };
            x
        }
        OutputAssertion::LlmJudge { .. } | OutputAssertion::CognitiveProbe { .. } => {
            Err(anyhow!("not a deterministic assertion (see crate::judge)"))
        }
    }
}

/// Strip markdown block fences around JSON outputs.
pub fn clean_json_markdown(input: &str) -> String {
    let mut cleaned = input.trim();
    if let Some(rest) = cleaned.strip_prefix("```json") {
        cleaned = rest;
    } else if let Some(rest) = cleaned.strip_prefix("```") {
        cleaned = rest;
    }
    if let Some(rest) = cleaned.strip_suffix("```") {
        cleaned = rest;
    }
    cleaned.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_contains() {
        assert!(
            evaluate(
                "Hello World",
                &OutputAssertion::ExactMatch("Hello World".into())
            )
            .unwrap()
            .0
        );
        assert!(
            !evaluate("Hello", &OutputAssertion::ExactMatch("Hello World".into()))
                .unwrap()
                .0
        );
        assert!(
            evaluate("say 8 now", &OutputAssertion::Contains("8".into()))
                .unwrap()
                .0
        );
    }

    #[test]
    fn bad_regex_is_an_error_not_a_failure() {
        assert!(evaluate("x", &OutputAssertion::Regex("([".into())).is_err());
    }

    #[test]
    fn schema_results_are_cached() {
        let assertion = OutputAssertion::JsonSchema(serde_json::json!({"type": "object"}));
        assert!(evaluate("{\"a\": 1}", &assertion).unwrap().0);
        assert!(evaluate("{\"a\": 1}", &assertion).unwrap().0);
        assert_eq!(schema_cache().lock().unwrap().len(), 1);
    }

    #[test]
    fn llm_assertions_are_rejected_here() {
        assert!(evaluate(
            "x",
            &OutputAssertion::LlmJudge {
                criteria: "x".into()
            }
        )
        .is_err());
    }
}
