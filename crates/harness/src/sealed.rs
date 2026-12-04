//! Sealed verdict reports: hash-bound, plaintext-free, offline-verifiable.
//!
//! A [`SealedReport`] is the exportable counterpart of [`crate::SuiteResult`]:
//! one entry per suite case with the verdict (`passed` / `score` /
//! `skipped`) plus `inputs_digest` / `outputs_digest` (`sha256:` hex of the
//! raw bytes). Raw prompts and outputs never enter the struct — sealing
//! refuses when a plaintext leak is detected.
//!
//! Integrity only, no authorship: `head` is `sha256:` over the canonical
//! body (everything except `head` itself), chained from [`GENESIS`]. Any
//! one-byte change fails [`verify_report`]. There is no signature field:
//! this proves tampering, not who sealed it (see the README note —
//! `ed25519` signing is the next step, following `spec::sign`).

use crate::schema::{RunStatus, Suite, SuiteResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Schema tag for the sealed body. Bumped if a field is ever added.
pub const SEALED_SCHEMA: &str = "opencoordex.harness.sealed_report/v1";

/// Chain start, same shape as `spec::audit::GENESIS`.
pub const GENESIS: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// Minimum raw-text length the plaintext guard looks for. Short strings
/// (`\"8\"`, `\"done\"`) occur naturally in ids and hex digests, so only
/// raw prompts/outputs of at least this length are treated as leaks.
const LEAK_MIN_LEN: usize = 8;

/// One case verdict without any raw text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedCase {
    pub id: String,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<u8>,
    #[serde(default)]
    pub skipped: bool,
    pub inputs_digest: String,
    pub outputs_digest: String,
}

/// Exportable sealed report. `head` covers the canonical body
/// (`schema`/`run_id`/`suite_id`/`cases`/`prev_hash`); it is never part of
/// its own hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedReport {
    pub schema: String,
    pub run_id: String,
    pub suite_id: String,
    pub cases: Vec<SealedCase>,
    pub prev_hash: String,
    pub head: String,
}

/// `sha256:` hex digest of raw bytes. Used for prompts and outputs, which
/// are not JSON — the object being bound is the byte string itself.
pub fn digest_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    format!("sha256:{:x}", h.finalize())
}

/// `true` when `s` looks like a digest this module produces.
pub fn is_digest(s: &str) -> bool {
    let hex = s.strip_prefix("sha256:").unwrap_or("");
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn digest_of_str(s: &str) -> String {
    digest_bytes(s.as_bytes())
}

/// Seal a finished run. Every suite case gets an entry in suite order:
/// executed cases carry their verdict, the rest are marked `skipped` (their
/// `outputs_digest` binds the empty string — there was no output).
pub fn seal_report(
    run_id: &str,
    suite: &Suite,
    result: &SuiteResult,
) -> Result<SealedReport, String> {
    let inputs: Vec<(String, String)> = suite
        .cases
        .iter()
        .map(|c| (c.id.clone(), digest_of_str(&c.prompt)))
        .collect();
    let raws: Vec<&str> = suite.cases.iter().map(|c| c.prompt.as_str()).collect();
    let report = seal_with_digests(run_id, &suite.id, &inputs, result)?;
    check_no_plaintext(&canonical_json(&report), &raws)?;
    Ok(report)
}

/// Seal when only per-case input digests are retained (the scheduler path:
/// the suite itself is gone by the time the run finishes, only digests
/// were kept). `inputs` is `(case_id, inputs_digest)` in suite order.
pub fn seal_with_digests(
    run_id: &str,
    suite_id: &str,
    inputs: &[(String, String)],
    result: &SuiteResult,
) -> Result<SealedReport, String> {
    if run_id.is_empty() {
        return Err("refusing to seal: run_id is empty".to_string());
    }
    if suite_id.is_empty() {
        return Err("refusing to seal: suite_id is empty".to_string());
    }
    for (id, digest) in inputs {
        if !is_digest(digest) {
            return Err(format!(
                "refusing to seal: inputs_digest of {id:?} is not a digest"
            ));
        }
    }
    let empty_digest = digest_bytes(&[]);
    let mut cases = Vec::with_capacity(inputs.len());
    for (id, inputs_digest) in inputs {
        match result.results.iter().find(|r| &r.test_case_id == id) {
            Some(r) => cases.push(SealedCase {
                id: id.clone(),
                passed: r.status == RunStatus::Passed,
                score: r.score,
                skipped: false,
                inputs_digest: inputs_digest.clone(),
                outputs_digest: digest_of_str(&r.actual_output),
            }),
            None => cases.push(SealedCase {
                id: id.clone(),
                passed: false,
                score: None,
                skipped: true,
                inputs_digest: inputs_digest.clone(),
                outputs_digest: empty_digest.clone(),
            }),
        }
    }
    // Defensive: a result row for an unknown case id is kept, not dropped —
    // dropping verdicts is how reports lie by omission.
    for r in &result.results {
        if !inputs.iter().any(|(id, _)| id == &r.test_case_id) {
            cases.push(SealedCase {
                id: r.test_case_id.clone(),
                passed: r.status == RunStatus::Passed,
                score: r.score,
                skipped: false,
                inputs_digest: empty_digest.clone(),
                outputs_digest: digest_of_str(&r.actual_output),
            });
        }
    }
    let mut report = SealedReport {
        schema: SEALED_SCHEMA.to_string(),
        run_id: run_id.to_string(),
        suite_id: suite_id.to_string(),
        cases,
        prev_hash: GENESIS.to_string(),
        head: String::new(),
    };
    report.head = compute_head(&report);
    let raws: Vec<&str> = result
        .results
        .iter()
        .map(|r| r.actual_output.as_str())
        .collect();
    check_no_plaintext(&canonical_json(&report), &raws)?;
    Ok(report)
}

/// Canonical body bytes the `head` binds: all fields except `head`, object
/// keys sorted, compact separators (same rules as `spec::canonical` OCJ-1
/// for the value subset used here — strings, integers, bools, arrays,
/// objects; no floats occur in a sealed report).
pub fn canonical_json(report: &SealedReport) -> String {
    let value = serde_json::json!({
        "cases": report.cases,
        "prev_hash": report.prev_hash,
        "run_id": report.run_id,
        "schema": report.schema,
        "suite_id": report.suite_id,
    });
    canonical_value(&value)
}

fn canonical_value(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(true) => out.push_str("true"),
        serde_json::Value::Bool(false) => out.push_str("false"),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else {
                out.push_str("null");
            }
        }
        serde_json::Value::String(s) => {
            out.push_str(&serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string()));
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            out.push('{');
            for (i, key) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_string()));
                out.push(':');
                if let Some(v) = map.get(*key) {
                    write_canonical(v, out);
                }
            }
            out.push('}');
        }
    }
}

fn compute_head(report: &SealedReport) -> String {
    digest_bytes(canonical_json(report).as_bytes())
}

/// Recompute and compare. Any one-byte change — verdict, score, id,
/// digest, `prev_hash` — fails. Reports carrying raw text where a digest
/// belongs fail before the hash is even recomputed.
pub fn verify_report(report: &SealedReport) -> Result<(), String> {
    if report.schema != SEALED_SCHEMA {
        return Err(format!("unexpected schema {:?}", report.schema));
    }
    if report.prev_hash != GENESIS {
        return Err(format!(
            "prev_hash mismatch (expected {GENESIS}, got {})",
            report.prev_hash
        ));
    }
    for c in &report.cases {
        if !is_digest(&c.inputs_digest) {
            return Err(format!("case {:?}: inputs_digest is not a digest", c.id));
        }
        if !is_digest(&c.outputs_digest) {
            return Err(format!("case {:?}: outputs_digest is not a digest", c.id));
        }
    }
    let recomputed = compute_head(report);
    if recomputed != report.head {
        return Err(format!(
            "head mismatch (stored {}, recomputed {recomputed})",
            report.head
        ));
    }
    Ok(())
}

/// Refuse payloads that embed raw text: any forbidden string of at least
/// [`LEAK_MIN_LEN`] bytes occurring in `canonical` is a leak.
pub fn check_no_plaintext(canonical: &str, forbidden: &[&str]) -> Result<(), String> {
    for raw in forbidden {
        if raw.len() >= LEAK_MIN_LEN && canonical.contains(raw) {
            return Err("refusing to seal: report embeds customer plaintext".to_string());
        }
    }
    Ok(())
}

/// Export for storage or transfer (plain JSON, self-contained).
pub fn export_json(report: &SealedReport) -> String {
    serde_json::to_string(report).unwrap_or_default()
}

/// Import a previously exported report. Importing never verifies — call
/// [`verify_report`] for the offline check.
pub fn import_json(text: &str) -> Result<SealedReport, String> {
    serde_json::from_str(text).map_err(|e| format!("sealed report is not valid JSON: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{OutputAssertion, SuiteRunConfig, TestCase, TestCaseResult};

    const PROMPT_A: &str = "客户机密：请把 5 和 3 相加后输出最终答案。";
    const OUTPUT_A: &str = "FINAL ANSWER: 客户机密答案是 8。";
    const PROMPT_B: &str = "Say Hello World, this prompt is long enough.";
    const OUTPUT_B: &str = "FINAL ANSWER: Hello World, long output here.";

    fn suite() -> Suite {
        Suite {
            id: "suite-1".to_string(),
            name: "s".to_string(),
            description: String::new(),
            cases: vec![
                TestCase {
                    id: "a".to_string(),
                    name: "a".to_string(),
                    description: String::new(),
                    prompt: PROMPT_A.to_string(),
                    expected_output: OutputAssertion::Contains("8".to_string()),
                    tags: vec![],
                    mock_llm_responses: None,
                    mock_tool_outputs: None,
                    max_iterations: None,
                    token_budget: None,
                },
                TestCase {
                    id: "b".to_string(),
                    name: "b".to_string(),
                    description: String::new(),
                    prompt: PROMPT_B.to_string(),
                    expected_output: OutputAssertion::Contains("Hello".to_string()),
                    tags: vec![],
                    mock_llm_responses: None,
                    mock_tool_outputs: None,
                    max_iterations: None,
                    token_budget: None,
                },
            ],
        }
    }

    fn result() -> SuiteResult {
        SuiteResult {
            suite_id: "suite-1".to_string(),
            suite_name: "s".to_string(),
            total_cases: 2,
            passed_cases: 1,
            failed_cases: 0,
            avg_latency_ms: 0,
            total_tokens: 0,
            results: vec![TestCaseResult {
                test_case_id: "a".to_string(),
                name: "a".to_string(),
                status: RunStatus::Passed,
                actual_output: OUTPUT_A.to_string(),
                steps: 1,
                latency_ms: 1,
                tokens_used: 1,
                history: vec![],
                failure_reason: None,
                score: Some(9),
                mocked: false,
                self_judged: None,
            }],
            skipped_cases: 1,
            cancelled: false,
        }
    }

    #[test]
    fn seal_then_verify_passes_without_plaintext() {
        let report = seal_report("sched-1", &suite(), &result()).unwrap();
        assert_eq!(report.run_id, "sched-1");
        assert_eq!(report.suite_id, "suite-1");
        assert_eq!(report.cases.len(), 2);
        assert_eq!(
            (report.cases[0].passed, report.cases[0].skipped),
            (true, false)
        );
        assert_eq!(report.cases[0].score, Some(9));
        assert_eq!(
            (report.cases[1].passed, report.cases[1].skipped),
            (false, true)
        );
        assert!(verify_report(&report).is_ok());
        // Export round-trips and still verifies offline.
        let back = import_json(&export_json(&report)).unwrap();
        assert_eq!(back, report);
        assert!(verify_report(&back).is_ok());
        // No customer text anywhere in the sealed artefact.
        let canonical = canonical_json(&report);
        let exported = export_json(&report);
        for raw in [PROMPT_A, OUTPUT_A, PROMPT_B, OUTPUT_B] {
            assert!(!canonical.contains(raw), "canonical leaks plaintext");
            assert!(!exported.contains(raw), "export leaks plaintext");
        }
    }

    #[test]
    fn tampering_with_any_byte_fails_verification() {
        let report = seal_report("sched-1", &suite(), &result()).unwrap();
        let mut flipped = report.clone();
        flipped.cases[0].passed = false;
        assert!(verify_report(&flipped).is_err());
        let mut rescored = report.clone();
        rescored.cases[0].score = Some(1);
        assert!(verify_report(&rescored).is_err());
        let mut renamed = report.clone();
        renamed.cases[1].id = "b-tampered".to_string();
        assert!(verify_report(&renamed).is_err());
        // One byte in the exported text is enough: re-import, verify fails.
        let mut text = export_json(&report);
        let head_pos = text.find(&report.head).unwrap();
        let byte = text.as_bytes()[head_pos];
        text.replace_range(head_pos..head_pos + 1, if byte == b'0' { "1" } else { "0" });
        assert!(verify_report(&import_json(&text).unwrap()).is_err());
    }

    #[test]
    fn plaintext_where_a_digest_belongs_is_rejected() {
        let report = seal_report("sched-1", &suite(), &result()).unwrap();
        // Raw customer text smuggled into a digest field is not a digest.
        let mut smuggled = report.clone();
        smuggled.cases[0].outputs_digest = OUTPUT_A.to_string();
        assert!(verify_report(&smuggled).is_err());
        // And the seal-time guard refuses payloads embedding plaintext.
        let canonical = format!("{{\"leak\":{PROMPT_A:?}}}");
        assert!(check_no_plaintext(&canonical, &[PROMPT_A]).is_err());
        assert!(check_no_plaintext("{\"ok\":1}", &[PROMPT_A]).is_ok());
    }

    #[test]
    fn seal_inputs_must_be_digests() {
        let bad = vec![("a".to_string(), PROMPT_A.to_string())];
        assert!(seal_with_digests("r", "s", &bad, &result()).is_err());
        assert!(seal_with_digests("", "s", &[], &result()).is_err());
        let _ = SuiteRunConfig::default();
    }
}
