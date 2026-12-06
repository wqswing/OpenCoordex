//! Sealed verdict reports: hash-bound, signed, plaintext-free, offline-verifiable.
//!
//! A [`SealedReport`] is the exportable counterpart of [`crate::SuiteResult`]:
//! one entry per suite case with the verdict (`passed` / `score` /
//! `skipped`) plus `inputs_digest` / `outputs_digest` (`sha256:` hex of the
//! raw bytes). Raw prompts and outputs never enter the struct — sealing
//! refuses when a plaintext leak is detected.
//!
//! Integrity plus authorship: `head` is `sha256:` over the canonical body
//! (everything except `head`/`signer`/`signature`, chained from [`GENESIS`]).
//! Any one-byte change fails [`verify_report`]. The `head` itself is then
//! signed with Ed25519 (`spec::sign`, same key format as the audit chain):
//! `signature` is hex of `sign(head_bytes)`, `signer` is the hex public key
//! that produced it. Verification is fail-closed — a report without a valid
//! signature is refused, never silently trusted.
//!
//! Trust root: the report carries its own `signer`, but that alone only
//! proves "holder of the private key signed this". Who you trust comes from
//! comparing `signer` against a public key you obtained out of band (see
//! `verify_report_with_key` and the crate README "公钥分发" section).
//! The private key is never stored in the report, the journal, or the
//! scheduler record — `Scheduler` keeps an ephemeral in-memory key and only
//! publishes `sealing_pubkey()`.
//!
//! Offline verification needs exactly two artefacts: the exported JSON and
//! the trusted public key (hex). No network, no platform, no database.

use crate::schema::{RunStatus, Suite, SuiteResult};
use opencoordex_spec::sign::{self, KeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Schema tag for the sealed body. Bumped to v2 when Ed25519 signing became
/// mandatory (`signer`/`signature` cover `head`).
pub const SEALED_SCHEMA: &str = "opencoordex.harness.sealed_report/v2";

/// Previous schema, kept only to name the legacy error: v1 reports carry no
/// signature and must be rejected, not silently trusted.
pub const LEGACY_SEALED_SCHEMA: &str = "opencoordex.harness.sealed_report/v1";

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
/// its own hash. `signer`/`signature` cover `head` and are never part of the
/// canonical body either — a signature that includes itself is a
/// bootstrapping bug.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedReport {
    pub schema: String,
    pub run_id: String,
    pub suite_id: String,
    pub cases: Vec<SealedCase>,
    pub prev_hash: String,
    pub head: String,
    /// Hex Ed25519 public key that sealed this report (the trust root).
    /// `None` only for legacy v1 payloads being imported for rejection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
    /// Hex Ed25519 signature over `head.as_bytes()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl SealedReport {
    /// Borrowing access to the embedded trust root, if present.
    pub fn signer_pubkey(&self) -> Option<&str> {
        self.signer.as_deref()
    }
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
///
/// `key` signs `head`; only `key.public_hex()` enters the report. The secret
/// half never leaves the caller (tests use a temporary key — see the module
/// docs and README; `--key demo` in `ocx-spec` is likewise demo-only).
pub fn seal_report(
    run_id: &str,
    suite: &Suite,
    result: &SuiteResult,
    key: &KeyPair,
) -> Result<SealedReport, String> {
    let inputs: Vec<(String, String)> = suite
        .cases
        .iter()
        .map(|c| (c.id.clone(), digest_of_str(&c.prompt)))
        .collect();
    let raws: Vec<&str> = suite.cases.iter().map(|c| c.prompt.as_str()).collect();
    let report = seal_with_digests(run_id, &suite.id, &inputs, result, key)?;
    check_no_plaintext(&canonical_json(&report), &raws)?;
    Ok(report)
}

/// Seal when only per-case input digests are retained (the scheduler path:
/// the suite itself is gone by the time the run finishes, only digests
/// were kept). `inputs` is `(case_id, inputs_digest)` in suite order.
///
/// `key` signs `head`; pass a temporary key in tests, never a persisted one.
pub fn seal_with_digests(
    run_id: &str,
    suite_id: &str,
    inputs: &[(String, String)],
    result: &SuiteResult,
    key: &KeyPair,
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
        signer: None,
        signature: None,
    };
    report.head = compute_head(&report);
    attach_signature(&mut report, key);
    let raws: Vec<&str> = result
        .results
        .iter()
        .map(|r| r.actual_output.as_str())
        .collect();
    check_no_plaintext(&canonical_json(&report), &raws)?;
    Ok(report)
}

/// Attach `signer`/`signature` for an already-headed report. Split out so
/// the signing rule ("signature covers `head` bytes, never itself") has one
/// home.
fn attach_signature(report: &mut SealedReport, key: &KeyPair) {
    report.signer = Some(key.public_hex());
    report.signature = Some(key.sign_bytes(report.head.as_bytes()));
}

/// Canonical body bytes the `head` binds: all fields except
/// `head`/`signer`/`signature`, object keys sorted, compact separators (same
/// rules as `spec::canonical` OCJ-1 for the value subset used here —
/// strings, integers, bools, arrays, objects; no floats occur in a sealed
/// report).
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

/// Recompute and compare, then verify the Ed25519 signature — fail-closed.
///
/// Any one-byte change — verdict, score, id, digest, `prev_hash` — fails.
/// Reports carrying raw text where a digest belongs fail before the hash is
/// even recomputed. A report with no (or a bad) signature fails even when
/// its hash matches: hash-only integrity is not authorship.
///
/// Legacy v1 reports (no signature fields) are refused with an explicit
/// "legacy unsigned" error, never silently trusted.
pub fn verify_report(report: &SealedReport) -> Result<(), String> {
    if report.schema == LEGACY_SEALED_SCHEMA {
        return Err(format!(
            "legacy unsigned sealed report (schema {LEGACY_SEALED_SCHEMA}): \
             missing Ed25519 signature; re-seal with a signing key, refusing to trust without signature"
        ));
    }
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
    let (signer, signature) = match (&report.signer, &report.signature) {
        (Some(signer), Some(signature)) => (signer, signature),
        _ => {
            return Err(
                "sealed report is missing Ed25519 signature; re-seal with a signing key, refusing to trust without signature"
                    .to_string(),
            );
        }
    };
    sign::verify_bytes(signer, report.head.as_bytes(), signature)
        .map_err(|e| format!("sealed signature invalid (signer {signer}): {e}"))
}

/// Verify against a separately trusted public key (the trust root).
///
/// The caller obtains `expected_public_hex` out of band (operator-published
/// `sealing_pubkey()`, committed config, signed release notes — never from
/// the report itself), then this checks the report claims that key *and* the
/// signature verifies. A report signed by any other key fails, even when its
/// embedded signature is self-consistent.
pub fn verify_report_with_key(
    report: &SealedReport,
    expected_public_hex: &str,
) -> Result<(), String> {
    match &report.signer {
        Some(signer) if signer == expected_public_hex => verify_report(report),
        Some(signer) => Err(format!(
            "sealed report signer mismatch (report signer {signer}, trusted {expected_public_hex})"
        )),
        None => Err(
            "sealed report is missing Ed25519 signature; re-seal with a signing key, refusing to trust without signature"
                .to_string(),
        ),
    }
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

/// Export for storage or transfer (plain JSON, self-contained: head plus
/// signer and signature travel together).
pub fn export_json(report: &SealedReport) -> String {
    serde_json::to_string(report).unwrap_or_default()
}

/// Import a previously exported report. Importing never verifies — call
/// [`verify_report`] (or [`verify_report_with_key`]) for the offline check.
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

    fn temp_key() -> KeyPair {
        KeyPair::generate()
    }

    #[test]
    fn seal_then_verify_passes_without_plaintext() {
        let key = temp_key();
        let report = seal_report("sched-1", &suite(), &result(), &key).unwrap();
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
        // Signer is the trust root; the secret half never enters the report.
        assert_eq!(report.signer.as_deref(), Some(key.public_hex()).as_deref());
        assert!(report.signature.is_some());
        assert!(verify_report(&report).is_ok());
        assert!(verify_report_with_key(&report, &key.public_hex()).is_ok());
        // Export round-trips and still verifies offline.
        let back = import_json(&export_json(&report)).unwrap();
        assert_eq!(back, report);
        assert!(verify_report(&back).is_ok());
        // No customer text anywhere in the sealed artefact (signer/signature
        // are hex; head is a digest).
        let canonical = canonical_json(&report);
        let exported = export_json(&report);
        for raw in [PROMPT_A, OUTPUT_A, PROMPT_B, OUTPUT_B] {
            assert!(!canonical.contains(raw), "canonical leaks plaintext");
            assert!(!exported.contains(raw), "export leaks plaintext");
        }
        // The secret key is nowhere in the artefact.
        assert!(!exported.contains(&key.secret_hex()));
    }

    #[test]
    fn sign_and_verify_full_chain_with_trusted_key() {
        let key = temp_key();
        let other = temp_key();
        let report = seal_report("r", &suite(), &result(), &key).unwrap();
        assert!(verify_report_with_key(&report, &key.public_hex()).is_ok());
        // A report signed by another key is refused against this trust root,
        // even though its embedded signature is self-consistent.
        let err = verify_report_with_key(&report, &other.public_hex()).unwrap_err();
        assert!(err.contains("signer mismatch"), "unexpected: {err}");
    }

    #[test]
    fn tampering_with_any_byte_fails_verification() {
        let key = temp_key();
        let report = seal_report("sched-1", &suite(), &result(), &key).unwrap();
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
    fn tampering_with_head_or_signature_fails() {
        let key = temp_key();
        let report = seal_report("sched-1", &suite(), &result(), &key).unwrap();
        // Flip the signed head: hash check fails first.
        let mut head_tampered = report.clone();
        head_tampered.head = digest_bytes(b"something else");
        assert!(verify_report(&head_tampered).is_err());
        // Keep the head, flip the signature: signature check fails.
        let mut sig_tampered = report.clone();
        let sig = sig_tampered.signature.clone().unwrap();
        let mut bytes = sig.into_bytes();
        bytes[0] = if bytes[0] == b'0' { b'1' } else { b'0' };
        sig_tampered.signature = Some(String::from_utf8(bytes).unwrap());
        let err = verify_report(&sig_tampered).unwrap_err();
        assert!(err.contains("signature"), "unexpected: {err}");
        // A signature from another key does not verify against this signer.
        let mut cross = report.clone();
        let other = temp_key();
        cross.signature = Some(other.sign_bytes(report.head.as_bytes()));
        assert!(verify_report(&cross).is_err());
    }

    #[test]
    fn missing_signature_is_rejected_not_trusted() {
        let key = temp_key();
        let mut report = seal_report("sched-1", &suite(), &result(), &key).unwrap();
        report.signer = None;
        report.signature = None;
        let err = verify_report(&report).unwrap_err();
        assert!(
            err.contains("missing Ed25519 signature"),
            "unexpected: {err}"
        );
        // Half-present is the same refusal.
        let mut half = seal_report("sched-1", &suite(), &result(), &key).unwrap();
        half.signature = None;
        assert!(verify_report(&half).is_err());
    }

    #[test]
    fn legacy_unsigned_report_is_rejected_explicitly() {
        // A v1 payload (no signer/signature fields at all) must fail with a
        // legacy-specific message, not a generic hash error.
        let legacy = serde_json::json!({
            "schema": LEGACY_SEALED_SCHEMA,
            "run_id": "sched-1",
            "suite_id": "suite-1",
            "cases": [],
            "prev_hash": GENESIS,
            "head": digest_bytes(b"legacy"),
        });
        let report: SealedReport = serde_json::from_value(legacy).unwrap();
        assert!(report.signer.is_none());
        let err = verify_report(&report).unwrap_err();
        assert!(err.contains("legacy unsigned"), "unexpected: {err}");
        assert!(verify_report_with_key(&report, &temp_key().public_hex()).is_err());
    }

    #[test]
    fn plaintext_where_a_digest_belongs_is_rejected() {
        let key = temp_key();
        let report = seal_report("sched-1", &suite(), &result(), &key).unwrap();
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
        let key = temp_key();
        let bad = vec![("a".to_string(), PROMPT_A.to_string())];
        assert!(seal_with_digests("r", "s", &bad, &result(), &key).is_err());
        assert!(seal_with_digests("", "s", &[], &result(), &key).is_err());
        let _ = SuiteRunConfig::default();
    }

    #[test]
    fn canonical_excludes_signer_and_signature() {
        // Signing metadata must not feed the hash it authenticates.
        let key = temp_key();
        let report = seal_report("r", &suite(), &result(), &key).unwrap();
        let canonical = canonical_json(&report);
        assert!(!canonical.contains("signer"));
        assert!(!canonical.contains("signature"));
        assert!(!canonical.contains(&key.public_hex()));
        // Recomputing the head over the canonical body is stable.
        assert_eq!(compute_head(&report), report.head);
    }
}
