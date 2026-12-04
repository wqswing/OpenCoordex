//! WebAssembly C-ABI front end for the OpenCoordex audit-chain verifier.
//!
//! The whole point of this crate is that a browser can check a `.jsonl` audit
//! log without installing anything and without trusting a server: the bytes
//! never leave the page, and the code that hashes them is the same Rust code
//! that produced them.
//!
//! No wasm-bindgen, no JS glue crate: a hand-written C ABI of five exports and
//! a JSON result buffer. That keeps the dependency surface at exactly what
//! `opencoordex-spec` already needs, so the `.wasm` can be audited by reading
//! one small file plus the crate it wraps.
//!
//! ABI (all pointers are offsets into the exported `memory`):
//!
//! ```text
//! alloc(len: usize) -> *mut u8
//! dealloc(ptr: *mut u8, len: usize)
//! verify(events_ptr, events_len, head_ptr, head_len) -> i32
//! result_ptr() -> *const u8
//! result_len() -> usize
//! ```
//!
//! Return codes of `verify`: 0 = chain OK, 1 = chain broken, 2 = the input
//! could not be read at all (invalid UTF-8). The authoritative answer is the
//! JSON written to the result buffer, not the return code.

use std::mem;
use std::slice;
use std::sync::Mutex;

use opencoordex_spec::audit::{from_jsonl, verify_chain};

/// Last result as UTF-8 JSON. A single-threaded wasm instance has no real
/// concurrency, but a `Mutex` is the cheapest way to get a `Sync` static and
/// it keeps the code honest if this is ever compiled for threads.
static RESULT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

const RC_OK: i32 = 0;
const RC_BROKEN: i32 = 1;
const RC_BAD_INPUT: i32 = 2;

/// Reserve `len` bytes for the caller to write into.
///
/// The allocation is a `Vec<u8>` with capacity exactly `len`; `dealloc` must
/// be called with the same `len`.
#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut buf: Vec<u8> = Vec::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    // SAFETY: `buf` owns a heap allocation of `len` bytes. Forgetting it
    // transfers ownership to the caller, who gives it back through `dealloc`
    // with the same length. For `len == 0` the pointer is dangling but
    // non-null; `dealloc` returns before dereferencing it.
    mem::forget(buf);
    ptr
}

/// Release a buffer previously returned by [`alloc`].
///
/// # Safety
///
/// `ptr` must come from [`alloc`] with the same `len`, and must not be used
/// afterwards. Calling this twice, or with a different length, is UB.
#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    if len == 0 || ptr.is_null() {
        return;
    }
    // SAFETY: the caller contract above states `ptr`/`len` are exactly what
    // `alloc` produced: an allocation with capacity `len` and length 0. We
    // rebuild the `Vec` with length == capacity so its destructor frees the
    // original allocation with the original layout.
    drop(Vec::from_raw_parts(ptr, len, len));
}

/// Verify an events JSONL blob, optionally pinned to a known chain head.
///
/// `head_ptr`/`head_len` may be `(0, 0)` (or any empty text) to mean "no
/// expected head"; the reported head is then the last event's hash.
///
/// # Safety
///
/// Each `(ptr, len)` pair must describe a live, readable region obtained from
/// [`alloc`] (or be `(0, 0)` for head), valid for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn verify(
    events_ptr: *const u8,
    events_len: usize,
    head_ptr: *const u8,
    head_len: usize,
) -> i32 {
    // SAFETY: both regions are handed to us by the JS shim immediately after
    // being filled through `alloc`; lengths come from the same buffers.
    let events_bytes: &[u8] = if events_len == 0 {
        &[]
    } else {
        debug_assert!(!events_ptr.is_null());
        slice::from_raw_parts(events_ptr, events_len)
    };
    let head_bytes: &[u8] = if head_len == 0 {
        &[]
    } else {
        debug_assert!(!head_ptr.is_null());
        slice::from_raw_parts(head_ptr, head_len)
    };

    let events_text = match std::str::from_utf8(events_bytes) {
        Ok(s) => s,
        Err(e) => {
            store_json(false, 0, "", &[format!("events file is not UTF-8: {e}")]);
            return RC_BAD_INPUT;
        }
    };
    let head_text = match std::str::from_utf8(head_bytes) {
        Ok(s) => s,
        Err(e) => {
            store_json(false, 0, "", &[format!("head file is not UTF-8: {e}")]);
            return RC_BAD_INPUT;
        }
    };

    let (ok, events, head, errors) = check(events_text, head_text);
    store_json(ok, events, &head, &errors);
    if ok {
        RC_OK
    } else {
        RC_BROKEN
    }
}

/// Pointer to the last result. Invalidated by the next `verify` call.
#[no_mangle]
pub extern "C" fn result_ptr() -> *const u8 {
    let guard = lock_result();
    guard.as_ptr()
}

/// Byte length of the last result.
#[no_mangle]
pub extern "C" fn result_len() -> usize {
    let guard = lock_result();
    guard.len()
}

fn lock_result() -> std::sync::MutexGuard<'static, Vec<u8>> {
    // A poisoned lock can only mean a previous panic, which aborts on wasm.
    // Recovering keeps the accessor total anyway.
    RESULT.lock().unwrap_or_else(|e| e.into_inner())
}

/// Core check, kept free of pointers so it can be unit-tested natively.
fn check(events_text: &str, head_text: &str) -> (bool, usize, String, Vec<String>) {
    let mut errors: Vec<String> = Vec::new();

    let events = match from_jsonl(events_text) {
        Ok(e) => e,
        Err(err) => {
            return (
                false,
                0,
                String::new(),
                vec![format!("cannot parse events JSONL: {err}")],
            )
        }
    };

    let count = events.len();
    if count == 0 {
        return (false, 0, String::new(), vec![
            "events file contains no audit events".to_string()
        ]);
    }

    // The head is either the caller's external anchor or the file's own tail.
    let computed_head = events[count - 1].hash.clone();
    let mut reported_head = computed_head.clone();

    match normalize_head(head_text) {
        Head::Absent => {}
        Head::Invalid(raw) => errors.push(format!(
            "head {:?} is not a sha256 digest (expected 64 hex chars, optional `sha256:` prefix)",
            raw
        )),
        Head::Digest(expected) => {
            reported_head = expected.clone();
            if expected != computed_head {
                errors.push(format!(
                    "head mismatch: file ends at {computed_head}, expected {expected} \
                     (truncated, extended, or a different chain)"
                ));
            }
        }
    }

    if let Err(err) = verify_chain(&events) {
        errors.push(err);
    }

    (errors.is_empty(), count, reported_head, errors)
}

enum Head {
    Absent,
    Invalid(String),
    Digest(String),
}

/// Accept a bare `sha256:<64 hex>` / `<64 hex>`, or the `head=` line of the
/// `head.txt` that `ocx-spec run` writes next to the events file. Whitespace
/// around values is ignored (files written by `echo` end in a newline).
fn normalize_head(raw: &str) -> Head {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Head::Absent;
    }
    if let Some(d) = as_digest(trimmed) {
        return Head::Digest(d);
    }
    for line in trimmed.lines() {
        let line = line.trim();
        if let Some(d) = as_digest(line.strip_prefix("head=").unwrap_or(line)) {
            return Head::Digest(d);
        }
    }
    Head::Invalid(trimmed.to_string())
}

fn as_digest(s: &str) -> Option<String> {
    let hex = s.trim().strip_prefix("sha256:").unwrap_or(s.trim());
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(format!("sha256:{}", hex.to_ascii_lowercase()))
    } else {
        None
    }
}

fn store_json(ok: bool, events: usize, head: &str, errors: &[String]) {
    let mut out = String::with_capacity(128);
    out.push_str("{\"ok\":");
    out.push_str(if ok { "true" } else { "false" });
    out.push_str(",\"events\":");
    out.push_str(&events.to_string());
    out.push_str(",\"head\":\"");
    out.push_str(&json_escape(head));
    out.push_str("\",\"errors\":[");
    for (i, e) in errors.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&json_escape(e));
        out.push('"');
    }
    out.push_str("]}");

    let mut guard = lock_result();
    guard.clear();
    guard.extend_from_slice(out.as_bytes());
}

/// Minimal JSON string escaper. Errors can contain quotes, paths and non-ASCII
/// node titles; an unescaped one would produce a result the page cannot parse.
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// `getrandom`'s wasm32-unknown-unknown backend, required because the spec
/// crate's signing support depends on `rand_core`/`getrandom`. Verification
/// never needs entropy; this exists only to make the crate link, and fails
/// loudly instead of returning predictable "randomness" if some future code
/// path asks for it.
#[cfg(target_arch = "wasm32")]
#[no_mangle]
unsafe extern "Rust" fn __getrandom_custom(_dest: *mut u8, _len: usize) -> u32 {
    // Return getrandom's `UNSUPPORTED` error code (CUSTOM_START + 0 is not
    // this constant; UNSUPPORTED is internal_start + 0). The JS shim never
    // triggers this path.
    getrandom::Error::UNSUPPORTED.code().get()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENESIS: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

    fn event(node: &str, prev: &str, hash: &str) -> String {
        // Only the fields `Event` requires; everything optional is omitted.
        format!(
            r#"{{"schema":"opencoordex.audit.node/v1","run_id":"r","workflow_id":"w","workflow_version":"1.0.0","workflow_digest":"sha256:a","node_id":"{node}","node_title":"t","attempt":1,"status":"completed","started_at":"2026-01-01T00:00:00Z","ended_at":"2026-01-01T00:00:01Z","inputs_digest":"sha256:i","outputs_digest":"sha256:o","tokens_in":1,"tokens_out":1,"cost_usd":0.0,"price_version":"p","prev_hash":"{prev}","hash":"{hash}"}}"#
        )
    }

    #[test]
    fn empty_input_is_broken() {
        let (ok, n, _, e) = check("\n\n", "");
        assert!(!ok);
        assert_eq!(n, 0);
        assert_eq!(e.len(), 1);
    }

    #[test]
    fn head_parsing() {
        assert!(matches!(normalize_head("  \n"), Head::Absent));
        assert!(matches!(normalize_head("nope"), Head::Invalid(_)));
        let d = "ab".repeat(32);
        assert!(matches!(normalize_head(&d), Head::Digest(ref h) if *h == format!("sha256:{d}")));
        assert!(matches!(normalize_head(&format!("sha256:{}", d.to_uppercase())), Head::Digest(_)));
        // The tool's own head.txt is key=value lines, not a bare digest.
        let report = format!("run_id=r1\nworkflow=w@1.0.0\ndigest=sha256:{}\nevents=9\nhead=sha256:{d}\n", "cd".repeat(32));
        assert!(matches!(normalize_head(&report), Head::Digest(ref h) if *h == format!("sha256:{d}")));
        // A `digest=` line must never be mistaken for the head.
        let only_digest = format!("digest=sha256:{}\n", "cd".repeat(32));
        assert!(matches!(normalize_head(&only_digest), Head::Invalid(_)));
    }

    #[test]
    fn truncated_tail_is_detected_when_head_is_given() {
        let a = event("a", GENESIS, "sha256:aa");
        let expected = format!("sha256:{}", "bb".repeat(32));
        // The event's own hash does not recompute either; the point is that a
        // mismatching external head is reported explicitly.
        let (ok, n, head, errors) = check(&format!("{a}\n"), &expected);
        assert!(!ok);
        assert_eq!(n, 1);
        assert_eq!(head, expected);
        assert!(errors.iter().any(|e| e.contains("head mismatch")), "{errors:?}");
    }
}
