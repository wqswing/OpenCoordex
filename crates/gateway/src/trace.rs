//! W3C Trace Context (`traceparent`) handling for the gateway.
//!
//! Policy (full record in `docs/trace-propagation.md`):
//!
//! - **Missing** `traceparent` header: generate a fresh trace id, proceed normally.
//! - **Valid** header: reuse the inbound trace id end-to-end
//!   (request logs, response body, and response headers).
//! - **Present but malformed** header: reject with HTTP 400
//!   (`invalid_traceparent`). Parse failures are never silently ignored:
//!   the repo rule is "unsupported input errors loudly, never degrades silently".

use axum::{
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;

/// Inbound (and outbound) W3C trace context header.
pub const TRACEPARENT_HEADER: &str = "traceparent";
/// Opaque gateway trace id echoed on every traced response.
pub const TRACE_ID_HEADER: &str = "x-trace-id";

/// A successfully parsed W3C `traceparent` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Traceparent {
    /// 32 lowercase hex chars, reused as the gateway trace id.
    pub trace_id: String,
    /// 16 lowercase hex chars (caller span; informational only).
    pub parent_id: String,
    /// Sampled flag (`flags & 0x01`).
    pub sampled: bool,
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_all_zero(s: &str) -> bool {
    s.bytes().all(|b| b == b'0')
}

/// Parse a W3C Trace Context `traceparent` value.
///
/// Accepted: `version-trace-id-parent-id-flags` where `version` is 2 hex chars
/// (and not `ff`), `trace-id` is 32 hex chars (not all zero), `parent-id` is
/// 16 hex chars (not all zero), and `flags` is 2 hex chars. Version `00`
/// requires exactly these four sections; later versions tolerate extra
/// trailing sections, which are ignored per the W3C spec. Hex is accepted in
/// either case and normalized to lowercase on output.
pub fn parse_traceparent(value: &str) -> Option<Traceparent> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let mut parts = value.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_id = parts.next()?;
    let flags = parts.next()?;

    if version.len() != 2 || !is_hex(version) || version.eq_ignore_ascii_case("ff") {
        return None;
    }
    if trace_id.len() != 32 || !is_hex(trace_id) || is_all_zero(trace_id) {
        return None;
    }
    if parent_id.len() != 16 || !is_hex(parent_id) || is_all_zero(parent_id) {
        return None;
    }
    if flags.len() != 2 || !is_hex(flags) {
        return None;
    }
    if version == "00" && parts.next().is_some() {
        // Version 00 forbids trailing sections.
        return None;
    }

    let sampled = u8::from_str_radix(flags, 16).is_ok_and(|f| f & 1 == 1);
    Some(Traceparent {
        trace_id: trace_id.to_ascii_lowercase(),
        parent_id: parent_id.to_ascii_lowercase(),
        sampled,
    })
}

/// Outcome of resolving the trace id for one request.
#[derive(Debug, Clone)]
pub struct TraceResolution {
    /// Trace id to use in logs, events, and response bodies.
    /// Always 32 lowercase hex chars (W3C trace-id shaped), whether reused
    /// from an inbound `traceparent` or freshly generated.
    pub trace_id: String,
    /// Whether the id was reused from an inbound `traceparent` header.
    pub reused: bool,
    /// Whether the inbound header had the sampled flag set.
    pub sampled: bool,
}

/// Rejection detail for a present-but-malformed `traceparent` header.
#[derive(Debug, Clone)]
pub struct InvalidTraceparent(pub String);

/// Resolve the trace id for a request from its headers.
///
/// - No `traceparent` header: generate a fresh v4 id (32 lowercase hex).
/// - Valid header: reuse its trace id.
/// - Malformed header: `Err`, so the caller can reject with HTTP 400.
pub fn resolve_trace_id(headers: &HeaderMap) -> Result<TraceResolution, InvalidTraceparent> {
    match headers
        .get(TRACEPARENT_HEADER)
        .and_then(|v| v.to_str().ok())
    {
        None => Ok(TraceResolution {
            trace_id: uuid::Uuid::new_v4().simple().to_string(),
            reused: false,
            sampled: false,
        }),
        Some(raw) => match parse_traceparent(raw) {
            Some(tp) => Ok(TraceResolution {
                trace_id: tp.trace_id,
                reused: true,
                sampled: tp.sampled,
            }),
            None => Err(InvalidTraceparent(raw.to_string())),
        },
    }
}

/// Build the outbound W3C `traceparent` response header value for a trace id.
/// Uses a fresh random span id and preserves the inbound sampled flag.
pub fn response_traceparent(trace_id: &str, sampled: bool) -> String {
    let span_id: String = uuid::Uuid::new_v4()
        .simple()
        .to_string()
        .chars()
        .take(16)
        .collect();
    format!(
        "00-{trace_id}-{span_id}-{:02x}",
        if sampled { 1 } else { 0 }
    )
}

/// HTTP 400 body for a malformed `traceparent` header.
///
/// The response deliberately carries no trace headers: there is no valid
/// trace id to propagate, and inventing one here would hide the rejection.
pub fn invalid_traceparent_response(detail: &str) -> Response {
    #[derive(Serialize)]
    struct ErrorBody {
        code: &'static str,
        message: String,
        hint: &'static str,
    }

    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({
            "version": "v1",
            "error": ErrorBody {
                code: "invalid_traceparent",
                message: format!("Invalid traceparent header: {detail}"),
                hint: "Expected W3C format 'version-traceid-parentid-flags', e.g. '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01'. Omit the header to let the gateway generate a trace id.",
            },
        })),
    )
        .into_response()
}

/// Attach trace propagation headers (`traceparent` + `x-trace-id`) to a response.
pub fn respond(response: impl IntoResponse, resolution: &TraceResolution) -> Response {
    let mut res = response.into_response();
    if let Ok(value) = HeaderValue::from_str(&resolution.trace_id) {
        res.headers_mut().insert(TRACE_ID_HEADER, value);
    }
    if let Ok(value) = HeaderValue::from_str(&response_traceparent(
        &resolution.trace_id,
        resolution.sampled,
    )) {
        res.headers_mut().insert(TRACEPARENT_HEADER, value);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    #[test]
    fn parses_valid_traceparent() {
        let tp = parse_traceparent(VALID).expect("valid header must parse");
        assert_eq!(tp.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(tp.parent_id, "00f067aa0ba902b7");
        assert!(tp.sampled);
    }

    #[test]
    fn normalizes_uppercase_hex() {
        let tp = parse_traceparent("00-4BF92F3577B34DA6A3CE929D0E0E4736-00F067AA0BA902B7-00")
            .expect("uppercase hex must parse");
        assert_eq!(tp.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert!(!tp.sampled);
    }

    #[test]
    fn rejects_malformed_values() {
        for bad in [
            "",
            "not-a-traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7", // missing flags
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra", // v00 trailing data
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", // forbidden version
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01", // zero trace id
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01", // zero parent id
            "00-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz-00f067aa0ba902b7-01", // non-hex
            "00-4bf92f3577b34da-00f067aa0ba902b7-01",               // short trace id
        ] {
            assert!(parse_traceparent(bad).is_none(), "must reject: {bad:?}");
        }
    }

    #[test]
    fn tolerates_future_version_suffix() {
        let tp =
            parse_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-deadbeef")
                .expect("future version suffix must be tolerated");
        assert_eq!(tp.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
    }

    #[test]
    fn missing_header_generates_fresh_id() {
        let headers = HeaderMap::new();
        let res = resolve_trace_id(&headers).expect("missing header must not fail");
        assert!(!res.reused);
        assert_eq!(res.trace_id.len(), 32);
        assert!(res.trace_id.bytes().all(|b| b.is_ascii_hexdigit()));
        let res2 = resolve_trace_id(&headers).expect("missing header must not fail");
        assert_ne!(res.trace_id, res2.trace_id, "fresh ids must differ");
    }

    #[test]
    fn valid_header_is_reused() {
        let mut headers = HeaderMap::new();
        headers.insert(TRACEPARENT_HEADER, HeaderValue::from_static(VALID));
        let res = resolve_trace_id(&headers).expect("valid header must resolve");
        assert!(res.reused);
        assert_eq!(res.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
    }

    #[test]
    fn malformed_header_is_an_error_not_a_fallback() {
        let mut headers = HeaderMap::new();
        headers.insert(TRACEPARENT_HEADER, HeaderValue::from_static("bogus"));
        assert!(resolve_trace_id(&headers).is_err());
    }
}
