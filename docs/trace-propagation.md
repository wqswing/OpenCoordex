# Trace Propagation (W3C `traceparent`)

Gateway request tracing follows [W3C Trace Context](https://www.w3.org/TR/trace-context/).
Implementation: `crates/gateway/src/trace.rs`. Touched handlers in
`crates/gateway/src/server.rs`: `chat_handler`, `intent_handler`,
`webhook_handler`, `approve_rest_handler` (only the trace-id generation lines
plus response-header wrapping; routing/auth untouched).

## Policy (the honest choice, recorded here)

| Inbound `traceparent` | Behavior |
| --- | --- |
| Missing | Generate a fresh v4 trace id (32 lowercase hex), proceed normally |
| Valid | **Reuse** the inbound trace id end-to-end |
| Present but malformed | **HTTP 400** with `{"error": {"code": "invalid_traceparent", ...}}` |

The malformed case returns 400 instead of silently generating a replacement.
Rationale: the repo iron rule is "unsupported input errors loudly, never
degrades silently". A broken traceparent usually means a misconfigured
upstream; hiding that with a fresh id would mask the bug. No parse failure is
ever silent: rejections are logged (`tracing::warn!` with the offending value)
and answered 400.

## What "reused end-to-end" means

A valid inbound id appears in all four places:

1. Request logs — existing `trace_id = %trace_id` tracing fields.
2. Audit/event envelopes (`with_trace(&trace_id)`).
3. Response body — `ApiEnvelope.trace_id` and the inner `trace_id` field.
4. Response headers — `x-trace-id: <trace-id>` plus an echoed W3C
   `traceparent: 00-<trace-id>-<new-span-id>-<flags>` (fresh random span id
   per response, inbound sampled flag preserved).

Generated ids are `Uuid::new_v4().simple()` (32 lowercase hex), so both
generated and reused ids are valid W3C trace ids.

## Accepted format

`version-traceid-parentid-flags`, e.g.
`00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01`.

- `version`: 2 hex chars, not `ff`.
- `trace-id`: 32 hex chars, not all zero.
- `parent-id`: 16 hex chars, not all zero.
- `flags`: 2 hex chars.
- Version `00` must have exactly these four sections; later versions tolerate
  extra trailing sections (ignored per spec). Hex case-insensitive on input,
  lowercase on output.

## Verification

- Unit tests: `trace::tests` in `crates/gateway/src/trace.rs`
  (reuse, uppercase normalization, all-zero/`ff`/length rejections,
  future-version tolerance, fresh-id generation).
- Integration tests in `crates/gateway/tests/gateway_test.rs`:
  `test_traceparent_reused_end_to_end`, `test_chat_reuses_traceparent`,
  `test_missing_traceparent_generates_consistent_id`,
  `test_malformed_traceparent_rejected`.
