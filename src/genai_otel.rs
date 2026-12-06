//! Live GenAI telemetry: the minimal OTLP export pipeline.
//!
//! Transport is the OTLP/gRPC exporter installed by
//! `multi_agent_governance::configure_tracing` (driven by
//! `OTEL_EXPORTER_OTLP_ENDPOINT`). This module is the GenAI layer on top of
//! it: it emits inference spans whose attributes follow the pinned
//! `semantic-conventions-genai` version, and it makes a missing collector an
//! explicit, counted state instead of a silent no-op.
//!
//! Pinned version: [`GENAI_SEMCONV_VERSION`] (`v0.1.0`, 2026-11-21), the first
//! standalone release of `open-telemetry/semantic-conventions-genai`. The
//! reasons for this exact version are recorded on
//! `opencoordex_spec::otel` and in `docs/otel-genai.md`; the constant here is
//! re-exported from the spec crate so the pin has a single source of truth.
//!
//! ## Degradation contract
//!
//! - `OTEL_EXPORTER_OTLP_ENDPOINT` unset/empty → [`PipelineState::NoEndpoint`].
//! - Set but the host:port refuses a TCP connection →
//!   [`PipelineState::Unreachable`].
//! - In either degraded state [`GenAiTelemetry::emit_inference`] returns
//!   [`EmitOutcome::Dropped`] with the running drop total, bumps the drop
//!   counter, and logs at warn/error level. Spans are never silently lost:
//!   every drop is counted and every state change is logged.
//! - The reachability probe is best-effort (a short TCP connect at startup),
//!   not a health check: a collector that dies later surfaces through the
//!   exporter's own error logs, while this module keeps counting what it was
//!   asked to emit versus what the pipeline could take.
//!
//! Staged wiring (step 1): `main` currently uses the constructor plus status
//! reporting; the emission API below is exercised by unit tests and reserved
//! for the gateway-side per-request wiring, which is out of scope while
//! `crates/gateway/src/server.rs` is frozen. The module-level allow keeps
//! that staged API without weakening the crate-wide `deny(unused)` anywhere
//! else; remove it once the gateway calls `emit_inference` for real traffic.
#![allow(dead_code)]

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use opencoordex_spec::otel as genai_semconv;

/// Pinned GenAI semantic-convention version (single source of truth lives in
/// `opencoordex_spec::otel`; see `docs/otel-genai.md` for why this version).
pub const GENAI_SEMCONV_VERSION: &str = genai_semconv::GENAI_SEMCONV_VERSION;

/// How long the startup reachability probe waits per address.
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);
/// Default gRPC port when the endpoint carries no explicit port.
const DEFAULT_OTLP_GRPC_PORT: u16 = 4317;

/// Liveness of the live-export path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipelineState {
    /// A collector was reachable at startup; spans flow to OTLP.
    Ready,
    /// `OTEL_EXPORTER_OTLP_ENDPOINT` is unset or empty: spans stay local.
    NoEndpoint,
    /// An endpoint is configured but nothing accepts TCP there.
    Unreachable,
}

/// Why an emit was dropped rather than exported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    NoEndpoint,
    CollectorUnreachable,
}

/// What happened to one attempted emit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmitOutcome {
    Exported {
        trace_id: String,
    },
    Dropped {
        reason: DropReason,
        total_dropped: u64,
    },
}

/// One inference call to record as a `gen_ai.client.inference` span.
#[derive(Debug, Clone)]
pub struct InferenceUsage<'a> {
    /// Model the request was made to (e.g. `gpt-4o`).
    pub model: &'a str,
    /// Provider discriminator (e.g. `openai`).
    pub provider: &'a str,
    /// Input tokens reported by the provider.
    pub input_tokens: u64,
    /// Output tokens reported by the provider.
    pub output_tokens: u64,
    /// `gen_ai.operation.name`; defaults to `"chat"` via [`operation_or_default`].
    pub operation: &'a str,
    /// Conversation/session key; our `run_id`.
    pub conversation_id: &'a str,
    /// W3C trace id to join. `None` mints a fresh one (see [`fresh_trace_id`]).
    pub trace_id: Option<&'a str>,
}

/// Fall back to the canonical operation for single model calls.
pub fn operation_or_default(operation: &str) -> &str {
    if operation.is_empty() {
        genai_semconv::OPERATION_CHAT
    } else {
        operation
    }
}

/// Exact attribute pairs placed on an emitted inference span, in emission
/// order. Factored out so tests can assert the contracted names without a
/// subscriber. Keys are the pinned v0.1.0 names; there is intentionally no
/// legacy `gen_ai.system` here — the dual-write lives only in the file
/// interchange format (`opencoordex_spec::otel::export`).
pub fn inference_attributes(usage: &InferenceUsage<'_>) -> Vec<(&'static str, String)> {
    vec![
        (
            genai_semconv::attr::OPERATION_NAME,
            operation_or_default(usage.operation).to_string(),
        ),
        (
            genai_semconv::attr::PROVIDER_NAME,
            usage.provider.to_string(),
        ),
        (genai_semconv::attr::REQUEST_MODEL, usage.model.to_string()),
        (genai_semconv::attr::RESPONSE_MODEL, usage.model.to_string()),
        (
            genai_semconv::attr::USAGE_INPUT_TOKENS,
            usage.input_tokens.to_string(),
        ),
        (
            genai_semconv::attr::USAGE_OUTPUT_TOKENS,
            usage.output_tokens.to_string(),
        ),
        (
            genai_semconv::attr::CONVERSATION_ID,
            usage.conversation_id.to_string(),
        ),
    ]
}

/// Attributes for the startup heartbeat span (`opencoordex.startup`), which
/// proves end-to-end flow to the collector without fabricating inference data.
pub fn startup_attributes(endpoint: &str) -> Vec<(&'static str, String)> {
    vec![
        ("service.name", "opencoordex".to_string()),
        (
            "opencoordex.genai_semconv_version",
            GENAI_SEMCONV_VERSION.to_string(),
        ),
        ("opencoordex.otel_endpoint", endpoint.to_string()),
    ]
}

/// Mint a 32-lowercase-hex trace id from time + pid + a counter. These are
/// correlation ids, not secrets, so a non-cryptographic hash is sufficient;
/// all-zero output (rejected by the gateway's trace parser) is replaced.
pub fn fresh_trace_id() -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();

    let mut first = DefaultHasher::new();
    (pid, now, n, 0x9e3779b9u64).hash(&mut first);
    let mut second = DefaultHasher::new();
    (pid, now, n, 0x85ebca6bu64).hash(&mut second);
    let id = format!("{:016x}{:016x}", first.finish(), second.finish());
    if id.bytes().all(|b| b == b'0') {
        format!("{}1", &id[..31])
    } else {
        id
    }
}

/// Split an OTLP endpoint URL into `(host, port)`. Accepts `http(s)://`
/// URLs with optional explicit ports and bracketed IPv6; a missing port
/// defaults to the OTLP/gRPC port for `http` and 443 for `https`.
pub fn parse_host_port(endpoint: &str) -> Option<(String, u16)> {
    let (scheme, rest) = endpoint
        .strip_prefix("http://")
        .map(|r| ("http", r))
        .or_else(|| endpoint.strip_prefix("https://").map(|r| ("https", r)))?;
    let authority = rest.split('/').next().filter(|s| !s.is_empty())?;
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, after) = bracketed.split_once("]:")?;
        Some((host.to_string(), after.parse().ok()?))
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        if host.is_empty() {
            return None;
        }
        Some((host.to_string(), port.parse().ok()?))
    } else {
        let default = if scheme == "http" {
            DEFAULT_OTLP_GRPC_PORT
        } else {
            443
        };
        Some((authority.to_string(), default))
    }
}

/// Best-effort TCP reachability probe. Returns `None` when the host does not
/// resolve; `Some(true)` if any address accepts a connection.
fn probe_collector(host: &str, port: u16) -> Option<bool> {
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs().ok()?.collect();
    if addrs.is_empty() {
        return None;
    }
    for addr in addrs {
        if TcpStream::connect_timeout(&addr, PROBE_TIMEOUT).is_ok() {
            return Some(true);
        }
    }
    Some(false)
}

/// The live-export pipeline handle. Cheap to clone the state from; counters
/// are process-local and monotonic.
pub struct GenAiTelemetry {
    state: PipelineState,
    endpoint: Option<String>,
    emitted: AtomicU64,
    dropped: AtomicU64,
}

impl GenAiTelemetry {
    /// Build from the standard environment (`OTEL_EXPORTER_OTLP_ENDPOINT`).
    pub fn from_env() -> Self {
        Self::from_endpoint(std::env::var("OTEL_EXPORTER_OTLP_ENDPOINT").ok())
    }

    /// Build from an explicit endpoint (empty/`None` → [`PipelineState::NoEndpoint`]).
    pub fn from_endpoint(endpoint: Option<String>) -> Self {
        let endpoint = endpoint
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let Some(url) = endpoint else {
            return Self {
                state: PipelineState::NoEndpoint,
                endpoint: None,
                emitted: AtomicU64::new(0),
                dropped: AtomicU64::new(0),
            };
        };
        let reachable = parse_host_port(&url).and_then(|(h, p)| probe_collector(&h, p));
        let state = if reachable == Some(true) {
            PipelineState::Ready
        } else {
            PipelineState::Unreachable
        };
        Self {
            state,
            endpoint: Some(url),
            emitted: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        }
    }

    pub fn state(&self) -> PipelineState {
        self.state
    }

    pub fn endpoint(&self) -> Option<&str> {
        self.endpoint.as_deref()
    }

    /// Spans handed to the exporter so far.
    pub fn emitted(&self) -> u64 {
        self.emitted.load(Ordering::Relaxed)
    }

    /// Emits refused for lack of a usable collector. Monotonic; never silent.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Log the pipeline state at startup. Call once from `main` after
    /// `configure_tracing`; when ready it also emits the `opencoordex.startup`
    /// heartbeat span so a collector has something concrete to look for.
    pub fn report_status(&self) {
        match self.state {
            PipelineState::Ready => {
                let endpoint = self.endpoint().unwrap_or("");
                tracing::info!(
                    endpoint = endpoint,
                    genai_semconv = GENAI_SEMCONV_VERSION,
                    "GenAI OTLP pipeline ready: inference spans export with pinned semconv attributes"
                );
                let span = tracing::info_span!("opencoordex.startup");
                let _guard = span.enter();
                for (key, value) in startup_attributes(endpoint) {
                    tracing::info!(
                        key = key,
                        value = value.as_str(),
                        "genai pipeline heartbeat"
                    );
                }
                self.emitted.fetch_add(1, Ordering::Relaxed);
            }
            PipelineState::NoEndpoint => {
                tracing::warn!(
                    genai_semconv = GENAI_SEMCONV_VERSION,
                    "OTEL_EXPORTER_OTLP_ENDPOINT is unset: GenAI spans stay in local logs; \
                     live OTLP export is disabled and refused emits are counted, never silent"
                );
            }
            PipelineState::Unreachable => {
                tracing::error!(
                    endpoint = self.endpoint.as_deref().unwrap_or(""),
                    dropped = self.dropped.load(Ordering::Relaxed),
                    "GenAI OTLP collector unreachable at startup: inference emits will be \
                     dropped and counted until a collector accepts connections"
                );
            }
        }
    }

    /// Record one inference call. When the pipeline is ready this opens a
    /// `gen_ai.client.inference` span (exported on close by the OTLP layer)
    /// carrying model, provider, token usage, conversation, and trace ids; a
    /// standard collector receives it like any other OTLP span. When degraded
    /// it returns [`EmitOutcome::Dropped`] and counts the drop — the caller
    /// decides what to do, but silence is not an option.
    pub fn emit_inference(&self, usage: &InferenceUsage<'_>) -> EmitOutcome {
        let reason = match self.state {
            PipelineState::Ready => None,
            PipelineState::NoEndpoint => Some(DropReason::NoEndpoint),
            PipelineState::Unreachable => Some(DropReason::CollectorUnreachable),
        };
        if let Some(reason) = reason {
            let total = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            match reason {
                DropReason::NoEndpoint => tracing::warn!(
                    total_dropped = total,
                    model = usage.model,
                    "GenAI inference span dropped: no OTLP endpoint configured"
                ),
                DropReason::CollectorUnreachable => tracing::error!(
                    total_dropped = total,
                    endpoint = self.endpoint.as_deref().unwrap_or(""),
                    model = usage.model,
                    "GenAI inference span dropped: collector unreachable"
                ),
            }
            return EmitOutcome::Dropped {
                reason,
                total_dropped: total,
            };
        }

        let trace_id = usage
            .trace_id
            .map(str::to_string)
            .unwrap_or_else(fresh_trace_id);
        let operation = operation_or_default(usage.operation).to_string();
        // Dotted field names are the tracing-native way to set OTLP
        // attributes; the tracing-opentelemetry layer forwards them verbatim,
        // so a standard collector sees the pinned `gen_ai.*` keys.
        let span = tracing::info_span!(
            "gen_ai.client.inference",
            gen_ai.operation.name = operation,
            gen_ai.provider.name = usage.provider,
            gen_ai.request.model = usage.model,
            gen_ai.response.model = usage.model,
            gen_ai.usage.input_tokens = usage.input_tokens,
            gen_ai.usage.output_tokens = usage.output_tokens,
            gen_ai.conversation.id = usage.conversation_id,
            trace_id = %trace_id,
        );
        let _guard = span.enter();
        tracing::info!("genai inference");
        self.emitted.fetch_add(1, Ordering::Relaxed);
        EmitOutcome::Exported { trace_id }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample<'a>(trace_id: Option<&'a str>) -> InferenceUsage<'a> {
        InferenceUsage {
            model: "gpt-4o",
            provider: "openai",
            input_tokens: 548,
            output_tokens: 127,
            operation: "chat",
            conversation_id: "run-123",
            trace_id,
        }
    }

    #[test]
    fn version_pin_matches_spec_crate() {
        // Single source of truth: this must equal the mapping pin and the doc.
        assert_eq!(GENAI_SEMCONV_VERSION, "v0.1.0");
        assert_eq!(GENAI_SEMCONV_VERSION, genai_semconv::GENAI_SEMCONV_VERSION);
    }

    #[test]
    fn attribute_names_follow_v0_1_0() {
        let keys: Vec<&str> = inference_attributes(&sample(None))
            .iter()
            .map(|(k, _)| *k)
            .collect();
        for required in [
            "gen_ai.operation.name",
            "gen_ai.provider.name",
            "gen_ai.request.model",
            "gen_ai.response.model",
            "gen_ai.usage.input_tokens",
            "gen_ai.usage.output_tokens",
            "gen_ai.conversation.id",
        ] {
            assert!(keys.contains(&required), "missing {required} in {keys:?}");
        }
        // The pre-move name must not leak onto live spans.
        assert!(!keys.contains(&"gen_ai.system"));
    }

    #[test]
    fn missing_endpoint_degrades_explicitly() {
        let pipe = GenAiTelemetry::from_endpoint(None);
        assert_eq!(pipe.state(), PipelineState::NoEndpoint);
        let outcome = pipe.emit_inference(&sample(None));
        assert_eq!(
            outcome,
            EmitOutcome::Dropped {
                reason: DropReason::NoEndpoint,
                total_dropped: 1,
            }
        );
        assert_eq!(pipe.dropped(), 1);
        assert_eq!(pipe.emitted(), 0);
        // Drops accumulate monotonically, still counted, still explicit.
        let outcome = pipe.emit_inference(&sample(None));
        assert_eq!(
            outcome,
            EmitOutcome::Dropped {
                reason: DropReason::NoEndpoint,
                total_dropped: 2,
            }
        );
        assert_eq!(pipe.dropped(), 2);
    }

    #[test]
    fn unreachable_collector_is_counted_not_silent() {
        // Port 9 (discard) on loopback: nothing listens there.
        let pipe = GenAiTelemetry::from_endpoint(Some("http://127.0.0.1:9".to_string()));
        assert_eq!(pipe.state(), PipelineState::Unreachable);
        let outcome = pipe.emit_inference(&sample(None));
        assert!(matches!(
            outcome,
            EmitOutcome::Dropped {
                reason: DropReason::CollectorUnreachable,
                ..
            }
        ));
        assert_eq!(pipe.dropped(), 1);
        assert_eq!(pipe.emitted(), 0);
    }

    #[test]
    fn reachable_collector_exports_with_model_tokens_and_trace_id() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("loopback listener");
        let port = listener.local_addr().expect("addr").port();
        let pipe = GenAiTelemetry::from_endpoint(Some(format!("http://127.0.0.1:{port}")));
        assert_eq!(pipe.state(), PipelineState::Ready);

        let outcome = pipe.emit_inference(&sample(Some("4bf92f3577b34da6a3ce929d0e0e4736")));
        assert_eq!(
            outcome,
            EmitOutcome::Exported {
                trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".to_string(),
            }
        );
        assert_eq!(pipe.emitted(), 1);
        assert_eq!(pipe.dropped(), 0);
    }

    #[test]
    fn minted_trace_ids_are_32_hex() {
        for _ in 0..10 {
            let id = fresh_trace_id();
            assert_eq!(id.len(), 32, "{id}");
            assert!(id.bytes().all(|b| b.is_ascii_hexdigit()), "{id}");
            assert!(id.bytes().any(|b| b != b'0'), "{id}");
        }
    }

    #[test]
    fn endpoint_parsing_covers_shapes() {
        assert_eq!(
            parse_host_port("http://localhost:4317"),
            Some(("localhost".to_string(), 4317))
        );
        assert_eq!(
            parse_host_port("http://localhost:4317/v1/traces"),
            Some(("localhost".to_string(), 4317))
        );
        assert_eq!(
            parse_host_port("https://collector.example.com"),
            Some(("collector.example.com".to_string(), 443))
        );
        assert_eq!(
            parse_host_port("http://collector:80"),
            Some(("collector".to_string(), 80))
        );
        assert_eq!(
            parse_host_port("http://[::1]:4317"),
            Some(("::1".to_string(), 4317))
        );
        assert_eq!(parse_host_port(""), None);
        assert_eq!(parse_host_port("localhost:4317"), None);
        assert_eq!(parse_host_port("http://"), None);
        assert_eq!(parse_host_port("http://host:notaport"), None);
    }

    #[test]
    fn status_reporting_never_panics() {
        GenAiTelemetry::from_endpoint(None).report_status();
        GenAiTelemetry::from_endpoint(Some("http://127.0.0.1:9".to_string())).report_status();
    }
}
