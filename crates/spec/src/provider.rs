//! Minimal OpenAI-compatible chat-completions adapter.
//!
//! This crate has no async runtime and no HTTP dependency on purpose: an
//! offline-first tool must stay buildable from a vendored checkout. So this
//! module speaks the smallest useful subset of HTTP/1.1 by hand — plain
//! `http://` only, no TLS, no redirects, one request per connection.
//!
//! [`HttpProvider::complete`] posts
//! `{"model", "messages": [{"role": "user", "content"}]}` to
//! `{endpoint}/chat/completions` with `Authorization: Bearer <key>` and reads
//! `choices[0].message.content` plus `usage.prompt_tokens` /
//! `usage.completion_tokens` back.
//!
//! Two properties matter more than features:
//!
//! 1. **No silent fallback.** A refused connection, non-200 status, malformed
//!    body or missing field is an `Err` the caller must handle. Pretending a
//!    failed live call produced mock output would poison the audit trail.
//! 2. **The key stays out of everything observable.** It is never rendered by
//!    `Debug`, and every error string is scrubbed before it is returned.

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Error returned for `https://` endpoints. TLS is deliberately out of scope:
/// terminate it in a local sidecar and point `--endpoint` at the proxy.
pub const HTTPS_UNSUPPORTED: &str =
    "https endpoint not supported by the builtin client; use a local proxy";

/// Upper bound on a response body. A chat completion is kilobytes; anything
/// near this is a misconfigured endpoint, not a bigger answer.
const MAX_BODY: usize = 16 * 1024 * 1024;

/// One successful model call, with the numbers an audit event needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completion {
    pub text: String,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub raw_id: Option<String>,
}

/// An OpenAI-compatible endpoint reached over plain HTTP.
///
/// `model_map` translates the canonical model a workflow names (for example
/// `gpt-4o`, from the pricing table) to the deployment name the endpoint
/// actually expects. An unmapped model is sent unchanged.
///
/// The API key is not exposed: fields are private and [`Debug`] redacts it.
#[derive(Clone)]
pub struct HttpProvider {
    endpoint: String,
    api_key: String,
    model_map: BTreeMap<String, String>,
    timeout: Duration,
}

impl std::fmt::Debug for HttpProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpProvider")
            .field("endpoint", &self.endpoint)
            .field("api_key", &"<redacted>")
            .field("model_map", &self.model_map)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl HttpProvider {
    pub fn new(
        endpoint: impl Into<String>,
        api_key: impl Into<String>,
        model_map: BTreeMap<String, String>,
        timeout: Duration,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            api_key: api_key.into(),
            model_map,
            timeout,
        }
    }

    /// Reject an endpoint shape this client cannot speak, before a run starts.
    ///
    /// `complete` performs the same check; the CLI calls this first so a bad
    /// URL is a usage error (exit 2), not a mid-run failure.
    pub fn check_endpoint(endpoint: &str) -> Result<(), String> {
        parse_endpoint(endpoint).map(|_| ())
    }

    /// The deployment name sent for `model`: the mapping when present, the
    /// model itself otherwise.
    pub fn resolve_model<'a>(&'a self, model: &'a str) -> &'a str {
        self.model_map
            .get(model)
            .map(String::as_str)
            .unwrap_or(model)
    }

    /// Call `{endpoint}/chat/completions` once.
    ///
    /// Every failure — transport, timeout, non-200, malformed JSON, missing
    /// `choices[0].message.content`, missing `usage.prompt_tokens` or
    /// `usage.completion_tokens` — is returned as a human-readable `Err`.
    /// The configured API key is scrubbed from the message.
    pub fn complete(&self, model: &str, prompt: &str) -> Result<Completion, String> {
        self.complete_inner(model, prompt)
            .map_err(|e| self.redact(&e))
    }

    fn complete_inner(&self, model: &str, prompt: &str) -> Result<Completion, String> {
        let endpoint = parse_endpoint(&self.endpoint)?;
        if self.api_key.trim().is_empty() {
            return Err("api key is empty".to_string());
        }
        if !header_safe(&self.api_key) {
            return Err(
                "api key contains characters that cannot be sent in an Authorization header"
                    .to_string(),
            );
        }

        let resolved = self.resolve_model(model);
        let body = json!({
            "model": resolved,
            "messages": [{ "role": "user", "content": prompt }],
        })
        .to_string();

        let (status, raw) = self.exchange(&endpoint, &body)?;
        if status != 200 {
            return Err(format!(
                "endpoint {} returned HTTP {status}: {}",
                self.endpoint,
                body_snippet(&raw)
            ));
        }

        let value: Value = serde_json::from_slice(&raw).map_err(|e| {
            format!(
                "endpoint {} returned invalid JSON ({e}): {}",
                self.endpoint,
                body_snippet(&raw)
            )
        })?;

        let text = value
            .get("choices")
            .and_then(|choices| choices.get(0))
            .and_then(|choice| choice.get("message"))
            .and_then(|message| message.get("content"))
            .and_then(Value::as_str)
            .ok_or_else(|| {
                format!(
                    "response from {} is missing choices[0].message.content",
                    self.endpoint
                )
            })?
            .to_string();

        let usage = value.get("usage").ok_or_else(|| {
            format!(
                "response from {} is missing usage (prompt_tokens/completion_tokens)",
                self.endpoint
            )
        })?;
        let tokens_in = usage
            .get("prompt_tokens")
            .and_then(token_count)
            .ok_or_else(|| {
                format!(
                    "response from {} is missing usage.prompt_tokens",
                    self.endpoint
                )
            })?;
        let tokens_out = usage
            .get("completion_tokens")
            .and_then(token_count)
            .ok_or_else(|| {
                format!(
                    "response from {} is missing usage.completion_tokens",
                    self.endpoint
                )
            })?;

        Ok(Completion {
            text,
            tokens_in,
            tokens_out,
            raw_id: value.get("id").and_then(Value::as_str).map(str::to_string),
        })
    }

    /// Send the request and read the response head + body.
    fn exchange(&self, endpoint: &Endpoint, body: &str) -> Result<(u16, Vec<u8>), String> {
        let host_port = format!("{}:{}", endpoint.host, endpoint.port);
        let addrs = host_port
            .to_socket_addrs()
            .map_err(|e| format!("cannot resolve {host_port}: {e}"))?;

        let mut stream = None;
        let mut last_error = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, self.timeout) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last_error = Some(e),
            }
        }
        let mut stream = stream.ok_or_else(|| match last_error {
            Some(e) => format!("cannot connect to {host_port}: {e}"),
            None => format!("cannot connect to {host_port}: no address resolved"),
        })?;

        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|e| format!("cannot set a read timeout on {host_port}: {e}"))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|e| format!("cannot set a write timeout on {host_port}: {e}"))?;
        let _ = stream.set_nodelay(true);

        let path = format!("{}/chat/completions", endpoint.path_prefix);
        let request = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: {host_port}\r\n\
             Authorization: Bearer {key}\r\n\
             Content-Type: application/json\r\n\
             Accept: application/json\r\n\
             Content-Length: {length}\r\n\
             Connection: close\r\n\
             \r\n\
             {body}",
            key = self.api_key,
            length = body.len(),
        );
        stream
            .write_all(request.as_bytes())
            .map_err(|e| io_msg("sending the request", &e, self.timeout))?;
        stream
            .flush()
            .map_err(|e| io_msg("flushing the request", &e, self.timeout))?;

        let mut reader = BufReader::new(stream);
        read_response(&mut reader, self.timeout)
    }

    /// Remove the configured key from any text that may reach a caller. Servers
    /// sometimes echo the credential they rejected; that must not reach a log.
    fn redact(&self, message: &str) -> String {
        if self.api_key.is_empty() {
            return message.to_string();
        }
        message.replace(&self.api_key, "<redacted>")
    }
}

struct Endpoint {
    host: String,
    port: u16,
    /// `""` for a root endpoint, `/v1` for `http://host:8080/v1`.
    path_prefix: String,
}

fn parse_endpoint(raw: &str) -> Result<Endpoint, String> {
    let rest = if let Some(rest) = raw.strip_prefix("http://") {
        rest
    } else if raw.starts_with("https://") {
        return Err(HTTPS_UNSUPPORTED.to_string());
    } else {
        return Err(format!(
            "endpoint {raw:?} is not supported: expected http://host[:port][/path] \
             (only plain HTTP is built in)"
        ));
    };

    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, String::new()),
    };
    if authority.is_empty() {
        return Err(format!("endpoint {raw:?} has no host"));
    }

    let (host, port) = split_host_port(authority)?;
    if host.contains(['\r', '\n']) {
        return Err(format!("endpoint {raw:?} contains an invalid host"));
    }
    Ok(Endpoint {
        host,
        port,
        path_prefix: path.trim_end_matches('/').to_string(),
    })
}

fn split_host_port(authority: &str) -> Result<(String, u16), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or_else(|| {
            format!("endpoint authority {authority:?} has an unterminated IPv6 literal")
        })?;
        if host.is_empty() {
            return Err("endpoint has an empty IPv6 literal".to_string());
        }
        let port = match tail {
            "" => 80,
            other => other
                .strip_prefix(':')
                .ok_or_else(|| format!("endpoint authority {authority:?} is malformed"))?
                .parse::<u16>()
                .map_err(|_| format!("endpoint authority {authority:?} has an invalid port"))?,
        };
        return Ok((format!("[{host}]"), port));
    }

    match authority.rsplit_once(':') {
        Some((host, port)) => {
            if host.is_empty() {
                return Err(format!("endpoint authority {authority:?} has no host"));
            }
            let port = port
                .parse::<u16>()
                .map_err(|_| format!("endpoint authority {authority:?} has an invalid port"))?;
            Ok((host.to_string(), port))
        }
        None => Ok((authority.to_string(), 80)),
    }
}

fn read_response<R: BufRead>(reader: &mut R, timeout: Duration) -> Result<(u16, Vec<u8>), String> {
    let mut status_line = String::new();
    let read = reader
        .read_line(&mut status_line)
        .map_err(|e| io_msg("reading the status line", &e, timeout))?;
    if read == 0 {
        return Err("connection closed before a response was received".to_string());
    }
    let status_line = status_line.trim_end();
    let mut parts = status_line.split_whitespace();
    let proto = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/") {
        return Err(format!("malformed status line {status_line:?}"));
    }
    let status: u16 = parts
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| format!("malformed status line {status_line:?}"))?;

    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    loop {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .map_err(|e| io_msg("reading the response headers", &e, timeout))?;
        if read == 0 {
            return Err("connection closed inside the response headers".to_string());
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        match name.trim().to_ascii_lowercase().as_str() {
            "transfer-encoding" => chunked = value.to_ascii_lowercase().contains("chunked"),
            "content-length" => {
                content_length = Some(value.trim().parse::<usize>().map_err(|_| {
                    format!("invalid Content-Length {:?} in the response", value.trim())
                })?);
            }
            _ => {}
        }
    }

    let body = if chunked {
        read_chunked(reader, timeout)?
    } else if let Some(length) = content_length {
        if length > MAX_BODY {
            return Err(format!(
                "response body of {length} bytes exceeds the {MAX_BODY}-byte limit"
            ));
        }
        let mut body = vec![0u8; length];
        reader
            .read_exact(&mut body)
            .map_err(|e| io_msg("reading the response body", &e, timeout))?;
        body
    } else {
        read_to_end_limited(reader, timeout)?
    };
    Ok((status, body))
}

fn read_chunked<R: BufRead>(reader: &mut R, timeout: Duration) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    loop {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .map_err(|e| io_msg("reading a chunk header", &e, timeout))?;
        if read == 0 {
            return Err("connection closed before the final chunk".to_string());
        }
        let size_field = line.trim().split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_field, 16)
            .map_err(|_| format!("invalid chunk size {size_field:?}"))?;
        if size == 0 {
            // Trailers, if any, end at the blank line.
            loop {
                let mut trailer = String::new();
                let read = reader
                    .read_line(&mut trailer)
                    .map_err(|e| io_msg("reading chunk trailers", &e, timeout))?;
                if read == 0 || trailer == "\r\n" || trailer == "\n" {
                    break;
                }
            }
            break;
        }
        if body.len().saturating_add(size) > MAX_BODY {
            return Err(format!("response body exceeds the {MAX_BODY}-byte limit"));
        }
        let mut chunk = vec![0u8; size];
        reader
            .read_exact(&mut chunk)
            .map_err(|e| io_msg("reading a chunk", &e, timeout))?;
        body.extend_from_slice(&chunk);
        let mut terminator = [0u8; 2];
        reader
            .read_exact(&mut terminator)
            .map_err(|e| io_msg("reading the chunk terminator", &e, timeout))?;
    }
    Ok(body)
}

fn read_to_end_limited<R: Read>(reader: &mut R, timeout: Duration) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                body.extend_from_slice(&buffer[..n]);
                if body.len() > MAX_BODY {
                    return Err(format!("response body exceeds the {MAX_BODY}-byte limit"));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io_msg("reading the response body", &e, timeout)),
        }
    }
    Ok(body)
}

fn io_msg(what: &str, error: &std::io::Error, timeout: Duration) -> String {
    match error.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => format!(
            "{what} timed out after {} ms (endpoint did not answer in time)",
            timeout.as_millis()
        ),
        _ => format!("{what} failed: {error}"),
    }
}

fn header_safe(value: &str) -> bool {
    !value.is_empty() && !value.contains(['\r', '\n', '\0'])
}

fn token_count(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| {
        value
            .as_f64()
            .filter(|f| f.is_finite() && *f >= 0.0)
            .map(|f| f as u64)
    })
}

fn body_snippet(body: &[u8]) -> String {
    const LIMIT: usize = 400;
    let text = String::from_utf8_lossy(body);
    let text = text.trim();
    if text.is_empty() {
        return "<empty body>".to_string();
    }
    let mut snippet: String = text.chars().take(LIMIT).collect();
    if text.chars().count() > LIMIT {
        snippet.push('…');
    }
    snippet
}
