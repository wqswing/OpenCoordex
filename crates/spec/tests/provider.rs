//! Integration tests for the live OpenAI-compatible adapter.
//!
//! Everything runs against a fake server built on `std::net::TcpListener`:
//! these tests must never touch the network. The last two tests invoke the
//! real `ocx-spec run` binary (`CARGO_BIN_EXE_...`) so the CLI flags,
//! environment-only key handling and the audit event fields are exercised
//! end to end.

use opencoordex_spec::audit;
use opencoordex_spec::exec::{execute, GatePolicy, RunOptions};
use opencoordex_spec::parse;
use opencoordex_spec::provider::HttpProvider;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

// ---------------------------------------------------------------------------
// Fake OpenAI server
// ---------------------------------------------------------------------------

struct FakeServer {
    url: String,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl FakeServer {
    fn start(response: String) -> Self {
        Self::start_delayed(response, Duration::ZERO)
    }

    fn start_delayed(response: String, delay: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind a fake server");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let addr = listener.local_addr().expect("fake server address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));

        let recorded = Arc::clone(&requests);
        let stop_flag = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut stream = stream;
                        let mut reader =
                            BufReader::new(stream.try_clone().expect("clone the request stream"));

                        let mut head = String::new();
                        loop {
                            let mut line = String::new();
                            match reader.read_line(&mut line) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {
                                    let done = line == "\r\n" || line == "\n";
                                    head.push_str(&line);
                                    if done {
                                        break;
                                    }
                                }
                            }
                        }
                        let length = head
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                if name.eq_ignore_ascii_case("content-length") {
                                    value.trim().parse::<usize>().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        let mut body = vec![0u8; length];
                        if length > 0 {
                            let _ = reader.read_exact(&mut body);
                        }
                        let mut full = head;
                        full.push_str(&String::from_utf8_lossy(&body));
                        recorded.lock().expect("request log").push(full);

                        if !delay.is_zero() {
                            thread::sleep(delay);
                        }
                        let _ = stream.write_all(response.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            url: format!("http://{addr}"),
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self) -> &str {
        &self.url
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().expect("request log").clone()
    }
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

// ---------------------------------------------------------------------------
// Canned responses
// ---------------------------------------------------------------------------

fn ok_body() -> String {
    r#"{"id":"chatcmpl-test","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"hello from the fake server"},"finish_reason":"stop"}],"usage":{"prompt_tokens":111,"completion_tokens":222,"total_tokens":333}}"#
        .to_string()
}

fn http_json(status: u16, body: &str) -> String {
    let reason = if status == 200 { "OK" } else { "Error" };
    format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {len}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        len = body.len()
    )
}

fn http_chunked(body: &str) -> String {
    let (first, second) = body.split_at(body.len() / 2);
    format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/json\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: close\r\n\
         \r\n\
         {a:x}\r\n{first}\r\n{b:x}\r\n{second}\r\n0\r\n\r\n",
        a = first.len(),
        b = second.len()
    )
}

fn provider(url: &str, key: &str, timeout: Duration) -> HttpProvider {
    HttpProvider::new(url.to_string(), key.to_string(), BTreeMap::new(), timeout)
}

fn mapped_provider(url: &str) -> HttpProvider {
    let mut map = BTreeMap::new();
    map.insert("gpt-4o".to_string(), "my-deployment".to_string());
    HttpProvider::new(
        url.to_string(),
        "test-key".to_string(),
        map,
        Duration::from_secs(5),
    )
}

// ---------------------------------------------------------------------------
// Protocol tests
// ---------------------------------------------------------------------------

#[test]
fn parses_content_and_usage_and_sends_the_mapped_model() {
    let server = FakeServer::start(http_json(200, &ok_body()));
    let p = mapped_provider(&format!("{}/v1", server.url()));

    let completion = p.complete("gpt-4o", "say hello").expect("completion");

    assert_eq!(completion.text, "hello from the fake server");
    assert_eq!(completion.tokens_in, 111);
    assert_eq!(completion.tokens_out, 222);
    assert_eq!(completion.raw_id.as_deref(), Some("chatcmpl-test"));

    let requests = server.requests();
    assert_eq!(requests.len(), 1, "expected exactly one request");
    let request = &requests[0];
    assert!(
        request.starts_with("POST /v1/chat/completions HTTP/1.1\r\n"),
        "wrong request line: {request}"
    );
    assert!(
        request.contains("Authorization: Bearer test-key\r\n"),
        "missing bearer auth: {request}"
    );
    assert!(
        request.contains("\"model\":\"my-deployment\""),
        "model mapping not applied: {request}"
    );
    assert!(
        request.contains("\"messages\":[") && request.contains("\"role\":\"user\""),
        "messages envelope not sent: {request}"
    );
    assert!(
        request.contains("\"content\":\"say hello\""),
        "prompt not sent: {request}"
    );
}

#[test]
fn parses_a_chunked_response() {
    let server = FakeServer::start(http_chunked(&ok_body()));
    let p = provider(
        &format!("{}/v1", server.url()),
        "test-key",
        Duration::from_secs(5),
    );

    let completion = p.complete("gpt-4o", "hi").expect("chunked completion");

    assert_eq!(completion.text, "hello from the fake server");
    assert_eq!(completion.tokens_in, 111);
    assert_eq!(completion.tokens_out, 222);
}

#[test]
fn non_200_status_is_an_error_that_includes_the_body() {
    let body = r#"{"error":{"message":"rate limited","type":"requests"}}"#;
    let server = FakeServer::start(http_json(429, body));
    let p = provider(
        &format!("{}/v1", server.url()),
        "test-key",
        Duration::from_secs(5),
    );

    let error = p.complete("gpt-4o", "hi").expect_err("429 must fail");

    assert!(error.contains("HTTP 429"), "got: {error}");
    assert!(error.contains("rate limited"), "got: {error}");
}

#[test]
fn missing_choices_is_an_error() {
    let body = r#"{"id":"x","choices":[],"usage":{"prompt_tokens":1,"completion_tokens":2}}"#;
    let server = FakeServer::start(http_json(200, body));
    let p = provider(
        &format!("{}/v1", server.url()),
        "test-key",
        Duration::from_secs(5),
    );

    let error = p
        .complete("gpt-4o", "hi")
        .expect_err("empty choices must fail");

    assert!(error.contains("choices[0].message.content"), "got: {error}");
}

#[test]
fn missing_usage_is_an_error() {
    let body = r#"{"id":"x","choices":[{"message":{"role":"assistant","content":"hi"}}]}"#;
    let server = FakeServer::start(http_json(200, body));
    let p = provider(
        &format!("{}/v1", server.url()),
        "test-key",
        Duration::from_secs(5),
    );

    let error = p
        .complete("gpt-4o", "hi")
        .expect_err("missing usage must fail");

    assert!(error.contains("usage"), "got: {error}");
}

#[test]
fn read_timeout_is_reported_instead_of_hanging() {
    let server = FakeServer::start_delayed(http_json(200, &ok_body()), Duration::from_secs(1));
    let p = provider(
        &format!("{}/v1", server.url()),
        "test-key",
        Duration::from_millis(200),
    );

    let started = Instant::now();
    let error = p
        .complete("gpt-4o", "hi")
        .expect_err("a slow server must time out");
    let elapsed = started.elapsed();

    assert!(error.contains("timed out"), "got: {error}");
    assert!(
        elapsed < Duration::from_millis(900),
        "timeout took {elapsed:?}, configured for 200 ms"
    );
}

#[test]
fn https_is_refused_with_an_actionable_error() {
    let p = provider(
        "https://api.openai.com/v1",
        "test-key",
        Duration::from_secs(1),
    );

    let error = p
        .complete("gpt-4o", "hi")
        .expect_err("https is out of scope");

    assert_eq!(
        error,
        "https endpoint not supported by the builtin client; use a local proxy"
    );
}

#[test]
fn api_key_never_appears_in_errors_or_debug_output() {
    let key = "sk-test-never-print-this-value";
    let body = format!(r#"{{"error":"incorrect api key {key}"}}"#);
    let server = FakeServer::start(http_json(401, &body));
    let p = provider(&format!("{}/v1", server.url()), key, Duration::from_secs(5));

    let error = p.complete("gpt-4o", "hi").expect_err("401 must fail");

    assert!(!error.contains(key), "key leaked in error: {error}");
    assert!(error.contains("<redacted>"), "got: {error}");
    let debug = format!("{p:?}");
    assert!(!debug.contains(key), "key leaked in Debug: {debug}");
}

// ---------------------------------------------------------------------------
// Executor + CLI end to end
// ---------------------------------------------------------------------------

const LIVE_WORKFLOW: &str = r#"apiVersion: opencoordex/v1
kind: Workflow
metadata:
  id: live_probe
  name: Live probe
  version: 1.0.0
  owner: qa
spec:
  start: ask
  limits:
    budget:
      tokens: 1000
  nodes:
    - id: ask
      type: task
      title: Ask the model
      uses: llm.chat
      effects:
        - read_local
      next:
        - done
    - id: done
      type: terminal
      title: Done
      outcome: success
"#;

fn unique_dir(tag: &str) -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "ocx-provider-test-{tag}-{}-{stamp}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create test dir");
    dir
}

fn write_workflow(dir: &Path) -> PathBuf {
    let path = dir.join("live.yaml");
    std::fs::write(&path, LIVE_WORKFLOW).expect("write workflow");
    path
}

#[test]
fn execute_fails_closed_when_the_endpoint_errors() {
    let server = FakeServer::start(http_json(500, r#"{"error":"boom"}"#));
    let wf = parse(LIVE_WORKFLOW).expect("parse workflow");
    let opts = RunOptions {
        gate_policy: GatePolicy::Approve,
        provider: Some(Arc::new(mapped_provider(&format!("{}/v1", server.url())))),
        ..RunOptions::default()
    };

    // Fail-closed means "no fabricated answer", not "the audit trail is lost".
    // A provider error is a failed *attempt*: it reaches the chain, so a run
    // that dies at 4am is still explainable, and `retries` can apply to it.
    // What must never happen is a 200-shaped success carrying a mock answer.
    let report = execute(&wf, &opts).expect("a failed attempt is still a report");
    let event = report
        .events
        .first()
        .expect("one event for the failed attempt");
    assert_eq!(event.status, "failed");
    let note = event.note.clone().unwrap_or_default();
    assert!(note.contains("HTTP 500"), "got: {note}");
    assert!(note.contains("boom"), "got: {note}");
    assert_eq!(event.tokens_in, 0, "no mock usage may be invented");
    assert!(
        report.terminals.is_empty(),
        "a failed task reaches no terminal"
    );
}

#[test]
fn run_with_live_flags_records_tokens_from_the_fake_server() {
    let server = FakeServer::start(http_json(200, &ok_body()));
    let dir = unique_dir("live");
    let workflow = write_workflow(&dir);
    let out = dir.join("out");

    let endpoint = format!("{}/v1", server.url());
    let output = Command::new(env!("CARGO_BIN_EXE_ocx-spec"))
        .args([
            "run",
            workflow.to_str().expect("workflow path"),
            "--endpoint",
            &endpoint,
            "--api-key-env",
            "OCX_TEST_API_KEY",
            "--live-model",
            "gpt-4o=my-deployment",
            "--out",
            out.to_str().expect("out path"),
        ])
        .env("OCX_TEST_API_KEY", "test-key-from-env")
        .output()
        .expect("spawn ocx-spec");

    assert!(
        output.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let raw = std::fs::read_to_string(out.join("events.jsonl")).expect("events.jsonl");
    let events = audit::from_jsonl(&raw).expect("parse events");
    let task = events
        .iter()
        .find(|e| e.node_id == "ask")
        .expect("task event");

    // 111/222 can only come from the fake server: the mock derives its
    // numbers from (seed, node, uses) and never yields 111 input tokens.
    assert_eq!(task.tokens_in, 111);
    assert_eq!(task.tokens_out, 222);
    assert_eq!(task.note.as_deref(), Some("live:my-deployment"));
    assert_eq!(task.model.as_deref(), Some("gpt-4o"));
    assert!(task.cost_usd > 0.0);

    let requests = server.requests();
    assert_eq!(
        requests.len(),
        1,
        "the binary must call the fake server once"
    );
    assert!(
        requests[0].contains("\"model\":\"my-deployment\""),
        "CLI mapping not applied: {}",
        requests[0]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn run_without_live_flags_keeps_the_mock_path() {
    let dir = unique_dir("mock");
    let workflow = write_workflow(&dir);
    let out = dir.join("out");

    let output = Command::new(env!("CARGO_BIN_EXE_ocx-spec"))
        .args([
            "run",
            workflow.to_str().expect("workflow path"),
            "--out",
            out.to_str().expect("out path"),
        ])
        .output()
        .expect("spawn ocx-spec");

    assert!(
        output.status.success(),
        "mock run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let raw = std::fs::read_to_string(out.join("events.jsonl")).expect("events.jsonl");
    let events = audit::from_jsonl(&raw).expect("parse events");
    let task = events
        .iter()
        .find(|e| e.node_id == "ask")
        .expect("task event");

    assert!(task.note.is_none(), "mock run must not claim to be live");
    assert_ne!(task.tokens_in, 111, "mock run used live-looking tokens");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn missing_api_key_env_exits_2() {
    let dir = unique_dir("nokey");
    let workflow = write_workflow(&dir);
    let out = dir.join("out");

    let output = Command::new(env!("CARGO_BIN_EXE_ocx-spec"))
        .args([
            "run",
            workflow.to_str().expect("workflow path"),
            "--endpoint",
            "http://127.0.0.1:9/v1",
            "--api-key-env",
            "OCX_TEST_DEFINITELY_UNSET_KEY",
            "--out",
            out.to_str().expect("out path"),
        ])
        .env_remove("OCX_TEST_DEFINITELY_UNSET_KEY")
        .output()
        .expect("spawn ocx-spec");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("not set"), "got: {stderr}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn key_literals_are_rejected() {
    let dir = unique_dir("keyliteral");
    let workflow = write_workflow(&dir);
    let out = dir.join("out");

    let output = Command::new(env!("CARGO_BIN_EXE_ocx-spec"))
        .args([
            "run",
            workflow.to_str().expect("workflow path"),
            "--endpoint",
            "http://127.0.0.1:9/v1",
            "--api-key-env",
            "sk-proj-not-a-variable-name",
            "--out",
            out.to_str().expect("out path"),
        ])
        .output()
        .expect("spawn ocx-spec");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("never the key itself"), "got: {stderr}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn https_endpoint_is_rejected_before_running() {
    let dir = unique_dir("https");
    let workflow = write_workflow(&dir);
    let out = dir.join("out");

    let output = Command::new(env!("CARGO_BIN_EXE_ocx-spec"))
        .args([
            "run",
            workflow.to_str().expect("workflow path"),
            "--endpoint",
            "https://api.openai.com/v1",
            "--api-key-env",
            "OCX_TEST_API_KEY",
            "--out",
            out.to_str().expect("out path"),
        ])
        .env("OCX_TEST_API_KEY", "test-key")
        .output()
        .expect("spawn ocx-spec");

    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("https endpoint not supported by the builtin client"),
        "got: {stderr}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
