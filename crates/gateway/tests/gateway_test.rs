use async_trait::async_trait;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use multi_agent_core::mocks::{MockRouter, MockSemanticCache};
use multi_agent_core::traits::Controller;
use multi_agent_core::types::{AgentResult, UserIntent};
use multi_agent_gateway::{AuthConfig, GatewayConfig, GatewayServer};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::time::{sleep, Duration};
use tower::ServiceExt;

struct MockController;

#[async_trait]
impl Controller for MockController {
    async fn execute(
        &self,
        _intent: UserIntent,
        _trace_id: String,
    ) -> multi_agent_core::Result<AgentResult> {
        Ok(AgentResult::Text("Mock response".to_string()))
    }
    async fn resume(
        &self,
        _session_id: &str,
        _user_id: Option<&str>,
    ) -> multi_agent_core::Result<AgentResult> {
        Ok(AgentResult::Text("Resumed".to_string()))
    }
    async fn cancel(&self, _session_id: &str) -> multi_agent_core::Result<()> {
        Ok(())
    }
}

struct ConcurrencyController {
    active: AtomicUsize,
    max_active: AtomicUsize,
    delay_ms: u64,
}

impl ConcurrencyController {
    fn new(delay_ms: u64) -> Self {
        Self {
            active: AtomicUsize::new(0),
            max_active: AtomicUsize::new(0),
            delay_ms,
        }
    }

    fn max_active(&self) -> usize {
        self.max_active.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl Controller for ConcurrencyController {
    async fn execute(
        &self,
        _intent: UserIntent,
        _trace_id: String,
    ) -> multi_agent_core::Result<AgentResult> {
        let now = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        loop {
            let prev = self.max_active.load(Ordering::SeqCst);
            if now <= prev {
                break;
            }
            if self
                .max_active
                .compare_exchange(prev, now, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                break;
            }
        }
        sleep(Duration::from_millis(self.delay_ms)).await;
        self.active.fetch_sub(1, Ordering::SeqCst);
        Ok(AgentResult::Text("scheduled".to_string()))
    }

    async fn resume(
        &self,
        _session_id: &str,
        _user_id: Option<&str>,
    ) -> multi_agent_core::Result<AgentResult> {
        Ok(AgentResult::Text("resume".to_string()))
    }

    async fn cancel(&self, _session_id: &str) -> multi_agent_core::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn test_health_endpoint() {
    let config = GatewayConfig::default();
    let router = Arc::new(MockRouter::complex_mission("test"));
    let cache = Arc::new(MockSemanticCache::new());
    let server = GatewayServer::new(config, router, cache);
    let app = server.build_router();

    let response = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    12345,
                ))))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "ok");
}

#[tokio::test]
async fn test_intent_endpoint() {
    let config = GatewayConfig::default();
    let router = Arc::new(MockRouter::complex_mission("find a place"));
    let cache = Arc::new(MockSemanticCache::new());
    let server = GatewayServer::new(config, router, cache).with_auth_config(AuthConfig::disabled());
    let app = server.build_router();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/intent")
                .header("Content-Type", "application/json")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    12345,
                ))))
                .body(Body::from(json!({"message": "test message"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["version"], "v1");
    assert_eq!(json["data"]["intent"]["type"], "complex_mission");
}

#[tokio::test]
async fn test_chat_endpoint_with_controller() {
    let config = GatewayConfig::default();
    let router = Arc::new(MockRouter::complex_mission("test goal"));
    let cache = Arc::new(MockSemanticCache::new());
    let controller = Arc::new(MockController);

    let server = GatewayServer::new(config, router, cache)
        .with_controller(controller)
        .with_auth_config(AuthConfig::disabled());
    let app = server.build_router();

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat")
                .header("Content-Type", "application/json")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    12345,
                ))))
                .body(Body::from(json!({"message": "hello"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["version"], "v1");
    assert_eq!(json["data"]["result"]["type"], "Text");
    assert_eq!(json["data"]["result"]["payload"], "Mock response");
}

#[tokio::test]
async fn test_gateway_schema_endpoint() {
    let config = GatewayConfig::default();
    let router = Arc::new(MockRouter::complex_mission("test"));
    let cache = Arc::new(MockSemanticCache::new());
    let server = GatewayServer::new(config, router, cache);
    let app = server.build_router();

    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/v1/system/schema/gateway")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    12345,
                ))))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["name"], "gateway_contract");
    assert_eq!(json["version"], "v1");
    assert!(json["schema"]["$schema"].is_string());
}

#[tokio::test]
async fn test_webhook_idempotency_replay_and_conflict() {
    let config = GatewayConfig::default();
    let router = Arc::new(MockRouter::complex_mission("test"));
    let cache = Arc::new(MockSemanticCache::new());
    let server = GatewayServer::new(config, router, cache).with_auth_config(AuthConfig::disabled());
    let app = server.build_router();

    let key = "idem-webhook-1";
    let body = json!({"event":"user.created","id":"u-1"}).to_string();

    let first = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/webhook/user_created")
                .header("Content-Type", "application/json")
                .header("Idempotency-Key", key)
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    12345,
                ))))
                .body(Body::from(body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::OK);
    let first_status = first.status();
    let first_body = axum::body::to_bytes(first.into_body(), usize::MAX)
        .await
        .unwrap();

    let replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/webhook/user_created")
                .header("Content-Type", "application/json")
                .header("Idempotency-Key", key)
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    12345,
                ))))
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay.status(), first_status);
    let replay_body = axum::body::to_bytes(replay.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(first_body, replay_body);

    let conflict = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/webhook/user_created")
                .header("Content-Type", "application/json")
                .header("Idempotency-Key", key)
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    12345,
                ))))
                .body(Body::from(
                    json!({"event":"user.deleted","id":"u-1"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn test_scheduler_serializes_same_session() {
    let config = GatewayConfig::default();
    let router = Arc::new(MockRouter::complex_mission("test"));
    let cache = Arc::new(MockSemanticCache::new());
    let controller = Arc::new(ConcurrencyController::new(100));
    let server = GatewayServer::new(config, router, cache)
        .with_controller(controller.clone())
        .with_auth_config(AuthConfig::disabled());
    let app = server.build_router();

    let req1 = Request::builder()
        .method("POST")
        .uri("/v1/chat")
        .header("Content-Type", "application/json")
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            12345,
        ))))
        .body(Body::from(
            json!({"message":"task one","session_id":"s-1"}).to_string(),
        ))
        .unwrap();
    let req2 = Request::builder()
        .method("POST")
        .uri("/v1/chat")
        .header("Content-Type", "application/json")
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            12345,
        ))))
        .body(Body::from(
            json!({"message":"task two","session_id":"s-1"}).to_string(),
        ))
        .unwrap();

    let (r1, r2) = tokio::join!(app.clone().oneshot(req1), app.oneshot(req2));
    assert_eq!(r1.unwrap().status(), StatusCode::OK);
    assert_eq!(r2.unwrap().status(), StatusCode::OK);
    assert_eq!(controller.max_active(), 1);
}

const VALID_TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
const INBOUND_TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

fn traced_app() -> axum::Router {
    let config = GatewayConfig::default();
    let router = Arc::new(MockRouter::complex_mission("test"));
    let cache = Arc::new(MockSemanticCache::new());
    GatewayServer::new(config, router, cache)
        .with_auth_config(AuthConfig::disabled())
        .build_router()
}

fn connect_info() -> axum::extract::ConnectInfo<std::net::SocketAddr> {
    axum::extract::ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 12345)))
}

/// Valid `traceparent` must be reused: body trace id, `x-trace-id`, and
/// `traceparent` response headers all carry the inbound trace id.
#[tokio::test]
async fn test_traceparent_reused_end_to_end() {
    let app = traced_app();
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/intent")
                .header("Content-Type", "application/json")
                .header("traceparent", VALID_TRACEPARENT)
                .extension(connect_info())
                .body(Body::from(json!({"message": "test message"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(json["trace_id"], INBOUND_TRACE_ID);
    assert_eq!(json["data"]["trace_id"], INBOUND_TRACE_ID);
    assert_eq!(
        headers.get("x-trace-id").unwrap().to_str().unwrap(),
        INBOUND_TRACE_ID
    );
    let outbound = headers
        .get("traceparent")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        outbound.starts_with(&format!("00-{INBOUND_TRACE_ID}-")),
        "response traceparent must reuse the trace id: {outbound}"
    );
}

/// Same reuse guarantee on the chat path (logs + body + headers share one id).
#[tokio::test]
async fn test_chat_reuses_traceparent() {
    let app = traced_app();
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/chat")
                .header("Content-Type", "application/json")
                .header("traceparent", VALID_TRACEPARENT)
                .extension(connect_info())
                .body(Body::from(json!({"message": "hello"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(json["trace_id"], INBOUND_TRACE_ID);
    assert_eq!(
        headers.get("x-trace-id").unwrap().to_str().unwrap(),
        INBOUND_TRACE_ID
    );
}

/// Missing `traceparent`: gateway generates a fresh id and propagates it
/// consistently across body and response headers.
#[tokio::test]
async fn test_missing_traceparent_generates_consistent_id() {
    let app = traced_app();
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/intent")
                .header("Content-Type", "application/json")
                .extension(connect_info())
                .body(Body::from(json!({"message": "test message"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();

    let generated = json["trace_id"].as_str().unwrap().to_string();
    assert_eq!(generated.len(), 32);
    assert!(generated.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_ne!(generated, INBOUND_TRACE_ID);
    assert_eq!(
        headers.get("x-trace-id").unwrap().to_str().unwrap(),
        generated
    );
}

/// Malformed `traceparent` is rejected with 400 — never silently replaced.
#[tokio::test]
async fn test_malformed_traceparent_rejected() {
    for uri in ["/v1/intent", "/v1/chat"] {
        let app = traced_app();
        let response = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("Content-Type", "application/json")
                    .header("traceparent", "not-a-traceparent")
                    .extension(connect_info())
                    .body(Body::from(json!({"message": "hello"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "for {uri}");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["error"]["code"], "invalid_traceparent");
    }
}
