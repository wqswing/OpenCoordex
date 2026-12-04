use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use multi_agent_admin::AdminState;
use multi_agent_governance::{
    network::NetworkPolicy, AesGcmSecretsManager, InMemoryAuditStore, NoOpRbacConnector,
    SecretsManager,
};
use multi_agent_skills::McpRegistry;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::RwLock;
use tower::ServiceExt;

#[tokio::test]
async fn test_admin_provider_crud_with_encryption() {
    let audit_store = Arc::new(InMemoryAuditStore::new());
    let rbac = Arc::new(NoOpRbacConnector);
    let mcp_registry = Arc::new(McpRegistry::new());
    let secrets = Arc::new(AesGcmSecretsManager::new(None));
    let providers = Arc::new(RwLock::new(Vec::new()));

    let state = Arc::new(AdminState {
        audit_store,
        rbac,
        metrics: None,
        mcp_registry,
        providers,
        provider_store: None,
        secrets: secrets.clone(),
        privacy_controller: None,
        artifact_store: None,
        session_store: None,
        app_config: multi_agent_core::config::AppConfig::default(),
        network_policy: Arc::new(RwLock::new(NetworkPolicy::default())),
        llm_client: None,
        tool_registry: None,
        schedulers: Arc::new(multi_agent_admin::HarnessSchedulers::new()),
    });

    let app = multi_agent_admin::admin_router(state);

    // 1. Add a provider
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/providers")
                .header("Content-Type", "application/json")
                .header("Authorization", "Bearer admin")
                .body(Body::from(
                    json!({
                        "vendor": "openai",
                        "model_id": "gpt-4",
                        "base_url": "https://api.openai.com/v1",
                        "api_key": "sk-test-key",
                        "capabilities": ["text"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    let provider_id = json["id"]
        .as_str()
        .expect("Provider ID not found")
        .to_string();
    let api_key_id = format!("api_key:{}", provider_id);

    // api_key should NOT be in the response
    assert!(json["api_key"].is_null());

    // 2. Verify key is encrypted in secrets manager
    let retrieved_key = secrets.retrieve(&api_key_id).await.unwrap();
    assert_eq!(retrieved_key, Some("sk-test-key".to_string()));

    // 3. List providers
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/providers")
                .header("Authorization", "Bearer admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let list: Value = serde_json::from_slice(&body).unwrap();
    assert!(!list.as_array().unwrap().is_empty());

    // 4. Delete provider
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/providers/{provider_id}"))
                .header("Authorization", "Bearer admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    // 5. Verify secret is deleted
    let retrieved_key_after_delete = secrets.retrieve(&api_key_id).await.unwrap();
    assert!(retrieved_key_after_delete.is_none());
}

struct TestLlm;
#[async_trait::async_trait]
impl multi_agent_core::traits::LlmClient for TestLlm {
    async fn complete(
        &self,
        _prompt: &str,
    ) -> multi_agent_core::Result<multi_agent_core::LlmResponse> {
        Ok(multi_agent_core::LlmResponse {
            content: "FINAL ANSWER: Done".to_string(),
            finish_reason: "stop".to_string(),
            usage: multi_agent_core::LlmUsage::default(),
            tool_calls: None,
        })
    }
    async fn chat(
        &self,
        _messages: &[multi_agent_core::traits::ChatMessage],
    ) -> multi_agent_core::Result<multi_agent_core::LlmResponse> {
        self.complete("").await
    }
    async fn embed(&self, _text: &str) -> multi_agent_core::Result<Vec<f32>> {
        Ok(vec![0.0; 10])
    }
}

#[tokio::test]
async fn test_admin_harness_endpoints() {
    let audit_store = Arc::new(InMemoryAuditStore::new());
    let rbac = Arc::new(NoOpRbacConnector);
    let mcp_registry = Arc::new(McpRegistry::new());
    let secrets = Arc::new(AesGcmSecretsManager::new(None));
    let providers = Arc::new(RwLock::new(Vec::new()));

    let state = Arc::new(AdminState {
        audit_store,
        rbac,
        metrics: None,
        mcp_registry,
        providers,
        provider_store: None,
        secrets,
        privacy_controller: None,
        artifact_store: None,
        session_store: None,
        app_config: multi_agent_core::config::AppConfig::default(),
        network_policy: Arc::new(RwLock::new(NetworkPolicy::default())),
        llm_client: Some(Arc::new(TestLlm)),
        tool_registry: Some(Arc::new(multi_agent_skills::DefaultToolRegistry::new())),
        schedulers: Arc::new(multi_agent_admin::HarnessSchedulers::new()),
    });

    let app = multi_agent_admin::admin_router(state);

    // 1. Get suites
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/harness/suites")
                .header("Authorization", "Bearer admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let suites: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(suites.as_array().unwrap()[0]["id"], "diagnostic-suite");

    // 2. Run suite
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/harness/run")
                .header("Authorization", "Bearer admin")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({ "suite_id": "diagnostic-suite" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let result: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(result["suite_id"], "diagnostic-suite");
    assert_eq!(result["total_cases"], 3);
}

/// Cognitive metrics must never serve placeholder constants.
/// Empty store: integrity is really verified (InMemory chain is trivially
/// intact -> 100), everything without a data source is `null` + `unavailable`,
/// and the endpoint reports `degraded`.
#[tokio::test]
async fn test_admin_cognitive_endpoints() {
    let audit_store = Arc::new(InMemoryAuditStore::new());
    let rbac = Arc::new(NoOpRbacConnector);
    let mcp_registry = Arc::new(McpRegistry::new());
    let secrets = Arc::new(AesGcmSecretsManager::new(None));
    let providers = Arc::new(RwLock::new(Vec::new()));

    let state = Arc::new(AdminState {
        audit_store: audit_store.clone(),
        rbac,
        metrics: None,
        mcp_registry,
        providers,
        provider_store: None,
        secrets,
        privacy_controller: None,
        artifact_store: None,
        session_store: None,
        app_config: multi_agent_core::config::AppConfig::default(),
        network_policy: Arc::new(RwLock::new(NetworkPolicy::default())),
        llm_client: None,
        tool_registry: None,
        schedulers: Arc::new(multi_agent_admin::HarnessSchedulers::new()),
    });

    let app = multi_agent_admin::admin_router(state);

    // 1. Check cognitive metrics
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/cognitive/metrics")
                .header("Authorization", "Bearer admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let metrics: Value = serde_json::from_slice(&body).unwrap();

    // No placeholder constants from the old implementation may survive.
    for field in [
        "integrity_score",
        "consensus_score",
        "compliance_score",
        "detection_rate",
    ] {
        assert_ne!(
            metrics[field],
            Value::from(98),
            "{field} must not be the old fake constant"
        );
        assert_ne!(
            metrics[field],
            Value::from(92),
            "{field} must not be the old fake constant"
        );
        assert_ne!(
            metrics[field],
            Value::from(85),
            "{field} must not be the old fake constant"
        );
        assert_ne!(
            metrics[field],
            Value::from(60),
            "{field} must not be the old fake constant"
        );
    }
    // Empty store: only integrity has a real source; the rest is unavailable.
    assert_eq!(metrics["status"], "degraded");
    assert_eq!(metrics["integrity_score"], 100);
    assert_eq!(metrics["integrity"]["status"], "ok");
    assert!(metrics["consensus_score"].is_null());
    assert_eq!(metrics["consensus"]["status"], "unavailable");
    assert!(metrics["consensus"]["reason"].is_string());
    assert!(metrics["compliance_score"].is_null());
    assert_eq!(metrics["compliance"]["status"], "unavailable");
    assert!(metrics["detection_rate"].is_null());
    assert_eq!(metrics["detection"]["status"], "unavailable");
    assert!(metrics["detection"]["reason"].is_string());

    // 2. Check anomalies (should be empty initially)
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/cognitive/anomalies")
                .header("Authorization", "Bearer admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let anomalies: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(anomalies.as_array().unwrap().len(), 0);

    // 3. Trigger action on a mock anomaly
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/cognitive/anomalies/mock-id/action")
                .header("Authorization", "Bearer admin")
                .header("Content-Type", "application/json")
                .body(Body::from(json!({ "action": "resolve" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

/// Async scheduler API, end to end through the real router:
/// submit -> 202, poll -> Done with a verdict report, delayed submit ->
/// cancel -> Cancelled. Unknown ids and queues fail loudly.
#[tokio::test]
async fn test_harness_async_submit_poll_cancel() {
    let audit_store = Arc::new(InMemoryAuditStore::new());
    let rbac = Arc::new(NoOpRbacConnector);
    let mcp_registry = Arc::new(McpRegistry::new());
    let secrets = Arc::new(AesGcmSecretsManager::new(None));
    let providers = Arc::new(RwLock::new(Vec::new()));

    let state = Arc::new(AdminState {
        audit_store,
        rbac,
        metrics: None,
        mcp_registry,
        providers,
        provider_store: None,
        secrets,
        privacy_controller: None,
        artifact_store: None,
        session_store: None,
        app_config: multi_agent_core::config::AppConfig::default(),
        network_policy: Arc::new(RwLock::new(NetworkPolicy::default())),
        llm_client: Some(Arc::new(TestLlm)),
        tool_registry: Some(Arc::new(multi_agent_skills::DefaultToolRegistry::new())),
        schedulers: Arc::new(multi_agent_admin::HarnessSchedulers::new()),
    });

    let app = multi_agent_admin::admin_router(state);

    async fn post_json(
        app: &axum::Router,
        uri: &str,
        body: serde_json::Value,
    ) -> (axum::http::StatusCode, Value) {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("Content-Type", "application/json")
                    .header("Authorization", "Bearer admin")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: Value = if bytes.is_empty() {
            Value::Null
        } else {
            // Error responses are plain text by design (fail loudly, not
            // JSON-shaped failures); success bodies are always JSON.
            serde_json::from_slice(&bytes).unwrap_or(Value::Null)
        };
        (status, value)
    }

    async fn get_json(app: &axum::Router, uri: String) -> (axum::http::StatusCode, Value) {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header("Authorization", "Bearer admin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let value: Value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        (status, value)
    }

    // Unknown suite and unknown queue fail loudly, never silently.
    let (status, _) = post_json(&app, "/api/harness/runs", json!({ "suite_id": "nope" })).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = post_json(
        &app,
        "/api/harness/runs",
        json!({ "suite_id": "diagnostic-suite", "queue": "nope" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = get_json(&app, "/api/harness/runs/sched-missing".to_string()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Submit FIFO; poll until Done.
    let (status, submitted) = post_json(
        &app,
        "/api/harness/runs",
        json!({ "suite_id": "diagnostic-suite" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let run_id = submitted["run_id"].as_str().unwrap().to_string();
    assert!(run_id.starts_with("sched-"));

    let mut report = Value::Null;
    for _ in 0..150 {
        let (status, snapshot) = get_json(&app, format!("/api/harness/runs/{run_id}")).await;
        assert_eq!(status, StatusCode::OK);
        if snapshot["state"] == "Done" {
            report = snapshot["report"].clone();
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert_eq!(report["passed"], 3, "all three cases pass: {report}");
    assert_eq!(report["failed"], 0);
    assert_eq!(report["skipped"], 0);
    // The sealed report rides on the same GET: digests only, no plaintext,
    // verifiable offline.
    let (status, snapshot) = get_json(&app, format!("/api/harness/runs/{run_id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(snapshot["sealed"]["run_id"], run_id);
    assert!(snapshot["sealed"]["head"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));

    // Delayed run stays Queued, then cancels cleanly.
    let (status, submitted) = post_json(
        &app,
        "/api/harness/runs",
        json!({ "suite_id": "diagnostic-suite", "queue": "delayed", "delay_secs": 300 }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let delayed_id = submitted["run_id"].as_str().unwrap().to_string();
    let (status, snapshot) = get_json(&app, format!("/api/harness/runs/{delayed_id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(snapshot["state"], "Queued");
    assert_eq!(snapshot["done"], 0);

    let (status, snapshot) = post_json(
        &app,
        &format!("/api/harness/runs/{delayed_id}/cancel"),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(snapshot["state"], "Cancelled");

    let (status, snapshot) = get_json(&app, format!("/api/harness/runs/{delayed_id}")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(snapshot["state"], "Cancelled");
}

/// Seeded audit log: 3 successes + 1 denial must compute compliance = 75,
/// proving the value comes from real audit data instead of a constant.
#[tokio::test]
async fn test_cognitive_compliance_computed_from_audit_log() {
    use multi_agent_governance::{AuditEntry, AuditOutcome, AuditStore};

    let audit_store = Arc::new(InMemoryAuditStore::new());
    for (i, outcome) in [
        AuditOutcome::Success,
        AuditOutcome::Success,
        AuditOutcome::Success,
        AuditOutcome::Denied,
    ]
    .into_iter()
    .enumerate()
    {
        audit_store
            .log(AuditEntry {
                id: format!("seed-{i}"),
                timestamp: "2026-01-01T00:00:00Z".to_string(),
                user_id: "tester".to_string(),
                action: "execute_tool".to_string(),
                resource: "tool-x".to_string(),
                outcome,
                metadata: None,
                previous_hash: None,
                hash: None,
            })
            .await
            .unwrap();
    }

    let state = Arc::new(AdminState {
        audit_store,
        rbac: Arc::new(NoOpRbacConnector),
        metrics: None,
        mcp_registry: Arc::new(McpRegistry::new()),
        providers: Arc::new(RwLock::new(Vec::new())),
        provider_store: None,
        secrets: Arc::new(AesGcmSecretsManager::new(None)),
        privacy_controller: None,
        artifact_store: None,
        session_store: None,
        app_config: multi_agent_core::config::AppConfig::default(),
        network_policy: Arc::new(RwLock::new(NetworkPolicy::default())),
        llm_client: None,
        tool_registry: None,
        schedulers: Arc::new(multi_agent_admin::HarnessSchedulers::new()),
    });
    let app = multi_agent_admin::admin_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/cognitive/metrics")
                .header("Authorization", "Bearer admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let metrics: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(metrics["compliance_score"], 75);
    assert_eq!(metrics["compliance"]["status"], "ok");
    assert!(
        metrics["compliance"]["detail"]
            .as_str()
            .unwrap_or("")
            .contains("3/4"),
        "detail must show the real computation: {}",
        metrics["compliance"]["detail"]
    );
    // Consensus/detection still have no source: degraded, never fabricated.
    assert_eq!(metrics["status"], "degraded");
    assert!(metrics["consensus_score"].is_null());
    assert!(metrics["detection_rate"].is_null());
}

/// A broken audit hash chain must surface as integrity 0 (measured), not as
/// a reassuring constant.
#[tokio::test]
async fn test_cognitive_integrity_zero_on_broken_chain() {
    use multi_agent_governance::{AuditEntry, AuditFilter, AuditOutcome, AuditStore};

    struct BrokenChainStore(InMemoryAuditStore);

    #[async_trait::async_trait]
    impl AuditStore for BrokenChainStore {
        async fn log(&self, entry: AuditEntry) -> multi_agent_core::Result<()> {
            self.0.log(entry).await
        }
        async fn query(&self, filter: AuditFilter) -> multi_agent_core::Result<Vec<AuditEntry>> {
            self.0.query(filter).await
        }
        async fn verify_integrity(&self) -> multi_agent_core::Result<bool> {
            Ok(false)
        }
    }

    let inner = InMemoryAuditStore::new();
    inner
        .log(AuditEntry {
            id: "seed-1".to_string(),
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            user_id: "tester".to_string(),
            action: "execute_tool".to_string(),
            resource: "tool-x".to_string(),
            outcome: AuditOutcome::Success,
            metadata: None,
            previous_hash: None,
            hash: None,
        })
        .await
        .unwrap();

    let state = Arc::new(AdminState {
        audit_store: Arc::new(BrokenChainStore(inner)),
        rbac: Arc::new(NoOpRbacConnector),
        metrics: None,
        mcp_registry: Arc::new(McpRegistry::new()),
        providers: Arc::new(RwLock::new(Vec::new())),
        provider_store: None,
        secrets: Arc::new(AesGcmSecretsManager::new(None)),
        privacy_controller: None,
        artifact_store: None,
        session_store: None,
        app_config: multi_agent_core::config::AppConfig::default(),
        network_policy: Arc::new(RwLock::new(NetworkPolicy::default())),
        llm_client: None,
        tool_registry: None,
        schedulers: Arc::new(multi_agent_admin::HarnessSchedulers::new()),
    });
    let app = multi_agent_admin::admin_router(state);

    let response = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/cognitive/metrics")
                .header("Authorization", "Bearer admin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let metrics: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(metrics["integrity_score"], 0);
    assert_eq!(metrics["integrity"]["status"], "ok");
    assert!(
        metrics["integrity"]["detail"]
            .as_str()
            .unwrap_or("")
            .contains("BROKEN"),
        "broken chain must be reported loudly: {}",
        metrics["integrity"]["detail"]
    );
}

#[tokio::test]
async fn test_dashboard_assets_served() {
    // Regression: the console is served from a nested mount, so the embedded
    // stylesheet/bundle must be reachable or the page loads as a dead shell.
    let router = multi_agent_admin::admin_static_router();
    for path in ["/index.html", "/app.js", "/style.css"] {
        let response = router
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "dashboard asset {} should be served",
            path
        );
    }
}
