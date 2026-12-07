# OpenCoordex: Enterprise Open Multi-Agent Platform

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](LICENSE)
[![Language](https://img.shields.io/badge/rust-1.94-blue.svg)](https://www.rust-lang.org)
[![Build Status](https://img.shields.io/badge/build-passing-brightgreen.svg)](https://github.com/wqswing/OpenCoordex/actions)
[![Docker](https://img.shields.io/badge/docker-ready-blue.svg)](Dockerfile)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

OpenCoordex is a single-binary, audit-first multi-agent platform built in Rust. Its thesis is **auditable execution**: every model and tool call is hash-chained (SHA-256), sealed, and exportable for offline verification — instead of asking enterprises to trust another black-box agent framework. It supports multi-modal inputs, autonomous reasoning (ReAct), workflow automation (DAG/SOP), gateway-mediated LLM access, and an evaluation harness with async scheduling.

> **Release discipline**: `main` only receives merges from version branches after the full gate passes. See `docs/gate-policy.md`.

## 🚀 Key Capabilities

### 🧠 Intelligence Layer
- **Autonomous Agents**: Uses the ReAct (Reason+Act) pattern to solve complex, multi-step problems.
- **Workflow Orchestration**: Supports parallel execution of tasks via DAGs and SOPs defined in YAML.
- **Provider Choice**: Explicit per-team provider switch by config, fast/standard/premium task routing, and audited failover — unknown providers fail loudly, never silently fall back.
- **LLM Gateway Proxy**: Exposes a standard, OpenAI-compatible `/v1/chat/completions` endpoint with in-flight classification.
- **Long-Term Memory**: RAG-enabled memory with Qdrant vector database integration.
- **Model Context Protocol (MCP)**: Connect external tool servers with description-hash pinning — changed tool descriptions require re-approval, new servers are deny-by-default.
- **Model Inventory**: Every routing decision references a `model@provider` registry entry (unknowns recorded as `unknown`, never invented), exportable for filing packs.

### ⚡ Performance & Scalability
- **Semantic Caching**: Tenant-scoped (never session-scoped) embedding cache with hit/miss metrics — cross-session repeats actually hit.
- **Tiered Storage**: Hybrid storage using In-Memory (fast), Redis (state), and S3/MinIO (artifacts).
- **Circuit Breaker**: Automatic failure detection and isolation for LLM providers.

### 🛡️ Governance & Security
- **Jacobian Lens Cognitive Auditing**: Preserves state constraints derived from GWT J-space and dynamically enforces them inside isolated sandbox environments.
- **Proactive Mental Grilling**: Actively interviews the executing agent before running high-risk tool actions using counterfactual safety probes to prevent deceptive alignment.
- **Local J-lens Projection Hook**: Computes dot-product projections of hidden representation layers onto vocabulary alignment concepts (honesty, evasion, deception) to estimate real-time anomaly risks.
- **Unified Egress Control**: Centralized `fetch_with_policy` mechanism enforcing allow/deny lists, IP filtering, and SSRF protection for all outbound requests.
- **Enterprise Auth**: OIDC/JWT on `/v1/chat`, `/v1/intent`, `/v1/webhook` — roles mapped into RBAC, no local user store (bring your own IdP). Missing or illegal config refuses startup; see `docs/gateway-auth.md`.
- **Per-Key Quotas**: Virtual API keys per team with request quotas and rate limits — over-quota fails closed (429/503) and is audited.
- **Policy-Driven Approval**: Risk-based human-in-the-loop approval gates; approval endpoints fail closed without an identity (no anonymous admin).
- **Tool Trust Boundary**: Tool outputs are delimited as untrusted and re-screened for injection before entering history; registries filter tools by caller role.
- **Synthetic Content Labels**: AI-generated replies carry machine-readable labels, tamper-evident and audit-logged.
- **Sealed Audit Trail**: SHA-256 hash-chained, Ed25519-signed verdict reports — digests only, verifiable offline.
- **Airlock Networking**: Fine-grained network governance and domain allowlisting for agent tools.
- **Sovereign Sandbox**: Secure, isolated Docker environment for executing untrusted tool code.
- **Secrets Management**: AES-256-GCM encrypted persistence for provider API keys.
- **RBAC Enforcement**: Strict role-based access control for all management endpoints.

### 📊 Management & Observability
- **Admin Dashboard**: Web-based console for managing providers, MCP servers, and session state.
- **Routing Policy Simulation**: Evaluate `channel/account/peer` routes before rollout.
- **Routing Policy Versioning**: Publish and rollback routing strategy versions through admin APIs.
- **System Doctor**: Automated self-diagnosis for connectivity, storage, and security health.
- **Distributed Rate Limiting**: Global sliding window rate limiter backed by Redis.
- **Privacy & Retention**: Automated background pruning and one-click user data erasure (GDPR ready).
- **W3C Trace Propagation**: `traceparent` parsed and echoed (`x-trace-id`); malformed values are rejected, never silently replaced.
- **Honest Metrics**: Cognitive metrics are computed from real sources or reported `unavailable` with reasons — never placeholder constants.

### 🧪 Evaluation Harness
- **Async Scheduler**: `Fifo` / `Priority` / `Delayed` queues, `submit` → `snapshot` polling, case-granularity pause/cancel (in-flight cases finish, never killed).
- **Sealed Verdicts**: Per-run reports with SHA-256 digests and Ed25519 signatures, exportable and verifiable offline.
- **Deterministic Replay**: Same `(workflow, seed)` replays byte-identical evidence chains.

### 🏗️ Deployment & Infrastructure
- **Unified Configuration**: Centralized `AppConfig` with TOML/Env layering and validated defaults.
- **Kubernetes Ready**: Production-grade Helm charts with resource limits and ingress configuration.
- **Docker First**: Composable `docker-compose.yml` with profiles for gateway, redis, and minio.

## 🏗️ Architecture

OpenCoordex follows a strict 6-layer architecture for separation of concerns and scalability.

### Layer Architecture
![OpenCoordex Architecture](assets/opencoordex_1.05_architecture_expanded_en_fixed.svg)



## 📂 Project Structure

```
crates/
├── core/           # Shared traits & types
│   ├── traits/     # Modular trait definitions by layer
│   ├── types/      # AgentResult, Session, ToolOutput
│   └── mocks.rs    # Test mocks for all components
├── gateway/        # Axum server, Semantic Cache, Router
├── controller/     # ReAct loop, Parser, Executor
├── skills/         # Tool Registry, MCP Adapter
├── store/          # Redis, S3, Qdrant implementations
├── governance/     # Guardrails, Budget, Metrics
├── model_gateway/  # LLM Provider integration
├── harness/        # Evaluation & benchmarking harness
└── admin/          # Management API & Dashboard
```

## 🛠️ Getting Started

### Prerequisites
- **Rust**: 1.94.1 (`cargo +1.94.1`; stable 1.92 cannot build some AWS deps)
- **Docker**: For dependencies (Redis, Qdrant, Jaeger)
- **API Keys**: OpenAI, Anthropic, Cohere, or any custom LLM provider (dynamically scheduled via the Tiered Model Gateway).

### Environment Setup

```bash
# LLM Provider API Keys (Configure based on your active routing strategy)
export OPENAI_API_KEY=sk-...
export ANTHROPIC_API_KEY=sk-...
export COHERE_API_KEY=...

# Gateway auth is mandatory: the server refuses to start without it.
# See docs/gateway-auth.md for IdP integration.
export GATEWAY_AUTH_MODE=disabled

# Persistence (Optional)
export REDIS_URL=redis://localhost:6379
export QDRANT_URL=http://localhost:6334

# Observability
export OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4317
```

### Kubernetes (Production)
```bash
# Deploy using Helm
helm install multi-agent ./charts/multi-agent -f values.yaml
```

### Running Locally

```bash
# Start infrastructure
docker-compose up -d

# Run the agent (needs GATEWAY_AUTH_MODE, see above)
cargo +1.94.1 run

# Fast layered gate during development (38s typical) / full gate before merging to main
bash tools/gate.sh
bash tools/gate.sh --full
```

The server listens on `http://0.0.0.0:3000`.

### Release Gate Checks

```bash
bash tools/gate.sh --full
# = cargo +1.94.1 fmt --all -- --check
# + cargo +1.94.1 clippy --workspace --all-targets -- -D warnings
# + cargo +1.94.1 test --workspace
```

```bash
# startup smoke: binary + health + intent (auth disabled for local smoke)
GATEWAY_AUTH_MODE=disabled cargo +1.94.1 run > /tmp/opencoordex-run.log 2>&1 &
PID=$!
sleep 6
curl -sf http://127.0.0.1:3000/health
curl -sf -X POST http://127.0.0.1:3000/v1/intent \
  -H "Content-Type: application/json" \
  -d '{"message":"ping"}'
kill $PID
```

## 📖 Usage Examples

### OpenAI-Compatible Proxy (LLM Gateway)
```bash
curl -X POST http://localhost:3000/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer <admin_token>" \
  -d '{
    "model": "gpt-4o",
    "messages": [
      {"role": "user", "content": "Heavy reasoning task: FINAL ANSWER: hello"}
    ]
  }'
```

### Chat (ReAct Agent)
```bash
curl -X POST http://localhost:3000/v1/chat \
  -H "Content-Type: application/json" \
  -d '{"message": "Analyze this dataset and create a summary report."}'
```
With `GATEWAY_AUTH_MODE=hmac|jwks`, attach your JWT as an Authorization header (see `docs/gateway-auth.md`). Requests without any identity get 401: agent and approval routes fail closed.

### Fast Intent (Direct Tool)
```bash
curl -X POST http://localhost:3000/v1/intent \
  -H "Content-Type: application/json" \
  -d '{"message": "Calculate 123 * 456"}'
```

### Health & Metrics
```bash
curl http://localhost:3000/health
curl http://localhost:3000/metrics
```

### System Doctor (Self-Diagnosis)
```bash
curl -X POST http://localhost:3000/v1/admin/doctor \
  -H "Authorization: Bearer <admin_token>"
```

### Query Audit Logs
```bash
curl "http://localhost:3000/v1/admin/audit?action=DELETE_PROVIDER" \
  -H "Authorization: Bearer <admin_token>"
```

### Routing Strategy Simulation
```bash
curl -X POST http://localhost:3000/v1/admin/routing/simulate \
  -H "Content-Type: application/json" \
  -H "x-admin-token: <admin_token>" \
  -d '{"channel":"web","account":"acme","peer":"peer-a","model":"gpt-4o-mini"}'
```

### Routing Strategy Publish
```bash
curl -X POST http://localhost:3000/v1/admin/routing/publish \
  -H "Content-Type: application/json" \
  -H "x-admin-token: <admin_token>" \
  -d '{"version":"2026-02-18","rules":[{"scope":"channel","key":"web","route":"openai"}]}'
```

## 🧪 Testing

OpenCoordex includes comprehensive testing infrastructure:

```rust
use multi_agent_core::mocks::{MockLlm, MockToolRegistry, MockMemoryStore};

// Create deterministic LLM for testing
let llm = MockLlm::new(vec![
    "THOUGHT: Analyzing...".to_string(),
    "FINAL ANSWER: Done".to_string(),
]);

// Create recording tools
let tool = RecordingTool::new("search", "Search the web", "Results...");
```

## Current Limitations (honest boundaries, not roadmap promises)

- **No multi-tenancy.** Tenant-scoped keys exist (cache, quotas), but there is no tenant isolation layer. Deliberately deferred.
- **No cross-process recovery.** Scheduler state and sealed reports live in memory; only per-case journals survive a restart. Deliberately deferred.
- **Token quotas metered, not yet enforced at the HTTP layer.** Request quotas and rate limits are live; per-token accounting is implemented in the manager but not yet wired into routes.
- **Consensus/detection metrics report `unavailable`.** No subsystem records those tallies yet; the API says so instead of inventing numbers.


## 📄 License

AGPLv3 License - See [LICENSE](LICENSE) for details.

Copyright (c) 2024-2026 OpenCoordex Contributors

## Naming Note

`OpenCoordex` is the product and project brand name.  
Internal Rust crate identifiers keep the historical `multi_agent_*` naming for compatibility.
