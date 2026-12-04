<!-- Proposed root README for the merged repository (platform + crates/spec). Not shipped in this subtree: this tree contains only the spec toolchain, so install this file as README.md at merge time (see docs/SYNC-TO-GITHUB.md). -->

# OpenCoordex

An auditable execution platform for enterprise agents: workflows run under
declared controls, and every step produces evidence a third party can check
without trusting the operator.

The interesting question is not whether an agent can do the work. It is whether
you can prove, afterwards, what it did, who approved it, where the data went,
and which model served each call. That is what this repository is built around.

## Sixty seconds

```bash
cd crates/spec && cargo build -q
./target/debug/ocx-spec demo
```

`demo` needs no files, no network and no arguments. It validates a workflow,
runs it, tampers with one event to show the chain break, truncates the tail to
show what the chain cannot catch, and prints which of those it proved.

## What works today

Each row is backed by a command in this repository, not by an intention.

| Capability | Command / path | What it demonstrates |
|---|---|---|
| Validate a workflow | `ocx-spec check wf.yaml` | shape, graph rules, control constraints; non-zero exit on any error |
| Execution plan | `ocx-spec plan wf.yaml` | which nodes can run in parallel, where joins meet |
| Deterministic execution | `ocx-spec run wf.yaml --seed 2` | same `(workflow, seed, fail list)` → byte-identical `events.jsonl` |
| Tamper evidence | `ocx-spec verify events.jsonl head.txt` | editing any field breaks the SHA-256 chain |
| Authorship | `run --key …` then `verify --pubkey …` | every event signed with Ed25519 |
| Publication | `ocx-spec anchor` / `prove` | the head existed before a timestamp; evidence bundle for a third party |
| Boundary enforcement | `run --deny-egress`, `--allow-data-classes public,internal` | denied *before* the task runs, 0 tokens spent, denial recorded in the chain |
| Data residency | `--integrations DIR --require-residency eu` | no declared provider in `eu` → refusal, never a silent fallback |
| Cost ledger | `ocx-spec cost events.jsonl` | recomputes price from tokens; >1% drift or unknown model fails |
| Trace interop | `ocx-spec import trace.json` / `export` | seal an existing OTLP trace; render a chain as spans for Jaeger/Tempo |
| Crash recovery | `run --journal DIR` / `run --resume DIR` | resume reproduces the uninterrupted chain byte for byte |
| Live model calls | `run --endpoint http://… --api-key-env VAR` | real `usage` tokens; transport error is a failed attempt, never a mock answer |
| Retry / compensation / loop / budget | `--fail node`, `--max-usd` | each attempt is its own event; `loop.over` is a list with a hard cap |
| Zero-install verification | `crates/verify-wasm` | drag `events.jsonl` into a browser; no binary, no install |
| Self-checking documentation | `./tools/doc-check.sh` | re-runs every documented command and diffs the output |

The runner is deliberately **not** durable by default: no I/O on the hot path,
no wall clock in an event. Durability is a sidecar you opt into.

## What is designed but not built

The platform half is a real codebase (about 33k lines of Rust across 12 workspace crates) with real gaps.
They are listed here instead of being discovered by a reviewer:

| Claim | Actual state | Evidence |
|---|---|---|
| Agent can call tools | Tool registry is not wired into the runtime; calls fail with `Tool 'x' not available` | `src/main.rs` has no `.with_tools(...)` |
| MCP tool execution | Returns a placeholder string | `crates/skills/src/mcp_adapter.rs:311` |
| Qdrant long-term memory | No call sites outside its own module | `QdrantMemoryStore` appears only in definitions/exports |
| Jacobian-Lens cognitive auditing | Exercised only by a unit test | `crates/model_gateway/src/jlens.rs:105` |
| Semantic cache | Key includes `session_id`, so it never hits across sessions | `crates/gateway/src/semantic_cache.rs:117` |
| Cognitive metrics API | Returns constants (98 / 92 / 85 / 60) | `crates/admin/src/lib.rs:989` |
| Evaluation harness | Layered (`assert`/`judge`/`drive`/`suite`/`journal`/`progress`): bounded concurrency, per-case deadlines, journal resume, labelled self-judging; in-process scheduler with `Fifo`/`Priority`/`Delayed` queues, `submit`→`snapshot` polling, case-granularity pause/cancel (`crates/harness/src/scheduler.rs`) | [`crates/harness/README.md`](crates/harness/README.md), audit: [`docs/reviews/harness-audit.md`](docs/reviews/harness-audit.md) |
| Auth on `/v1/chat`, `/v1/intent`, `/v1/webhook` | Registered without a `route_layer` | `crates/gateway/src/server.rs:312-314` |

The full audit of the evaluation harness — method, reproduction commands and a
ranked gap list — is in `docs/reviews/harness-audit.md`. We publish it because a
governance product that hides its own gaps is telling you something.

## Known limitations

- **Live mode speaks HTTP/1.1 only.** No TLS, no redirects, no keep-alive; an
  `https://` endpoint is refused rather than downgraded. Terminate TLS in a
  sidecar. Request timeout is fixed at 60 s.
- **单进程内多 run 并发 + 三种队列（`Fifo`/`Priority`/`Delayed`），仍无多租户、仍无跨进程恢复。**（旧同步路由保留；async 结果保存在进程内存。）
- **暂停/取消是 case 粒度。**在飞的 case 会跑完，不会被杀；`resume` 从下一个未完成 case 继续。还没启动的 run 可以直接 cancel（变 `Cancelled`）或 pause（变 `Paused`，不会静默启动）。
- **async 结果保存在进程内存。**大 suite 注意内存占用；进程退出结果即丢失，剩下的只有 journal 按 case 落盘。（`crates/harness/src/journal.rs:15-34`）
- **Resume refuses `loop` workflows**, because iterations are not individually
  identifiable in the journal. A node that was mid-flight is re-executed
  (at-least-once, never "probably done").
- **Mock outputs are control-flow fixtures, not semantics.** `risk=0.12` from a
  mock run is not a risk assessment.
- **The platform crates are not verified to build in a stock toolchain here**:
  `aws-config@1.13.4` requires rustc 1.94.1. The README badge claiming 1.75+
  was wrong; this line replaces it.

## Verify it yourself

```bash
cd crates/spec && cargo test        # unit + integration suites
cd ../.. && ./tools/doc-check.sh    # every command in the docs, re-run
./tools/license-check.sh            # licence texts, path map, dependency graph
```

A signed run plus an evidence bundle:

```bash
ocx-spec run wf.yaml --key demo --out runs/r
ocx-spec anchor runs/r/events.jsonl --store anchors.jsonl --key demo
ocx-spec prove  runs/r/events.jsonl --out bundle --anchors anchors.jsonl
```

## Layout

```
crates/spec/        opencoordex/v1 workflow spec, validator, runtime, audit chain
crates/verify-wasm/ browser verifier (cdylib over the same audit module)
crates/{core,gateway,controller,skills,store,governance,model_gateway,harness,admin,sandbox}/
                    the platform (see "designed but not built")
docs/spec/          the specification and the integration manifest spec
docs/reviews/       independent audits, with reproduction steps
tools/              doc-check, license-check, the Python reference validator
```

## Licence

Path-scoped: the specification and toolchain are Apache-2.0 so auditors and
integrators can use them without a review cycle; the platform is AGPL-3.0-only,
with commercial licensing available. See [LICENSING.md](LICENSING.md).
