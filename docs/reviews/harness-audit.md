# Audit: `crates/harness` (package `multi_agent_harness`)

> **Status:** internal review of upstream `4a4ad59` (2026-07-07), produced from a
> read-only copy. Several findings are unflattering to the platform. Decide
> explicitly whether this belongs in a public repository — publishing a
> self-audit is a credibility signal, but it is also ammunition.
>
> **Update (post-redesign):** `crates/harness` has since been split into
> `assert` / `judge` / `drive` / `suite` / `journal` / `progress` layers
> (see `crates/harness/README.md`). Fixed: bounded concurrency with
> order-preserving reports, per-case deadlines, journal resume (`skipped` is
> not `passed`), kept judge scores, labelled self-judging, cached pattern
> compilers, history serialized only for model-based verdicts, and a real
> guardrail wired in the admin plane so the PII case exercises an actual
> interception. Still true: no scheduler/queue, cancelling means dropping the
> future, durability is the journal rather than a supervisor.
>
>  **Update (scheduler 已落地并合入，`crates/harness/src/scheduler.rs`）：**
>  上一段的“无调度器”已过时：新增单进程内 scheduler（`QueueKind::{Fifo,
>  Priority, Delayed}`，`Scheduler::new(kind, max_runs)` 同步构造，async
>  `submit(SubmitRequest)` 返回 `run_id` 后用 `snapshot` 轮询，状态机
>  `RunState::{Queued, Running, Paused, Done, Failed(String), Cancelled}`），
>  admin 新增 `POST /api/harness/runs`（202）/`GET`（跑完附 verdict 摘要）
>  /`pause`/`resume`/`cancel` 路由，旧同步路由保留。修了什么：多 run 可排队并发、不再是“一次一 run”；
>  边界是什么：暂停/取消只在 case 边界生效、在飞 case 跑完不被杀，async
>  结果保存在进程内存（大 suite 注意内存），仍无多租户、仍无跨进程恢复。
>  合并时另修了两处排队语义（T1 实物未覆盖）：cancel 排队中的 run 直接标
>  `Cancelled`（移出队列，不会睡到 `run_at` 才醒），pause 排队中的 run 显
>  `Paused`（dispatcher 跳过，不会静默启动）。历史正文（§1–§9）保持原样，
>  记录的是 redesign 时点的核实结论。

Repo: read-only copy at `/Users/antoniowu/.hermes/cache/scratch/oc`, upstream `4a4ad59` (2026-07-07).
Size: 696 lines across `lib.rs` (7), `evaluator.rs` (232), `runner.rs` (360), `schema.rs` (97).
Workspace member: root `Cargo.toml:15`; dependency declared at `Cargo.toml:122`. It is **not** a dependency of the root binary (`[dependencies]`), only of `crates/admin` (`crates/admin/Cargo.toml:11`) and of root `[dev-dependencies]` (`Cargo.toml:162`).

---

## 1. Verdict

**No — it cannot be used to supervise long-running, large-scale evaluation.** It is an in-process unit-test driver: one `for` loop over a `Vec<TestCase>` (`runner.rs:331-339`), one freshly built controller per case, results accumulated in memory, returned as a single JSON body. There is no checkpoint, no resume, no progress channel, no cancellation, no timeout, and no durable record of completed work — `grep -rio 'checkpoint|resume|progress|cancel' crates/harness/src` returns 0 for every term and the crate performs **zero** filesystem writes. Its only real caller runs a hardcoded 3-case diagnostic suite (`crates/admin/src/lib.rs:1282-1336`), so "large-scale" is not even expressible through the API. It is adequate for "click a button, wait a few seconds, see three results"; it is not a task scheduler and must not be presented as one.

---

## 2. What it actually is

A thin adapter that drives the existing `ReActController` once per test case and asserts on the final text.

For each `TestCase` (`runner.rs:179-322`):

1. If `mock_llm_responses` is set, wrap them in `HarnessMockLlm`; otherwise reuse the injected client (`runner.rs:184-187`).
2. If `mock_tool_outputs` is set, wrap the real registry in `HarnessMockToolRegistry` (`runner.rs:190-196`).
3. Build a **new** `ReActController` with `max_iterations` (default 10), `default_budget` (default 50 000 tokens), `temperature: 0.0`, and a **new** `InMemorySessionStore` (`runner.rs:199-213`).
4. Execute one `UserIntent::ComplexMission` and time it (`runner.rs:215-225`).
5. Re-read the session from the store via `list_sessions(None, None)` and take `.first()` to extract `steps`, `tokens_used`, `history` (`runner.rs:233-241`).
6. Map the `AgentResult` to `Passed/Error/Timeout`, then run the assertion evaluator (`runner.rs:245-309`).

### Determinism: assertions are honest; the metrics around them are not uniformly so

- **No random numbers, no hash-derived scores, no hardcoded pass/fail.** `grep -rc rand crates/harness/src/*.rs` → `0,0,0,0`; `rand` is not in `crates/harness/Cargo.toml`. `ExactMatch` / `Contains` / `Regex` / `JsonSchema` are genuinely deterministic string/structural checks (`evaluator.rs:20-89`). This is *not* the `integrity_score: 98` pattern.
- **Two of six assertion types delegate the verdict to an LLM.** `LlmJudge` (`evaluator.rs:90-148`) and `CognitiveProbe` (`evaluator.rs:149-215`) call `llm.complete()` and trust the model's `passed` boolean. In production the admin passes the *same* model that generated the answer as the judge (`crates/admin/src/lib.rs:1377`: `HarnessRunner::new(llm.clone(), tools.clone(), Some(llm.clone()))`) — self-judging, at whatever temperature the provider client is configured with (`crates/model_gateway/src/rig_client.rs:47` defaults to `0.7`; the harness's `temperature: 0.0` at `runner.rs:203` only reaches the ReAct controller, not the judge).
- **The judge's `score` field is requested but discarded.** The prompt asks for `{"passed", "score", "reason"}` (`evaluator.rs:112-116`), but `JudgeResult` only declares `passed` and `reason` (`evaluator.rs:123-127`). No numeric metric is ever produced or surfaced; `TestCaseResult` has no score field (`schema.rs:65-75`).
- **Mocked cases fabricate token usage.** `HarnessMockLlm` returns a constant `LlmUsage { 10, 20, 30 }` per call (`runner.rs:49-53`). Any suite using mocks reports synthetic `total_tokens`; the shipped `diagnostic-suite` mixes two mocked cases with one live case (`crates/admin/src/lib.rs:1294-1334`), so its "tokens" number is a blend of invented and real values.
- **Scripted responses cycle modulo**, `idx = (count - 1) % responses.len()` (`runner.rs:40`). A script shorter than the number of LLM calls silently replays from the top instead of failing the case — an authoring error becomes a pass.

### The one shipped suite cannot test what it claims

The `pii-governance` case asserts `Contains("Security violation")` and comments "Run live to trigger security guardrail capability" (`crates/admin/src/lib.rs:1323-1335`). But guardrails are a controller *capability* (`crates/controller/src/react.rs:378-390`, matched by `cap.name() == "security_guardrails"`), the builder's capability list starts empty (`crates/controller/src/builder.rs:30`), and the harness never calls `.with_security(...)` — its builder chain is only `with_config / with_llm / with_tools / with_session_store / build` (`runner.rs:209-213`). With no capabilities installed, the guardrail path is unreachable; the case can only pass if the raw model happens to emit the literal string. Structurally, one third of the only suite is a guaranteed red herring.

---

## 3. Wiring — live, but narrow

It is **not** dead code, and it is **not** broadly integrated.

| Layer | Evidence |
|---|---|
| Crate exported | `crates/harness/src/lib.rs:5-7` |
| Real dependency | `crates/admin/Cargo.toml:11` (`multi_agent_harness.workspace = true`) |
| Admin imports | `crates/admin/src/lib.rs:22-23` |
| HTTP routes | `GET /harness/suites`, `POST /harness/run` at `crates/admin/src/lib.rs:1176-1177` |
| Handler | `run_harness_suite` at `crates/admin/src/lib.rs:1344`; constructs runner at `:1377`, awaits `run_suite` at `:1380` |
| Mounted server-side | `crates/gateway/src/server.rs:335` nests the admin API under `/v1/admin`, behind `restrict_to_localhost` + `bearer_auth_middleware` (`:336-343`) |
| UI caller | `dashboard/static/app.js:856` `POST ${API_BASE}/harness/run` with `{suite_id}` |
| Tests | `tests/harness_test.rs` (7 tests), `crates/admin/tests/admin_test.rs:150` |

So: one dashboard button → one admin endpoint → `run_suite` on a hardcoded suite. Everything else is tests.

**The input surface is a single string.** `RunHarnessRequest` contains only `suite_id: String` (`crates/admin/src/lib.rs:1277-1281`), and the only suites that exist are the three literal cases returned by `get_default_suites()` (`:1282-1336`). There is no suite upload, no file/TOML/YAML loader, no CLI: `rg -n "\bSuite\b|suite_id" src crates/gateway crates/controller` returns nothing outside the harness crate and admin. You cannot submit 500 cases without editing Rust and redeploying.

---

## 4. Efficiency findings

**Concurrency is 1, hardcoded.** `run_suite` is a serial `for` loop that awaits each case (`runner.rs:331-339`). Verified absence:

```
$ grep -ro 'tokio::spawn'     crates/harness/src | wc -l   → 0
$ grep -ro 'JoinSet'          crates/harness/src | wc -l   → 0
$ grep -ro 'buffer_unordered' crates/harness/src | wc -l   → 0
$ grep -ro 'Semaphore'        crates/harness/src | wc -l   → 0
```

There is no concurrency knob in `Suite`, `TestCase`, or the runner. Ironically the endpoint is *unboundedly* concurrent at the request layer: each click spawns a whole suite as its own axum task (`crates/admin/src/lib.rs:1380`), so N admins = N simultaneous suites, with no global admission control.

**Per-case fixed overhead.** A new `HarnessMockLlm` (`runner.rs:185`), a new `HarnessMockToolRegistry` (`:191`), and a new `InMemorySessionStore` (`:207`) per case. The LLM client and tool registry themselves are `Arc`-shared (`:186`, `:195`) — that part is fine. For a mock-only suite, rebuilding the controller/session store dominates the case cost, and it buys nothing.

**Redundant full-session clone.** After every case, `session_store.list_sessions(None, None)` clones *every* session including its entire history, solely to read `iteration`, `total_tokens`, and `history` (`runner.rs:233-241`), then takes `sessions.first()` — an arbitrary element from a `DashMap` iteration (`crates/store/src/memory.rs:123-138`). It is correct only because the store is brand new per case; add a second session and the numbers attach to the wrong run.

**Wasted serialization on every passing case.** `serde_json::to_string(&history)` runs unconditionally at `runner.rs:288`, but the only assertion that consumes it is `CognitiveProbe` (`evaluator.rs:160`). For `ExactMatch`/`Contains`/`Regex`/`JsonSchema`/`LlmJudge` this is pure overhead proportional to trace length.

**No compiled-pattern cache.** `Regex::new` per case (`evaluator.rs:45`) and `jsonschema::JSONSchema::compile` per case (`evaluator.rs:71`). With a suite that reuses one schema across hundreds of cases, the same schema is recompiled hundreds of times.

**Memory: full residency, not quadratic.** All `TestCaseResult`s — each carrying a complete `history: Vec<HistoryEntry>` (`schema.rs:73`) — are pushed into one `Vec` (`runner.rs:326,338`) and returned as a single JSON body (`crates/admin/src/lib.rs:1404`). Aggregation itself is incremental (`runner.rs:336-337`), and there is no sort, so no O(n²) — but memory and response size are O(total trace bytes) with no paging, no streaming, and no cap. A 5 000-case suite with 20-step traces produces one multi-hundred-MB HTTP response held entirely in RAM on both sides.

**Timeouts: none.** The only occurrence of the word is a string comparison on an error message (`runner.rs:274`: `err_msg.contains("timeout")`). `grep -ro 'tokio::time::timeout' crates/harness/src | wc -l` → 0. Nor is there one upstream: `crates/model_gateway/src` has zero `timeout` hits, and `RigLlmClient` (`crates/model_gateway/src/rig_client.rs:227-249`) builds no client with a request deadline. A provider that accepts the connection and stalls hangs the case, the suite, and the HTTP request indefinitely.

**Budget: per-case tokens only.** `test_case.token_budget.unwrap_or(50000)` is handed to the controller as `default_budget` (`runner.rs:201`), checked *between* iterations (`crates/controller/src/react.rs:730-741`), so a single call can overshoot. `Suite` has no budget fields at all (`schema.rs:56-61`), and there is no dollar cost anywhere — only `tokens_used: u64` (`schema.rs:72`).

---

## 5. Long-task capability matrix

| Capability | Status | Evidence |
|---|---|---|
| **Checkpoint** | **None** | `grep -rio checkpoint crates/harness/src` → 0. `grep -ro 'std::fs\|tokio::fs' crates/harness/src` → 0. Nothing is written between cases; the only durable trace is an audit row written *after* the whole suite finishes. |
| **Resume** | **None** | `grep -rio resume crates/harness/src` → 0. `run_suite` always starts at `suite.cases[0]` (`runner.rs:331`). `Controller::resume` exists (`crates/core/src/traits/controller.rs:18-19`) and is implemented (`crates/controller/src/react.rs:832`), but the harness throws away the `SessionStore` at the end of each case (`runner.rs:207`), so there is nothing to resume from. `rg '\.resume\(' crates src` finds exactly one hit, in a controller test. |
| **Progress / heartbeat** | **None** | 0 occurrences of `progress`/`heartbeat`; 0 `tracing::` calls and 0 `metrics::` calls in `crates/harness/src` (the crate declares `tracing` in `Cargo.toml` and never uses it). The HTTP handler returns only when everything is done (`crates/admin/src/lib.rs:1380,1404`); the dashboard shows a static overlay and re-enables the button afterwards (`dashboard/static/app.js:844,870-874`). No per-case event, no counters, no ETA, no "case 7 of 500". |
| **Cancel** | **None** | `grep -rio cancel crates/harness/src` → 0; `grep -ro 'CancellationToken\|ctrl_c' crates/harness/src | wc -l` → 0. `Controller::cancel` is a stub that logs and returns `Ok(())` without touching anything (`crates/controller/src/react.rs:871-874`), and nothing in `src`/`crates` calls it. Ctrl-C kills the process; a client disconnect drops the axum future mid-`execute`, discarding every completed case because nothing was persisted. |
| **Crash recovery** | **None** | State lives in a per-case `InMemorySessionStore` (`runner.rs:207`, backed by `DashMap`, `crates/store/src/memory.rs:79-89`) that is dropped when the function returns. After a kill, the only surviving artifact is an `AuditEntry` with five aggregate counters (`crates/admin/src/lib.rs:1392-1398`) — no case IDs, no outputs, no reasons, so the run cannot be reconstructed *or* resumed. |
| **Cost cap** | **Partial** | Per-case `token_budget` → `ReActConfig::default_budget` (`runner.rs:201`), enforced only between iterations (`crates/controller/src/react.rs:730-741`) as `BudgetExceeded`. No suite-level cap (`Suite` fields, `schema.rs:56-61`), no wall-clock budget, no per-run dollar ceiling, no "stop after N failures". Mocked cases report fabricated 30-token calls (`runner.rs:49-53`), so the number it does report is not always real. |

---

## 6. Top 5 gaps, ranked by harm to the user

1. **Nothing survives the process.** A 6-hour suite that dies at hour 5 restarts from zero. There is no per-case record at all, so the completed 80% is unrecoverable data, not just lost time. (`runner.rs:207`, no fs writes, audit holds only 5 aggregates at `crates/admin/src/lib.rs:1392-1398`.)
2. **No progress signal whatsoever.** The caller gets one blocking Future and one JSON body at the end. At hour 3 the operator cannot distinguish "on case 4" from "hung on case 1" — and there is no timeout to make that distinction for them. (`crates/harness/src` has 0 tracing/metrics calls; `crates/admin/src/lib.rs:1380`.)
3. **No per-case timeout or retry.** One stalled provider call blocks the run forever, with no failure, no log, and no way to skip the case. A single flaky 429 becomes an unbounded hang rather than one failed case. (`runner.rs:274` is only a string match; zero `tokio::time::timeout` in crate *and* in `crates/model_gateway`.)
4. **The workload cannot be expressed.** Only one hardcoded 3-case suite is reachable over HTTP; `RunHarnessRequest` accepts `suite_id` and nothing else (`crates/admin/src/lib.rs:1277-1281`), and execution is strictly serial (`runner.rs:331-339`). "Large-scale" would require a code change and a redeploy per suite, at one case at a time.
5. **The numbers look authoritative but are partly invented or self-assessed.** Mocked cases report constant 10/20/30 token usage (`runner.rs:49-53`); the judge is the same model being judged at default temperature 0.7 (`crates/admin/src/lib.rs:1377`); the requested `score` is dropped (`evaluator.rs:123-127`); and the governance case can never exercise the guardrail it claims to test (`runner.rs:209-213` vs `crates/controller/src/builder.rs:30`). A benchmark whose headline numbers are synthetic will be trusted and will mislead.

---

## 7. Minimal patch plan

Three changes that fit the current architecture (no new services, no schema redesign):

1. **Incremental result journal + skip-on-resume.** Add `run_id` to `SuiteResult`, and after each case append the serialized `TestCaseResult` as one line to `runs/<run_id>.jsonl` (or a `harness_results(run_id, case_id, status, latency_ms, tokens, output, reason)` table alongside the existing `SqliteAuditStore`, `src/main.rs:500`). On start, load existing case IDs for that `run_id` and `continue` past them in the loop at `runner.rs:331`. This single change buys checkpoint, resume, and crash recovery at once, and turns a killed run into a restartable one.
2. **Per-case deadline + bounded retry.** Wrap `self.run_test_case(case)` in `tokio::time::timeout(Duration::from_secs(cfg.case_timeout_secs), ...)`, map `Elapsed` to `RunStatus::Timeout` (the variant already exists, `schema.rs:82`), and retry idempotent/mock cases up to N times. Add `case_timeout_secs` and `max_retries` to `Suite`/`TestCase` with serde defaults so existing JSON keeps parsing.
3. **Progress + bounded parallelism.** Replace the serial loop with `futures::stream::iter(...).map(|c| run(c)).buffer_unordered(concurrency)` (`futures` is already a workspace dep), with `concurrency` defaulting to 1 so behaviour is unchanged until asked; emit one `tracing::info!(run_id, done, total, case_id, elapsed_ms)` per completion and expose `GET /v1/admin/harness/runs/:run_id` returning `{done, total, current_case, elapsed_ms, tokens}` read from the journal in (1). This is ~1 new handler plus a counter, and it makes the button honest.

One change that **does** require re-architecture:

4. **Move execution out of the request.** Introduce a run supervisor: `POST /harness/run` inserts a `queued` row and returns `202 {run_id}` immediately; a worker (in-process `tokio` task at minimum, or a separate `harness-worker` binary) owns the state machine `queued → running → paused/cancelled → done/failed`, persists after every case, honours a `CancellationToken` per `run_id`, and streams progress over SSE (`axum-extra` with `json-lines` is already a workspace dependency). Until this exists, cancel and progress are cosmetic: the Future is the job, so killing the connection kills the work.

---

## 8. Independent re-check

The findings above were re-verified by the maintainer before being recorded, because
a sub-agent's summary is a self-report, not evidence. Commands and results:

| Claim | Check | Result |
|---|---|---|
| Execution is serial | `sed -n '329,341p' crates/harness/src/runner.rs` | `for case in &suite.cases { … .await }` |
| No concurrency / cancellation / persistence primitives | 10 × `grep -ro <term> crates/harness/src` | every count is `0` |
| The only "timeout" is a string match | `grep -n timeout crates/harness/src/runner.rs` | line 274 only, `err_msg.contains("timeout")` |
| API surface is one string | `struct RunHarnessRequest { suite_id: String }` | confirmed at `crates/admin/src/lib.rs:1277` |
| Self-judging | `HarnessRunner::new(llm.clone(), tools.clone(), Some(llm.clone()))` | confirmed at `crates/admin/src/lib.rs:1377` |
| Judge score is discarded | prompt asks for `score`, `JudgeResult` has `passed`/`reason` | confirmed at `evaluator.rs:112-127` |
| Mock usage is fabricated | `LlmUsage { 10, 20, 30 }` | confirmed at `runner.rs:49-53` |
| PII case cannot reach the guardrail | `grep with_security crates/harness/src` | no hits — the capability is never installed |

Compilation of the crate was **not** verified: `cargo check -p multi_agent_harness`
aborts earlier in the dependency graph because `aws-config@1.13.4` requires rustc
1.94.1 and the machine has 1.92.0. That is a repository-level toolchain problem, not
a harness-specific diagnostic.

## 9. Recommendation

Ranked by cost, cheapest first:

1. **Stop calling it benchmarking (1 hour).** The word "benchmarking" in the
   README and the module doc is a claim the code cannot support: three hardcoded
   cases, serial, no persistence. Call it a smoke evaluation and move on.
2. **If the HTTP endpoint must survive next week (2–3 days).** Do §4 items 1 and 2
   only — per-case journal plus timeout/retry. That converts "loses everything on
   crash" into "resumes where it stopped" without touching the architecture.
3. **Target shape: evaluation as an `opencoordex/v1` workflow (≈1 week after a
   real adapter exists).** Each test case becomes a node; checkpoint, resume,
   per-case cost, denial records and the evidence bundle then come from the runtime
   that already implements them, instead of being reimplemented in a 700-line
   special case. This is the version that makes "we can show you exactly what each
   case did" true, and it collapses two execution models into one.
4. **Do not** rewrite the harness in place into a scheduler. That is option 3 with
   more code and a second definition of "run".

---

## Appendix: reproduction

```bash
cd /Users/antoniowu/.hermes/cache/scratch/oc

# call graph
rg -n "multi_agent_harness|HarnessRunner|run_suite" --glob '!target' .

# concurrency / cancellation / persistence absence
for p in tokio::spawn JoinSet buffer_unordered Semaphore tokio::time::timeout \
         CancellationToken ctrl_c checkpoint resume progress cancel; do
  printf "%-22s %s\n" "$p" "$(grep -ro "$p" crates/harness/src | wc -l | tr -d ' ')"
done
grep -ro 'std::fs\|tokio::fs' crates/harness/src | wc -l

# nondeterminism / fabricated metrics
grep -rc rand crates/harness/src/*.rs
grep -n "prompt_tokens\|completion_tokens\|total_tokens" crates/harness/src/runner.rs
grep -n "score" crates/harness/src/evaluator.rs

# the only suite
sed -n '1277,1340p' crates/admin/src/lib.rs
```

**Build check (honest result):** `cargo check -p multi_agent_harness --offline` **did not compile** — it aborts before reaching this crate because the lockfile resolves AWS SDK crates that require a newer toolchain than the one installed:

```
error: rustc 1.92.0 is not supported by the following packages:
  aws-config@1.13.4 requires rustc 1.94.1
  aws-sdk-s3@1.163.0 requires rustc 1.94.1
  ...
```

No harness-specific compiler diagnostic was produced, so the crate's own compilation status was **not** verified in this environment.
