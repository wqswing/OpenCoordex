# multi_agent_harness

Run agent test suites, grade them, keep the evidence. One case in, one
verdict out — and the report says which verdicts are facts and which are
opinions.

## Layers

```text
runner.rs    compat facade: HarnessRunner::new/run_test_case/run_suite
suite.rs     orchestration: bounded concurrency, resume-skip, aggregation
drive.rs     one case executed (the ONLY module touching the runtime)
assert.rs    deterministic verdicts: bytes, no model, no network, no clock
judge.rs     model verdicts: opinions, labelled (score kept, self-judge flagged)
journal.rs   cases.jsonl append + resume (crash recovery)
progress.rs  start/finish/skip events (default: silence)
scheduler.rs run queue + snapshot/pause/resume/cancel（见下节）
schema.rs    pure data: Suite, TestCase, results, SuiteRunConfig
```

Depend only downwards. `suite.rs` never touches the controller; `drive.rs`
never decides a verdict.

## Guarantees

- **Same input order out.** Concurrency changes timing, never the report:
  case N is always at index N.
- **Skipped is not passed.** A case the journal already holds is not re-run
  and not counted as a pass; `skipped_cases` says how many.
- **Deterministic verdicts need no model.** `ExactMatch` / `Contains` /
  `Regex` / `JsonSchema` run on bytes. Compiled patterns are cached.
- **Model verdicts are labelled.** `score` is kept (it used to be parsed and
  dropped). `self_judged: Some(true)` means the judge was the same client
  that generated the answer.
- **A deadline is enforced.** Default 300 s per case; exceeding it records
  `Timeout` instead of hanging the suite. `0` disables it (not recommended
  for suites that touch the network).
- **Guardrail interception is an answer, not a crash.** A run blocked with
  `Security violation: ...` keeps flowing so the assertion can confirm the
  refusal; a wrong refusal still fails at the verdict stage.

## Not here

- 单进程内多 run 由 scheduler 排队执行（三种队列，见下节）。仍无多租户隔离，仍无跨进程恢复：进程退出后内存中的
  run 记录即丢失，剩下的只有 journal 落盘的按 case 结果（`journal.rs:15-34`）。
- No dashboard. Progress is a callback (`progress::tracing_callback()` for
  server logs); the report is the JSON return value.
- Durability is the journal, not a supervisor: one JSON line per finished
  case, malformed tail lines ignored on resume.

## Wiring a guardrail

```rust
let runner = HarnessRunner::new(llm, tools, judge)
    .with_security(Arc::new(PiiScanner::new()))
    .with_progress(multi_agent_harness::progress::tracing_callback());
```

Without `with_security`, guardrail-gated assertions cannot pass — correctly,
because nothing was guarding.

## Resume

```rust
let config = SuiteRunConfig {
    concurrency: 4,
    case_timeout_secs: 120,
    journal_dir: Some("runs/nightly".into()),
};
let runner = HarnessRunner::new(llm, tools, judge).with_config(config);
```

Kill the process at case 400 of 500 and re-run: the first 400 are skipped,
the suite continues at 401. The journal is append-only; two writers to one
directory is not supported.

## Scheduler

`Scheduler::new(kind, max_runs)` 是同步构造；`submit(SubmitRequest)` 是
async，返回 `run_id`，之后用 `snapshot()` 轮询进度。三种队列语义：
`QueueKind::{Fifo, Priority, Delayed}`。run 状态机：
`RunState::{Queued, Running, Paused, Done, Failed(String), Cancelled}`，
用 `snapshot` / `pause` / `resume` / `cancel` 驱动。跑完后 `result()`
取完整 `SuiteResult`。

`Scheduler::new(kind, max_runs)` 是同步构造；`submit(SubmitRequest)` 是
async，返回 `run_id`，之后用 `snapshot()` 轮询进度。三种队列语义：
`QueueKind::{Fifo, Priority, Delayed}`。run 状态机：
`RunState::{Queued, Running, Paused, Done, Failed(String), Cancelled}`，
用 `snapshot` / `pause` / `resume` / `cancel` 驱动。

- **case 边界语义**：`pause` / `cancel` 只在 case 边界生效，在飞的 case
  会跑完，不会被杀。`resume` 从下一个未完成 case 继续。case 级暂停原语见
  `control.rs`（`RunControl::pause/resume/cancel/wait_if_paused`），suite
  播每个 case 前查它，scheduler 每个 run 配一个独立的。
- **还没启动也能停**：`cancel` 一个还在排队的 run 会把它移出队列并直接标
  `Cancelled`；`pause` 一个排队的 run 显示 `Paused`（不会静默启动），
  `resume` 把它放回 `Queued`。dispatcher 的等待能被这三个动作唤醒，不会
  睡过头。
- **HTTP 入口**：admin 平面 `POST /api/harness/runs`（202 + `run_id`）、
  `GET /api/harness/runs/:id`（snapshot；跑完附 verdict 摘要 `report`）、
  `POST .../pause|resume|cancel`。三个队列各一个 scheduler
 （`HarnessSchedulers`，每种最多 2 个并发 run），未知 `queue` 名直接 400，
  旧同步路由原样保留。
- **默认 journal**：async 提交默认 journal 落 temp 目录，crash 后可按
  case resume；目录语义与同步路径一致（`journal.rs:15-34`，
  `suite.rs:45-58`）。
- **内存边界**：async 结果保存在进程内记录里，大 suite 注意内存占用；
  进程退出即丢失，无跨进程恢复。

## 封印报告（sealed report）

`sealed.rs`：verdict 可导出、可离线校验的证据。`Scheduler` 在 run 到达
terminal 状态时封印（`finish_ok`），`submit` 时只保留各 case 的
`inputs_digest`（内存里也不留客户原文），`GET /api/harness/runs/:id`
附带 `sealed` 字段（旧字段不动，`sealed` 是增量的；该 JSON 本身就是导出
件）。

- **内容**：canonical JSON，`schema`（`opencoordex.harness.sealed_report/v1`）、
  `run_id`、`suite_id`、每 case 的 `id` / `passed` / `score` / `skipped`、
  `inputs_digest` / `outputs_digest`（`sha256:`，对原文逐字节哈希）。
  从不含 prompt 和实际输出原文；`skipped`（journal 命中或 cancel 未起跑）
  的 `outputs_digest` 绑定空串（没有输出），`passed=false`。
- **链头**：`prev_hash` 为创世值（`GENESIS`，`sha256:` + 64 个 `0`），
  `head = sha256(canonical_body)`，body 是除 `head` 外全部字段的 canonical
  形式（键排序、紧凑分隔，与 `spec::canonical` OCJ-1 同规则）。
- **校验**：`sealed::verify_report(&report)` 只重算 canonical + 比对
  `head`，无网络、无平台依赖，离线可验。任意一字节改动（verdict、`score`、
  `id`、任一 digest、`prev_hash`）都验不过；digest 字段里塞原文会先倒在
  格式检查上（不是 `sha256:` + 64 位 hex 即拒）。
- **拒封印**：`seal_*` 在封印后断言 canonical 不含客户原文（长度 ≥ 8 的
  prompt / 输出逐条检查），一旦检出直接返回 `Err`，绝不输出带原文的报告。
- **完整性，不防抵赖**：只有哈希，没有签名——能证明“被改过”，不能证明
  “谁封的”。`crates/spec` 侧已有 `sign.rs`（`ed25519-dalek`，见
  `crates/spec/Cargo.toml`）；harness 为避免引入新的密码学依赖暂只做哈希
  完整性，ed25519 签名是下一步（届时复用同一 crate，给 `head` 加签）。
