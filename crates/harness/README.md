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

## 封印报告（sealed report）：封印即签名

`sealed.rs`：verdict 可导出、可离线校验的证据。`Scheduler` 在 run 到达
terminal 状态时封印（`finish_ok`），`submit` 时只保留各 case 的
`inputs_digest`（内存里也不留客户原文），`GET /api/harness/runs/:id`
附带 `sealed` 字段（旧字段不动，`sealed` 是增量的；该 JSON 本身就是导出
件）。

- **内容**：canonical JSON，`schema`（`opencoordex.harness.sealed_report/v2`）、
  `run_id`、`suite_id`、每 case 的 `id` / `passed` / `score` / `skipped`、
  `inputs_digest` / `outputs_digest`（`sha256:`，对原文逐字节哈希）。
  从不含 prompt 和实际输出原文；`skipped`（journal 命中或 cancel 未起跑）
  的 `outputs_digest` 绑定空串（没有输出），`passed=false`。
- **链头 + 签名**：`prev_hash` 为创世值（`GENESIS`，`sha256:` + 64 个 `0`），
  `head = sha256(canonical_body)`，body 是除 `head` / `signer` / `signature`
  外全部字段的 canonical 形式（键排序、紧凑分隔，与 `spec::canonical` OCJ-1
  同规则）。封印时用 Ed25519 对 `head` 字节签名（复用 `crates/spec/src/sign.rs`
  同一套，不另起密码学依赖）：`signer` 为 hex 公钥（谁签发的信任根），
  `signature` 为 `sign(head_bytes)` 的 hex。签名覆盖 `head`，绝不覆盖自身。
- **校验（默认验签，fail-closed）**：`sealed::verify_report(&report)` 先重算
  canonical + 比对 `head`，再用内嵌 `signer` 验 `signature`，无网络、无平台依赖，
  离线可验。任意一字节改动（verdict、`score`、`id`、任一 digest、`prev_hash`、
  `head`、`signature`）都验不过；digest 字段里塞原文会先倒在格式检查上
  （不是 `sha256:` + 64 位 hex 即拒）；缺签名（`signer`/`signature` 为空）或
  v1 旧报告（无签名字段）直接明确报错，绝不静默通过。
- **信任根 / 公钥分发（离线可验）**：报告自带的 `signer` 只证明“持有私钥者签了”，
  “该信谁”来自带外获得的公钥。流程：封印方公布 `Scheduler::sealing_pubkey()`
 （或 `KeyPair::public_hex()`）——写入运维手册、随版本发布的签名清单、或通过
  已有可信渠道（配置中心只读项、release notes）分发；校验方收到导出 JSON +
  可信公钥后，调用 `sealed::verify_report_with_key(&report, trusted_pubkey)`，
  它先比对 `report.signer == trusted`，再走完整验签。全程只需两件东西
  （JSON + 公钥 hex），无需联网、无需调平台接口。
- **私钥绝不入库**：`Scheduler::new` 生成的 ephemeral key 只活在内存，从不写
  journal / 落盘 / 进报告（报告里只有公钥 hex 和签名 hex）。单测用临时 key
  （`KeyPair::generate()`；`--key demo` 仅演示，见 `crates/spec` 文档，生产禁用）。
- **拒封印**：`seal_*` 在封印后断言 canonical 不含客户原文（长度 ≥ 8 的
  prompt / 输出逐条检查），一旦检出直接返回 `Err`，绝不输出带原文的报告。
- **verify-wasm 下一步（明确未做）**：`crates/verify-wasm` 现只验 `spec::audit`
  事件链（hash 链 + 可选 head pin），没有封印报告验签入口，更没有默认验签。
  下一步是在 wasm 侧新增 `verify_sealed(sealed_json, trusted_pubkey)`（复用
  `sealed::verify_report_with_key` 的逻辑；wasm 验签不需要随机数，现有
  `getrandom/custom` 方案可沿用），并在 `web/index.html` 默认打开验签
  （无有效签名拒绝采信）。本次只改 `crates/harness` + 必要的 spec 接线，
  不碰 wasm / 网关 / controller。
