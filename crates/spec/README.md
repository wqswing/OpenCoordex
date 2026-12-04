# opencoordex-spec — `ocx-spec`

`opencoordex/v1` 工作流的参考实现，一个二进制解决四件事：**校验**一份 SOP 写得对不对、**规划**它的执行波次、用确定性 mock **跑一遍**、并产出一条可以交给第三方复核的**审计链**（哈希链 + Ed25519 签名 + 锚定日志）。无异步运行时、无数据库、无服务端依赖，离线笔记本和 CI 上都能跑。

平台定位：**单进程可交付的编排内核**。工作流（DAG / SOP）是产品；客户端是弱客户端（不需要常驻 agent 或本地运行时）；集成保持开放；**暂不做多租户**。

## 不包含什么

- **默认不调用真实模型**。不传 `--endpoint` 时，每个 task 的输出由 `(seed, node_id, uses)` 的哈希生成，只用来驱动分支。传了 `--endpoint --api-key-env` 才走真实 OpenAI 兼容端点（见 Live mode），失败即中止，不回落 mock。
- **`loop` 会真的执行**。`over` 只求值一次，必须是 JSON 数组且长度不超过 `maxIterations`；否则节点以 `status=failed` 中止（`loop_over_not_a_list` / `loop_exceeds_max_iterations`），绝不静默截断。body 每轮按依赖顺序跑一次，事件带 `attempt = iteration + 1`，表达式里可引用 `item` / `index`。
- **重试、补偿、预算都执行**。`retries` 按 `retryOn` 过滤（`business` 永不重试），每次尝试一条事件；`onError: compensate:<id>` 跑一次补偿并写一条 `status=compensated` 事件，再沿补偿节点的 `next` 走；`--max-usd` 在每次 task 累加后检查，超限写 `budget_exhausted` 并中止。gate 仍由 `--gate` 立即给出 mock 决策（没有真实审批等待）。
- **没有调度器、队列、持久化、多租户、RBAC、Web UI**。
- **不做合规结论**。它产出证据，不替审计师判断。

## Durability (opt-in)

The runner is in-memory by default: events are written when the run returns,
which keeps `run` reproducible and the hot path free of I/O. `--journal` bolts
durability on from the outside, without changing the event schema:

```bash
ocx-spec run workflow.yaml --seed 2 --journal runs/j --out runs/j      # append as it goes
ocx-spec run workflow.yaml --seed 2 --resume runs/j  --out runs/j      # continue after a crash
```

- `journal/events.jsonl` — one sealed event per line, flushed as produced;
- `journal/state.jsonl` — one line per finished node with its output, so a
  resumed run can rebuild the expression context without re-executing.

**A resumed run reproduces the uninterrupted chain byte for byte**, head hash
included — `tests/journal.rs` asserts exactly that by cutting a journal to four
lines and resuming it. Anything weaker would make "resume" a second, subtly
different execution model.

Refusals, all deliberate: a journal from a different workflow is rejected (the
chain would splice two histories), a prefix whose chain does not verify is
rejected, and workflows containing `loop` nodes are refused because iterations
are not individually identifiable in the journal. A node that was mid-flight is
re-executed — at-least-once, never "probably done".

## Live mode

`run` is a deterministic mock runner by default. Three flags switch `task`
nodes to a real OpenAI-compatible chat endpoint; everything else (gates, joins,
terminals, the audit chain) behaves exactly as before.

```bash
export OPENAI_API_KEY=...            # a local gateway works the same way
ocx-spec run workflow.yaml \
  --endpoint http://127.0.0.1:8080/v1 \
  --api-key-env OPENAI_API_KEY \
  --live-model gpt-4o=my-deployment
```

- **HTTP only.** The built-in client speaks HTTP/1.1 over `std::net::TcpStream`
  — no TLS, no redirects, no keep-alive. An `https://` endpoint is refused with
  `https endpoint not supported by the builtin client; use a local proxy`.
  Terminate TLS in a sidecar (or an auth proxy) and point `--endpoint` at it.
- **Keys come from the environment only.** `--api-key-env` names a variable;
  there is no `--api-key` flag and a key-shaped value is rejected. A missing or
  empty variable exits 2 before any request. The key is never printed, logged,
  or written into an audit event, and any server error body is scrubbed before
  it is shown.
- **Fail-closed.** A refused connection, timeout, non-200 status, malformed
  JSON, or a body missing `choices[0].message.content` /
  `usage.prompt_tokens` / `usage.completion_tokens` aborts the run with a
  non-zero exit. There is **no fallback to mock output**: a quiet fallback
  would make the audit trail claim something that never happened.
- **What the event records.** `tokens_in` / `tokens_out` and `cost_usd` come
  from the response's `usage`; the node `note` is `live:<model>`, where
  `<model>` is the deployment name actually sent (after `--live-model`).
  `model` stays the canonical priced model (`gpt-4o`, …) so `cost` still
  reconciles. Live outputs contain only `text` / `value` / `ok` / `model` —
  fields such as `risk` or `amount` do not exist, so a downstream condition
  that reads them will not match.

`--live-model model=deployment` is repeatable. The left side is the canonical
model named by the tier (`gpt-4o`, `gpt-4o-mini`, `claude-sonnet`); the right
side is what the endpoint expects. Without a mapping the model is sent
unchanged.

Only `task` nodes call the provider. `gate` decisions remain policy-driven and
`loop` is still refused rather than faked.

## 快速开始

在仓库根目录执行（输出落在 `crates/spec/runs/demo/`）：

```bash
cd crates/spec && cargo build && export PATH="$PWD/target/debug:$PATH"
ocx-spec check ../../docs/spec/examples/vendor-onboarding.yaml
ocx-spec run  ../../docs/spec/examples/vendor-onboarding.yaml --seed 2 --key demo --out runs/demo
```

第三条命令的末尾应是 `chain: OK`、`terminals reached: ["approved"]`。六步走完（含篡改检测）的完整版见 [`docs/QUICKSTART.md`](../../docs/QUICKSTART.md)。

## 命令

| 命令 | 做什么 | 它证明了什么 |
|---|---|---|
| `check <file>...` | 解析 + 静态校验，errors 非零退出 | 文件符合 spec 的形状、图规则与控制约束；多个文件一起查 |
| `plan <file>` | 拓扑分层，打印执行波次 | 哪些节点可并行、join 在哪会合；不执行任何东西 |
| `digest <file>` | 打印规范化后的 SHA-256 | 这一份**定义**的指纹（`version` 给人看，`digest` 给审计看） |
| `run <file> [--seed N] [--gate approve\|reject\|alternate] [--out DIR] [--key <hex\|demo>] [--deny-egress] [--allow-data-classes a,b] [--require-approval-for e1,e2] [--integrations DIR] [--require-residency eu] [--fail node[@attempt]]... [--max-usd USD] [--endpoint URL --api-key-env VAR --live-model m=name] [--journal DIR | --resume DIR]` | 确定性 mock 执行 | 从 `start` 到 terminal 的真实控制流（含重试、补偿、loop），每次尝试一条已封印的审计事件；`--fail` 注入 transient 故障，`--max-usd` 强制预算中止，`--integrations` 让定价与选路来自 manifest，`--require-residency` 拒绝无该属地 provider 的模型 |
| `demo [--json]` | 一条命令跑完整个治理故事：内嵌示例、临时目录里 check → run → verify → 篡改 → 截断 | 链能发现篡改、签名绑定作者、head 固定尾部；同时演示没有 head.txt 时截断不可见、mock 输出不代表语义质量 |
| `verify <events.jsonl> [head-file] [--pubkey <hex>] [--anchors <file>]` | 校验链 / 签名 / head / 锚点 | 文件自洽、作者持私钥、head 曾被发布；缺省只查哈希链 |
| `trace <events.jsonl>` | 逐节点时间线 | 事件的顺序、状态、耗时视图（给人读） |
| `cost <events.jsonl>` | 按模型对账 | 记录的 cost 与内置价目表一致（>1% 漂移或未知模型即失败） |
| `anchor <events.jsonl> [--store anchors.jsonl] [--key <hex\|demo>]` | 把 head 追加进锚定日志 | 该 head 在 `anchored_at` 之前已写入日志，且日志自身未被插入 |
| `prove <events.jsonl> [--out DIR] [--pubkey <hex>] [--anchors <file>]` | 打第三方证据包 | 把 events / head / 公钥 / 复核命令装进一个目录 |
| `keygen` | 打印一对新 Ed25519 密钥 | —（公钥交给复核方，私钥离线保管） |
| `pubkey <hex\|demo>` | 从私钥推导公钥 | 复核方只需要这个值，不需要信任平台 |
| `diff <before> <after> [--check]` | 两版工作流的语义差异 | 改了哪些节点/边/审批人/策略，哪些属于**削弱控制**（`[BREAKING]`）；`--check` 有变更即非零退出 |
| `providers <dir>` | 列出集成清单里的 provider / 工具 / 出口与模型 | 部署到底声明了哪些集成、每个模型什么价、有没有重复 id 或坏 manifest（有则非零退出） |
| `import <trace.json> [--out DIR] [--key]` | OTLP trace → 审计链 | 把**别人的**运行封存成可验证证据；证明的是"文件自导入起没变过"，不是"trace 是真的" |
| `export <events.jsonl> [--out FILE]` | 审计链 → OTLP spans | 同一批事件出现在你的 Jaeger / Tempo 里，和别的 trace 排在同一条时间线 |

`--key demo` 使用固定种子（`sign.rs` 的 `DEMO_SEED = [7u8; 32]`），**只能用于演示**。

## 它证明了什么，没证明什么

| 声明 | 由什么支撑 | 它没有证明什么 |
|---|---|---|
| 哈希链 | `verify events.jsonl` 通过 → 文件内部自洽、顺序未变 | 能改写整份文件的人可以重算全部哈希；链本身不证明作者，也不能发现尾部被删 |
| 尾部未截断 | `verify events.jsonl head.txt` 通过 → head 与事件数都对得上 | head 文件本身没有时间戳；head 与 events 一起被换掉时无效 |
| 事件作者 | `verify --pubkey <hex>` 通过 → 每条事件都由该私钥签过 | 不证明私钥保管合规、不证明签署时刻、不证明内容为真 |
| head 存在时间 | `verify --anchors anchors.jsonl` 通过 → 该 head 在 `anchored_at` 之前已写入日志 | 锚定日志被整体替换无法发现；`anchored_at` 取自本机时钟，不是可信时间戳 |
| 定义合规 | `check` 返回 0 error → 形状（未知字段即报错）、图（悬挂边 / 不可达 / 无终态 / 无主循环）、控制（gate 有审批人、task 有 effects、loop 有上限）成立 | **不证明业务规则正确、分支条件写得对、工具会成功** |
| 可复现 | 同 `(workflow, seed, fail list)` → 逐字节相同的 `events.jsonl`，控制流（分支 / 会合 / gate 决策 / 重试 / 补偿 / 迭代 / 终态）确定 | **mock 输出不代表语义质量**：`risk=0.12` 不是一次真的风险评估 |
| 成本 | `cost` 中 `recomputed == stored`，且与内置价目表（USD / 1M tokens，带 `price_version`）一致 | 不证明 token 计数真实、不证明供应商账单正确 |
| 定义指纹 | 两个独立实现对同一文件给出同一个 `sha256:`（OCJ-1 规范化；裸指数写法会被直接拒绝） | 只证明"这份定义未被改动"；不证明定义本身合理 |

一句话：**哈希链只证自洽，签名只证作者，锚定只证存在时间，mock 只证控制流。** 三层要一起用，单独任何一层都是更弱的声明。

## 模块结构

| 文件 | 一句话 |
|---|---|
| `src/lib.rs` | 文档模型（`Workflow` / `Node` / `Edge`）、YAML/JSON 解析、静态校验、`digest`、拓扑 `plan` |
| `src/audit.rs` | `Event` 结构、哈希链封印与 `verify_chain`、JSONL 读写、`verify_signatures` |
| `src/exec.rs` | 确定性 mock 运行时：队列调度、join 会合、gate 策略、retry / compensation / loop / 预算 |
| `src/expr.rs` | 边条件的最小表达式求值器（无函数调用、无括号、无算术） |
| `src/sign.rs` | Ed25519 密钥、签名与验签、`demo` 固定种子 |
| `src/anchor.rs` | append-only 锚定日志：自身成链、可签名、可校验 |
| `src/pricing.rs` | 唯一价目表（USD / 1M tokens）、ledger 汇总与漂移对账 |
| `src/canonical.rs` | OCJ-1 规范化 JSON：键排序、紧凑分隔符、定点小数（digest 与哈希链共用） |
| `src/manifest.rs` | 集成清单：6 类集成（模型/工具/数据源/触发器/出口/身份源）的解析与校验 |
| `src/egress.rs` | 出网与数据边界判定：数据等级 + 副作用 + 属地 → Allow / RequireApproval / Deny（默认拒绝） |
| `src/replay.rs` | 重放校验：用同一 seed 重跑，逐条比对事件，定位第一处分歧 |
| `src/diff.rs` | 两版工作流的语义 diff，标记削弱控制的变更 |
| `src/bin/ocx-spec.rs` | CLI：子命令解析、人读输出、退出码 |

## 已知问题

- **`loop` 的 `over` 取不到运行输入**：`run` 没有 `--input`，`over` 只能是字面量列表或已有节点输出；`inputs.*` 解析为 null 会 fail closed（`loop_over_not_a_list`），不会猜。
- **重试的 backoff 只推进 mock 时钟**：`backoff` 是 `fixed` / `linear` / `exponential` 策略，mock 不 sleep；事件里的 `started_at` 会按策略前移，保证确定性。
- **`manifest` 接到了定价与选路，没接到适配器**：`--integrations <dir>` 让 run 按 manifest 选 provider（`--require-residency eu` 强制属地），但 `protocol` 目前只是声明，运行时还没有真正的 openai / anthropic / mcp 适配器。
- **`egress` 的默认策略是放行的**：`run` 默认不限制出网（否则自带示例全跑不动）。要演示治理，显式收紧：
  `--deny-egress`、`--allow-data-classes public,internal`、`--require-approval-for write_external`。真实部署不应依赖默认值。

已修复（曾出现在本文档里）：
- 浮点 1 ULP 问题：`serde_json` 启用 `float_roundtrip`，并新增 `tests/roundtrip.rs`（seed 0–20 逐字节回读 + 签名回读）。撤掉该 feature 测试即红。
- digest 跨实现分歧：改为 OCJ-1，并**拒绝裸指数写法**（`1e21` 在 YAML 1.1 是字符串、YAML 1.2 是浮点）。
- CLI 版本号与 `Cargo.toml` 不一致：统一为 `0.2.0`。
- **`effects` / `dataClass` 只是声明**：`exec` 现在在 task 执行前调用 `egress::decide`，拒绝即中止并写入 `status=denied` 的审计事件（`tests/enforcement.rs` 锁定）。

## License

Apache-2.0. The full text is in [`LICENSES/Apache-2.0.txt`](../../LICENSES/Apache-2.0.txt).
For why this layer is permissive while the platform layer is AGPL-3.0-only, see
[`LICENSING.md`](../../LICENSING.md).
