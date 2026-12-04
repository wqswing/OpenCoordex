# OTel GenAI 对齐：版本 pin、映射与 live 导出

本文是 OTel GenAI 语义约定对齐第一步的记录：`crates/spec/src/otel.rs`
的映射已对齐到 pin 版本，`src/genai_otel.rs` 提供了最小可用的 OTLP
导出管道。约束：`crates/gateway/src/server.rs` 不动（另一路在改），
导出接线只在 `src/main.rs` 初始化处 + 新模块。

## 1. 版本 pin 与对应表

| OpenCoordex | `semantic-conventions-genai` | 核心 `semantic-conventions` | 约定成熟度 |
|---|---|---|---|
| workspace `1.2.0` / `opencoordex-spec` `0.3.x` | **v0.1.0**（2026-11-21） | v1.45.0 | GenAI 自有属性全 Development，零 Stable |

代码里的 pin：`opencoordex_spec::otel::GENAI_SEMCONV_VERSION`
（`src/genai_otel.rs::GENAI_SEMCONV_VERSION` 系同一常量的转引，
单点来源）。测试 `semconv_version_pin_is_declared` 与
`version_pin_matches_spec_crate` 把 pin 锁死：升级约定必须同步改
doc、常量与测试，否则 CI 变红。

### 为什么是 v0.1.0

1. **搬家后第一个正式 release。** 2026-06-12 随核心仓 v1.42.0，
   `gen_ai.*` / `openai.*` / `mcp.*` 整体迁出到独立仓
   `open-telemetry/semantic-conventions-genai`，主仓内原 key 标记
   deprecated。v0.1.0（2026-11-21）是独立仓的第一个 tag，是搬家后
   最早的稳定参照点；任何更老的版本都是带已废弃命名的搬家前快照。
2. **上游仍在 Development，pin 是防腐手段。** 第三方清点（2026-12-03）
   显示 GenAI 注册表内 Development 2,589、RC 6、Stable 297——Stable
   全是从核心约定借来的通用属性，GenAI 自有属性零 Stable；稳定化
   第一波（issue #511）仍在进行。名字还可能变，现在 pin + 双读
   transform（新名优先、旧名兼容），下次上游改名就是机械升级，
   而不是"同名不同义"的链上证据污染。
3. **它已经包含了使我们旧 key 过时的改名。** 主要是
   `gen_ai.system` → `gen_ai.provider.name`。现在对齐是去掉一个
   已知错误的命名，而不是提前跟进未定案的命名。

参考：`docs/reviews/observability-outlook.md` §1（进入企业可观测栈
的门票判断即出自该报告 §5 拼图 2）。

## 2. 属性映射（Event ↔ v0.1.0）

导出为 inference span（`gen_ai.operation.name = "chat"`：每个审计节点
即一次模型调用）。只覆盖推理调用层；agent/tool 两层 span 名称仍在
上游稳定波中，**刻意不定**，审计专有字段继续走 `opencoordex.*`
保留命名空间（见 §4 未做事项）。

| Event 字段 | 导出属性（v0.1.0） | 旧名 / 状态 |
|---|---|---|
| —（固定值 `chat`） | `gen_ai.operation.name`（Required） | 新增 |
| `provider` | `gen_ai.provider.name`（Required） | `gen_ai.system` 已废弃；导出侧双写（deprecated duplicate），导入侧新名优先、旧名回退 |
| `model` | `gen_ai.request.model` | 不变（仍 canonical） |
| `model` | `gen_ai.response.model`（Recommended 镜像） | 新增 |
| `tokens_in` / `tokens_out` | `gen_ai.usage.input_tokens` / `gen_ai.usage.output_tokens` | 不变（inference span 上仍 canonical；`>0` 才发） |
| `run_id` | `gen_ai.conversation.id` | 新增（run 即 session 键） |
| `node_id`/`status`/`hash`/`workflow_id`/`workflow_digest`/`decision` | `opencoordex.*` | 保留命名空间，不抢占上游命名 |
| — | span kind `CLIENT`（3） | 原为 `INTERNAL`（1），按 inference 约定改 |

两个刻意偏离（均有注释说明）：

- span 名保持 `opencoordex.{node_id}`，而非推荐的 `{operation} {model}`——
  审计时间线需要按节点寻址，operation/model 走属性携带。
- `gen_ai.response.id` 不发——Event 没有 response id 字段，不编造。

## 3. 最小 OTLP 导出管道

- 传输层复用 `multi_agent_governance::configure_tracing` 的 OTLP/gRPC
  exporter（`OTEL_EXPORTER_OTLP_ENDPOINT`），标准 collector（Jaeger /
  Tempo / Datadog / otelcol）直接可收。
- `src/genai_otel.rs::GenAiTelemetry` 负责三件事：启动时可达性探测、
  按 pin 版本构造 span 属性（含 model、token、trace_id）、collector
  缺失时显式降级。
- `src/main.rs` 初始化处仅两行：`from_env()` + `report_status()`；
  Ready 时另发一个 `opencoordex.startup` 心跳 span（只带版本与 endpoint
  属性，不伪造推理数据），给 collector 验证一个可查找的锚点。

### 降级契约（绝不静默）

| 状态 | 触发条件 | 行为 |
|---|---|---|
| `NoEndpoint` | 变量未设或为空 | warn 日志 + 每次 emit 返回 `Dropped` 并累计计数 |
| `Unreachable` | 已配置但 TCP 探不通 | error 日志 + 同上计数丢弃 |
| `Ready` | 探通 | span 经 OTLP 层导出，计数 `emitted` |

计数器（`emitted` / `dropped`）单调递增、进程内可查；探针只是
500ms 的 TCP connect，不是健康检查——collector 后续挂掉走 exporter
自身错误日志，本模块继续如实计数自己经手的部分。

## 4. 未做事项（刻意）

- agent 调用 / tool 执行两层 span 未冻结为上游名（等 #511 第一波落定；
  先用 `opencoordex.*` 备用属性，不抢占上游命名）。
- per-request 的 live emission 未接入网关调用路径（`server.rs` 冻结中，
  属另一路工作；本模块 API 已就绪）。
- `gen_ai.response.id`、`gen_ai.response.finish_reasons` 等推荐属性无
  数据源，不编造。

## 5. 验证

```bash
cd /tmp/ocx-e2 && git checkout dev   # 本分支副本，只改此处，不 push
cargo +1.94.1 test --offline -p opencoordex-spec --lib otel
cargo +1.94.1 test --offline --bin opencoordex genai
cargo +1.94.1 clippy --offline -p opencoordex-spec -p opencoordex --all-targets -- -D warnings
rustfmt --edition 2021 --check crates/spec/src/otel.rs src/genai_otel.rs src/main.rs
```

collector 实收验证（二选一）：本地起 otelcol（OTLP/gRPC 4317），
`OTEL_EXPORTER_OTLP_ENDPOINT=http://localhost:4317` 启动服务，在
collector 侧查找 `opencoordex.startup` 心跳与
`gen_ai.client.inference` span，核对 `gen_ai.provider.name` /
`gen_ai.usage.*` / `trace_id`；或把变量拔掉启动，看 warn 日志与
drop 计数（见 `missing_endpoint_degrades_explicitly` 同款行为）。
