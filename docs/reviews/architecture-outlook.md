# 架构路线推演：Agent 运行时五年走向 vs OpenCoordex 位置

- Commit: `ffab762`（dev，2026-12-04 只读分析，未改代码）
- 工作区版本：`Cargo.toml` workspace `1.2.0`
- 方法：本地 12 个 crates + `src/main.rs` 静态分析，对照 5 条外部路线的公开资料研判。外部事实均附 URL + 访问日期；拿不准的写"未能核实"。

## 1. OpenCoordex 现状速览（dev）

分层 L0–L4 + L-M 与 Core，单进程单二进制，离线优先：

- **网关（L0, `crates/gateway`）**：Axum，路由含 `/v1/chat/completions`（OpenAI 兼容，`src/server.rs:360`）、`/v1/chat`、`/v1/approve/:request_id`、`/v1/admin/routing/*`（simulate/publish/promote/rollback/audits）；语义缓存（`SemanticCache`，`server.rs:30,1275`）、幂等存储（`IdempotencyStore`，`server.rs:100`）。鉴权 `crates/gateway/src/auth.rs`：IdP JWT（HMAC 本地 / JWKS 生产），配置缺失则启动失败、无 token 记 401、基础设施不可用记 503——fail-closed。
- **控制器（L1, `crates/controller`）**：ReAct 循环 + `AgentCapability`（Security/Memory/Planning），lane 调度（session lane + global lane），`persistence.rs` 为内存会话存储。
- **Harness（`crates/harness`）**：assert/judge/drive/suite/journal/progress/scheduler/sealed 分层（`README.md:7-19`）；`Scheduler::new` 同步构造、`submit` 异步返回 run_id、三队列 `QueueKind::{Fifo, Priority, Delayed}`（`scheduler.rs:43-49`），暂停/取消只在 case 边界生效（`scheduler.rs:20`）；journal 为 `cases.jsonl` 按 case 追加 + resume-skip，README 自述"仍无多租户隔离，仍无跨进程恢复"（`README.md:44-45`）。
- **Store（L3, `crates/store`）**：Artifact/Session/Memory 三件套，S3/Redis/Qdrant 均为可选后端，默认内存；隔离仅 `NamespacedArtifactStore` 前缀隔离（`isolation.rs:13-32`），无租户级鉴权/RLS。
- **治理（L4, `crates/governance`）**：`approval.rs:249` 超时 auto-deny；`AutoApproveGate` 仅开发模式；审计/预算/RBAC/加密俱全。
- **Spec 工具链（`crates/spec`, `ocx-spec`）**：SOP 校验→规划→确定性 mock 跑→审计链（哈希链 + Ed25519 + 锚定）；默认内存执行，`--journal/--resume` 外挂持久化（`events.jsonl` + `state.jsonl`，`journal.rs:8-26`）；恢复要求同 workflow digest、`loop` 拒绝恢复、中途节点 at-least-once 重跑。Live 模式仅 HTTP/1.1 明文、`--api-key-env` 取 key（`README.md:55-60`）。

定位吻合："单进程可交付的编排内核" + "可审计执行"，见 `crates/spec/README.md:4-5`。

## 2. 五条路线研判（12–24 个月：主流 vs niche）

### R1. Durable execution / 工作流持久化 → 主流（企业长任务侧）

- 证据：Temporal 的 OpenAI Agents SDK 集成于 2026-03-23 GA，模型调用走 Activity、回放不重复，文档更新至 2026-12-01/02（https://temporal.io/blog/announcing-openai-agents-sdk-integration ；https://docs.temporal.io/develop/python/integrations/openai-agents ，访问日期 2026-12-04）。LangGraph 把 checkpointing 列为 persistence/HITL/容错的前提，并提供 `exit/async/sync` 三档 durability 模式（https://docs.langchain.com/oss/python/langgraph/checkpointers ；https://www.langchain.com/blog/building-langgraph ，访问日期 2026-12-04）。DBOS 走"library + Postgres 无编排服务器"路线，Restate 走单二进制日志路线（http://varcore.dev/blog/durable-execution-temporal-restate-and-dbos-compared/ ，访问日期 2026-12-04；具体版本号未能核实，以官方 release 页为准）。
- 判断：**主流**。长任务 + 崩溃恢复 + 审批等待是企业刚需；分歧只在形态（server / library / checkpoint 文件），不在要不要。
- OpenCoordex 位置：**半占住**。journal（harness case 级、spec node 级）+ 三队列调度已解决"同一进程内断点续跑"；缺的是**跨进程 step 级恢复**（已知边界，不投）与**审批等待期的持久化挂起**（可投，见 §4）。

### R2. 单二进制边缘部署 → stays niche（但对我们是护城河）

- 证据：Rust 单二进制 + SQLite/WAL 本地优先是一类真实存在但小众的形态，如个人 agent 记忆引擎（https://github.com/gambletan/cortex ，访问日期 2026-12-04）、单文件 MCP 记忆服务（https://github.com/abankowski/mcpmem ，访问日期 2026-12-04）、单二进制 agent runtime（https://github.com/maximarhipkin/ferrule ，访问日期 2026-12-04）。star 数均为小量级（具体数字未能核实，不引用）。
- 判断：**niche**。企业主流仍是容器/K8s + 云网关；单二进制赢在离线、交付、审计自包含，输在弹性伸缩与多租户。
- OpenCoordex 位置：**已占住**。单进程、默认内存/S3-Redis 可选、`ocx-spec` 无运行时依赖离线可跑，正是这条 niche 的企业版表达（可审计 + 审批 fail-closed 是差异化）。守住即可，不必追 K8s operator。

### R3. 网关中介模式（OpenAI 兼容 + 策略控制面）→ 主流

- 证据：Gartner《Market Guide for AI Gateways》发布于 2025-10-13，定义网关为应用与 AI 服务之间的"central control plane"，预测到 2028 年 70% 多模态应用团队采用（2025 年为 25%）（https://www.gartner.com/en/documents/7051698 ；转述见 https://www.truefoundry.com/blog/building-the-enterprise-ai-control-plane-gartner-r-insights-and-truefoundrys-approach ，访问日期 2026-12-04）。LiteLLM（100+ 模型、OpenAI 兼容）与 Portkey（250+ LLM）格局、Kong 2025-07-07 性能对比（https://konghq.com/blog/engineering/ai-gateway-benchmark-kong-ai-gateway-portkey-litellm ，访问日期 2026-12-04；数字细节以原文为准）。
- 判断：**主流，且已是采购项**。路由/回退/预算/审计/可观测是平台团队的共同语言。
- OpenCoordex 位置：**已占住核心，缺厚度**。OpenAI 兼容端点 + 语义缓存 + 路由 simulate/publish + JWT + 幂等 + 审计链，骨架齐全；与 LiteLLM/Portkey 比，缺的是**按 key/团队的预算配额与限流**和**网关级可观测导出**（已有 tracing/metrics，可加厚，见 §4）。

### R4. 长任务人机协同（HITL 审批）→ 主流

- 证据：OpenAI Agents SDK 把 `needs_approval` 做成一等公民（fail-closed：参数不可检视则强制人工审批），`RunState` 可序列化、支持"存库—稍后恢复"（https://openai.github.io/openai-agents-python/human_in_the_loop/ ，访问日期 2026-12-04）。LangGraph 用 `interrupt()` + checkpointer 实现"无限期等待输入"（https://docs.langchain.com/oss/python/langgraph/interrupts ，访问日期 2026-12-04）。Temporal 侧用 Signal/Update 收审批（https://docs.temporal.io/develop/typescript/integrations/openai-agents ，访问日期 2026-12-04）。
- 判断：**主流**。行业共识形态 = "checkpointer/RunState 持久化挂起 + 审批回调 + 超时默认拒绝"。
- OpenCoordex 位置：**半占住**。审批 fail-closed + 超时 auto-deny + WS/REST 审批通道已齐（`approval.rs:140-259`，`/ws/approval`、`/v1/approve/:request_id`）；缺的是**审批挂起的持久化**（进程重启后 pending 审批即丢失）与**审批快照的服务端持有校验**（OpenAI 文档明确要求快照只存服务端、不信任客户端回传）。

### R5. 多租户隔离实现 → 主流（但我们主动不做）

- 证据：行业实现分三档：DB per tenant / schema per tenant / 共享表 + RLS（https://emergen.io/blog/ensuring-data-isolation-in-multi-tenant-saas-2025-guide ，访问日期 2026-12-04）；向量库隔离分 store-per-tenant / shared+filter / namespace-per-tenant（https://app-lab.ai/blog/multi-tenant-ai-architecture/ ，访问日期 2026-12-04）；Postgres RLS 做行级隔离（https://aws.amazon.com/blogs/database/self-managed-multi-tenant-vector-search-with-amazon-aurora-postgresql/ ，访问日期 2026-12-04）；agent 侧要求 tool registry 按租户+角色裁剪、每次调用记 `{tenant_id, user_id, tool, args_hash}`（https://codewheel.ai/blog/multi-tenant-saas-architecture/ ，访问日期 2026-12-04）。
- 判断：**主流**（SaaS 必答题），但与"单二进制离线优先"定位冲突。
- OpenCoordex 位置：**已知边界**。仅 `NamespacedArtifactStore` 前缀隔离，无租户身份、无 RLS、无配额隔离。**缺席的代价**：(1) 不能做多客户 SaaS，只能单组织独占部署，一机一租户；(2) 共享 Redis/S3/Qdrant 下存在跨租户串扰风险，接多组织数据前必须先做应用层隔离评审；(3) 未来若要补课，需动存储 trait + 网关鉴权 + 审计三处，是大手术——这正是用户已明确暂缓的原因，本报告不建议投入。

## 3. 对照结论

- 已占住：R2（单二进制离线）全占；R3（网关中介）骨架占住。
- 半占住、可低成本加厚：R1 的进程内部分、R4 的审批语义（缺的都是"持久化挂起"这一块）。
- 已知边界、不建议：R5 多租户；R1 的跨进程 step 级恢复（Temporal/Restate/DBOS 形态任选其一都会破坏单二进制定位）。

## 4. 下一步最划算的 3 个架构投入

### 投入 1：持久化审批收件箱（SQLite-backed pending approvals + RunState 导出/导入）

- 做什么：给 `ApprovalGate` 加持久化挂起：pending 请求落 SQLite（与现有 journal 目录同级），`/v1/approve/:request_id` 幂等消费；审批快照只存服务端，客户端只传 decision + opaque id（照 OpenAI HITL 文档 §"Keep approval state on the server" 的校验清单实现）。
- 为什么划算：R1/R4 交汇点，用最小代价拿到 durable execution 80% 的企业价值（长任务可等人、可重启不断），且不动单二进制定位。
- 工作量：**M（约 2–4 周，1 人）**。前置依赖：stable run/request ID 方案；`SessionStore`/`ArtifactStore` 之外新增小表（复用 SQLite 知识库的连接管理即可）。

### 投入 2：网关策略面加厚（按 key/团队的预算配额 + 限流 + 审计导出）

- 做什么：在现有 JWT + 语义缓存 + 幂等 + sealed report 之上，加虚拟 key 发放、按 key/团队的 USD/token 配额与 RPM/TPM 限流、超限 fail-closed、审计事件导出（OTLP/Prometheus 已有埋点，补齐网关维度）。
- 为什么划算：直接对齐 Gartner 网关控制面采购语言，是"可审计执行"差异化最容易变现的一层；且全部是网关内工作，不碰执行内核。
- 工作量：**S–M（约 1–3 周，1 人）**。前置依赖：`crates/governance` 的 budget 模块与网关 `AppState` 打通；配额存储先内存+可配 Redis。

### 投入 3：工具调用级幂等键 + 统一 journal 事件 schema（controller ↔ spec 对齐）

- 做什么：把网关已有的幂等语义下沉到 controller 工具调用：每个副作用 tool call 分配稳定幂等键（`run_id + node_id + attempt`），目的地侧原子去重；harness `cases.jsonl` 与 spec `events.jsonl/state.jsonl` 对齐为同一事件 schema（sealed 链复用 `crates/harness/src/sealed.rs`），做到"at-least-once 执行 +  exactly-once 记账"的文档化语义。
- 为什么划算：不引入外部编排服务器，却堵住 durable execution 最常见的正确性坑（支付/发信重复执行）；同时让 harness 证据与 spec 审计链互认，强化"可审计"叙事。
- 工作量：**M（约 3–5 周，1 人）**。前置依赖：幂等存储持久化（SQLite 缺省、Redis 可选）；spec journal 对 `loop` 的恢复限制保持不变（属已知边界）。

## 5. 最该避开的坑

**引入外部 durable execution 服务器（自建 Temporal/Restate 集群）或做全套多租户 RLS**。两者都会正面撞毁当前定位：前者把"单二进制离线可交付"变成"先部署集群再跑 agent"，运维成本与交付复杂度跃升一个数量级；后者是跨存储/网关/审计的大手术，而目标客户（单组织独占部署）根本用不上。真到需要跨进程恢复的那天，优先选 DBOS 式"library + 已有 Postgres"形态（无编排服务器），而不是先搭集群——但那也是 12 个月后再评估的事。

## English summary (≤10 lines)

- OpenCoordex (dev `ffab762`) is a single-binary, offline-first agent platform with OpenAI-compatible gateway, JWT auth, fail-closed approvals, 3-queue harness, and a spec workflow toolchain with journals.
- Of five runtime trends, gateway mediation, durable execution, and human-in-the-loop approvals go mainstream in 12–24 months; single-binary edge stays niche (our moat); multi-tenancy is mainstream but out of scope by decision.
- Covered: single-binary delivery, gateway skeleton, fail-closed approvals. Gaps: no durable pending approvals, no gateway quotas, no tool-level idempotency.
- Best next bets: (1) persistent approval inbox, M; (2) gateway budgets/quotas/audit export, S–M; (3) tool-level idempotency keys + unified journal schema, M.
- Avoid: adding an external orchestration cluster or full multi-tenant RLS — it destroys the single-binary positioning.

## Sources（访问日期均为 2026-12-04）

- https://temporal.io/blog/announcing-openai-agents-sdk-integration — OpenAI Agents SDK + Temporal GA 2026-03-23
- https://docs.temporal.io/develop/python/integrations/openai-agents — 模型调用走 Activity、回放不重复
- https://docs.temporal.io/develop/typescript/integrations/openai-agents — Signal/Update 收审批
- https://docs.langchain.com/oss/python/langgraph/checkpointers — checkpoint 线程/三档 durability
- https://docs.langchain.com/oss/python/langgraph/interrupts — interrupt 无限期等待输入
- https://www.langchain.com/blog/building-langgraph — LangGraph 可靠性设计（任务队列 + checkpointing）
- http://varcore.dev/blog/durable-execution-temporal-restate-and-dbos-compared/ — Temporal/Restate/DBOS 三形态对比（版本号未能核实）
- https://openai.github.io/openai-agents-python/human_in_the_loop/ — needs_approval fail-closed、RunState 持久化、服务端快照校验
- https://www.gartner.com/en/documents/7051698 — Market Guide for AI Gateways（2025-10-13 发布）
- https://www.truefoundry.com/blog/building-the-enterprise-ai-control-plane-gartner-r-insights-and-truefoundrys-approach — 网关定义与 70%/25% 预测转述
- https://konghq.com/blog/engineering/ai-gateway-benchmark-kong-ai-gateway-portkey-litellm — 2025-07-07 网关基准
- https://github.com/gambletan/cortex ；https://github.com/abankowski/mcpmem ；https://github.com/maximarhipkin/ferrule — 单二进制 + SQLite 本地优先实例
- https://emergen.io/blog/ensuring-data-isolation-in-multi-tenant-saas-2025-guide ；https://app-lab.ai/blog/multi-tenant-ai-architecture/ ；https://aws.amazon.com/blogs/database/self-managed-multi-tenant-vector-search-with-amazon-aurora-postgresql/ ；https://codewheel.ai/blog/multi-tenant-saas-architecture/ — 多租户三档隔离与 RLS

## 复现附录

```bash
git -C /tmp/ocx-t4 log --oneline -3   # ffab762
grep -n "chat/completions" /tmp/ocx-t4/crates/gateway/src/server.rs
grep -n "enum QueueKind" -A 8 /tmp/ocx-t4/crates/harness/src/scheduler.rs
sed -n '40,50p' /tmp/ocx-t4/crates/harness/README.md
grep -n "auto-deny\|Timeout" /tmp/ocx-t4/crates/governance/src/approval.rs | head -5
```
