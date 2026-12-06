# 可观测与可审计标准演进推断（第二轮：向前看）

> 基线：`dev` @ `ffab762`（只读分析，未改代码）。第一轮已盘点现状，
> 本轮只回答"外部标准往哪走、我们差什么、跟什么"。
> 铁律：外部事实均带 URL + 访问日期；未核实的写"未能核实"。

访问日期（本报告全部外部引用）：2026-12-04。

---

## 1. OpenTelemetry GenAI 语义约定（`gen_ai.*`）

**成熟度：草案（Development），不可称为"主流标准"，但已是事实上的共识方向。**

- 2026-06 前 GenAI 约定位于 OTel 主仓 `semantic-conventions`；2026-06-12 随 v1.42.0
  被整体搬出，主仓内的 `gen_ai.*` / `openai.*` / `mcp.*` 被标记 deprecated，
  新家是独立仓 `open-telemetry/semantic-conventions-genai`。
  （https://github.com/open-telemetry/semantic-conventions-genai/releases ，2026-12-04 访问）
- 独立仓第一个正式 release 是 **v0.1.0（2026-11-21）**，附带"大量 breaking changes"
  （span 合并、指标改名、属性改名，如推理 token 直方图重做）。
  （同上 releases 页，2026-12-04 访问）
- 截至 2026-12-03 的第三方清点：GenAI 注册表内 **2,589 个 Development、6 个 RC、
  297 个 Stable——Stable 全是从核心约定借来的通用属性**（`error.type` 等），
  GenAI 自有属性 **零 Stable**。
  （https://agnost.ai/blog/opentelemetry-genai-semantic-conventions/ ，2026-12-04 访问）
- 稳定化工作已開动：issue #511（2026-09-11 开，2026-11-20 仍在更新）把
  "client inference span、agent 调用、tool 执行、duration/token/streaming 指标、
  inference details event"列为第一波稳定范围；**MCP、embeddings、retrieval、
  evaluations、content upload 明确列为"scope not yet decided"**。
  （https://github.com/open-telemetry/semantic-conventions-genai/issues/511 ，2026-12-04 访问）
- 采用面（事实标准侧）：OpenAI Agents SDK、Vercel AI SDK、Pydantic AI、Google ADK、
  Mastra、OpenLIT 可发射；Datadog、Langfuse、Arize、Agnost 可消费。
  （同 agnost.ai 博客，2026-12-04 访问；各厂商细节未能逐一核实）

**OpenCoordex 当前对齐（指具体文件）：**

- `crates/spec/src/otel.rs`：OTLP JSON 双向映射（import：span→审计链；export：审计链→span），
  属性映射 `gen_ai.request.model` / `gen_ai.system` / `gen_ai.usage.input_tokens|output_tokens`
  / `opencoordex.*`；`import` 明确声明"只证明导入后未篡改，不证明 trace 本身为真"，
  外部事件 `price_version = "external"` 且不参与成本对账——诚实边界是对的。
- `crates/gateway/src/trace.rs` + `docs/trace-propagation.md`：W3C `traceparent`
  端到端透传（缺失则生成、非法则 400、不静默替换），响应回写 `trace_id` + `x-trace-id`。
- `docs/INTEROP.md`：`ocx-spec import/export` 让外部 trace 进链、链上事件出到用户已有 trace  viewer。

**差距：**

1. 属性名锚定的是**搬家前**的老约定（`gen_ai.system` 等）；v0.1.0 已有一批改名，
   main 分支还有更多 breaking changes 在排队——现在不 pin 版本、不做 transform，
   将来某次升级就会出现"同名不同义"的链上证据。
2. 只覆盖了"推理调用"一层语义；第一波稳定范围里的 **agent 调用 span、tool 执行 span、
   duration/token 指标、inference details event** 在 `otel.rs` 导出侧没有对应物
   （`docs/cognitive-metrics.md` 自己也承认 consensus/detection 无数据源）。
3. 方向是"文件互转"（import/export 命令），不是"live 导出"：
   网关运行时 trace 只进日志/audit 信封，没有 OTLP exporter / Collector 对接，
   客户的 Jaeger/Tempo/Datadog 消费的是手工搬运的 JSON，不是持续遥测流。

**跟进建议（按投入排序）：**

- 小：`otel.rs` 顶部注明锚定的 semconv 版本（如 `semantic-conventions-genai v0.1.0`），
  附属性名对照表；`docs/INTEROP.md` 同步声明"属性名随上游 Development 状态可能变更"。
- 中：在 `otel.rs` export 侧补齐 agent/tool 两层 span 映射（等 #511 第一波落定再冻结命名，
  现在用 `opencoordex.*` 备用属性先行，不抢占上游命名）。
- 大：网关加 OTLP 导出（或先出 stdout OTLP JSON → Collector），让运行时 trace 成为
  持续遥测流；文件互转保留为离线审计形态。**这是"可观测"进入企业采购清单的门票。**

---

## 2. MCP 与 A2A 对审计的要求

### 2a. MCP（Model Context Protocol）

**成熟度：可用（production spec），但审计相关多为"建议"而非"强制"。**

- 权威 spec：https://modelcontextprotocol.io/specification/2026-07-28（2026-12-04 访问）。
- Authorization 是 **OPTIONAL**；走 HTTP 时 SHOULD 遵循基于 OAuth 2.1（含 RFC8707
  resource indicators、RFC9728 protected resource metadata 等子集）的授权流；
  stdio 传引用环境变量取凭据。
  （https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2026-07-28/basic/authorization/index.mdx ，2026-12-04 访问）
- 审计直接相关的只有一句话级别的要求：官方授权教程把
  "**需要审计谁做了什么**"列为强烈建议启用鉴权的场景之一。
  （https://modelcontextprotocol.io/docs/draft/tutorials/security/authorization ，2026-12-04 访问）
- 可观测相关（2026-07-28 changelog）：SEP-414 把 W3C trace 上下文传播约定写进
  `_meta`（`traceparent`/`tracestate`/`baggage`）；同期 **Logging / Roots / Sampling
  被 deprecated**，日志方向明确让位给 OpenTelemetry（stdio 走 stderr）。
  （https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2026-07-28/changelog.mdx ，2026-12-04 访问）
- 结论：MCP 对"审计"没有 schema 级要求——它只保证**身份可绑定**（OAuth）和
  **trace 可透传**（`_meta`），审计证据的格式、留存、签名都不管。

### 2b. A2A（Agent2Agent）

**成熟度：可用（官方文档体系完整），审计要求是"企业指南"性质（SHOULD 为主）。**

- 企业特性页要求：客户端/服务端**应该**参与分布式追踪（W3C Trace Context over HTTP）、
  日志带 `taskId`/`sessionId`/trace 上下文、暴露 request rate / error rate / task latency
  等指标、**审计显著事件**（任务创建、关键状态变更、敏感数据操作）。
  （https://a2a-protocol.org/latest/topics/enterprise-ready/ ，2026-12-04 访问）
- Spec 安全章：认证走传输层（OAuth2/OIDC，Agent Card 声明），payload 不带身份；
  任务内二次授权用 `TASK_STATE_AUTH_REQUIRED` 挂起并委托客户端补齐凭据；
  审计与监控节要求"SHOULD 记录安全相关事件、SHOULD 提供敏感操作审计轨迹、
  日志 MUST NOT 含敏感信息"。
  （https://a2a-protocol.org/latest/specification/ ，2026-12-04 访问）
- 任务/Artifact 模型：`Task{ id, contextId, status, artifacts[], history[], metadata }`，
  输出必须走 Artifact 而非 Message（Message 不保证持久化、不断连补发）。
  （同上 spec 页 §3.7/§4，2026-12-04 访问）
- OTel 侧已呼应：`semantic-conventions-genai` v0.1.0 新增 **A2A 协议语义约定**
  （client/server span、message/task/conversation/tenant/Agent Card 属性、三绑定错误上报）。
  （https://github.com/open-telemetry/semantic-conventions-genai/releases ，2026-12-04 访问）
- 托管归属（Linux Foundation 等说法）未能核实，不做断言。

**OpenCoordex 当前对齐（指具体文件）：**

- 身份层：`crates/gateway/src/auth.rs` + `docs/gateway-auth.md`——生产唯一合法模式
  `jwks`（企业 IdP 的 OIDC），缺失/非法配置启动失败不静默放行；admin 平面独立 Bearer。
  这恰好覆盖了 MCP/A2A 共同的期待：**传输层身份 + 不自建用户表**。
- 透传层：`crates/gateway/src/trace.rs` 的 W3C `traceparent` 复用语义，
  与 MCP SEP-414、A2A 分布式追踪要求同构（HTTP 头透传 trace 上下文）。
- 证据层：`crates/spec/src/audit.rs` 事件自带 `run_id`（≈ A2A 的 task/context 关联键思路），
  但字段名是自家 schema（`opencoordex.audit.node/v1`），不是 A2A Task/Artifact 映射。

**差距与跟进建议：**

1. **无 MCP Server/Client 实现**（仓库内未见 MCP 绑定）：若企业客户的 agent 通过 MCP
   调 OpenCoordex 的工具，我们既不能校验其 OAuth token，也不能把 `_meta` trace 续进链。
   建议：先做"最小 MCP 兼容面"——`_meta.traceparent` 解析续链 + OAuth 资源服务器校验
   （复用现有 JWKS 能力），不急于实现完整 MCP 方法集。
2. **无 A2A 映射**：没有 Agent Card（能力/鉴权声明）、没有 Task 状态机对应、
   输出物没有 Artifact 语义。建议：先出一份 `docs/spec` 级别的映射表
   （run→Task、sealed report→Artifact、`approver/decision`→二次授权记录），
   把"我们的证据在 A2A 世界里是什么"讲清楚；协议实现排后。
3. 两协议的审计要求都是 SHOULD 级——**采购方真要"审计"时不会引用 MCP/A2A，
   而会要具体证据格式**。所以这两项的跟进定位是"互操作门票"，不是审计核心。

---

## 3. 软件供应链思路（SLSA / 签名）在 agent 制品上的映射

**成熟度：可用。SLSA v1.x 是既定规范，Sigstore/in-toto 是既定工具链；"agent 制品"映射是 emerging 实践，尚无统一标准。**

- SLSA Provenance 规范：`predicateType: https://slsa.dev/provenance/v1`（in-toto 框架内），
  模型 = `builder.id` + `buildType` + `externalParameters`/`internalParameters` +
  `resolvedDependencies` + `subject`；Build L1→L3 按"provenance 存在→authentic→unforgeable"
  递进。
  （https://slsa.dev/spec/v1.0/provenance ，https://slsa.dev/spec/v1.0/requirements ，
  2026-12-04 访问）
- Sigstore 路线：`model-signing`（PyPI）演示用 Sigstore bundle（DSSE envelope + in-toto
  statement）签名 ML 模型文件，透明日志可查；另有 SLSA-for-models 生成训练侧 provenance。
  （https://pypi.org/project/model-signing/ ，2026-12-04 访问；与 OpenCoordex 的直接可比性有限，
  记为"思路参考"而非"对标对象"）
- 通用最小栈（第三方梳理，采信其结构不采信其细节）：内容层（CycloneDX/SPDX 列出模型、
  数据集、依赖）+ 证明层（SLSA provenance + in-toto/Sigstore 签名）。
  （https://changegamer.ai/resources/ai-supply-chain-provenance ，2026-12-04 访问）
- 明确缺口：SLSA 描述的是**构建**（build），agent 的运行时制品（一次 run 的证据束、
  一次 eval 的 verdict、一段 trajectory）没有对应的 `buildType`/predicate 标准——
  **这是 OpenCoordex 可以定义并开源标准答案的位置。**

**OpenCoordex 当前对齐（指具体文件）：**

- `crates/spec/src/sign.rs`：Ed25519 签名（`seal` 覆盖 `hash`、hash 覆盖排除 `hash`/`sig`
  的 body；`KeyPair::demo` 与生产密钥分离）——原语正确。
- `crates/spec/src/anchor.rs`：append-only `anchors.jsonl`（自带链 + 可选签名），
  docstring 明确承认"单文件链防不住截尾"，锚点是"本地最小值"，下一步是透明日志/时间戳机构。
- `crates/spec/src/canonical.rs`：OCJ-1 自定义 canonical JSON（拒绝科学计数法、
  显式处理跨语言 float 拼写分歧），并拒绝 RFC 8785——理由写清楚了，可审计性上是加分。
- `crates/verify-wasm/*`：浏览器端离线验链（`ocx-verify-wasm` + 单文件 HTML），
  "证据不需要信任我们"的 engineering 兑现。

**差距（按严重性）：**

1. **harness 封印报告无签名字段**：`crates/harness/src/sealed.rs:11-13` 自述
   "There is no signature field … `ed25519` signing is the next step"——
   eval verdict 恰恰是最需要"谁封的"的制品，现状只能证"未被改"，不能证"谁签发"。
2. 审计事件 `sig` optional 且留空是合法的（`audit.rs:57`）；`anchor.rs` 签名同样可选——
   "支持签名"≠"默认签名"，采购方会要求 fail-closed 的签名策略（无有效签名拒绝采信）。
3. 没有 SLSA 风格的 **provenance 外壳**：workflow digest、模型版本、价格表版本、
   代码版本等散在事件字段里，没有一个 in-toto statement 一样的顶层 envelope
   把"这次 run 的全部输入"装在一起供第三方重放校验；`verify-wasm` 只验链完整性，
   不验签名、不验 provenance。
4. 锚点信任根是本地文件（`anchors.jsonl`）——单机部署下"审计员与被审计对象同机"，
   真要进采购，需要外部透明日志或时间戳（RFC 3161 类）二选一。时间戳机构选型未能核实，
   不推荐具体产品。

**跟进建议：**

- 小（高 ROI，见 §5 拼图 1）：把 `spec::sign` 接到 `sealed.rs` + anchor，
  封印报告与锚点默认签名，验签路径进 `verify-wasm`。
- 中：定义 `opencoordex.provenance/v1` envelope（in-toto statement 兼容形状）：
  subject=events head，predicate=workflow/model/policy/price 版本 + 输入 digest 列表；
  能被 Sigstore 工具链验签即算成功，不自创签名格式。
- 大：外部锚点（透明日志或 TSA 时间戳）+ fail-closed 签名策略开关。

---

## 4. eval harness 产品化趋势

**成熟度：主流。模式已收敛，头部产品 2026 年拼的是企业控制面而非评分算法。**

综合以下两篇 2026-10/11 的企业级横评（2026-12-04 访问）：

- https://www.braintrust.dev/articles/best-llm-evaluation-tools-enterprise-teams-2026
- https://arize.com/blog/the-best-eval-harness-for-production-ai-a-comparison/

收敛出的产品形态（四件套 + 一底座）：

1. **离线 eval + 在线 scoring 同构**：同一 evaluator 定义跑 notebook 数据集、CI 和生产 trace；
   离线在线两套系统必然 drift（Arize 明确把"two systems always drift"列为反模式）。
2. **分数必须触发动作**：annotation queue（低置信→人工标注→回流校准 judge）、
   monitor/alert（阈值进 Slack/PagerDuty/webhook）、CI gate（阈值不达标 block merge）、
   失败转回归用例（production failure → regression dataset）。"只出分的 dashboard 是摆设"是共识。
3. **企业控制面是采购门槛**：SSO/SCIM/RBAC、audit log（谁、何时、改了什么，含权限/API key/
   数据集变更）、trace retention 与删除/导出、BYOC/自托管与数据驻留、PII 脱敏。
   （Braintrust 文按 SSO、audit log、retention、residency 逐项列 buyer checklist；
   EU AI Act 高风险系统的 activity logging 要求也被点名。）
4. **评估粒度到 trajectory/session**：agent 的失败在轨迹层（错的 tool 序列推出对的答案也算病），
   只评 prompt/response 对的工具看不见病灶；LLM-judge 需要人类校准（LangSmith calibration、
   Braintrust Loop/人工复核）。
5. **底座开放标准**：instrumentation 是最贵的一次性投入，OTel + 开放语义是选型第一问
   （"换框架要不要重新埋点"）。

**OpenCoordex 当前对齐（指具体文件）：**

- `crates/harness/*`（`runner/suite/drive/assert/judge/journal/progress/scheduler/schema`）：
  分层清晰（执行/判定/编排/落盘分离），确定性断言与模型 judge 分层标注
  （`self_judged`、`score` 保留），`journal` 断点续跑 + `skipped≠passed`，
  scheduler 单进程队列 + pause/resume/cancel（case 边界生效），
  封印报告离线可验——**"单次可复核的 eval"这一件事做得比多数脚本 harness 扎实**。
- `crates/harness/src/sealed.rs` + `crates/verify-wasm`：verdict 可脱离平台验证，
  对应趋势里的"证据可带出、可进审批流"。
- `docs/cognitive-metrics.md`：诚实标记不可用指标（consensus/detection `unavailable`），
  对应"校准/诚实"趋势的文化面。

**差距（按采购视角排序）：**

1. **只有离线，没有在线**：evaluator 不能跑在生产 trace 上；无采样、无异步 scoring、
   无 monitor/alert、无 annotation queue。 drift 反模式的另一半完全缺失。
2. **无 CI 门禁形态**：`ocx-spec`/harness 是 CLI + JSON，人审靠读文件；
   没有"阈值→block merge→PR 附件（配置/数据集/scorer/commit 四件套）"的 release gate 闭环。
3. **轨迹级评估缺失**：verdict 粒度是 case 通过/失败 + 可选 score，没有 trajectory 评
   （tool 序列合理性、检索命中位置归因、多轮 session 维度）。
4. **judge 未校准**：`judge.rs` 有 self-judge 标注但无人类校准流程、无 calibration 记录；
   产品化要求 judge 的分数本身可被审计（谁校准、何时、数据集版本）。
5. 企业控制面：RBAC/审计日志/retention/BYOC——网关有 OIDC（`docs/gateway-auth.md`），
   但 eval 产物侧（谁跑了 suite、谁改了阈值、verdict 留存多久）没有对应 audit log。

**跟进建议：**

- 小：harness verdict 先做到"可进 PR"——`seal_report` 输出固定附件包
  （report + suite/dataset 版本 + judge 模型版本 + 阈值），CI 脚本比对阈值返回非零退出码。
  不写平台，只定附件格式，立刻可用。
- 中：生产 trace 采样 → 同一 judge 离线重跑 → 失败转回归 case（先文件级闭环，
  不建 annotation UI；人工复核用现有 review 流程）。
- 大：annotation queue + judge calibration 记录 + eval 侧 audit log（谁改阈值/数据集），
  这是"持续保证"采购项的本体。

---

## 5. 推演：如果"可审计执行"成为企业采购硬门槛，缺的 3 块拼图（按投入产出排序）

| # | 拼图 | 为什么是它 | 投入 | 对应差距 |
|---|---|---|---|---|
| 1 | **封印即签名 + 默认验签**：`sealed.rs` 封印报告与 anchor 默认 Ed25519 签名（复用 `spec::sign`），`verify-wasm`/CLI 默认验签、无有效签名拒绝采信（fail-closed 开关） | 当前链只能证"没改过"，不能证"谁签的"；单机文件链下这是审计员第一个会问的问题，也是全仓最小的信任根缺口 | 小（原语、链、验签页都已存在，只差接线） | §3 差距 1–2 |
| 2 | **OTLP 标准导出 + semconv 版本 pin**：运行时 trace/agent 事件以 OTLP（经 Collector）持续输出，属性名对照 `semantic-conventions-genai` 某固定版本并随上游稳定波更新 | 采购清单的第一行永远是"能否进我们现有的可观测栈"；文件互转再好也是手工搬运，持续遥测流才是门票；且上游处 Development 期，现在 pin+transform 成本最低 | 中（export 映射已在 `otel.rs`，缺 live 管道与版本治理） | §1 差距 1–3 |
| 3 | **生产闭环证据（在线 scoring → 回归）**：生产 trace 采样、同一 judge 复评、失败转回归用例、阈值进 CI gate 的最小文件级闭环 | 一次性封印报告回答"这次是真的"，采购要的是"下次还保真"；这是所有 eval 厂商 2026 年的收费点，也是 OpenCoordex 从"工具"变"平台"的分水岭 | 中~大（先文件闭环，不建 UI/平台） | §4 差距 1–2 |

刻意没进前三的（重要但 ROI 排后）：MCP/A2A 协议实现（互操作门票，非审计本体，先映射表后实现）、
外部透明日志/TSA（信任根升级，等有外部客户再接）、trajectory 评与 judge calibration（方法论投入大，
先有生产闭环再谈评得准）。

---

## English summary (10 lines)

1. OTel GenAI semconv is Development-only (v0.1.0, Nov 2026; stabilization wave open) but the de-facto direction; OpenCoordex maps old `gen_ai.*` names in `crates/spec/src/otel.rs` and needs version pinning plus live OTLP export.
2. MCP/A2A require identity binding and trace propagation, not audit formats; OpenCoordex already covers OIDC (`docs/gateway-auth.md`) and W3C traceparent, and should add trace-continuation mappings before full protocol support.
3. SLSA/Sigstore give provenance plus signing; OpenCoordex has the primitives (`spec::sign`, `anchor.rs`, OCJ-1) but ships unsigned sealed harness reports — the smallest trust-root gap.
4. Eval harnesses converged on offline+online parity, score-triggered actions, trajectory eval, and enterprise controls; OpenCoordex excels at one-shot sealed offline eval and lacks online scoring, CI gates, and calibration.
5. Puzzle 1 (small): sign sealed reports and anchors by default, verify by default.
6. Puzzle 2 (medium): live OTLP export pinned to a semconv version.
7. Puzzle 3 (medium-large): production sampling to regression closed loop with CI gates.
