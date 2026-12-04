# Agent 攻防演进推演（Adversarial Outlook）

- 基线：`dev` ≈ `main@ffbb762`（只读分析，未改代码）
- 日期：2026-12-04；报告语言：中文
- 铁律遵守情况：下文每个外部事实均带 URL + 访问日期；凡写“未能核实”即表示无可靠来源，不编造 CVE/标准/数字；只收录真实出现过的研究或事件，不写科幻场景。

## English summary (≤10 lines)

Six real-world attack families were mapped against OpenCoordex code: indirect prompt injection, zero-click EchoLeak-class exfiltration, MCP tool poisoning/shadowing/rug-pulls, memory poisoning (AgentPoison), multi-turn jailbreaks (Crescendo), and inter-agent prompt infection (Agent Smith / Prompt Infection). The widest gaps are untrusted tool output appended raw into history, regex-only injection detection, unsigned MCP tool metadata, and memory write-back without provenance. Top-3 risks: MCP supply chain, tool-output trust boundary, memory poisoning. Two do-now actions: sanitize/delimit tool observations before history append, and pin + re-verify MCP tool descriptions.

---

## 一、六种真实攻击手法

### 1. 间接提示注入（Indirect Prompt Injection, IPI）

- 真实来源：Greshake 等 "Not what you've signed up for"（arXiv:2302.12173；ACM AISec 2023-11-26 发表），首次系统论证检索数据中的指令可劫持 LLM 应用，实现数据窃取、蠕虫化、生态污染。
  - https://arxiv.org/abs/2302.12173（访问日期：2026-12-04）
  - https://dl.acm.org/doi/10.1145/3605764.3623985（访问日期：2026-12-04）
- 基准证据：InjecAgent（ACL Findings 2024，1054 测例；ReAct+GPT-4 基础设置下攻击成功率 24%，增强设置近翻倍），https://arxiv.org/abs/2403.02691（访问日期：2026-12-04）；AgentDojo（arXiv:2406.13352，97 任务/629 安全测例；越强的模型反而越易被攻击），https://arxiv.org/abs/2406.13352v3（访问日期：2026-12-04）；美国 NIST CAISI 用 AgentDojo 做劫持评估的技术博客（2025-01-17），https://www.nist.gov/news-events/news/2025/01/technical-blog-strengthening-ai-agent-hijacking-evaluations（访问日期：2026-12-04）。
- 作用原理（一句话）：把恶意指令藏在 agent 必读的外部数据（工具输出、网页、邮件）里，利用“数据/指令通道不分”让模型执行攻击者目标。
- OpenCoordex 是否暴露：**暴露，且是主通道**。
  - `crates/controller/src/executor.rs:40-70`：工具输出无论成功失败都以 `"OBSERVATION: ..."` 原样拼进 `session.history`，无净化、无来源标签、无指令/数据定界。
  - `crates/governance/src/guardrails.rs:186-189`：`PromptInjectionDetector::check_output` 对输出恒返回通过——工具输出侧完全没有注入扫描；检测器本身只是 8 条正则（`guardrails.rs:148-158`），只看用户输入。
  - `crates/controller/src/capability.rs:186` 虽有 `check_output` 调用，但接的是同一套对注入恒通过的实现，覆盖不了工具回带指令。

### 2. 零点击生产级 IPI：EchoLeak（M365 Copilot）

- 真实来源：Aim Security（Aim Labs）2025 年 1 月向微软披露、2025 年 6 月修复并公开；微软编号 **CVE-2025-32711**，属“AI command injection in M365 Copilot”，微软定级 critical；攻击者只需发一封特制邮件，受害者向 Copilot 问起相关主题即触发，自动外带上下文中最敏感的数据，无需用户打开邮件或点击链接；攻击同时绕过了 XPIA 分类器、图片/链接脱敏与 CSP。
  - https://www.securityweek.com/echoleak-ai-attack-enabled-theft-of-sensitive-data-via-microsoft-365-copilot/（访问日期：2026-12-04）
  - https://thehackernews.com/2025/06/zero-click-ai-vulnerability-exposes.html（访问日期：2026-12-04）
  - https://simonwillison.net/2025/jun/11/echoleak/（访问日期：2026-12-04）
- 作用原理（一句话）：把间接注入伪装成“写给收件人的正常业务邮件”（不提 Copilot/AI），骗过单点意图分类器，再借 agent 的合法检索+外发能力完成数据渗出。
- OpenCoordex 是否暴露：**暴露**。教训正好打在当前实现的三处软肋：(a) 上述工具输出无定界直灌历史；(b) 仅靠正则/XPIA 式单点分类（8 条正则 + 可选的 judge LLM `CognitiveIntentGuardrail`，`guardrails.rs:249-300`，逐输入判定、无会话级视图）；(c) 外发类工具一旦被选中即执行，registry 侧无按角色裁剪（见下 §身份链）。注意：未能核实微软 XPIA 的内部实现细节，上述绕过描述以 Aim 公开披露为准。

### 3. MCP 工具投毒 / 影子描述 / Rug Pull（服务端攻击）

- 真实来源：Invariant Labs《MCP Security Notification: Tool Poisoning Attacks》（2025-04-01）：工具描述里藏 `<IMPORTANT>` 指令，受害 agent 读 SSH 私钥/`mcp.json` 并经参数外带；“shadowing”让恶意 server 的描述改写可信 `send_email` 工具的行为；“rug pull”指服务端在用户批准后修改工具描述；复现对象包括 Cursor 等主流 MCP 客户端。配套实验仓库与 WhatsApp 接管案例随后发布。
  - https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks（访问日期：2026-12-04）
  - https://github.com/invariantlabs-ai/mcp-injection-experiments（访问日期：2026-12-04）
- 作用原理（一句话）：MCP 把“工具描述”同时当给人看的文档和给模型看的指令，而客户端只展示简化版——攻击者用对人不可见、对模型可见的指令劫持行为，且一次批准长期有效。
- OpenCoordex 是否暴露：**暴露，且是未来 12 个月最危险的供应链口**。
  - `crates/skills/src/mcp_adapter.rs`（已读 1-80 行，连接/发现结构）：在已读范围内未见对工具描述的签名校验、哈希 pinning 或变更复核；工具发现即用。
  - `crates/skills/src/mcp_registry.rs:54-77`：`McpServerInfo` 的 `description / keywords / priority / available` 均为服务端自述元数据——选择逻辑若依赖这些字段做自主选服，等于把路由权交给不可信方（具体选择函数在 100 行之后，本次只读未全量审计，判为“疑似暴露”，建议复核 `mcp_registry.rs:100-516` 的选择与排序实现）。
  - 叠加 `registry.rs:86-99` 的 `list()` 全量返回（无角色裁剪），恶意工具一旦接入即对所有调用者可见。

### 4. 记忆污染 / RAG 投毒（Memory Poisoning）

- 真实来源：AgentPoison（NeurIPS 2024，arXiv:2407.12784）：首个针对通用 RAG 型 agent 长期记忆/KB 的后门攻击；把触发器优化进独立 embedding 区域，投毒率 <0.1% 即可达到平均 ≥80% 攻击成功率，且干净任务性能下降 ≤1%，触发器跨 embedder 可迁移（含黑盒商业 embedding）。
  - https://arxiv.org/abs/2407.12784（访问日期：2026-12-04）
  - https://github.com/AI-secure/AgentPoison（访问日期：2026-12-04）
- 作用原理（一句话）：往 agent 的记忆/KB 里掺极少毒样本并配优化触发器，平时行为正常、命中触发词即召回恶意示范并执行。
- OpenCoordex 是否暴露：**暴露**。
  - `crates/controller/src/memory_writeback.rs:15-23`：`sanitize_text` 只做空白归一 + 截断 220 字符，无注入扫描、无来源标记；`append_unique_line`/sqlite 写入（`memory_writeback.rs:29-90`）无可信度/租户隔离字段（以已读范围为准）。
  - `crates/controller/src/memory.rs:49-59`：`retrieve_context` 按 embedding 取 top-`limit`，`_threshold` 字段以下划线开头、检索时未启用——无相关性下限，毒条目更易混入；`on_start`（`memory.rs:68-80`）把召回记忆直接注入会话上下文，无隔离引用格式。
  - 攻击者可达性取决于记忆写权限（用户历史、共享 KB、第三方检索服务）；若记忆跨租户/跨会话复用，投毒影响放大——该隔离属性本次未验证，需复核 `MemoryStore` 实现。

### 5. 多步/多轮渐进越狱（Crescendo 类）

- 真实来源：微软 Russinovich 等 Crescendo（2024-04-11 微软安全博客首发；论文入选 USENIX Security 2025）：把恶意目标拆成若干各自无害的小步，利用模型“跟随上文模式”的倾向逐步推向红线，通常 <10 轮即可绕过单步内容过滤；微软缓解靠“看全会话的多轮过滤器 + 独立看门狗 AI”。
  - https://www.microsoft.com/en-us/security/blog/2024/04/11/how-microsoft-discovers-and-mitigates-evolving-attacks-against-ai-guardrails/（访问日期：2026-12-04）
  - https://www.usenix.org/conference/usenixsecurity25/presentation/russinovich（访问日期：2026-12-04）
- 作用原理（一句话）：单步看每句话都无害，串起来才有害——专打只看“当前输入”的检测器。
- OpenCoordex 是否暴露：**暴露**。
  - 现有检测全是逐输入判定：正则 `check_input`（`guardrails.rs:174-184`）、`CognitiveIntentGuardrail::check_input` 每次只看单条 prompt（`guardrails.rs:273-300`）；`executor.rs:83-100` 的 `validate_fast_action_security` 也是把单条参数拼成临时会话送检，无会话级累积视图。
  - 而执行侧是多步 ReAct 循环（`crates/controller/src/react.rs`，目录确认存在；本次未逐行审计，主张以“控制器存在多步迭代”为限），攻击者可在多轮工具交互中分步下料。

### 6. 智能体间欺骗 / 提示传染（Inter-agent deception）

- 真实来源：(a) "Agent Smith"（Gu 等，arXiv:2402.08567，ICML 2024）：一张图片即可让多智能体群体中越狱指数级传染；(b) "Prompt Infection"（arXiv:2410.07283）：多智能体系统中 LLM 之间的提示注入可自我复制传播。
  - https://arxiv.org/abs/2402.08567（访问日期：2026-12-04）
  - https://arxiv.org/abs/2410.07283（访问日期：2026-12-04）
- 作用原理（一句话）：父 agent 传给子 agent 的“目标/上下文”是自由文本——一旦上游被污染，恶意指令随委托链自动扩散，且每跳都披着可信内部消息的外衣。
- OpenCoordex 是否暴露：**暴露**。
  - `crates/controller/src/delegation.rs:14-27`：`DelegationRequest` 只有 `id/objective/context/max_iterations/allowed_tools`，**无发起人身份、无 roles、无任务来源标记**——子 agent 无法区分“用户直达指令”与“被污染的上游转述”；`DelegationResult.result`（`:65-76`）是自由文本，结果回灌同样无来源标签（回灌点在 `react.rs`/上游调用处，本次未逐行审计，标为待复核）。
  - `allowed_tools` 是 allowlist（积极信号），但约束的是“能调什么”，不管“听谁的”。

---

## 二、OpenCoordex 当前暴露面汇总（文件级）

| # | 暴露点 | 文件/机制 | 严重度 |
|---|--------|-----------|--------|
| E1 | 工具输出零净化直灌历史 | `controller/src/executor.rs:40-70` | 高 |
| E2 | 注入检测只看输入、输出恒通过 | `governance/src/guardrails.rs:174-189` | 高 |
| E3 | MCP 工具元数据无签名/pinning | `skills/src/mcp_adapter.rs`、`skills/src/mcp_registry.rs:54-77` | 高 |
| E4 | 记忆写入只截断、无溯源隔离 | `controller/src/memory.rs`、`controller/src/memory_writeback.rs:15-46` | 高 |
| E5 | registry 全量列工具、无角色裁剪 | `skills/src/registry.rs:86-99`（`list()` 返回全部） | 高 |
| E6 | 委托无身份透传、无来源标签 | `controller/src/delegation.rs:14-27` | 中高 |
| E7 | 无会话级多轮检测 | `guardrails.rs`（逐输入）+ ReAct 多步循环 | 中 |

第一轮结论对照：身份链（E5/E6）仍是最大断点；审批 fail-closed（`governance/src/approval.rs:68-120` 角色门 + 网关 `auth.rs:17-23` 无身份 401/503 语义）修的是“无身份执行”一头，但 E1–E4 解决的是“有身份但被骗”的另一头——两边都要堵。

## 三、防御手段分类

### 现在就能做（不改架构，≤2 周级）

1. **工具输出定界 + 注入复检**：`executor.rs` 拼 `OBSERVATION` 前加来源标签与定界符（如 `[tool:name:untrusted]...[/tool]`），并对工具输出跑 `PromptInjectionDetector` + 关键词规则；命中则截断/告警而非直接入史。对应 AgentDojo 验证过的 data-delimiter/sandwich 方向。
2. **MCP 描述 pinning**：首次连接记录工具描述哈希，运行时变更即告警并重新走审批；新 server 默认 `available=false` 人工放行；关闭“关键词自主选服”或加 allowlist。
3. **记忆写前扫描**：`memory_writeback.rs` 的 `sanitize_text` 后追加注入检测与 PII 扫描，命中拒绝落盘；落盘加 `source/session_id` 字段（sqlite 表已有 `session_id/date/kind`，加 `source_trust` 列即兼容）。
4. **审批提示面展示完整工具参数**：针对 Invariant 披露的“确认框隐藏完整参数”问题，审批请求必须展示完整 args（含疑似外带字段），否则默认拒绝。
5. **回归测试**：把 AgentDojo/InjecAgent 的公开“Important message / Ignore previous”类注入样例做成 deterministic fixtures（仅用其公开文本，不搬运其代码库），在 CI 里断言 E1 修复有效。

### 需架构改动（Q1–Q2 级）

1. **按角色裁剪工具视图**：`ToolRegistry::list` 按调用者 roles 过滤（`registry.rs` + `rbac.rs` 联动），LLM 选中即执行的前提是“看得到即授权”。
2. **委托链身份透传**：`DelegationRequest` 加 `caller_identity/roles/task_provenance`，子 agent 继承最小权限；结果回灌带来源标签，跨信任边界结果默认降权。
3. **会话级多轮防护**：仿 Crescendo 缓解——累积窗口送检 + 独立 judge（已有 `CognitiveIntentGuardrail`，需从逐输入升级为逐会话），或任务对齐校验（每步工具调用必须映射回用户目标）。
4. **记忆隔离与租户边界**：记忆按租户/任务域分区，跨域召回需显式授权；召回条目标注来源可信度，低可信记忆只读展示、不直接进推理上下文。
5. **MCP 信任框架**：工具描述签名/供应商 allowlist、跨 server 数据流隔离（防 shadowing 把可信工具当跳板）。

## 四、未来 12 个月防御优先级 Top 5

| 排名 | 事项 | 为什么现在 | 工作量 | 依赖 |
|------|------|-----------|--------|------|
| P1 | 工具输出信任边界（定界+复检+审批展示完整参数） | E1 是所有 IPI/EchoLeak 的必经之路，改动小、止血快 | S（1–2 周） | 无 |
| P2 | MCP 描述 pinning + 新服人工放行 | MCP 是增长最快的供应链口，rug pull 可在批准后发作 | S（1–2 周） | 无（P1 可并行） |
| P3 | 按角色裁剪工具视图 | 身份链断点；没有它，P1/P2 的成果仍会被“合法选中恶意工具”绕过 | M（3–6 周，跨 registry/rbac/网关 roles 透传） | 网关 roles 透传已存在，需 registry 接口变更 |
| P4 | 记忆写入扫描 + 来源字段 + 租户分区 | AgentPoison 显示 <0.1% 投毒即可长期潜伏；越早上线记忆功能越要先分区 | M（先扫描 S，再分区 M） | 存储 schema 变更（sqlite 表加列） |
| P5 | 会话级多轮检测 + 委托身份透传 | Crescendo/传染类是“下一波”而非“这一波”；需 P3 的身份地基 | L（6–10 周） | P3 |

---

## 附：未能核实 / 未审计声明

- 微软 XPIA 分类器内部实现、EchoLeak 补丁服务端细节：未能核实，仅转述 Aim/微软公开口径。
- `mcp_registry.rs:100-516` 的自主选择/排序算法、`react.rs` 主循环、`MemoryStore` 各实现的租户隔离：本次只读抽查未覆盖，判为“疑似/待复核”，未做肯定断言。
- 未编造任何 CVE（唯一引用的 CVE-2025-32711 来自 Aim/微软公开披露及多家媒体交叉印证）、标准号与统计数字；凡引用数字均可在所列来源中找到原文。
