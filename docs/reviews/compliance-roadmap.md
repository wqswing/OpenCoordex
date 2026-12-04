# OpenCoordex 合规路线图（未来 12–24 个月）

> 基线：`dev` @ `ffab762`（只读分析，未改代码）。第一轮已做现状盘点；本轮只向前看。
> 铁律：外部事实均带 URL + 访问日期；吃不准的写“未能核实”，不编标准号/条款号/日期/数字。
> 访问日期统一为 2026-12-04（除非另注）。

## 0. OpenCoordex 现状锚点（本报告推演的起点，均已在 dev 核实）

- 可审计执行：管理面 SHA-256 哈希链审计；harness `sealed.rs` 封印报告（canonical JSON、`inputs/outputs_digest=sha256:`、创世 `GENESIS`、离线 `verify_report`；**只有哈希、无签名**，`crates/spec` 侧已有 `sign.rs` ed25519 但 harness 未接入）。
- 网关鉴权：OIDC/JWKS 与 HMAC 双模式（`crates/gateway/src/auth.rs`），roles 透传做 RBAC；审批 fail-closed。
- W3C trace 透传：`docs/trace-propagation.md` + `crates/gateway/src/trace.rs`，合法 inbound 全链路复用，malformed 直接 400。
- 留存与隐私：默认 30 天后台 prune（`backend.rs` retention_period），`Erasable/Prunable` + GDPR 删除通道。
- 调度器：三队列 + case 边界 pause/cancel；结果驻内存、无跨进程恢复、无多租户。

## 1. 合规节点时间线（谁受影响、何时生效、平台功能要求）

### EU-1：AI Act 全面适用 + 透明度义务 + GPAI 执法启动 —— 2026-08-02
- 谁受影响：在欧盟部署/提供 AI 系统的 provider 与 deployer；GPAI 模型 provider。
- 何时生效：AI Act 主体规则自 2026-08-02 起适用并开始执法，透明度规则（Art.50）同日起适用；GPAI 义务自 2025-08-02 起适用、2026-08-02 起 enforcement powers 可用。
  - 来源：https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai （访问 2026-12-04）；https://ai-act-service-desk.ec.europa.eu/en/ai-act/eu-ai-act-implementation-timeline （访问 2026-12-04）。
- 对 agent 平台的功能要求：
  - 透明度/告知：面向自然人的 AI 交互必须可识别（Art.50），拟人化/对话 agent 需“AI 身份”显式提示。
  - GPAI 侧：技术文档、版权合规、模型信息披露；具系统性风险模型需通知 AI Office、做风险缓释（Code of Practice 为自愿实操工具）。
  - 日志与可追溯：为高风险场景预留 Art.12 自动事件记录能力（见 EU-4）。

### EU-2：合成内容可检测义务过渡期结束 + 新增禁止项 —— 2026-12-02
- 谁受影响：在 2026-08-02 前已上市的、生成合成音视频/图像/文本的 AI 系统（含 GPAI 系统）provider。
- 何时生效：2026-12-02 前必须满足 Art.50(2) 机器可读标记义务；同日新增禁止（非合意性亲密影像、CSAM 生成）适用，过渡宽限由 6 个月缩至 3 个月（AI Omnibus 修订后）。
  - 来源：https://ai-act-service-desk.ec.europa.eu/en/faq （访问 2026-12-04）；https://www.consilium.europa.eu/en/policies/artificial-intelligence-act/timeline-artificial-intelligence/ （访问 2026-12-04）；https://artificialintelligenceact.eu/implementation-timeline/ （访问 2026-12-04）。
- 对 agent 平台的功能要求：
  - 生成输出打机器可读标（Art.50(2)）：至少元数据/水印层面的隐式标识 + 显式提示，二者缺一不可；传播/导出链路不得剥离标识。
  - 禁止项 Guardrail：NCII/CSAM 生成必须拦截（与 NIST GV-1.4-001 同向）。

### EU-3：存量 GPAI 模型合规大限 —— 2027-08-02
- 谁受影响：2025-08-02 前已投放市场的 GPAI 模型 provider。
- 何时生效：2027-08-02 前必须合规。
  - 来源：https://digital-strategy.ec.europa.eu/en/policies/guidelines-gpai-providers （访问 2026-12-04）；https://artificialintelligenceact.eu/implementation-timeline/ （访问 2026-12-04）。
- 对 agent 平台的功能要求：
  - **模型清单（Model inventory）**：OpenCoordex 作为“模型网关 + 路由”角色，需为每个 `model@provider` 记录版本、接入方式、能力/风险等级、训练数据来源声明——否则下游客户无法完成 GPAI 尽调。对应 NIST GV-1.6（枚举 GAI 系统、记录数据来源/水印/版本/访问模式）。

### EU-4：高风险 Annex III 义务 —— 2027-12-02（未来 12 个月的最重要节点）
- 谁受影响：用于生物识别、关键基础设施、教育、就业/用工、信贷与公共服务准入、执法、移民/边境、司法/民主程序等 Annex III 场景的 provider 与 deployer。
- 何时生效：2027-12-02 起适用 Chapter III Sections 1–3（Art.6(2)+Annex III 类系统）；上市后发生重大设计变更的存量系统同样纳入。
  - 来源：https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai （访问 2026-12-04）；https://digital-strategy.ec.europa.eu/en/policies/guidelines-ai-high-risk-systems （访问 2026-12-04）。
- 对 agent 平台的功能要求（逐条可映射）：
  - 日志留存 Art.12：高风险系统必须自动记录事件；Annex III 1(a) 至少含每次使用起止时间、核对参考库、命中输入数据、人工核验自然人身份。来源 https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-12 （访问 2026-12-04）。→ OpenCoordex 缺口：现有审计链是管理面事件级，缺少“每次模型/工具调用” EU 语义日志 schema。
  - 人工监督 Art.14：能理解能力边界、识别自动化偏见、解释输出、**随时不用/否决/逆转输出、有 stop 按钮安全停机**；生物识别类需双人复核。来源 https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-14 （访问 2026-12-04）。→ OpenCoordex 缺口：审批门只有“放行/拒绝”，缺少 deployer 侧 override + 安全停机语义。
  - 上市后监测 Art.72：provider 建 post-market monitoring 体系与计划（属 Annex IV 技术文档一部分）；模板指南 2027-09-02 前发布。来源 https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-72 （访问 2026-12-04）。
  - 严重事件上报 Art.73：建立因果链后**一般 15 天内**、涉及死亡 **10 天内**、widespread infringement / Art.3(49)(b) 类 **2 天内**报告市场监管机构，可先交不完整初报再补全。来源 https://eur-lex.europa.eu/eli/reg/2024/1689/oj/eng （访问 2026-12-04）。→ OpenCoordex 缺口：无事件 SLA 工作流与上报模板。

### EU-5：高风险 Annex I（嵌入受管制产品）—— 2028-08-02
- 谁受影响：作为医疗器械、电梯、玩具等产品安全部件的 AI 系统 provider。
- 何时生效：2028-08-02 起适用（Omnibus 固定时间线，较原计划延后最多 12 个月）。
  - 来源：https://www.consilium.europa.eu/en/policies/artificial-intelligence-act/timeline-artificial-intelligence/ （访问 2026-12-04）。
- 对 agent 平台的功能要求：与 EU-4 同基线 + 与行业法规（MDR 等）双轨文档复用（Art.72(4) 允许并入已有上市后体系）。OpenCoordex 若不进嵌入式场景，此节点以“文档复用接口”覆盖即可，优先级低于 EU-4。

### CN-1：生成合成内容标识办法 —— 已于 2025-09-01 施行（存量整改压力延续到 2026–2027）
- 谁受影响：境内算法推荐/深度合成/生成式 AI 网络信息服务提供者 + 传播平台 + 应用分发平台。
- 何时生效：2025-09-01 施行；要求显式标识（文本/音频/图片/视频/虚拟场景各模态位置样式）+ 文件元数据隐式标识（含属性/服务者/内容编号要素）；用户声明/疑似合成内容的传播平台须补标；**用户要求提供无显式标识内容的，须签协议明确标识义务并留存对象信息 ≥6 个月**。
  - 来源：https://www.gov.cn/zhengce/zhengceku/202503/content_7014286.htm （访问 2026-12-04）。
- 对 agent 平台的功能要求：导出/下载/复制链路必须携带双标识；“无显式标识特供”走审批 + 6 个月日志；网关需核验上游隐式标识并透传。OpenCoordex 现状：sealed 报告刻意不含原文、无水印/元数据标记能力——**这是对华合规最大单点缺口**。

### CN-2：拟人化互动服务管理暂行办法 —— 2026-07-15 起施行（已生效，执法爬坡期在未来 12 个月）
- 谁受影响：向境内公众提供持续性情感互动（陪伴/照护/支持，拟人人格/思维/沟通风格）的服务提供者；智能客服、知识问答、工作助手、学习教育、科研等不涉及持续情感互动的不适用。
- 何时生效：2026-04-10 公布（第 21 号令），2026-07-15 起施行。
  - 来源：https://www.cac.gov.cn/2026-04/10/c_1777558395078289.htm （访问 2026-12-04）；https://www.gov.cn/gongbao/2026/issue_12806/202606/content_7072472.html （访问 2026-12-04）。
- 对 agent 平台的功能要求：AI 身份提示 + 沉迷/过度依赖弹窗提醒（连续使用超 2 小时提醒）、便捷退出（不得挽留阻碍）、极端情境（自残自杀/重大财产损失）识别干预并联系监护人/紧急联系人、未成年人模式与虚拟亲密关系禁令、安全评估（上线/重大变更/注册 100 万+/MAU 10 万+ 即触发）+ 算法备案与年度核验。→ OpenCoordex 若做陪伴类 agent 才全量触发；通用平台至少需“情感互动模式开关 + 身份提示 + 退出语义”三件套。

### CN-3：算法备案 + 安全评估（持续义务，未来 12–24 个月只会收紧）
- 谁受影响：具有舆论属性或社会动员能力的算法推荐/深度合成/生成式 AI 服务提供者及技术支持者；B2B 封装/嵌套/API 转供同样可能被认定为提供者。
- 规则要点：提供服务之日起 **10 个工作日**内填报备案；网信部门 **30 个工作日**内办结（实践常因补正 kéo 到 2–3 个月）；显著位置公示备案编号；上线舆论属性新产品/新功能前做安全评估；网络日志依法留存配合检查。
  - 来源：https://www.gov.cn/zhengce/2022-01/04/content_5728941.htm （《算法推荐规定》第 24–28 条，访问 2026-12-04）；https://www.gov.cn/zhengce/zhengceku/202307/content_6891752.htm （《生成式 AI 暂行办法》第 17 条，访问 2026-12-04）。
- 对 agent 平台的功能要求：**一键导出备案包**（服务形态/算法类型/自评估报告/公示信息）、变更/注销备案工作流、备案编号公示位、安全评估证据（训练数据说明、标注规则、机制机理审核记录）。

### CN-4：网络安全法修正案涉 AI 条款 —— 2026-01-01 起施行；人工智能综合立法 —— 时间未能核实
- 已生效：2025-10-28 通过、2026-01-01 施行，新增第 20 条（支持 AI 基础研究与算力数据建设、完善伦理规范、加强风险监测评估与安全监管）。
  - 来源：二手梳理 https://www.chancebridge.com/article/?id=2989 （访问 2026-12-04，官方条文以人大/国办文本为准）。
- 未生效/未定：国务院 2026 立法计划部署“加快推进人工智能健康发展综合性立法”，全国人大列预备审议并要求抓紧调研起草、视情安排审议——**具体草案文本与生效日期未能核实**，本报告不做假设。
  - 来源：https://www.gov.cn/yaowen/liebiao/202605/content_7068353.htm （访问 2026-12-04）；https://www.chancebridge.com/article/?id=2989 （访问 2026-12-04）。
- 对 agent 平台的功能要求：按“中央定底线（安全/伦理/个保）、地方促发展”格局预留策略插槽——伦理审查、风险监测评估、安全监管三接口必须可配置、可审计，而不是写死。

### US/INTL-1：NIST AI RMF 1.0 + GenAI Profile（自愿性，但采购与审计事实标准）
- 规则现状：AI RMF 1.0（2023-01，voluntary use）+ 生成式 AI Profile NIST AI 600-1（ companion resource，聚焦治理/内容溯源/预部署测试/事件披露四主题），组织按 Govern/Map/Measure/Manage 落建议行动。
  - 来源：https://nvlpubs.nist.gov/nistpubs/ai/nist.ai.600-1.pdf （访问 2026-12-04）；Playbook https://airc.nist.gov/docs/AI_RMF_Playbook.pdf （访问 2026-12-04）。
- 对 agent 平台的功能要求（Profile 明确点名）：
  - GV-1.6 模型/系统清单 + 条目要素（数据来源/签名/水印/版本、已知问题、人工监督职责、IP 与敏感数据权利、底层模型与访问模式）；
  - GV-1.5 测试/验证/透明方法的文档留存策略；
  - 内容溯源（C2PA/水印/元数据）与实时审计工具（MG-2.2-007）；
  - 事件披露与事后复盘（GV-1.5-002）、部署前评估与 go/no-go 门槛（GV-1.3-002）。

### US/INTL-2：ISO/IEC 42001 可认证 + 42006 审计规则（企业采购硬门槛，2027–2028 放量）
- 规则现状：ISO/IEC 42001:2023（2023-12 发布）是 AIMS 可认证标准；ISO/IEC 42006:2025（2025-07 发布）规范认证机构的人员能力、审计时间、远程审计、监视/再认证规则。
  - 来源：https://www.iso.org/standard/42001 （访问 2026-12-04）；https://www.iso.org/standard/42006 （访问 2026-12-04）；https://www.iec.ch/blog/new-international-standard-sets-rules-auditing-ai-management-systems （2025-07-09，访问 2026-12-04）。
- 对 agent 平台的功能要求：SoA（适用性声明）导出、审计时长测算输入（AI 系统数/高风险数/适用法规数）、审计员只读证据包、监视审计记录链。**无统一法定强制日期**（采购合同驱动）——本条不设“生效日”，设“建议取证窗口 2027 年内”。

## 2. OpenCoordex 合规路线图（按季度，must-have，每条标依赖）

> 季度口径：2026-Q4＝现在起至 2026 年底；重点是 2027-H1（EU-2/EU-4 倒计时）与 2027-H2（EU-4 冻结前）。

### 2026-Q4（现在–12 月底）：堵已生效义务
1. **M1 合成内容双标识 MVP**（显式提示 + 导出文件隐式元数据；传播链不剥离；“无显式特供”走审批 + ≥6 个月对象日志）。覆盖 EU-2 + CN-1。
   - 依赖：网关导出链路清单；元数据 schema 先定后写。
2. **M2 事件上报骨架**（严重事件初报/补报两阶段模板 + 15/10/2 天 SLA 计时器 + 监管联系人配置）。覆盖 EU Art.73。
   - 依赖：M4（签名）未完成前先以哈希链 + 操作人 JWT 角色兜底，上报包标注“未签名”。
3. **M3 备案证据包 v0**（算法类型/服务形态/自评估报告模板/变更记录一键导出 + 备案编号公示位）。覆盖 CN-3。
   - 依赖：M5（模型清单）先出最小字段，否则备案包中模型章节留空必须显式标注。

### 2027-Q1：审计可信度与清单
4. **M4 封印/审计 Ed25519 签名**（复用 `crates/spec::sign` 给 `sealed head` 加签；验签离线化；密钥轮换与吊销）。覆盖 EU-4 取证 + ISO 42001 证据链。
   - 依赖：密钥管理方案（KMS/本地 HSM 二选一）；`GENESIS` 链升级策略（双验兼容一版）。
5. **M5 模型与系统清单**（`model@provider` 注册表：版本/接入模式/能力等级/数据来源声明/已知问题/人工监督职责/IP 标记；TieredRouting 每次决策落盘引用）。覆盖 EU-3 + NIST GV-1.6 + ISO 42001 SoA 输入。
   - 依赖：model_gateway selector 接口冻结；不做历史回填（只新增量 + 存量快照一次）。
6. **M6 EU 日志 schema 对齐 Art.12**（高风险调用：起止时间/参考库/命中输入/核验人；普通调用降采样但可调）。覆盖 EU-4。
   - 依赖：M5（模型引用 ID）；存储配额评审（日志量级先行测算）。

### 2027-Q2：人的控制与上市后体系（EU-4 前一年冻结功能）
7. **M7 Deployer 侧人工监督套件**（override/否决/逆转语义 + 安全停机；自动化偏见提示文案；生物识别场景双人复核开关，默认关、开启需配置）。覆盖 Art.14。
   - 依赖：M2（否决/停机事件同样进上报流）；前端/网关契约版本升级。
8. **M8 Post-market monitoring 计划模板 + Annex IV 技术文档导出**（监测指标/数据源/复核周期/纠正措施 + 一键 PDF/JSON 包）。覆盖 Art.72。
   - 依赖：M5 + M6（无清单无日志，监测计划是空文）。
9. **M9 拟人化模式开关**（AI 身份提示/沉迷弹窗/2 小时提醒/便捷退出/极端情境干预钩子；默认关闭，按部署显式开启）。覆盖 CN-2。
   - 依赖：内容安全分类器接口（无分类器则规则版先行，误报率必须公示）。

### 2027-Q3–Q4：取证与冻结
10. **M10 ISO 42001 取证窗口**（SoA 定稿、内审 + 管理评审记录、只读审计员证据包、监视审计 keel）。覆盖 US/INTL-2 与大企业采购。
    - 依赖：M4 + M5 + M6 + M8 全部完成，否则不要进场（缺证据强行取证只会留不符合项）。
11. **M11 留存策略可配置化**（按司法辖区/数据类型分档：CN 标识对象日志 ≥6 个月、EU 高风险日志全生命周期可调、默认 30 天仅保留非监管数据；删除与留存冲突时留存优先并告警）。覆盖 EU-4 + CN-1。
    - 依赖：存储后端 prune/erase 矩阵测试。
12. **M12 红队/发布门禁**（部署前评估 + go/no-go 阈值 + 高风险 halt 流程，对应 NIST GV-1.3-002/007）。覆盖 EU-4 高风险发布纪律。
    - 依赖：M8（门禁输入来自监测计划指标）。

### 2028-H1：Annex I 预留
13. **M13 行业法规复用接口**（MDR/机械等已有上市后体系字段映射，避免双套文档）。覆盖 EU-5。
    - 依赖：M8。只有确定进嵌入式场景才投入，否则保持接口兼容即可。

## 3. 风险提示（诚实项）
- 中国人工智能综合立法草案文本与生效日**未能核实**，M11/M9 均按“策略可配置”而非“写死法条”实现，以对冲立法不确定性。
- 美国联邦层面无对应强制时间表可写入本报告（本轮未找到可引用的现行强制 AI 法案生效日，故不列），企业侧以合同/NIST/ISO 覆盖。
- 罚则数字本报告不引用——各来源表述口径不一，避免误导，投标/法务场景请以 EUR-Lex 原文与外部律师意见为准。

## English Summary (10 lines)
- EU clock: transparency/GPAI enforcement from 2026-08-02; synthetic marking grace ends 2026-12-02; legacy GPAI by 2027-08-02; Annex III high-risk from 2027-12-02; Annex I products from 2028-08-02.
- China clock: labeling rules effective 2025-09-01 (>=6-month logs for unmarked supply); anthropomorphic-interaction rules from 2026-07-15; filing in 10 working days; AI Act date unverified.
- Platform gaps: no model inventory, no Art.73 incident SLA, sealed reports unsigned, no machine-readable marking, 30-day retention vs 6-month/Annex-IV needs.
- Roadmap: 2026-Q4 marking plus incident plus filing pack; 2027-Q1 signatures plus inventory plus Art.12 logs; 2027-Q2 oversight plus post-market plus companion-mode switch; then ISO 42001 window.
