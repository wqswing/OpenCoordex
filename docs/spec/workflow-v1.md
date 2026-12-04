# Workflow Spec v1（`opencoordex/v1`）

> 状态：**草案 v1.0.0**。这是不可逆决定 #1 —— 一旦客户写了 200 个 SOP，改语义边界等于让他们重写。
> 目标读者：写 SOP 的业务方、实现运行时的工程师、做审计的合规方。

---

## 0. 为什么需要这份 spec

企业要的不是"AI 能自己决定做什么"，而是**明确规定谁、在什么条件下、按什么顺序、做什么**，并且事后能证明确实按这个规定做了。

所以工作流不是一个"执行图"，是一份**可执行、可版本化、可签名的制度文件**。它的三件事必须同时成立：

| 要求 | 在 spec 里的落点 |
|---|---|
| **清晰** | 每个节点有 id、title、`uses`、`effects`；流程可读，不需要看代码 |
| **受控** | 每步声明能力与副作用；审批是节点类型（不是外挂）；预算与截止时间是全局约束 |
| **可举证** | 每个节点的执行产生一条带哈希的审计事件，绑定 `workflow_digest` |

---

## 1. 制品形态

一份工作流就是一个 YAML 文件，唯一标识由三部分组成：

```
workflow_id @ version # digest
```

- `metadata.id`：稳定标识，改名视为新工作流
- `metadata.version`：语义化版本，**执行记录里必须记下它**
- `digest`：规范化后的 SHA-256（OCJ-1：键排序、紧凑分隔符、数字用定点小数），**审计锚定的对象**

> **数字写法规则**：工作流里禁止裸指数（`1e21`、`2E-3`）。YAML 1.1 解析器把它当字符串、YAML 1.2 当浮点，同一份文档会得到两种 AST，digest 就会随解析器而异。校验器直接拒绝这种写法，并给出可执行的提示。这是本项目实际踩到过的坑，不是理论洁癖。

> 重要：`version` 是给人看的，`digest` 是给审计看的。两者都必须进审计事件，因为"v1.2.0 改过三次"和"这份文件当时到底是哪一版"是不同的问题。

---

## 2. 概念模型

```
Workflow
├── metadata        身份、版本、负责人、标签
├── spec.inputs     输入契约（类型、必填、默认）
├── spec.limits     全局约束（截止时间、预算、并发度）
├── spec.policy     默认能力与数据等级
└── spec.nodes[]    节点图
    ├── task        做事（工具 / 模型 / 子流程）
    ├── gate        等人（审批，带 SLA 与超时策略）
    ├── join        会合（等待并行分支）
    ├── loop        迭代（有上限，显式声明）
    └── terminal    终止（成功或失败）
```

### 2.1 节点通用字段

| 字段 | 必填 | 说明 |
|---|---|---|
| `id` | ✅ | `[a-z][a-z0-9_]{0,63}`，全局唯一 |
| `type` | ✅ | `task` / `gate` / `join` / `loop` / `terminal` |
| `title` | ✅ | 人类可读，**审计报告里直接出现** |
| `next` | ✅(除 terminal) | 后继：字符串、字符串数组、或条件边数组 |
| `timeout` | 建议 | `10m` / `2h` / `3d` |
| `retries` | 可选 | `{max, backoff, retryOn}`，`max ≤ 5` |
| `onError` | 可选 | `fail`（默认）/ `continue` / `compensate:<nodeId>` |
| `dataClass` | 建议 | `public` / `internal` / `confidential` / `restricted` |

### 2.2 `task` 节点

| 字段 | 说明 |
|---|---|
| `uses` | 能力标识，如 `tool.web_fetch` / `llm.analyze` / `tool.doc_sign` / `subflow:<id>` |
| `with` | 静态参数（可含 `${...}` 引用） |
| `effects` | **必填**，见 2.6 |
| `capability` | 可选，覆盖 `spec.policy` 的默认能力解析（如 `llm.tier: premium`） |

### 2.3 `gate` 节点（审批）

这是"SOP 绑人"的地方，也是与普通 workflow engine 的分水岭。

| 字段 | 必填 | 说明 |
|---|---|---|
| `approvers` | ✅ | `[role:compliance_officer]` / `[user:alice]` / `[group:finance]` |
| `quorum` | 可选 | 默认 1；`-1` 表示全部 |
| `sla` | 建议 | 超时前必须有人处理 |
| `onTimeout` | ✅ | `escalate` / `reject` / `auto_approve`（**后者需在 `metadata.labels` 标注 `auto-approve: allowed`**） |
| `separationOfDuty` | 可选 | `true` 时禁止发起人审批自己的流程 |

### 2.4 `join` 节点

| 字段 | 说明 |
|---|---|
| `waitFor` | 必须列全并行分支的**末端节点 id** |
| `joinPolicy` | `all`（默认）/ `any` / `n_of_k` + `k` |

### 2.5 `loop` 节点

`over`（表达式）、`body`（节点 id 列表）、`maxIterations`（**必填，无默认**）。没有上限的循环在企业流程里等于事故。`over` 在进入循环时求值一次，必须是 JSON 数组；长度超过 `maxIterations` 直接失败，**不截断**——截断一份工作清单是静默降级，不是优化。

### 2.6 `effects`（副作用声明）

```
read_local | read_external | write_local | write_external | execute | network_egress
```

这不是装饰，是**出网治理的输入**：`read_external` / `network_egress` 会在执行前过一次 egress 决策；`write_*` 会要求审批或事后双人确认（取决于 `spec.policy.requireApprovalFor`）。

---

## 3. 条件表达式

只允许**纯函数式子集**，不支持任意代码：

```
score.risk > 0.3
amount > 10000 and currency == "EUR"
status in ["pending", "review"]
```

变量命名空间：`inputs.*`、`nodes.<id>.outputs.*`、`run.attempts`。比较运算、`and/or/not`、`in`、数字与字符串字面量。**禁止函数调用**（需要计算就在上一步的节点里算）。

> 理由：表达式要能被静态分析、能被审计员读懂、能保证可重放。写 Turing 完备的 DSL 会同时失去这三样。

---

## 4. 执行语义

本节是运行时契约（`ocx-spec` 0.3.0 起）：输入是工作流定义、`inputs` 与运行选项；输出是按 attempt 编号的审计事件流；失败必须以非零退出码终止，并留下可验证的失败事件。实现可以不同，下列语义不得静默改变。

1. **开始**：`spec.start` 指定的节点（默认取唯一无入边节点）。
2. **并行**：`next` 给多个节点即并行；必须最终汇到 `join`，否则静态校验报错。
3. **重试分类与 attempt 编号**：`retries.retryOn` 只允许 `transient` / `timeout` / `rate_limited`；`retryOn` 之外的错误（包括业务错误）一律不重试。首次尝试的 `attempt` 为 1，每次重试递增 1；**重试不覆盖上一条记录**——失败的一次尝试和成功的一次尝试各产生一条事件，事件身份始终是 `(run_id, node_id, attempt)`。`retries.max` 是首次尝试之后允许的重试次数（`max = 0` 表示只尝试一次）；耗尽后该节点进入失败路径，不得把最后一次失败当作成功。
4. **检查点**：每个节点完成即落盘（输入摘要、输出摘要、模型、成本、审批）。崩溃后从最后检查点恢复。
5. **补偿触发与 `compensated` 状态**：节点在重试耗尽后仍然失败、且声明了 `onError: compensate:<nodeId>` 时，运行器执行一次补偿节点。审计里为**原节点**写一条 `status=compensated` 的事件，`note` 说明由谁补偿、原因是什么；补偿节点本身是“为产生副作用而执行”，不再单独产生事件。补偿失败写进同一条事件的 `note`，不会被吞掉后报告成功，也不会递归补偿。
6. **循环 `over` / `maxIterations`**：`over` 求值后必须是 JSON 数组，否则节点以 `status=failed` 中止（`loop_over_not_a_list`）；数组长度超过 `maxIterations` 同样失败（`loop_exceeds_max_iterations`）。`body` 按依赖顺序对每个元素执行一次，表达式作用域内可引用 `item` 与 `index`，每次迭代的事件带 `attempt = 轮次`。跑完后沿 `next` 继续。
7. **预算与 `budget_exhausted`**：每次 task 的成本累加后检查 `--max-usd`。超限时该节点写入 `status=failed`、`note=budget_exhausted` 并立即中止整次运行——**不强杀进程、不悄悄降级模型**；已产生的事件仍在链上，失败形态可审计。
8. **确定性重放**：给定同一 `spec digest` + 同一 `inputs` + 同一 `model snapshot`，重放必须得到同一节点序列。所有非确定性来源（时间、随机、外部数据）必须由节点显式声明并记录。

---

## 5. 审计事件模型（v1）

每个节点的**每次尝试**产生一条事件：

```json
{
  "schema": "opencoordex.audit.node/v1",
  "run_id": "run-284f5aba6a3e93e7",
  "workflow_id": "vendor_onboarding",
  "workflow_version": "1.0.0",
  "workflow_digest": "sha256:...",
  "node_id": "gate_review",
  "node_title": "合规复核",
  "attempt": 1,
  "status": "completed | denied | compensated | terminal:success",
  "started_at": "2026-01-01T00:00:00Z",
  "ended_at": "2026-01-01T00:05:00Z",
  "inputs_digest": "sha256:...",
  "outputs_digest": "sha256:...",
  "model": "gpt-4o",
  "provider": "openai_eu",
  "tokens_in": 1234,
  "tokens_out": 567,
  "cost_usd": 0.0123,
  "price_version": "2026-01",
  "approver": "alice@corp",
  "decision": "approved",
  "note": "deny reason or gate comment (optional)",
  "prev_hash": "sha256:...",
  "hash": "sha256:...",
  "sig": "ed25519:..."
}
```

事件的唯一身份是 `(run_id, node_id, attempt)`，**没有独立的 `event_id`**：多一个自生成的 uuid 只会多一个需要被信任、却无法被校验的字段。`provider` 缺失表示该节点没有走声明的集成（例如纯本地节点），它与 `model` 一起回答"谁在哪里服务的这次调用"。

`inputs_digest` / `outputs_digest` 存哈希而非原文，原文放受控存储——**审计要能证明"没改过"，不等于要到处散发客户数据**。

链只能证明"文件内部自洽"，不能证明"没有少一条"。所以每次运行在事件流之外写一个 `head.txt`：

```
run_id=run-284f5aba6a3e93e7
workflow=vendor_onboarding@1.0.0
digest=sha256:f93e0ea8…
events=8
head=sha256:…
```

（`workflow digest` 由定义决定，跨机器稳定；`head` 取决于运行时与事件内容，示意即可。）

校验时同时给出事件文件与 head 文件，**截断尾部会被发现**；只给事件文件时，截断后的链仍然"自洽"——这不是漏洞，是哈希链的固有限制，必须靠外部锚点补足（签名与外部存证是下一层）。

---

## 6. 版本与兼容

| 变更 | 规则 |
|---|---|
| `apiVersion` | 只在破坏性变更时提升（`opencoordex/v2`） |
| 新增可选字段 | 允许，minor 版本 |
| 新增必需字段 | **禁止**，必须提升 `apiVersion` |
| 语义变更（如重试默认值） | 必须记入 CHANGELOG 的 "semantics" 段 |

兼容性检查写进 CI：`ocx spec check --against <旧版本>` 保证旧工作流不用改就能在新运行时跑。

---

## 7. 静态校验（编译期必须挡住的）

- 环（除非 `loop` 显式声明）
- 不可达节点
- `gate` 无 `approvers` / 无 `onTimeout`
- `task` 无 `uses` / 无 `effects`
- 并行分支未汇到 `join`
- `join.waitFor` 与实际分支不匹配
- `compensate:` 指向不存在的节点
- 表达式引用不存在的变量
- `loop` 无 `maxIterations`

这些不是"最好有"，是**没有就不能上生产**。校验器见 `tools/validate_workflow.py`。

参考实现（Rust）：`crates/spec`，二进制 `ocx-spec`。

```bash
ocx-spec check  <file>...   # 校验，errors 非零退出
ocx-spec plan   <file>      # 打印执行波次（同波次可并行）
ocx-spec digest <file>      # 打印审计锚定用的 digest
```

**digest 必须跨实现一致**：Rust 实现与 `tools/validate_workflow.py` 对同一文件必须得到逐字节相同的 `sha256:`。这份一致性由测试保证——如果两个实现不一致，说明"审计锚定"这件事根本没有定义清楚。

规范化格式定义为 **OCJ-1**（见 `crates/spec/src/canonical.rs`）：键按字节序排序、紧凑分隔符、字符串保留 UTF-8（中文不转义）、整数按十进制、浮点用 17 位定点小数并去掉尾零。之所以不用 RFC 8785（JCS），是因为 JCS 绑定 JS 的数字表示（`1e+21`），而 Rust 与 Python 各自写出不同拼法；OCJ-1 直接禁止科学计数法，两边都能用 `{:.17}` 得到相同数字。

---

## 8. 明确不做

- 图灵完备的脚本节点（不可审计）
- 隐式全局变量
- 无上限循环
- 在 spec 里写 provider 特定参数（那是 adapter 的事）
- 可视化拖拽作为唯一编辑方式（UI 只读，编辑走 YAML + diff）

---

## 9. 参考运行时（W3-lite）

`ocx-spec run` 是本 spec 的**可执行参考实现**，用于演示与验收，不是生产执行器。

```bash
ocx-spec run docs/spec/examples/vendor-onboarding.yaml --out runs/demo
ocx-spec trace runs/demo/events.jsonl
ocx-spec verify runs/demo/events.jsonl runs/demo/head.txt
```

**必读的三条限制：**

1. **工具与模型是 mock 的。** 每个 task 的输出来自 `(seed, node_id, uses)` 的哈希，字段固定为 `risk / amount / matched / recovered / ok / value`。它只用来驱动分支，**不代表任何语义质量**。看到 `risk=0.12` 不代表风险评估是真的。
2. **可复现是硬要求。** 同一 `(workflow, seed)` 必须产生逐字节相同的 `events.jsonl`。这条由测试保证（`same_seed_reproduces_identical_bytes`）。如果 mock 都复现不了，真实运行的审计链就没有意义。
3. **不支持的一律报错，不静默降级。** 0.2 的 mock 运行时会直接拒绝 `loop`，重试与补偿也只做静态校验；0.3.0 起，这些节点按 §4 的契约执行。任何尚未接入的能力仍必须以非零退出暴露，不能伪装成功。

0.2 已实现：顺序执行、并行扇出、条件分支（含 catch-all）、`join` 屏障、`gate` 决策分流、终态判定、哈希链事件流、头部封印与校验。0.3.0 的运行时契约（重试 / 补偿 / `loop` / 预算）见 §4；真实适配器与上述运行时能力以最终合并的实现为准。

执行波次可用 `ocx-spec plan` 预览——同一波次内的节点互不依赖，可并行。

---

## 10. 成本与账本（F1）

**唯一口径：USD / 1M tokens。** 价格表只有一份（`crates/spec/src/pricing.rs`），每次数字变动必须同时提升 `PRICE_VERSION`，事件里记录该版本号。

```bash
ocx-spec cost runs/demo/events.jsonl
```

```
run-284f5aba6a3e93e7  events=8  price_version=2026-01
  model               events       tok-in      tok-out        cost
  claude-sonnet            1          310          301     $0.0054
  gpt-4o                   5        4,333        1,512     $0.0260
  TOTAL                    6        4,643        1,813     $0.0314
  recomputed=$0.031398  stored=$0.031398
  prices consistent with the table ✓
```

三条规则：

1. **账本重算而不是信任。** `cost` 命令从 tokens × 价目表重新计算，与事件里存的 `cost_usd` 对比；偏差 >1% 直接非零退出。存下来却无法复算的数字不是账本，是断言。
2. **未知模型返回 `None`，不是 0。** 静默按零计价是成本控制悄悄失效的标准姿势。
3. **账本必须能回答"这是哪一版价格算的"。** 混用价格版本会被点名。

> 这个模块存在的原因很具体：项目原实现里有两张价目表，一张按 `$/1K`、一张按 `$/1M`，同一批数字，导致成本报告放大约 1000 倍，而没有任何东西对过账。

---

## 11. 三层证据：链、签名、锚定

审计要能回答三个不同的问题，缺一层就只是更弱的断言：

| 层 | 命令 | 证明了什么 | 独自不能证明什么 |
|---|---|---|---|
| **哈希链** | `verify events.jsonl` | 文件内部自洽，任一字段被改都可发现 | 整份文件可被**重算**重写；尾部可被删除 |
| **签名** | `verify --pubkey <hex>` | 每条事件由私钥持有者产生 | 何时产生；私钥泄露后无从区分 |
| **锚定** | `verify --anchors anchors.jsonl` | 这个 head 在 `anchored_at` 之前已存在 | 内容正确；只有哈希被固定 |

```bash
ocx-spec keygen                                  # 生成密钥对
ocx-spec run  wf.yaml --key <hex|demo> --out runs/r1
ocx-spec anchor runs/r1/events.jsonl --store anchors.jsonl --key <hex>
ocx-spec verify runs/r1/events.jsonl runs/r1/head.txt --pubkey <pub> --anchors anchors.jsonl
ocx-spec prove  runs/r1/events.jsonl --out bundle --pubkey <pub> --anchors anchors.jsonl
```

**为什么签名不是可选项**——实测：把 `auto_register` 的 `tokens_out` 改掉，然后重算全部 8 条哈希：

```
$ ocx-spec verify forged.jsonl
chain OK      events=8 head=sha256:…                     ← 链检查被骗过
$ ocx-spec verify forged.jsonl --pubkey <pub>
signatures BROKEN — event 5 (auto_register): signature does not match the public key
```

**为什么锚定也不是可选项**——删掉最后一行，每条签名依然真实有效：

```
$ ocx-spec verify truncated.jsonl --pubkey <pub>
signatures OK every event signed by ed25519:…              ← 签名检查被骗过
$ ocx-spec verify truncated.jsonl --anchors anchors.jsonl
anchor MISSING — head … was never published
```

`prove` 把上面全部打包成可交给第三方的目录：`events.jsonl`、`head.txt`、`proof.json`、`public_key.txt`、`README.txt`（含三条独立校验命令）。

**当前限制（诚实列明）**：私钥仍由本地文件/环境变量持有，没有 KMS 集成；锚定目标是本地 `anchors.jsonl`，生产应改为 S3 Object Lock / WORM / 时间戳权威；锚点只固定哈希，不固定内容。

---

## 12. 变更即制品：语义 diff

"SOP 改了"不是一句可评审的话。`ocx-spec diff` 把两版工作流变成可评审的差异，并标出哪些属于**削弱控制**：

```
$ ocx-spec diff vendor-1.0.yaml vendor-1.1.yaml
vendor_onboarding  1.0.0 -> 1.1.0
  digest sha256:f93e0ea8… -> sha256:e783b088…

  ~ metadata   version: 1.0.0 -> 1.1.0
  ~ gate       compliance_review   approvers: ["role:compliance_officer"] -> ["role:finance_manager"]   [BREAKING]
  ~ task       sign_contract       effects: [write_external, network_egress] -> [write_external]

3 change(s), 1 breaking
```

判定为 **breaking** 的五种情况（都是"控制被削弱"）：

1. 删除节点
2. 审批人变少 / 审批人变更
3. `effects` 扩大（新增 `network_egress` 或任何 `write_*`）
4. `dataClass` 升高（internal → restricted）
5. 取消某类副作用的审批要求（`policy.requireApprovalFor` 删项）

`--check` 在任何变更时非零退出，可直接做 PR 门禁。配合 §1 的 `digest`，一份变更单可以同时给出"改了什么"和"改完之后的字节指纹"。

---

## 13. 边界强制：声明变成拦截

`effects` 与 `dataClass` 在 §2 里是声明，在运行时是**执行前的判定**。每个 task 启动前调用 `egress::decide`，结果三选一：

| 判定 | 行为 |
|---|---|
| `Allow` | 正常执行 |
| `RequireApproval` | mock 运行时按 `--gate` 决定：approve → 放行并记 `note`；reject/alternate → 拒绝 |
| `Deny` | **中止整次运行**，写入一条 `status=denied` 的审计事件，退出码 1 |

判定顺序（fail-closed）：网络关闭 → 数据等级不在白名单（未知等级也算）→ 属地不允许 → 需要审批 → 放行。

```
$ ocx-spec run vendor-onboarding.yaml --deny-egress
  1  collect_profile  task  denied  0  0  $0.0000  network egress disabled for this deployment
  chain: OK
  DENIED at collect_profile: network egress disabled for this deployment
  (run halted; the denial itself is in the chain)
```

```
$ ocx-spec run vendor-onboarding.yaml --allow-data-classes public,internal
  1  collect_profile   task  completed  …
  …
  DENIED at enrich_registry: data class confidential may not leave this host
```

关键点：**被拒绝的运行仍然是一条合法的哈希链**，而且只有一条（`events=1`）。它证明的不是"流程跑完了"，而是"系统在正确的位置拒绝了它"——这在审计上往往比成功更有用。

三个开关：`--deny-egress`、`--allow-data-classes <csv>`、`--require-approval-for <csv>`。**默认是放行的**，因为要让自带示例跑得动；真实部署必须显式收紧，这一点在 README 的"已知问题"里也写明了。

### 13.1 属地不是偏好，是约束

`--integrations <dir>` 读入集成清单后，每个模型都带着"哪个 provider 服务它、那个 provider 在哪"：

```
$ ocx-spec providers docs/spec/integrations/examples
  model_provider  anthropic_eu  anthropic         eu   claude-sonnet $3.00/$15.00
  model_provider  openai_eu     openai-compatible eu   gpt-4o $2.50/$10.00, gpt-4o-mini $0.15/$0.60
```

`--require-residency eu` 之后，**选不出符合属地的 provider 就中止**，没有 failover：

```
$ ocx-spec run vendor-onboarding.yaml --integrations ./only-openai --require-residency eu
  1  collect_profile  task  completed  548   127  $0.0026
  …
  5  assess           task  denied       0     0  $0.0000  model claude-sonnet is not declared by any integration manifest, so residency "eu" cannot be proven

  events=5 tokens=3271 cost=$0.0140
  chain: OK
  DENIED at assess: …
```

注意它停在第 5 步——前面 4 步的 provider 都声明在 eu，能证明；到 premium 节点，清单里没有 `claude-sonnet` 的任何 provider，**证明到此为止**。这不是"尽力而为"，也不是"回落到不相干地区"。

匹配规则：

| provider 声明 | 要求 `eu` 时 | 理由 |
|---|---|---|
| `[eu]` | 通过 | 精确匹配 |
| `[*]` | 通过 | 声明了任何地区都可以 |
| `[local]` | 通过 | 数据不出主机，比任何国境更强 |
| `[us]` | **拒绝** | — |
| 未声明该模型 | **拒绝**（当清单非空且设了属地要求） | 无法证明它在哪里跑 |

每条事件的 `provider` 字段记录实际服务的集成，所以"在 eu 跑的"不是一句承诺，是可以逐条核对的记录。
