# 集成清单 v1（integrations-v1）

状态：草案，随 `opencoordex-spec` 0.1 发布
适用范围：工作流可以调用的外部系统——模型供应商、工具服务器、数据源、触发器、出口、身份源
参考实现：`crates/spec/src/manifest.rs`
结构定义：[`integrations-v1.schema.json`](./integrations-v1.schema.json)
示例：[`integrations/examples/`](./integrations/examples/)

---

## 1. 为什么需要清单

在早期实现里，"支持哪些模型 / 工具 / 数据源"通常长这样：

```rust
if provider == "openai" && model.starts_with("gpt-4") { ... }
else if provider == "anthropic" { ... }
else { return Err("unsupported") }
```

这段代码能跑，但它把四件事混在了一起，而每一件都有人要签字：

1. **支持矩阵不可审计。** 客户问"你们能不能接我们的 SAP？数据落在哪里？"没有人能从代码里
   直接导出答案；答案取决于谁读懂了哪个 `match` 分支。
2. **销售承诺与实现漂移。** PPT 上写"支持 MCP"，代码里只实现了 `mcp-stdio` 的一个子集，
   没有测试能证明差异。
3. **合规无法回答数据出境。** 模型 endpoint、SIEM 出口、SQL 连接串分散在环境变量里，
   `residency` 从来不是一等公民，等到 DPA 审核时才临时填表。
4. **新增一个供应商要改代码、发版、重新评审。** 而它本来只是一行声明。

集成清单把"支持矩阵"变成**可执行声明**：

- 和 workflow spec 用同一套 CI：解析、枚举校验、组合校验、diff、review、签名、归档。
- 清单进入版本库，变更就是一次可追溯的提交，而不是一次口头确认。
- 运行时（以及审计事件）引用清单的 `id@version`，事后能还原"当时允许了什么"。
- 清单**只描述边界**：是什么、说哪种协议、数据允许落在哪、暴露哪些能力、由哪套测试证明。
  它不描述重试策略、超时、凭据轮换——那些属于 adapter 的实现细节。

一句话：**清单是承诺，adapter 是兑现承诺的代码。** 两者必须分开，否则承诺永远追不上代码。

---

## 2. 一个清单长什么样

```yaml
kind: model_provider
id: openai_eu
version: "2.3.0"
protocol: openai-compatible
endpoint: https://eu.api.openai.com/v1
residency:
  - eu
capabilities:
  - chat.completions
  - responses
  - tools.function_calling
models:
  - id: gpt-4o
    context: 128k
    price:
      input: 2.5
      output: 10.0
      unit: usd_per_mtok
  - id: gpt-4o-mini
    context: 128k
    price:
      input: 0.15
      output: 0.6
      unit: usd_per_mtok
conformance: conformance/model-provider/openai-compatible.yaml
```

清单是一个 YAML 文档，一个文件只描述**一个**集成。解析分两步，刻意不合并：

| 阶段 | 函数 | 管什么 | 失败形态 |
| --- | --- | --- | --- |
| 形状 | `parse()` | 类型、必填字段、**未知字段** | `Err(String)`，带行列号 |
| 语义 | `check()` | kind / protocol / 组合 / id / semver / residency / price / conformance | `Vec<String>`，空表示通过 |

未知字段必须失败。把 `residency` 拼成 `residancy` 时，最危险的结果不是报错，而是
"字段被静默忽略、驻留约束消失、清单仍然通过"。所以 `deny_unknown_fields` 不是洁癖，
是安全控制。

`check()` 一次返回所有错误，而不是遇到第一个就停；CI 日志应该能一次修完，而不是挤牙膏。
错误字符串以字段路径开头（`kind:`、`models[0].price.unit:`），便于机器聚合。

---

## 3. 顶层字段

| 字段 | 类型 | 必填 | 约束 | 说明 |
| --- | --- | --- | --- | --- |
| `kind` | string | 是 | 6 个枚举值之一 | 集成类别，决定其余字段的语义 |
| `id` | string | 是 | `^[a-z][a-z0-9_]{0,63}$` | 机器标识；同一部署内唯一，发布后不改 |
| `version` | string | 是 | SemVer 2.0.0 | **这份清单**的版本，不是协议版本 |
| `protocol` | string | 是 | 8 个枚举值之一，且受 `kind` 约束 | 线上协议族 |
| `endpoint` | string | 条件必填 | 非空、无首尾空白；HTTP 类必须是绝对 URL | 地址、连接串或 stdio 命令 |
| `residency` | string[] | 是 | 非空，元素为 `*`、`local` 或小写 ISO 3166-1 alpha-2 | 允许处理和存储数据的区域；`local` 表示不离开本机 |
| `capabilities` | string[] | 是 | 元素匹配 `^[a-z][a-z0-9_.:-]{0,63}$`，不重复 | 暴露的能力名单；可为空 |
| `models` | object[] | 否（`model_provider` 必填且非空） | 其他 kind 省略即可，不必写 `models: []` | 模型目录 |
| `conformance` | string | 条件必填 | `tool_server` 必填；仓库内相对路径 | 一致性测试套件位置 |

字段设计上的几个取舍：

- `kind` 与 `protocol` 都是 `String` 而不是 Rust `enum`，是为了让"未知值"走 `check()` 的
  错误列表，而不是在反序列化阶段变成一句难以聚合的 serde 错误。枚举集合是协议的一部分，
  集中定义在 `KINDS` / `PROTOCOLS` 常量里。
- `endpoint` 是 `Option`：`mcp-stdio` 可以没有网络地址；其余协议必须声明。
- `residency` 不接受"空数组 = 未指定"。未指定和"任何区域"是两件事，后者必须显式写 `*`。
- `capabilities` 允许为空，但**不允许重复**；重复通常意味着复制粘贴事故，而不是意图。

---

## 4. 六类集成

### 4.1 `model_provider` — 模型供应商

| 字段 | 要求 |
| --- | --- |
| `protocol` | `openai-compatible` 或 `anthropic` |
| `endpoint` | 必填，绝对 `http(s)://` URL；禁止在 URL 中携带凭据 |
| `models` | 必填且至少一个；`id` 唯一、非空、无空白、≤128 字符 |
| `models[].context` | 可选，人类可读的上下文窗口，如 `128k` |
| `models[].price` | 可选；出现时 `unit` 必须为 `usd_per_mtok`，`input`/`output` 为有限非负数 |
| `capabilities` | 例如 `chat.completions`、`responses`、`tools.function_calling` |
| `conformance` | 可选；声明"支持某协议"时应提供 |

价格不是装饰。`price.unit` 只允许 `usd_per_mtok`（美元 / 百万 token），与内部计价账本
（`pricing.rs`）使用同一单位。历史事故是一次 `$/1K` 与 `$/1M` 混用让成本报告放大了 1000 倍；
把单位写进清单、并在校验时拒绝其它拼写，比在报表里发现更便宜。

`price` 允许缺省，表示"供应商未公布价格"。这与"价格为零"不同：账本遇到未知价格应记为
`None`，而不是 `0.0`。

### 4.2 `tool_server` — 工具服务器

| 字段 | 要求 |
| --- | --- |
| `protocol` | `mcp-stdio` 或 `mcp-sse` |
| `endpoint` | `mcp-sse` 必填且为绝对 `http(s)` URL；`mcp-stdio` 为启动命令，可省略 |
| `capabilities` | 工具白名单；运行时只能调用这里列出的工具 |
| `models` | 必须为空 |
| `conformance` | **必填**，仓库内相对路径 |

工具服务器的风险不在于"连不上"，而在于"连上了但行为与声明不符"：多暴露一个
`files.delete`，或者把错误码映射成成功。因此 `conformance` 是唯一一个被强制要求的
一致性字段——没有套件的工具服务器，不允许进入受控环境。

### 4.3 `data_source` — 数据源

| 字段 | 要求 |
| --- | --- |
| `protocol` | `sql` |
| `endpoint` | 必填；连接串，**不得包含用户名/口令**，凭据由密钥管理注入 |
| `capabilities` | 允许访问的表/视图或查询类别，例如 `read.vendor_master` |
| `residency` | 数据实际存放区域；决定查询能否下发 |
| `models` | 必须为空 |
| `conformance` | 可选；建议提供 schema 快照与查询用例 |

SQL 连接串不含凭据是硬规则：清单会进入版本库、工单和审计包，它不能同时是秘密。

### 4.4 `trigger` — 触发器（入站）

| 字段 | 要求 |
| --- | --- |
| `protocol` | `http-webhook` |
| `endpoint` | 必填；平台暴露的入站 URL |
| `capabilities` | 接受的事件类型，例如 `invoice.created`、`vendor.updated` |
| `models` | 必须为空 |
| `conformance` | 可选；建议提供签名校验、重放与去重用例 |

触发器是攻击面：清单声明的 `capabilities` 就是允许进入工作流的事件白名单，未列出的事件
必须在网关处拒绝，而不是靠工作流内部再判断。

### 4.5 `sink` — 出口

| 字段 | 要求 |
| --- | --- |
| `protocol` | `http-webhook` 或 `siem` |
| `endpoint` | 必填；`siem` 可为 HEC/syslog 网关地址 |
| `capabilities` | 例如 `audit.export`、`siem.hece` |
| `models` | 必须为空 |
| `conformance` | 可选；`siem` 出口建议提供格式与投递语义用例 |

`sink` 是数据离开平台的最后一跳。审计链的外锚（`anchor.rs`）可以落到 `siem` 类型的
sink；因此 `protocol: siem` 的清单需要额外的变更评审，而不是普通配置更新。

### 4.6 `identity_provider` — 身份源

| 字段 | 要求 |
| --- | --- |
| `protocol` | `ldap` |
| `endpoint` | 必填，绝对 `ldap://` 或 `ldaps://` URL；生产环境应使用 `ldaps` |
| `capabilities` | 例如 `user.authenticate`、`group.lookup` |
| `models` | 必须为空 |
| `conformance` | 可选；建议提供组映射与禁用用户用例 |

身份源决定"谁可以批准 gate"。它的清单变更应与 IAM 变更同等级评审。

---

## 5. `kind` × `protocol` 组合矩阵

| kind \ protocol | openai-compatible | anthropic | mcp-stdio | mcp-sse | http-webhook | sql | ldap | siem |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| `model_provider` | ✅ | ✅ | — | — | — | — | — | — |
| `tool_server` | — | — | ✅ | ✅ | — | — | — | — |
| `data_source` | — | — | — | — | — | ✅ | — | — |
| `trigger` | — | — | — | — | ✅ | — | — | — |
| `sink` | — | — | — | — | ✅ | — | — | ✅ |
| `identity_provider` | — | — | — | — | — | — | ✅ | — |

组合不在表内即错误。例如 `kind: model_provider` + `protocol: mcp-stdio` 会被拒绝：
协议名相同不代表语义相同，模型供应商不通过 MCP 暴露补全接口。

---

## 6. 校验规则汇总

实现位置：`src/manifest.rs::check`。规则如下，`check()` 一次返回全部错误，而不是遇到第一个就停。

1. `kind` ∈ `KINDS`（6 个值）。
2. `protocol` ∈ `PROTOCOLS`（8 个值）。
3. `(kind, protocol)` 在组合矩阵内。
4. `id` 匹配 `^[a-z][a-z0-9_]{0,63}$`。
5. `version` 是 SemVer 2.0.0：三段非负整数、无前导零，可带 prerelease / build。
6. `endpoint`：非 `mcp-stdio` 必填；非空、无首尾空白；HTTP 类协议必须是绝对
   `http(s)://` URL；`ldap` 必须是绝对 `ldap(s)://` URL。
7. `residency`：非空；每项为 `*` 或两位小写字母；不允许重复。
8. `capabilities`：每项匹配 `^[a-z][a-z0-9_.:-]{0,63}$`；不允许重复。
9. `models`：`model_provider` 至少一个；其它 kind 必须为空；模型 `id` 唯一、非空、
   无空白、≤128 字符；`context` 若出现必须非空且无首尾空白。
10. `price.unit` 必须等于 `usd_per_mtok`；`input` / `output` 必须是有限非负数。
11. `conformance`：`tool_server` 必须提供；若出现，必须是仓库内相对路径，不得以 `/`
    开头，不得包含 `.`、`..` 段或空段，不得使用反斜杠。

`check()` 不读文件系统。`conformance` 只校验**路径形状**；路径是否存在、套件是否通过，
由 CI 的独立步骤负责——校验器保持纯函数，才能在 air-gapped 环境和 WASM 里运行。

---

## 7. 版本与兼容策略

### 7.1 三个版本号不要混

| 名称 | 位置 | 含义 |
| --- | --- | --- |
| 规范版本 `v1` | 文件名、schema `$id` | 字段集合与语义的**大版本**，只在破坏性变更时递增 |
| 清单版本 `version` | 每个 YAML 内 | **这一份集成声明**的 SemVer |
| 协议版本 | 由 `protocol` 与 provider 决定 | 例如 OpenAI API 版本、MCP 修订版 |

清单里没有 `apiVersion` 字段：文件放在 `integrations-v1/` 下、并以 schema `$id` 标识，
已经足够。少一个字段，就少一处可以写错的地方。

### 7.2 清单 `version` 的 SemVer 含义

- **MAJOR**：破坏性变更——删除或重命名 capability、删除模型、改变 `protocol`、
  缩小 `residency`、改变 `endpoint` 的信任域。
- **MINOR**：向后兼容的新增——新增模型、新增 capability、扩大 `residency`。
- **PATCH**：不改变对外承诺的修正——文档、笔误、conformance 路径修正。

已发布的 `id@version` **不可变**。要改内容就发新版本，不能原地覆盖；否则审计日志里
引用的 `id@version` 会指向另一份清单，"当时允许了什么"就失去了意义。

### 7.3 消费方必须遵守的规则

1. **拒绝未知字段。** 拼写错误必须失败，不能静默忽略。
2. **拒绝未知 `kind` / `protocol`。** 不要"尽力而为"地执行一个不认识的协议。
3. **容忍未知 capability。** capability 是开放集合：旧运行时遇到新能力应忽略该项，
   而不是拒绝整份清单。这是唯一一处刻意的前向兼容。
4. **按 `id@version` 记录引用。** 审计事件、工作流绑定、批准记录都引用具体版本，
   而不是"最新版"。

第 2 条与第 3 条看似矛盾，其实边界清晰：**结构封闭，能力开放。** 新的 kind/protocol
意味着新的信任模型，旧校验器无法判断其风险；新的 capability 只是在既有信任模型内
多一个名字。

### 7.4 规范自身的演进

- v1 的 `KINDS` / `PROTOCOLS` 枚举**冻结**。新增协议值会让旧校验器拒绝新清单，
  因此属于破坏性变更，进入 `integrations-v2`。
- 新增可选字段同样会破坏严格解析器，也进入 v2。
- v1 内只允许：补充文档、修正示例、明确既有规则的解释。这些不改变机器可读语义。
- 弃用采用"双版本并存"：v2 发布后，v1 至少保留一个大版本周期；迁移工具负责把
  v1 清单转换为 v2，而不是让运行时同时理解两套字段。

---

## 8. 一致性测试套件才是开放性的判据

"开放"经常被误读为"用了一个开放协议的名字"。`protocol: mcp-sse` 只证明双方都拼得出
这个字符串，不证明工具列表、错误语义、分页、取消、鉴权失败时的行为一致。

因此 v1 把 `conformance` 设为 `tool_server` 的必填字段，并建议所有类型提供：

- `conformance` 指向**仓库内可执行的测试套件**，不是一份勾选表、不是厂商 PPT。
- CI 对每个清单运行对应套件，结果记录 `suite_version`、`manifest id@version`、
  被测实现版本与时间戳，并写入审计链。
- 套件至少覆盖：正常路径、错误码映射、超时与取消、鉴权失败、数据驻留断言
  （endpoint 实际解析到的区域）、幂等/重试语义。
- 没有套件的集成只能标为 experimental，不得进入生产清单目录。

判断一个集成是否"真的支持"，标准不是它声称实现了哪个协议，而是：**换一个实现，
同一套 conformance 是否仍然全绿。** 这正是开放性的可操作定义——可替换性由测试证明，
不由名词证明。

清单让这条判据变成结构约束：`conformance` 不是备注，是必填路径；评审时可以追问
"套件在哪、上次什么时候跑过、失败过吗"，而不是"你们说过支持对吧"。

---

## 9. 安全与数据驻留

- **清单不含秘密。** `endpoint` 不得内嵌用户名、口令、token、签名参数。凭据通过密钥
  管理在运行时注入；清单会进入版本库、工单与审计包。
- **`residency` 是承诺，不是标签。** 运行时在下发请求前必须比较目标 endpoint 的实际
  区域与清单声明；不匹配则拒绝，并产生审计事件。`*` 表示明确接受任意区域，必须由
  数据分类策略单独批准。
- **`capabilities` 是最小权限清单。** 工具服务器、触发器、数据源都按白名单执行；
  未列出的能力默认拒绝。
- **`sink`/`siem` 是数据出口。** 变更需要与审计、合规共同评审；审计链外锚应优先
  投递到 `residency` 覆盖的 SIEM 区域。
- **清单本身应被签名/摘要。** 与 workflow 一样，发布时计算 digest 并纳入审计，
  防止运行前被替换。

---

## 10. 文件布局与示例

建议布局（`integrations-v1/` 为部署侧清单根目录）：

```text
integrations-v1/
  model_provider/openai_eu.yaml
  tool_server/mcp_filesystem.yaml
  data_source/warehouse_eu.yaml
  trigger/invoice_webhook.yaml
  sink/splunk_audit_eu.yaml
  identity_provider/corp_ldap.yaml
conformance/
  model-provider/openai-compatible.yaml
  mcp/filesystem-suite.yaml
  siem/hece-v1.yaml
```

文件名使用 `<id>.yaml`，版本写在文件内；同一 `id` 的多个版本通过版本库历史或
`<id>@<version>.yaml` 归档目录区分，不覆盖已发布文件。

本规范自带三个可执行示例，并由 `tests/manifest.rs::shipped_examples_are_valid`
断言它们能通过 `parse()` + `check()`：

| 示例 | 展示什么 |
| --- | --- |
| [`openai.yaml`](./integrations/examples/openai.yaml) | 模型目录、`usd_per_mtok` 价格、区域驻留 |
| [`mcp-filesystem.yaml`](./integrations/examples/mcp-filesystem.yaml) | stdio 工具服务器、能力白名单、必填 conformance |
| [`siem-sink.yaml`](./integrations/examples/siem-sink.yaml) | 审计出口、`siem` 协议、数据不落地的模型空列表 |

---

## 11. 变更记录

| 日期 | 版本 | 变更 |
| --- | --- | --- |
| 2026-12 | v1 草案 | 初版：6 类集成、8 种协议、严格解析、组合校验、conformance 要求 |
