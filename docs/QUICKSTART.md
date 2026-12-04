# 快速开始：从零到看见审计链变红

六步，全部命令可照抄。前置只有 Rust 工具链（`cargo`），不需要数据库、网络或模型 API。从仓库根开始，所有命令都在 `crates/spec` 目录、同一个终端里执行；示例工作流是 `docs/spec/examples/vendor-onboarding.yaml`。

## 第 1 步：构建

```bash
cd crates/spec
cargo build -q
export PATH="$PWD/target/debug:$PATH"
ocx-spec --help | head -1
```

首次编译约 30 秒，`-q` 成功时无输出。预期：

```text
ocx-spec 0.3.0 — opencoordex/v1 workflow toolchain
```

## 第 2 步：静态校验

```bash
ocx-spec check ../../docs/spec/examples/vendor-onboarding.yaml
```

```text
PASS  ../../docs/spec/examples/vendor-onboarding.yaml
      id=vendor_onboarding version=1.0.0 nodes=10 gates=1 terminals=2 digest=sha256:f93e0ea811f1cba6…

ALL PASS — 0 error(s), 0 warning(s)
```

`0 error` 才返回 0。把某个 `effects` 的值改成未知副作用（如 `read_locl`），这里会变成 `FAIL` 并逐条打印节点与错误码 `[task_effect]`。

## 第 3 步：看执行波次

```bash
ocx-spec plan ../../docs/spec/examples/vendor-onboarding.yaml
```

```text
vendor_onboarding @ 1.0.0  (sha256:f93e0ea811f1cba6…)
8 wave(s):
  wave 0: collect_profile
  wave 1: enrich_registry, screen_sanctions
  wave 2: risk_profile
  wave 3: assess
  wave 4: compliance_review
  wave 5: auto_register, rejected
  wave 6: sign_contract
  wave 7: approved
```

同一 wave 内的节点互不依赖，可并行；`risk_profile` 是 join，必须等 wave 1 两条都完成。

## 第 4 步：带签名跑一遍（确定性 mock）

```bash
ocx-spec run ../../docs/spec/examples/vendor-onboarding.yaml --seed 2 --key demo --out runs/demo
```

```text
run-284f5cba6a3e974d  vendor_onboarding @ 1.0.0   digest=sha256:f93e0ea811f1cba6…

  #   node                   kind      status              tok-in  tok-out      cost  note
  1   collect_profile        task      completed             1130      192   $0.0047  
  2   enrich_registry        task      completed              361      306   $0.0040  
  3   screen_sanctions       task      completed              459      117   $0.0023  
  4   risk_profile           join      completed                0        0   $0.0000  
  5   assess                 task      completed             1112      490   $0.0107  需合规复核
  6   compliance_review      gate      completed                0        0   $0.0000  approved
  7   auto_register          task      completed             1154      494   $0.0078  
  8   sign_contract          task      completed             1119      191   $0.0047  
  9   approved               terminal  terminal:success         0        0   $0.0000  

  events=9 tokens=7125 cost=$0.0342
  terminals reached: ["approved"]
  head=sha256:1dae8bf4e8fef2d729b01cd60c00f290173905b0fc6461c16ccf0a9f8af1ede1
  written: runs/demo/events.jsonl
  chain: OK
  signed: ed25519:ea4a6c63e29c…
```

所有数字都是 mock 的（由 `--seed` 决定），但**逐字节可复现**：同样的 seed 再跑一次，`runs/demo/events.jsonl` 一个字节都不差。`--gate reject` 会把第 6 步的 gate 判为拒绝，终态变成 `rejected`。

## 第 5 步：独立复核（不需要信任平台）

```bash
ocx-spec verify runs/demo/events.jsonl runs/demo/head.txt --pubkey $(ocx-spec pubkey demo)
```

```text
chain OK      events=9 head=sha256:1dae8bf4e8fef2d7…
              run=run-284f5cba6a3e974d workflow=vendor_onboarding@1.0.0
signatures OK every event signed by ed25519:ea4a6c63e29c…
head OK       9 events match the sealed head
```

三行分别对应三件事：哈希链自洽、每条事件都由这把私钥签过、尾部没有被截断（`head.txt` 里的 head 与事件数都对得上）。

## 第 6 步：篡改一个 tokens 字段，看它变红

只改第一行的 `tokens_in`，其余原样：

```bash
sed 's/"tokens_in":1130/"tokens_in":9999/' runs/demo/events.jsonl > tampered.jsonl
ocx-spec verify tampered.jsonl runs/demo/head.txt
```

```text
chain BROKEN — collect_profile: body hash mismatch (stored sha256:301e932bd351a1ea7e820e14e6b2478fd52fa6a05091d4032ac76051054130d0, recomputed sha256:d09490521b7aba09570db3553c066da4149fa29e5543643af2e4e7f73c019687)
```

退出码 **1**。原因：事件哈希覆盖除 `hash` 和 `sig` 之外的所有字段，改一个数字，重算的哈希就对不上；而下一个事件的 `prev_hash` 又指向旧哈希，所以只改一行也会整条断掉。

试一下只删掉最后两条（`head -7`）再 `verify tampered.jsonl`：**单独校验会通过**——这就是哈希链的固有边界，必须同时给 `head.txt` 才会报 `head MISMATCH`。它证明了什么、没证明什么，见 [`crates/spec/README.md`](../crates/spec/README.md)。

清理：`rm -rf runs tampered.jsonl`。接下来读 `docs/spec/workflow-v1.md` 写自己的 SOP，或用 `--anchors anchors.jsonl` + `anchor`/`prove` 把证据交给第三方。
