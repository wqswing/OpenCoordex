# 门禁政策（gates）

全量门禁（`cargo fmt --all -- --check` + `cargo clippy --workspace
--all-targets -- -D warnings` + `cargo test --workspace`，工具链
`cargo +1.94.1`）一次十几分钟。日常开发用分层门禁，合 `main`
前必须全量。

## 两档

| 档 | 命令 | 何时用 |
|---|---|---|
| 分层（默认） | `bash tools/gate.sh` | 日常开发、每个子任务收尾 |
| 全量 | `bash tools/gate.sh --full` | 合 `main` 前、改了 workspace 清单（根 `Cargo.toml`/`Cargo.lock`、任一 `crates/*/Cargo.toml`）后 |

## 分层规则

1. 用 `git diff`（基线默认 `origin/main` > `origin/dev` > `HEAD~1`，可用
   `--base` 覆盖）找出变更文件，按“路径 → 包”映射算出直接受影响的包。
2. 扩展为“受影响包 + 直接依赖它的一层包”（反向依赖表见
   `tools/gate.sh` 的 `reverse_deps`；改了包依赖关系必须同步更新该表）。
3. 跑扩展集合的 clippy + 单测，另加“所用包命中扩展集合”的根集成测试。
4. `opencoordex-app`（Tauri）恒排除在门禁外；`ocx-verify-wasm`
   非 workspace 成员，跳过执行。
5. 根 `Cargo.toml`/`Cargo.lock` 或任一 `crates/*/Cargo.toml` 被触及 →
   依赖图本身可能变了，自动升级为全量。

`--list-only` 只打印影响面（变更包 / 执行包 / 集成测试目标），不执行，
适合先确认再跑。
