#!/usr/bin/env bash
#
# tools/gate.sh — OpenCoordex 分层门禁
#
# 默认（分层模式）:
#   1. 用 git diff 找出本次变更触及的文件；
#   2. 按"路径 -> 包"映射算出直接受影响的包 (AFFECTED)；
#   3. 扩展为"受影响包 + 直接依赖它的包" (EXPANDED, 仅一层反向依赖)；
#   4. 只跑 EXPANDED 的单测 + 命中的根 integration 测试目标
#      + 同一集合的 clippy + 全仓 fmt check。
#
# 选项:
#   --full         全量门禁（命令与 CI full-gate 完全一致）
#   --base <ref>   diff 基线（默认自动探测: origin/main > origin/dev > HEAD~1）
#   --list-only    只打印影响面（包 / 集成测试目标），不执行
#   -h / --help    用法
#
# 工具链: 强制 cargo +1.94.1（与 CI full/layered job 保持一致）。
# 约束: 本脚本只读 crates/ 做变更检测，不修改任何产品代码。
# 兼容: macOS 系统 bash 3.2（无关联数组/mapfile），只用 POSIX+case 实现映射。
#
set -euo pipefail

TOOLCHAIN="1.94.1"
MODE="layered"
BASE=""
LIST_ONLY=0

usage() {
  sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'
  echo "用法: bash tools/gate.sh [--full] [--base <ref>] [--list-only]"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --full) MODE="full"; shift ;;
    --base) BASE="${2:?--base 需要一个 ref}"; shift 2 ;;
    --list-only) LIST_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "未知参数: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if ! cargo "+${TOOLCHAIN}" --version >/dev/null 2>&1; then
  echo "ERROR: 缺少工具链 cargo +${TOOLCHAIN}，请先 rustup toolchain install ${TOOLCHAIN}" >&2
  exit 2
fi

# ---------------------------------------------------------------- 反向依赖表
# reverse_deps <包> -> 输出"直接依赖它的包"（空格分隔，仅一层；
# opencoordex-app 按 CI 政策恒排除，不出现在任何输出中）。
# 由各 crates/*/Cargo.toml 的 workspace 依赖推导（见 docs/gate-policy.md），
# 改动包依赖关系时同步更新此函数。
reverse_deps() {
  case "$1" in
    multi_agent_core) echo "multi_agent_store multi_agent_governance multi_agent_model_gateway multi_agent_sandbox multi_agent_skills multi_agent_gateway multi_agent_controller multi_agent_ecosystem multi_agent_harness multi_agent_admin opencoordex" ;;
    multi_agent_store) echo "multi_agent_governance multi_agent_skills multi_agent_gateway multi_agent_controller multi_agent_harness opencoordex" ;;
    multi_agent_governance) echo "multi_agent_skills multi_agent_gateway multi_agent_controller multi_agent_harness multi_agent_admin opencoordex" ;;
    multi_agent_sandbox) echo "multi_agent_skills multi_agent_controller opencoordex" ;;
    multi_agent_skills) echo "multi_agent_gateway multi_agent_controller multi_agent_ecosystem multi_agent_harness multi_agent_admin opencoordex" ;;
    multi_agent_model_gateway) echo "multi_agent_gateway multi_agent_controller multi_agent_harness opencoordex" ;;
    multi_agent_ecosystem) echo "multi_agent_gateway opencoordex" ;;
    multi_agent_admin) echo "multi_agent_gateway opencoordex" ;;
    multi_agent_controller) echo "multi_agent_harness opencoordex" ;;
    multi_agent_harness) echo "multi_agent_admin opencoordex" ;;
    opencoordex-spec) echo "multi_agent_harness opencoordex" ;;
    *) echo "" ;;
  esac
}

# ------------------------------------------------------- 集成测试目标 -> 所用包
# 由 tests/*.rs 头部的 use multi_agent_* 推导；目标均属于根包 opencoordex。
# tests/integration/text_pipeline_test.rs 目前不是 cargo test target（子目录文件，
# 且引用的是已不存在的 multiagent_* 路径），此处不列入、不执行。
all_integration_targets() {
  echo "algorithm_test governance_compliance_test governance_test harness_test multi_instance_test system_test tiered_routing_test"
}
integration_crates() {
  case "$1" in
    algorithm_test) echo "multi_agent_controller multi_agent_core multi_agent_gateway" ;;
    governance_compliance_test) echo "multi_agent_core multi_agent_governance" ;;
    governance_test) echo "multi_agent_controller multi_agent_core multi_agent_skills multi_agent_store" ;;
    harness_test) echo "multi_agent_core multi_agent_harness multi_agent_skills" ;;
    multi_instance_test) echo "multi_agent_controller multi_agent_core multi_agent_store" ;;
    system_test) echo "multi_agent_admin multi_agent_controller multi_agent_core multi_agent_gateway multi_agent_governance multi_agent_model_gateway multi_agent_skills multi_agent_store" ;;
    tiered_routing_test) echo "multi_agent_core multi_agent_model_gateway" ;;
    *) echo "" ;;
  esac
}

# ------------------------------------------------------------- 路径 -> 包映射
# 输出: 包名；workspace 级变更输出哨兵 __FULL__；非 Rust 变更输出空行。
path_to_pkg() {
  case "$1" in
    crates/core/*)               echo multi_agent_core ;;
    crates/store/*)              echo multi_agent_store ;;
    crates/governance/*)         echo multi_agent_governance ;;
    crates/sandbox/*)            echo multi_agent_sandbox ;;
    crates/skills/*)             echo multi_agent_skills ;;
    crates/model_gateway/*)      echo multi_agent_model_gateway ;;
    crates/ecosystem/*)          echo multi_agent_ecosystem ;;
    crates/admin/*)              echo multi_agent_admin ;;
    crates/controller/*)         echo multi_agent_controller ;;
    crates/gateway/*)            echo multi_agent_gateway ;;
    crates/harness/*)            echo multi_agent_harness ;;
    crates/spec/*)               echo opencoordex-spec ;;
    crates/app/*)                echo opencoordex-app ;;
    crates/verify-wasm/*)        echo ocx-verify-wasm ;;
    src/*)                       echo opencoordex ;;
    tests/*.rs)                  echo __TESTS__ ;;
    tests/*)                     echo opencoordex ;;
    Cargo.toml|Cargo.lock)       echo __FULL__ ;;
    crates/*/Cargo.toml)         echo __FULL__ ;;
    *)                           echo "" ;;
  esac
}

# 小工具：空格分隔集合去重（保持排序稳定，输出每行一个）
dedup_lines() {
  # 用法: dedup_lines "a b a" -> 回显去重排序后列表（空格分隔）
  { echo "$1" | tr ' ' '\n' | grep -v '^$' || true; } | sort -u | tr '\n' ' ' | sed 's/ *$//'
}
contains_word() {
  # contains_word "<list>" "<word>" -> 0/1
  case " $1 " in *" $2 "*) return 0 ;; *) return 1 ;; esac
}

detect_base() {
  if [[ -n "${BASE}" ]]; then echo "${BASE}"; return; fi
  # CI 传 --base；本地按优先级自动探测
  if git rev-parse --verify --quiet origin/main >/dev/null; then echo "origin/main"; return; fi
  if git rev-parse --verify --quiet origin/dev >/dev/null; then echo "origin/dev"; return; fi
  echo "HEAD~1"
}

# ================================================================== 全量模式
# 命令与 CI full-gate job 逐字一致；行为变更必须两边同步。
if [[ "${MODE}" == "full" ]]; then
  T0=$(date +%s)
  echo "[gate:full] fmt…"
  cargo "+${TOOLCHAIN}" fmt --all -- --check
  echo "[gate:full] clippy --workspace…"
  cargo "+${TOOLCHAIN}" clippy --workspace --exclude opencoordex-app -- -D warnings
  echo "[gate:full] test --workspace…"
  cargo "+${TOOLCHAIN}" test --workspace --exclude opencoordex-app
  echo "[gate:full] OK total=$(( $(date +%s) - T0 ))s"
  exit 0
fi

# ================================================================ 分层：变更检测
BASE_REF="$(detect_base)"
# 显式 --base 不存在（如 push 首包 before=0…0）时回退自动探测
if ! git rev-parse --verify --quiet "${BASE_REF}^{commit}" >/dev/null; then
  echo "[gate:layered] 警告: 基线 ${BASE_REF} 不存在，回退自动探测" >&2
  if git rev-parse --verify --quiet origin/main >/dev/null; then BASE_REF="origin/main";
  elif git rev-parse --verify --quiet origin/dev >/dev/null; then BASE_REF="origin/dev";
  else BASE_REF="HEAD~1"; fi
  echo "[gate:layered] 回退基线 base=${BASE_REF}" >&2
fi
echo "[gate:layered] base=${BASE_REF} toolchain=${TOOLCHAIN}"

CHANGED="$( {
  git diff --name-only "${BASE_REF}...HEAD" 2>/dev/null || true
  git diff --name-only HEAD 2>/dev/null || true
  git ls-files --others --exclude-standard 2>/dev/null || true
} | sort -u )"

if [[ -z "${CHANGED}" ]]; then
  echo "[gate:layered] 无变更，仅做 fmt 检查"
  cargo "+${TOOLCHAIN}" fmt --all -- --check
  echo "[gate:layered] OK (no changes)"
  exit 0
fi

AFFECTED=""
NEED_FULL=0
HIT_TEST_TARGETS=""
while IFS= read -r f; do
  [[ -z "${f}" ]] && continue
  pkg="$(path_to_pkg "${f}")"
  case "${pkg}" in
    "") ;;
    __FULL__) NEED_FULL=1 ;;
    __TESTS__)
      base="$(basename "${f}" .rs)"
      if contains_word "$(all_integration_targets)" "${base}"; then
        HIT_TEST_TARGETS="${HIT_TEST_TARGETS} ${base}"
      fi
      AFFECTED="${AFFECTED} opencoordex" ;;
    *) AFFECTED="${AFFECTED} ${pkg}" ;;
  esac
done <<< "${CHANGED}"
AFFECTED="$(dedup_lines "${AFFECTED}")"
HIT_TEST_TARGETS="$(dedup_lines "${HIT_TEST_TARGETS}")"

# workspace 级清单变更 -> 依赖图本身可能变了，直接升级全量
if [[ "${NEED_FULL}" -eq 1 ]]; then
  echo "[gate:layered] 触及 workspace 清单 (Cargo.toml/lock)，升级为全量门禁"
  exec bash "$0" --full
fi

# 非代码变更（仅 docs/tools/ci…）-> fmt 检查即过
if [[ -z "${AFFECTED}" ]]; then
  echo "[gate:layered] 仅非代码变更，fmt 检查即过"
  echo "变更文件:"; echo "${CHANGED}" | sed 's/^/  /'
  cargo "+${TOOLCHAIN}" fmt --all -- --check
  echo "[gate:layered] OK (non-code changes)"
  exit 0
fi

# ================================================================ 分层：影响面扩展
EXPANDED=""
for p in ${AFFECTED}; do
  # opencoordex-app 按 CI 政策恒排除；ocx-verify-wasm 非 workspace 成员，跳过执行但提示
  if [[ "${p}" == "opencoordex-app" ]]; then
    echo "[gate:layered] 注意: opencoordex-app 变更按 CI 政策不在门禁内（恒排除）" >&2
    continue
  fi
  if [[ "${p}" == "ocx-verify-wasm" ]]; then
    echo "[gate:layered] 注意: ocx-verify-wasm 非 workspace 成员，跳过" >&2
    continue
  fi
  EXPANDED="${EXPANDED} ${p}"
  EXPANDED="${EXPANDED} $(reverse_deps "${p}")"
done
EXPANDED="$(dedup_lines "${EXPANDED}")"

# 命中集成测试：所用包 ∩ EXPANDED ≠ ∅（再合并文件直触目标）
MATCHED="${HIT_TEST_TARGETS}"
for t in $(all_integration_targets); do
  for c in $(integration_crates "${t}"); do
    if contains_word "${EXPANDED}" "${c}"; then
      MATCHED="${MATCHED} ${t}"
      break
    fi
  done
done
TESTS="$(dedup_lines "${MATCHED}")"

echo "[gate:layered] 变更包: ${AFFECTED}"
echo "[gate:layered] 执行包(含直接反向依赖): ${EXPANDED:-<none>}"
echo "[gate:layered] 集成测试目标: ${TESTS:-<none>}"

if [[ "${LIST_ONLY}" -eq 1 ]]; then exit 0; fi

# ================================================================== 分层：执行
T0=$(date +%s)
echo "[gate:layered] [1/3] fmt…"
cargo "+${TOOLCHAIN}" fmt --all -- --check

if [[ -z "${EXPANDED}" ]]; then
  echo "[gate:layered] 无可执行包（仅命中恒排除/非成员包），fmt 通过即过"
  echo "[gate:layered] OK total=$(( $(date +%s) - T0 ))s"
  exit 0
fi

CLIPPY_PKGS=""
TEST_PKGS=""
for p in ${EXPANDED}; do
  CLIPPY_PKGS="${CLIPPY_PKGS} -p ${p}"
  TEST_PKGS="${TEST_PKGS} -p ${p}"
done
N_PKGS="$(echo "${EXPANDED}" | wc -w | tr -d ' ')"
N_TESTS="$(echo "${TESTS}" | tr ' ' '\n' | grep -c . || true)"

echo "[gate:layered] [2/3] clippy ${CLIPPY_PKGS}…"
# shellcheck disable=SC2086
cargo "+${TOOLCHAIN}" clippy ${CLIPPY_PKGS} -- -D warnings

echo "[gate:layered] [3/3] test ${TEST_PKGS}…"
# shellcheck disable=SC2086
cargo "+${TOOLCHAIN}" test ${TEST_PKGS}
for t in ${TESTS}; do
  echo "[gate:layered] [3/3] test --test ${t}…"
  cargo "+${TOOLCHAIN}" test -p opencoordex --test "${t}"
done

echo "[gate:layered] OK pkgs=${N_PKGS} tests=${N_TESTS} total=$(( $(date +%s) - T0 ))s"
