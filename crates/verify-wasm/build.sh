#!/usr/bin/env bash
# Build the verifier to WebAssembly and drop the artefact next to the page.
set -euo pipefail

cd "$(dirname "$0")"

TARGET="wasm32-unknown-unknown"
ARTIFACT="target/${TARGET}/release/ocx_verify_wasm.wasm"
OUT="web/ocx_verify_wasm.wasm"

if ! command -v cargo >/dev/null 2>&1; then
  echo "error: cargo not found (install Rust: https://rustup.rs)" >&2
  exit 1
fi

if command -v rustup >/dev/null 2>&1; then
  if ! rustup target list --installed | grep -qx "${TARGET}"; then
    echo "installing rust target ${TARGET} ..."
    rustup target add "${TARGET}"
  fi
else
  echo "warning: rustup not found; assuming ${TARGET} is installed" >&2
fi

cargo build --release --target "${TARGET}"

mkdir -p web
cp "${ARTIFACT}" "${OUT}"
echo
echo "built ${OUT} ($(wc -c < "${OUT}" | tr -d ' ') bytes)"
echo "serve it with:  python3 -m http.server 8000 --directory web"
echo "then open:      http://localhost:8000/"
