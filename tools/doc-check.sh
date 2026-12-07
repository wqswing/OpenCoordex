#!/usr/bin/env bash
#
# Verifies that docs/QUICKSTART.md still tells the truth.
#
# The failure mode this exists for: someone changes the event format, every
# hash shifts, and the walkthrough keeps showing yesterday's numbers. A reader
# follows it, gets a different head, and concludes the tool is lying — when
# actually only the doc rotted.
#
# Each check is an exact substring from the doc. If one fails, either the code
# changed (update the doc) or the doc was wrong from the start (fix the doc).
#
# Usage: tools/doc-check.sh [path-to-ocx-spec]

set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${1:-$ROOT/crates/spec/target/debug/ocx-spec}"
# Canonicalize: the script cds into crates/spec later, so a caller-supplied
# relative path must be resolved now (against the caller's CWD), not after.
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
WF="$ROOT/docs/spec/examples/vendor-onboarding.yaml"
OUT="$(mktemp -d)"
PASS=0
FAIL=0

cleanup() { rm -rf "$OUT"; }
trap cleanup EXIT

expect() {
    local label="$1" haystack="$2" needle="$3"
    if printf '%s' "$haystack" | grep -qF -- "$needle"; then
        PASS=$((PASS + 1))
    else
        FAIL=$((FAIL + 1))
        printf 'FAIL  %s\n      expected: %s\n' "$label" "$needle"
    fi
}

refute() {
    local label="$1" haystack="$2" needle="$3"
    if printf '%s' "$haystack" | grep -qF -- "$needle"; then
        FAIL=$((FAIL + 1))
        printf 'FAIL  %s\n      must not contain: %s\n' "$label" "$needle"
    else
        PASS=$((PASS + 1))
    fi
}

if [ ! -x "$BIN" ]; then
    # `--manifest-path` builds from a workspace root land in <root>/target,
    # not crates/spec/target: accept that layout too before giving up.
    ALT="$ROOT/target/debug/ocx-spec"
    if [ -x "$ALT" ]; then
        BIN="$ALT"
    else
        echo "no binary at $BIN (or $ALT) — run 'cd crates/spec && cargo build' first" >&2
        exit 2
    fi
fi
if [ ! -x "$BIN" ]; then
    echo "no binary at $BIN — run 'cd crates/spec && cargo build' first" >&2
    exit 2
fi

cd "$ROOT/crates/spec" || exit 2

# Step 1 — banner
expect "banner" "$("$BIN" --help | head -1)" "ocx-spec 0.3.0"

# Step 2 — static check
expect "check digest" "$("$BIN" check "$WF")" "digest=sha256:f93e0ea811f1cba6"
expect "check pass" "$("$BIN" check "$WF")" "ALL PASS — 0 error(s), 0 warning(s)"

# Step 3 — waves
PLAN="$("$BIN" plan "$WF")"
expect "plan waves" "$PLAN" "8 wave(s):"
expect "plan wave1" "$PLAN" "  wave 1: enrich_registry, screen_sanctions"

# Step 4 — deterministic run
RUN="$("$BIN" run "$WF" --seed 2 --key demo --out "$OUT/runs")"
expect "run events" "$RUN" "events=9 tokens=7125 cost=\$0.0342"
expect "run head" "$RUN" "head=sha256:1dae8bf4e8fef2d729b01cd60c00f290173905b0fc6461c16ccf0a9f8af1ede1"
expect "run signed" "$RUN" "signed: ed25519:ea4a6c63e29c"
expect "run terminal" "$RUN" "terminals reached: [\"approved\"]"

# Step 5 — independent verification
VER="$("$BIN" verify "$OUT/runs/events.jsonl" "$OUT/runs/head.txt" --pubkey "$("$BIN" pubkey demo)")"
expect "verify chain" "$VER" "chain OK      events=9 head=sha256:1dae8bf4e8fef2d7"
expect "verify signatures" "$VER" "signatures OK"
expect "verify head" "$VER" "head OK       9 events match the sealed head"

# Step 6 — tamper detection
sed 's/"tokens_in":1130/"tokens_in":9999/' "$OUT/runs/events.jsonl" > "$OUT/tampered.jsonl"
TAM="$("$BIN" verify "$OUT/tampered.jsonl" "$OUT/runs/head.txt" 2>&1)"
expect "tamper broken" "$TAM" "chain BROKEN — collect_profile: body hash mismatch"
expect "tamper stored" "$TAM" "stored sha256:301e932bd351a1ea7e820e14e6b2478fd52fa6a05091d4032ac76051054130d0"

# Step 6b — truncation is invisible without the head file
head -7 "$OUT/runs/events.jsonl" > "$OUT/cut.jsonl"
ALONE="$("$BIN" verify "$OUT/cut.jsonl" 2>&1)"
expect "truncated alone passes" "$ALONE" "chain OK      events=7"
WITHHEAD="$("$BIN" verify "$OUT/cut.jsonl" "$OUT/runs/head.txt" 2>&1)"
expect "truncated vs head" "$WITHHEAD" "head MISMATCH"

# Determinism: the same seed must reproduce the file byte for byte.
"$BIN" run "$WF" --seed 2 --key demo --out "$OUT/runs2" > /dev/null 2>&1
if cmp -s "$OUT/runs/events.jsonl" "$OUT/runs2/events.jsonl"; then
    PASS=$((PASS + 1))
else
    FAIL=$((FAIL + 1))
    echo "FAIL  byte-for-byte reproducibility (seed 2 twice)"
fi

# Piping must not panic. Rust ignores SIGPIPE by default, so `| head` used to
# print "panicked at … Broken pipe" — a normal shell habit turning into a crash.
"$BIN" trace "$OUT/runs/events.jsonl" 2> "$OUT/pipe.err" | head -2 > /dev/null
if [ -s "$OUT/pipe.err" ]; then
    FAIL=$((FAIL + 1))
    echo "FAIL  pipe to head wrote to stderr:"
    sed 's/^/      /' "$OUT/pipe.err"
else
    PASS=$((PASS + 1))
fi

# Interop: a trace must seal, verify, and survive a round trip through OTLP.
IMP="$("$BIN" import "$ROOT/docs/spec/examples/otel-trace.json" --out "$OUT/imp" --key demo)"
expect "import spans" "$IMP" "spans=3 events=3 head=sha256:bd6f918a"
expect "import chain" "$IMP" "chain: OK"
expect "import caveat" "$IMP" "does not prove the trace itself is true"
expect "import verify" "$("$BIN" verify "$OUT/imp/events.jsonl" "$OUT/imp/head.txt" --pubkey "$("$BIN" pubkey demo)")" "chain OK      events=3"
"$BIN" export "$OUT/imp/events.jsonl" --out "$OUT/traces.json" 2> /dev/null
expect "round trip" "$("$BIN" import "$OUT/traces.json" --out "$OUT/imp2")" "spans=3 events=3"
# An imported bundle carries no price basis, and must say so rather than print $0.
COSTIMP="$("$BIN" cost "$OUT/imp/events.jsonl")"
expect "external cost" "$COSTIMP" "no price basis, excluded from totals"
refute "no fake zero" "$COSTIMP" "\$-0.0000"

# Demo: one command, no external files, run from outside the repository.
DEMODIR="$(mktemp -d)"
DEMO="$(cd "$DEMODIR" && "$BIN" demo)"
expect "demo check" "$DEMO" "[1/5] check"
expect "demo run" "$DEMO" "events=9 tokens=7125"
expect "demo tamper" "$DEMO" "chain BROKEN"
expect "demo truncation" "$DEMO" "head MISMATCH"
expect "demo honesty" "$DEMO" "not proven:"
expect "demo json" "$(cd "$DEMODIR" && "$BIN" demo --json)" '"ok": true'

# Durability: a crashed run, resumed from its journal, must be the same run.
JR="$OUT/journal"
"$BIN" run "$WF" --seed 2 --journal "$JR" --out "$OUT/jr-full" > /dev/null 2>&1
for f in events.jsonl state.jsonl; do
    head -4 "$JR/$f" > "$JR/$f.cut" && mv "$JR/$f.cut" "$JR/$f"
done
"$BIN" run "$WF" --seed 2 --resume "$JR" --out "$OUT/jr-resumed" > /dev/null 2>&1
if cmp -s "$OUT/jr-full/events.jsonl" "$OUT/jr-resumed/events.jsonl"; then
    PASS=$((PASS + 1))
else
    FAIL=$((FAIL + 1))
    echo "FAIL  resume did not reproduce the uninterrupted chain"
fi

refute "no placeholder leaks" "$(cat "$ROOT/docs/QUICKSTART.md")" "TODO"

echo
echo "doc-check: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
