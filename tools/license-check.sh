#!/usr/bin/env bash
#
# Licence checks that fail loudly.
#
# The failure this catches: a crate declares a licence nobody reviewed, a
# license text gets edited (or truncated) to fit, or the split in LICENSING.md
# stops matching what the tree actually contains. None of those are visible in
# a code review, and all of them are legal exposure.
#
# Usage: tools/license-check.sh

set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PASS=0
FAIL=0

ok()  { PASS=$((PASS + 1)); }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL  %s\n' "$1"; }

ALLOWED="Apache-2.0 AGPL-3.0-only"

# 1. Every crate declares a license from the allowed set, and the split doc
#    mentions where that license applies.
DECLARED=""
while IFS= read -r toml; do
    rel="${toml#"$ROOT"/}"
    lic="$(sed -n 's/^license *= *"\(.*\)"/\1/p' "$toml" | head -1)"
    # Platform crates inherit from the workspace; grepping only inline values
    # would report a dozen "no licence field" failures in the merged repository.
    if [ -z "$lic" ] && grep -q '^license\.workspace *= *true' "$toml"; then
        lic="$(sed -n '/^\[workspace\.package\]/,/^\[/s/^license *= *"\(.*\)"/\1/p' \
              "$ROOT/Cargo.toml" 2>/dev/null | head -1)"
    fi
    if [ -z "$lic" ]; then
        bad "$rel: no 'license' field"
        continue
    fi
    match=0
    for a in $ALLOWED; do
        [ "$lic" = "$a" ] && match=1
    done
    if [ "$match" -eq 0 ]; then
        bad "$rel: license '$lic' is not in the allowed set ($ALLOWED)"
        continue
    fi
    DECLARED="$DECLARED $lic"
    dir="$(dirname "$rel")"
    if grep -q -- "$dir/" "$ROOT/LICENSING.md"; then
        ok
    else
        bad "$rel: '$dir/' is not mapped in LICENSING.md"
    fi
done < <(find "$ROOT" -name Cargo.toml -not -path '*/target/*' | sort)

# 2. The license texts are the verbatim upstream ones. A truncated or edited
#    license is worse than a missing one: it looks reviewed.
check_text() {
    local file="$1" want="$2"
    if [ ! -f "$file" ]; then
        bad "$(basename "$file") is missing"
        return
    fi
    local got
    got="$(shasum -a 256 "$file" | awk '{print $1}')"
    if [ "$got" = "$want" ]; then
        ok
    else
        bad "$(basename "$file") was modified (sha256 $got)"
    fi
}
check_text "$ROOT/LICENSES/Apache-2.0.txt" \
    "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"
check_text "$ROOT/LICENSES/AGPL-3.0-only.txt" \
    "0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0"

# 3. The root LICENSE must match the *shape* of the tree.
#
#    In this worktree only crates/spec exists, so the root file is the Apache
#    text it declares. In the merged repository the root is AGPL because the
#    platform is AGPL, and the Apache scope is carried by the path map — so
#    byte-comparing the root against the Apache text would be wrong there.
#    Note the merged root is *not* the canonical AGPL file either (upstream
#    ships a trimmed copy), so we assert the licence identity, never the bytes.
if printf '%s\n' $DECLARED | grep -qx 'AGPL-3.0-only'; then
    # The tree contains copyleft code, so the root notice must be the AGPL one.
    # Upstream ships a trimmed AGPL file, so assert the header, not the bytes.
    if head -5 "$ROOT/LICENSE" | grep -q "GNU AFFERO GENERAL PUBLIC LICENSE"; then
        ok
    else
        bad "a crate declares AGPL-3.0-only but the root LICENSE is not AGPL"
    fi
else
    root_lic="$(sed -n 's/^license *= *"\(.*\)"/\1/p' "$ROOT/crates/spec/Cargo.toml" | head -1)"
    if cmp -s "$ROOT/LICENSE" "$ROOT/LICENSES/Apache-2.0.txt" && [ "$root_lic" = "Apache-2.0" ]; then
        ok
    else
        bad "root LICENSE does not match crates/spec's declared license ($root_lic)"
    fi
fi

# 4. NOTICE must name both halves; a NOTICE that only mentions one is misleading.
for needle in "Apache-2.0" "AGPL-3.0-only"; do
    if grep -qF -- "$needle" "$ROOT/NOTICE" 2>/dev/null; then
        ok
    else
        bad "NOTICE does not mention $needle"
    fi
done

# 5. The dependency graph must stay permissive. A single copyleft dependency
#    would silently relicense the whole binary, and no code review would show it.
if command -v cargo >/dev/null 2>&1; then
    meta="$(mktemp)"
    (cd "$ROOT/crates/spec" && cargo metadata --format-version 1 2>/dev/null) > "$meta" || true
    if [ -s "$meta" ] && command -v python3 >/dev/null 2>&1; then
        # Walk the resolve graph from opencoordex-spec. Grepping every
        # "license" string would also match the AGPL *workspace members* once
        # this crate is merged into the platform workspace, which is not a
        # dependency problem.
        offenders="$(python3 - "$meta" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
pkgs = {p["id"]: p for p in m["packages"]}
roots = [p["id"] for p in m["packages"] if p["name"] == "opencoordex-spec"]
nodes = {n["id"]: n for n in (m.get("resolve") or {}).get("nodes", [])}
seen, stack = set(), list(roots)
while stack:
    cur = stack.pop()
    if cur in seen:
        continue
    seen.add(cur)
    stack.extend(d["pkg"] for d in nodes.get(cur, {}).get("deps", []))
bad = set()
for i in seen:
    p = pkgs.get(i)
    if not p or p["name"] == "opencoordex-spec":
        continue
    lic = p.get("license") or ""
    if any(t in lic for t in ("GPL", "SSPL", "BUSL", "Elastic", "CC-BY-SA")):
        bad.add(f'{p["name"]} ({lic})')
print("\n".join(sorted(bad)))
PY
)"
        if [ -z "$offenders" ]; then
            ok
        else
            bad "dependency graph contains a reciprocal licence:"
            printf '      %s\n' $offenders
        fi
    else
        bad "could not read cargo metadata for the dependency graph"
    fi
    rm -f "$meta"
fi

echo
echo "license-check: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
