#!/usr/bin/env python3
"""OpenCoordex workflow validator (opencoordex/v1).

Zero-dependency except PyYAML for .yaml inputs (JSON works without it).

Usage:
    python3 tools/validate_workflow.py docs/spec/examples/*.yaml
    python3 tools/validate_workflow.py --json workflow.json

Exit code 0 = all pass, 1 = at least one error.

What it checks (mirrors docs/spec/workflow-v1.md §7):
  structural   metadata/spec/nodes field presence and shapes
  graph        dangling edges, unreachable nodes, missing terminals,
               parallel branches that never converge, cycles
  control      gates without approvers/onTimeout, tasks without effects,
               loops without maxIterations, compensate targets
  expressions  nodes.<id>. references point at real nodes
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

ID_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
SEMVER_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
DURATION_RE = re.compile(r"^[0-9]+(ms|s|m|h|d)$")
EFFECTS = {
    "read_local", "read_external", "write_local",
    "write_external", "execute", "network_egress",
}
DATA_CLASSES = {"public", "internal", "confidential", "restricted"}
NODE_TYPES = {"task", "gate", "join", "loop", "terminal"}
TIERS = {"fast", "standard", "premium"}
APPROVER_RE = re.compile(r"^(role|user|group):[A-Za-z0-9_.@-]+$")
COMPENSATE_RE = re.compile(r"^compensate:([a-z][a-z0-9_]{0,63})$")
NODE_REF_RE = re.compile(r"nodes\.([a-z][a-z0-9_]{0,63})\.")


def load(path: Path):
    text = path.read_text(encoding="utf-8")
    bad = _find_exponent_literal(text)
    if bad:
        raise SystemExit(
            f"{path}: numeric exponent notation `{bad}` is not allowed: YAML 1.1 "
            "parsers read it as a string and YAML 1.2 parsers read it as a float, "
            "so the digest would depend on the parser. Write the full decimal."
        )
    if path.suffix.lower() in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore
        except ImportError:
            raise SystemExit(
                f"{path}: PyYAML missing. Convert to JSON or `pip install pyyaml`."
            )
        return yaml.safe_load(text)
    return json.loads(text)


def _find_exponent_literal(text):
    """Port of `find_exponent_literal` in crates/spec/src/lib.rs."""
    out = []
    in_single = in_double = False
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if in_single:
            if c == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if c == '"' and (i == 0 or text[i - 1] != "\\"):
                in_double = False
            i += 1
            continue
        if c == "'":
            in_single = True
            i += 1
            continue
        if c == '"':
            in_double = True
            i += 1
            continue
        if c.isdigit():
            j = i
            while j < n and text[j].isdigit():
                j += 1
            if j < n and text[j] in "eE":
                k = j + 1
                if k < n and text[k] in "+-":
                    k += 1
                if k < n and text[k].isdigit():
                    while k < n and text[k].isdigit():
                        k += 1
                    return text[i:k]
            i = j
            continue
        i += 1
    return None


def canonical_digest(doc) -> str:
    """OCJ-1 canonical JSON digest (see crates/spec/src/canonical.rs).

    Sorted keys, compact separators, fixed-point floats with 17 fractional
    digits and trailing zeros trimmed. Deliberately not RFC 8785: JS exponent
    formatting (`1e+21`) differs between ecosystems, which would make the same
    document hash differently in Rust and Python.
    """
    blob = _canon(doc)
    return "sha256:" + hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _canon_float(f: float) -> str:
    if f != f or f in (float("inf"), float("-inf")):
        return "null"
    s = f"{f:.17f}"
    if "." in s:
        s = s.rstrip("0").rstrip(".")
    if s in ("-0", "", "-"):
        return "0"
    return s


def _canon(v) -> str:
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return _canon_float(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ",".join(_canon(x) for x in v) + "]"
    if isinstance(v, dict):
        items = sorted(((str(k), x) for k, x in v.items()), key=lambda kv: kv[0])
        return "{" + ",".join(
            json.dumps(k, ensure_ascii=False) + ":" + _canon(x) for k, x in items
        ) + "}"
    raise TypeError(f"cannot canonicalise {type(v).__name__}")


def _stringify_keys(obj):
    """YAML 1.1 may parse `on`/`off`/`yes` keys as booleans; keep digest total."""
    if isinstance(obj, dict):
        return {
            ("true" if k is True else "false" if k is False else k): _stringify_keys(v)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_stringify_keys(v) for v in obj]
    return obj


def find_bool_keys(obj, path="") -> list[str]:
    """Report keys YAML 1.1 silently coerced to booleans (on/off/yes/no)."""
    hits: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, bool):
                hits.append(f"{path}/{str(k).lower()}")
            hits.extend(find_bool_keys(v, f"{path}/{k}"))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            hits.extend(find_bool_keys(v, f"{path}[{i}]"))
    return hits


def out_edges(node):
    """Normalise `next` into [(target, when_or_None, label)]."""
    nxt = node.get("next")
    if nxt is None:
        return []
    if isinstance(nxt, str):
        return [(nxt, None, None)]
    if isinstance(nxt, dict):
        return [(nxt.get("to"), nxt.get("when"), nxt.get("label"))]
    edges = []
    for e in nxt:
        if isinstance(e, str):
            edges.append((e, None, None))
        elif isinstance(e, dict):
            edges.append((e.get("to"), e.get("when"), e.get("label")))
    return edges


class Report:
    def __init__(self, path: Path):
        self.path = path
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def err(self, msg: str):
        self.errors.append(msg)

    def warn(self, msg: str):
        self.warnings.append(msg)


def validate(doc, path: Path) -> Report:
    r = Report(path)

    # ---------- top level ----------
    if not isinstance(doc, dict):
        r.err("root is not a mapping")
        return r
    if doc.get("apiVersion") != "opencoordex/v1":
        r.err(f"apiVersion must be 'opencoordex/v1', got {doc.get('apiVersion')!r}")
    if doc.get("kind") != "Workflow":
        r.err(f"kind must be 'Workflow', got {doc.get('kind')!r}")

    for hit in find_bool_keys(doc):
        r.err(
            f"boolean key at {hit}: YAML 1.1 turned on/off/yes/no into a bool "
            "(rename the field, e.g. retryOn)"
        )

    meta = doc.get("metadata") or {}
    for key in ("id", "name", "version", "owner"):
        if not meta.get(key):
            r.err(f"metadata.{key} is required")
    if meta.get("id") and not ID_RE.match(str(meta["id"])):
        r.err(f"metadata.id {meta['id']!r} must match {ID_RE.pattern}")
    if meta.get("version") and not SEMVER_RE.match(str(meta["version"])):
        r.err(f"metadata.version {meta['version']!r} is not semver")

    spec = doc.get("spec") or {}
    nodes = spec.get("nodes") or []
    if not nodes:
        r.err("spec.nodes must not be empty")
        return r

    ids = {}
    for i, n in enumerate(nodes):
        if not isinstance(n, dict):
            r.err(f"nodes[{i}] is not a mapping")
            continue
        nid = n.get("id")
        if not nid:
            r.err(f"nodes[{i}] missing id")
            continue
        if not ID_RE.match(str(nid)):
            r.err(f"node id {nid!r} must match {ID_RE.pattern}")
        if nid in ids:
            r.err(f"duplicate node id {nid!r}")
        ids[nid] = n

    start = spec.get("start")
    if not start:
        r.err("spec.start is required")
    elif start not in ids:
        r.err(f"spec.start {start!r} does not exist")

    # ---------- limits / policy ----------
    limits = spec.get("limits") or {}
    if "deadline" in limits and not DURATION_RE.match(str(limits["deadline"])):
        r.err(f"limits.deadline {limits['deadline']!r} is not a duration")
    budget = limits.get("budget") or {}
    for k in ("tokens", "usd"):
        if k in budget and not isinstance(budget[k], (int, float)):
            r.err(f"limits.budget.{k} must be numeric")
    if not budget:
        r.warn("limits.budget not set — runaway cost is unbounded")

    policy = spec.get("policy") or {}
    if policy.get("defaultLlmTier") and policy["defaultLlmTier"] not in TIERS:
        r.err(f"policy.defaultLlmTier {policy['defaultLlmTier']!r} invalid")
    for e in policy.get("requireApprovalFor", []) or []:
        if e not in EFFECTS:
            r.err(f"policy.requireApprovalFor unknown effect {e!r}")

    # ---------- per node ----------
    compensate_targets = set()

    for nid, n in ids.items():
        ntype = n.get("type")
        if ntype not in NODE_TYPES:
            r.err(f"{nid}: unknown type {ntype!r}")
            continue
        if not n.get("title"):
            r.err(f"{nid}: title is required")
        if "timeout" in n and not DURATION_RE.match(str(n["timeout"])):
            r.err(f"{nid}: timeout {n['timeout']!r} is not a duration")
        if "dataClass" in n and n["dataClass"] not in DATA_CLASSES:
            r.err(f"{nid}: dataClass {n['dataClass']!r} invalid")

        retries = n.get("retries")
        if retries is not None:
            if not isinstance(retries, dict):
                r.err(f"{nid}: retries must be a mapping")
            else:
                mx = retries.get("max")
                if not isinstance(mx, int) or isinstance(mx, bool) or not 0 <= mx <= 5:
                    r.err(f"{nid}: retries.max must be an integer 0..5")
                for kind in retries.get("retryOn") or []:
                    if kind not in ("transient", "timeout", "rate_limited"):
                        r.err(f"{nid}: retries.retryOn unknown {kind!r}")

        if ntype == "task":
            if not n.get("uses"):
                r.err(f"{nid}: task requires 'uses'")
            effects = n.get("effects") or []
            if not effects:
                r.err(f"{nid}: task requires non-empty 'effects'")
            for e in effects:
                if e not in EFFECTS:
                    r.err(f"{nid}: unknown effect {e!r}")
            if "network_egress" in effects and not (
                {"read_external", "write_external"} & set(effects)
            ):
                r.warn(f"{nid}: network_egress without read_external/write_external")
            on_err = n.get("onError")
            if on_err:
                m = COMPENSATE_RE.match(str(on_err))
                if on_err not in ("fail", "continue") and not m:
                    r.err(f"{nid}: onError {on_err!r} invalid")
                if m:
                    compensate_targets.add(m.group(1))

        if ntype == "gate":
            approvers = n.get("approvers") or []
            if not approvers:
                r.err(f"{nid}: gate requires 'approvers'")
            for a in approvers:
                if not APPROVER_RE.match(str(a)):
                    r.err(f"{nid}: approver {a!r} must be role:/user:/group:")
            if not n.get("onTimeout"):
                r.err(f"{nid}: gate requires 'onTimeout'")
            elif n["onTimeout"] == "auto_approve":
                labels = meta.get("labels") or {}
                if labels.get("auto_approve") != "allowed":
                    r.warn(
                        f"{nid}: onTimeout=auto_approve requires "
                        "metadata.labels.auto_approve=allowed"
                    )
            if "sla" in n and not DURATION_RE.match(str(n["sla"])):
                r.err(f"{nid}: sla {n['sla']!r} is not a duration")

        if ntype == "join":
            wait = n.get("waitFor") or []
            if not wait:
                r.err(f"{nid}: join requires 'waitFor'")
            for w in wait:
                if w not in ids:
                    r.err(f"{nid}: waitFor {w!r} does not exist")
            if n.get("joinPolicy") == "n_of_k" and not n.get("k"):
                r.err(f"{nid}: joinPolicy=n_of_k requires 'k'")

        if ntype == "loop":
            if not n.get("over"):
                r.err(f"{nid}: loop requires 'over'")
            if not n.get("body"):
                r.err(f"{nid}: loop requires 'body'")
            if not n.get("maxIterations"):
                r.err(f"{nid}: loop requires 'maxIterations' (no default)")
            for b in n.get("body") or []:
                if b not in ids:
                    r.err(f"{nid}: body member {b!r} does not exist")

        if ntype == "terminal" and n.get("outcome") not in ("success", "failure", "cancelled"):
            r.err(f"{nid}: terminal requires outcome success|failure|cancelled")

        if ntype != "terminal" and not out_edges(n):
            r.err(f"{nid}: non-terminal node has no 'next'")

    # ---------- edges ----------
    graph: dict[str, list[tuple[str, str | None]]] = {nid: [] for nid in ids}
    for nid, n in ids.items():
        for target, when, _label in out_edges(n):
            if not target:
                r.err(f"{nid}: edge without target")
                continue
            if target not in ids:
                r.err(f"{nid}: edge points to unknown node {target!r}")
                continue
            graph[nid].append((target, when))
            # expression sanity
            if when:
                for ref in NODE_REF_RE.findall(when):
                    if ref not in ids:
                        r.err(f"{nid}: expression references unknown node {ref!r}")

    # ---------- reachability ----------
    if start in ids:
        seen, stack = set(), [start]
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            for t, _ in graph.get(cur, []):
                stack.append(t)
        for nid in ids:
            if nid not in seen and nid not in compensate_targets:
                r.err(f"{nid}: unreachable from spec.start {start!r}")
        terminals = [n for n, v in ids.items() if v.get("type") == "terminal"]
        if not terminals:
            r.err("workflow has no terminal node")
        if terminals and not any(t in seen for t in terminals):
            r.err("no terminal node is reachable from start")

    # ---------- compensate targets ----------
    for t in compensate_targets:
        if t not in ids:
            r.err(f"compensate target {t!r} does not exist")

    # ---------- parallel branches must converge ----------
    loop_bodies = set()
    for v in ids.values():
        if v.get("type") == "loop":
            loop_bodies.update(v.get("body") or [])

    def reaches_join(src: str) -> bool:
        seen, stack = set(), [src]
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            if ids.get(cur, {}).get("type") == "join":
                return True
            for t, _ in graph.get(cur, []):
                stack.append(t)
        return False

    for nid, n in ids.items():
        succ = graph.get(nid, [])
        # Only *unconditional* multi-successor is a parallel fan-out.
        # Multiple `when:` branches are a decision, not a fork.
        fan_out = [t for t, when in succ if when is None]
        if len(fan_out) > 1:
            if not all(reaches_join(t) for t in fan_out):
                r.warn(f"{nid}: parallel successors do not all converge to a join")

    # ---------- cycles ----------
    color: dict[str, int] = {}
    stack_path: list[str] = []
    cycles: list[list[str]] = []

    def dfs(u: str):
        color[u] = 1
        stack_path.append(u)
        for v, _ in graph.get(u, []):
            if color.get(v, 0) == 1:
                i = stack_path.index(v)
                cycles.append(stack_path[i:] + [v])
            elif color.get(v, 0) == 0:
                dfs(v)
        stack_path.pop()
        color[u] = 2

    for nid in ids:
        if color.get(nid, 0) == 0:
            dfs(nid)

    for cyc in cycles:
        if all(node in loop_bodies for node in cyc[:-1]):
            continue  # legitimate loop body
        r.err("cycle without loop: " + " -> ".join(cyc))

    return r


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    if not args:
        print(__doc__)
        return 2

    total_err = 0
    for raw in args:
        path = Path(raw)
        report = Report(path)
        try:
            doc = load(path)
            report = validate(doc, path)
            digest = canonical_digest(doc)
            nodes = (doc.get("spec") or {}).get("nodes") or []
            gates = sum(1 for n in nodes if n.get("type") == "gate")
            terminals = sum(1 for n in nodes if n.get("type") == "terminal")
        except Exception as exc:  # noqa: BLE001 - CLI boundary
            print(f"✗ {path}\n    parse error: {exc}")
            total_err += 1
            continue

        status = "✓ PASS" if not report.errors else "✗ FAIL"
        print(f"{status}  {path}")
        print(f"    nodes={len(nodes)} gates={gates} terminals={terminals} digest={digest[:23]}…")
        for w in report.warnings:
            print(f"    ! {w}")
        for e in report.errors:
            print(f"    x {e}")
        total_err += len(report.errors)

    print()
    print(f"{'FAILED' if total_err else 'ALL PASS'} — {total_err} error(s)")
    return 1 if total_err else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
