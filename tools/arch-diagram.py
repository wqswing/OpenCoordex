#!/usr/bin/env python3
"""Regenerate assets/opencoordex_architecture.svg from verified reality.

Every label must describe code that exists on main. Aspirational items
(multi-tenancy, cross-process recovery, extra provider adapters,
billing) are NOT drawn; known boundaries are listed in the footnote.
Run: python3 tools/arch-diagram.py
"""
import html

W, H = 1800, 1040
BG = "#0b1220"
LANE = "#111a2e"
BOX = "#16233d"
ACCENT = "#38bdf8"
GREEN = "#34d399"
AMBER = "#fbbf24"
TEXT = "#e2e8f0"
DIM = "#94a3b8"

lanes = [
    ("CLIENTS", "#64748b", [
        ("REST / WebSocket / Webhooks", "ingress"),
        ("Dashboard (admin console)", "ingress"),
        ("CLI / SDK", "ingress"),
    ]),
    ("GATEWAY  ·  fail-closed ingress", ACCENT, [
        ("OIDC / JWT auth\nroles mapped to RBAC", "auth"),
        ("per-key quotas\n429 / 503 + audit", "auth"),
        ("intent router\nfast vs mission", "route"),
        ("semantic cache\ntenant-scoped + metrics", "route"),
        ("traceparent\nparse + echo", "route"),
        ("synthetic labels\ntamper-evident", "route"),
    ]),
    ("AGENT RUNTIME  ·  controller", GREEN, [
        ("guardrails\nin + out", "gov"),
        ("HITL approval\ndeny without identity", "gov"),
        ("ReAct + DAG / SOP\nexecutor", "run"),
        ("tools: builtin\nMCP pinned · sandbox", "run"),
        ("outputs delimited\nrescreened before history", "gov"),
        ("registry filtered\nby caller role", "gov"),
    ]),
    ("MODEL GATEWAY  ·  choice + failover", AMBER, [
        ("inventory\nmodel@provider", "inv"),
        ("task tiers\nfast / standard / premium", "inv"),
        ("audited failover\nunknown refs error", "inv"),
        ("OpenAI-compatible\n+ configured providers", "inv"),
    ]),
    ("EVIDENCE  ·  hash-chained, exportable", ACCENT, [
        ("audit hash chain\nappend-only", "ev"),
        ("sealed verdicts\nSHA-256 + Ed25519", "ev"),
        ("digests only\nno raw customer text", "ev"),
        ("OTLP / metrics\ndegraded explicit", "ev"),
    ]),
    ("HARNESS  ·  async evaluation", GREEN, [
        ("scheduler\nFifo / Priority / Delayed", "h"),
        ("submit → snapshot\npause / resume / cancel", "h"),
        ("case-granularity\nin-flight finishes", "h"),
        ("sealed reports\nverify offline", "h"),
    ]),
]

FOOT = ("Boundaries (deliberate, not roadmap): no multi-tenancy  ·  no cross-process recovery"
        "  ·  token quotas metered, HTTP wiring pending")


def esc(s):
    return html.escape(s)


def multiline(x, y, text, size=17, fill=TEXT, anchor="middle"):
    out = []
    for i, line in enumerate(text.split("\n")):
        out.append(
            f'<text x="{x}" y="{y + i * (size + 6)}" text-anchor="{anchor}" '
            f'font-family="system-ui, sans-serif" font-size="{size}" fill="{fill}">{esc(line)}</text>'
        )
    return "\n".join(out)


def main():
    top = 86
    lane_h = 128
    gap = 26
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        f'<rect width="{W}" height="{H}" fill="{BG}"/>',
        '<defs><marker id="arr" markerWidth="10" markerHeight="10" refX="8" refY="3" '
        'orient="auto"><path d="M0,0 L8,3 L0,6" fill="none" stroke="#38bdf8" stroke-width="2"/>'
        '"</marker></defs>',
    ]
    parts.append(multiline(W // 2, 34, "OpenCoordex — auditable execution", size=26))
    parts.append(multiline(
        W // 2, 62,
        "single binary  ·  fail-closed  ·  every model/tool call hash-chained",
        size=15, fill=DIM))

    y = top
    box_w = 220
    for title, color, boxes in lanes:
        parts.append(f'<rect x="30" y="{y}" width="{W - 60}" height="{lane_h}" rx="12" fill="{LANE}"/>')
        parts.append(
            f'<text x="48" y="{y + 30}" font-family="system-ui, sans-serif" '
            f'font-size="16" font-weight="bold" fill="{color}">{esc(title)}</text>')
        n = len(boxes)
        span = W - 60 - 40
        step = span / max(n, 1)
        cy = y + 78
        for i, (label, _kind) in enumerate(boxes):
            cx = 30 + 20 + step * i + step / 2
            bw = min(box_w, step - 24)
            parts.append(
                f'<rect x="{cx - bw / 2:.0f}" y="{cy - 34}" width="{bw:.0f}" height="68" '
                f'rx="9" fill="{BOX}" stroke="{color}" stroke-opacity="0.45"/>')
            parts.append(multiline(cx, cy - 8, label, size=15))
        # arrow to next lane
        if y + lane_h + gap < H - 60:
            parts.append(
                f'<line x1="{W // 2}" y1="{y + lane_h}" x2="{W // 2}" y2="{y + lane_h + gap}" '
                f'stroke="{ACCENT}" stroke-width="3" marker-end="url(#arr)"/>')
        y += lane_h + gap

    parts.append(multiline(W // 2, H - 24, FOOT, size=14, fill=DIM))
    svg = "\n".join(parts) + "\n</svg>\n"
    with open("assets/opencoordex_architecture.svg", "w", encoding="utf-8") as f:
        f.write(svg)
    print("wrote assets/opencoordex_architecture.svg")


if __name__ == "__main__":
    main()
