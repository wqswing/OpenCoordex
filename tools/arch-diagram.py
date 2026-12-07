#!/usr/bin/env python3
"""Regenerate assets/opencoordex_architecture.svg from verified reality.

Every label must describe code that exists on main. Aspirational items
(multi-tenancy, cross-process recovery, extra provider adapters,
billing) are NOT drawn; known boundaries are listed in the footnote.
Design goal: clarity first -- big type, numbered flow, unmissable arrows.
Run: python3 tools/arch-diagram.py
"""
import html

W, H = 1800, 1180
BG = "#0a1120"
LANE = "#131c33"
BOX = "#1a2542"
ACCENT = "#38bdf8"
GREEN = "#34d399"
AMBER = "#fbbf24"
TEXT = "#f1f5f9"
DIM = "#a8b8d0"

lanes = [
    ("CLIENTS", "#7d8aa5", [
        "REST / WebSocket / Webhooks",
        "Dashboard (admin console)",
        "CLI / SDK",
    ]),
    ("1 - GATEWAY: fail-closed ingress", ACCENT, [
        "OIDC / JWT auth\nroles mapped to RBAC",
        "per-key quotas\n429 / 503 + audit",
        "intent router\nfast vs mission",
        "semantic cache\ntenant-scoped + metrics",
        "traceparent\nparse + echo",
        "synthetic labels\ntamper-evident",
    ]),
    ("2 - AGENT RUNTIME: controller", GREEN, [
        "guardrails\nin + out",
        "HITL approval\ndeny without identity",
        "ReAct + DAG / SOP\nexecutor",
        "tools: builtin\nMCP pinned, sandbox",
        "outputs delimited\nrescreened before history",
        "registry filtered\nby caller role",
    ]),
    ("3 - MODEL GATEWAY: choice + failover", AMBER, [
        "inventory\nmodel@provider",
        "task tiers\nfast / standard / premium",
        "audited failover\nunknown refs error",
        "OpenAI-compatible\n+ configured providers",
    ]),
    ("4 - EVIDENCE: hash-chained, exportable", ACCENT, [
        "audit hash chain\nappend-only",
        "sealed verdicts\nSHA-256 + Ed25519",
        "digests only\nno raw customer text",
        "OTLP / metrics\ndegraded explicit",
    ]),
    ("5 - HARNESS: async evaluation", GREEN, [
        "scheduler\nFifo / Priority / Delayed",
        "submit to snapshot\npause / resume / cancel",
        "case-granularity\nin-flight finishes",
        "sealed reports\nverify offline",
    ]),
]

FOOT = ("Boundaries (deliberate, not roadmap): no multi-tenancy  |  no cross-process recovery"
        "  |  token quotas metered, HTTP wiring pending")


def esc(s):
    return html.escape(s)


def text_block(x, y, text, size, fill=TEXT, anchor="middle", bold=False):
    out = []
    weight = ' font-weight="bold"' if bold else ""
    for i, line in enumerate(text.split("\n")):
        out.append(
            '<text x="%s" y="%s" text-anchor="%s" '
            'font-family="system-ui, sans-serif" font-size="%s"%s fill="%s">%s</text>'
            % (x, y + i * (size + 9), anchor, size, weight, fill, esc(line))
        )
    return "\n".join(out)


def main():
    top = 96
    lane_h = 142
    gap = 34
    parts = [
        '<svg xmlns="http://www.w3.org/2000/svg" '
        'width="%s" height="%s" viewBox="0 0 %s %s">' % (W, H, W, H),
        '<rect width="%s" height="%s" fill="%s"/>' % (W, H, BG),
        '<defs><marker id="arr" markerWidth="14" markerHeight="14" refX="10" refY="4" '
        'orient="auto"><path d="M0,0 L12,4 L0,8" fill="none" stroke="#38bdf8" '
        'stroke-width="3"/></marker></defs>',
        text_block(W // 2, 36, "OpenCoordex -- auditable execution", 30, bold=True),
        text_block(W // 2, 68,
                   "single binary  |  fail-closed  |  every model/tool call hash-chained",
                   17, fill=DIM),
    ]

    y = top
    box_max_w = 250
    for li, (title, color, boxes) in enumerate(lanes):
        parts.append(
            '<rect x="30" y="%s" width="%s" height="%s" rx="14" '
            'fill="%s" stroke="%s" stroke-opacity="0.35" stroke-width="1.5"/>'
            % (y, W - 60, lane_h, LANE, color))
        parts.append(
            '<text x="52" y="%s" font-family="system-ui, sans-serif" '
            'font-size="20" font-weight="bold" fill="%s">%s</text>'
            % (y + 36, color, esc(title)))
        n = len(boxes)
        span = W - 60 - 60
        step = span / max(n, 1)
        cy = y + 92
        for i, label in enumerate(boxes):
            cx = 30 + 30 + step * i + step / 2
            bw = min(box_max_w, step - 28)
            parts.append(
                '<rect x="%d" y="%s" width="%d" height="76" '
                'rx="10" fill="%s" stroke="%s" stroke-opacity="0.6" stroke-width="1.5"/>'
                % (cx - bw / 2, cy - 38, bw, BOX, color))
            parts.append(text_block(cx, cy - 9, label, 18))
        if li < len(lanes) - 1:
            x = W // 2
            parts.append(
                '<line x1="%s" y1="%s" x2="%s" y2="%s" '
                'stroke="%s" stroke-width="4" marker-end="url(#arr)"/>'
                % (x, y + lane_h, x, y + lane_h + gap, ACCENT))
            parts.append(
                '<circle cx="%s" cy="%s" r="13" fill="%s"/>' % (x + 26, y + lane_h + gap // 2, ACCENT))
            parts.append(
                '<text x="%s" y="%s" text-anchor="middle" '
                'font-family="system-ui, sans-serif" font-size="16" font-weight="bold" '
                'fill="%s">%s</text>' % (x + 26, y + lane_h + gap // 2 + 6, BG, li + 1))
        y += lane_h + gap

    parts.append(text_block(W // 2, H - 22, FOOT, 15, fill=DIM))
    svg = "\n".join(parts) + "\n</svg>\n"
    with open("assets/opencoordex_architecture.svg", "w", encoding="utf-8") as f:
        f.write(svg)
    print("wrote assets/opencoordex_architecture.svg")


if __name__ == "__main__":
    main()
