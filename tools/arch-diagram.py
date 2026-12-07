#!/usr/bin/env python3
"""Regenerate assets/opencoordex_architecture.svg in the v1.05 visual
language (dark gradient + glow filters), but with verified content only.

Aspirational items (multi-tenancy, cross anything not on main) are NOT
drawn. Run: python3 tools/arch-diagram-v2.py
"""
import html

W, H = 1800, 980
BG0, BG1 = "#0b1220", "#070b13"

PANELS = [
    # (x, y, w, h, glow, stroke, title, rows[(text, cls)])
    (40, 170, 540, 330, "glowCyan", "#59b7ff", "INGRESS", [
        ("REST / WebSocket / Webhooks", "txt"),
        ("Dashboard · CLI / SDK", "txt"),
        ("fail-closed: no identity → 401", "muted"),
    ]),
    (620, 170, 540, 330, "glowCyan", "#7bdcff", "GATEWAY — auth + quotas", [
        ("OIDC / JWT, roles → RBAC", "txt"),
        ("per-key quotas · 429/503 + audit", "txt"),
        ("intent router · tenant cache", "txt"),
        ("traceparent + synthetic labels", "muted"),
    ]),
    (1200, 170, 560, 330, "glowGreen", "#63ffad", "AGENT RUNTIME — controller", [
        ("guardrails in + out, rescreen", "txt"),
        ("HITL approval gate", "txt"),
        ("ReAct + DAG / SOP executor", "txt"),
        ("tools: builtin · MCP pinned · sandbox", "muted"),
        ("outputs delimited · registry role-filtered", "muted"),
    ]),
    (40, 540, 540, 330, "glowOrange", "#ffb35c", "MODEL GATEWAY — choice", [
        ("inventory: model@provider", "txt"),
        ("tiers fast / standard / premium", "txt"),
        ("audited failover, OpenAI-compatible", "muted"),
    ]),
    (620, 540, 540, 330, "glowPurple", "#b88cff", "EVIDENCE — hash-chained", [
        ("audit hash chain, append-only", "txt"),
        ("sealed verdicts: SHA-256 + Ed25519", "txt"),
        ("digests only, no raw customer text", "muted"),
        ("OTLP / metrics, degraded explicit", "muted"),
    ]),
    (1200, 540, 560, 330, "glowGreen", "#63ffad", "HARNESS — async evaluation", [
        ("scheduler: Fifo / Priority / Delayed", "txt"),
        ("pause / resume / cancel at case bounds", "txt"),
        ("sealed reports, verify offline", "muted"),
    ]),
]

ARROWS = [
    ("aC", "M 580 335 L 620 335"),
    ("aG", "M 1160 335 L 1200 335"),
    ("aO", "M 1470 500 L 1470 540"),
    ("aP", "M 890 500 L 890 540"),
    ("aG", "M 310 500 L 310 540"),
]


def esc(s):
    return html.escape(s)


def main():
    p = []
    p.append('<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">' % (W, H, W, H))
    p.append('<defs>'
             '<linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">'
             '<stop offset="0%%" stop-color="%s"/><stop offset="100%%" stop-color="%s"/>'
             '</linearGradient>' % (BG0, BG1))
    p.append('<filter id="glowCyan" x="-50%" y="-50%" width="200%" height="200%">'
             '<feGaussianBlur stdDeviation="4" result="b"/>'
             '<feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>')
    p.append('<filter id="glowGreen" x="-50%" y="-50%" width="200%" height="200%">'
             '<feGaussianBlur stdDeviation="4" result="b"/>'
             '<feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>')
    p.append('<filter id="glowPurple" x="-50%" y="-50%" width="200%" height="200%">'
             '<feGaussianBlur stdDeviation="4" result="b"/>'
             '<feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>')
    p.append('<filter id="glowOrange" x="-50%" y="-50%" width="200%" height="200%">'
             '<feGaussianBlur stdDeviation="4" result="b"/>'
             '<feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>')
    for mid, col in (("mC", "#7bdcff"), ("mG", "#63ffad"), ("mP", "#b88cff"), ("mO", "#ffb35c")):
        p.append('<marker id="%s" markerWidth="10" markerHeight="10" refX="8" refY="3" orient="auto">'
                 '<path d="M0,0 L8,3 L0,6" fill="none" stroke="%s" stroke-width="1.6"/></marker>' % (mid, col))
    p.append('</defs>')
    p.append('<style>'
             '.title { font: 700 40px system-ui, -apple-system, Segoe UI, Roboto, Arial; fill:#eaf2ff; letter-spacing:0.4px; }'
             '.subtitle { font: 500 14px system-ui, -apple-system, Segoe UI, Roboto, Arial; fill:#9fb1cf; }'
             '.hdr { font: 700 16px system-ui, -apple-system, Segoe UI, Roboto, Arial; fill:#eaf2ff; }'
             '.txt { font: 500 12px system-ui, -apple-system, Segoe UI, Roboto, Arial; fill:#c7d4ee; }'
             '.muted { font: 500 11px system-ui, -apple-system, Segoe UI, Roboto, Arial; fill:#93a6c7; }'
             '.panel { fill: rgba(255,255,255,0.03); stroke-width:2; rx:18; ry:18; }'
             '.aC { stroke:#7bdcff; stroke-width:1.4; fill:none; marker-end:url(#mC); }'
             '.aG { stroke:#63ffad; stroke-width:1.4; fill:none; marker-end:url(#mG); }'
             '.aP { stroke:#b88cff; stroke-width:1.4; fill:none; marker-end:url(#mP); }'
             '.aO { stroke:#ffb35c; stroke-width:1.4; fill:none; marker-end:url(#mO); }'
             '</style>')
    p.append('<rect width="%d" height="%d" fill="url(#bg)"/>' % (W, H))
    p.append('<text class="title" x="40" y="70">OpenCoordex — auditable execution</text>')
    p.append('<text class="subtitle" x="40" y="100">single binary · fail-closed · every model/tool call hash-chained · only verified components drawn</text>')
    p.append('<text class="subtitle" x="40" y="122">deliberate boundaries: no multi-tenancy · no cross-process recovery · token quotas HTTP wiring pending</text>')

    for (x, y, w, h, glow, stroke, title, rows) in PANELS:
        p.append('<rect class="panel" x="%d" y="%d" width="%d" height="%d" stroke="%s" filter="url(#%s)"/>'
                 % (x, y, w, h, stroke, glow))
        p.append('<text class="hdr" x="%d" y="%d">%s</text>' % (x + 24, y + 36, esc(title)))
        py = y + 58
        for idx, (text, cls) in enumerate(rows):
            dash = '' if idx == 0 else ' stroke-dasharray="6 6"'
            p.append('<rect class="inner" x="%d" y="%d" width="%d" height="44" stroke="%s"%s/>' % (x + 24, py, w - 48, stroke, dash))
            p.append('<text class="txt" x="%d" y="%d" text-anchor="middle">%s</text>' % (x + w // 2, py + 27, esc(text)))
            py += 52

    for cls, d in ARROWS:
        p.append('<path class="%s" d="%s"/>' % (cls, d))

    p.append('</svg>')
    with open("assets/opencoordex_architecture.svg", "w", encoding="utf-8") as f:
        f.write("\n".join(p) + "\n")
    print("wrote assets/opencoordex_architecture.svg (v1.05 visual language)")


if __name__ == "__main__":
    main()
