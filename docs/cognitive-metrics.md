# Cognitive Metrics: Data Sources & Honesty Contract

Endpoint: `GET /api/cognitive/metrics` (admin API).
Implementation: `get_cognitive_metrics` in `crates/admin/src/lib.rs`.

## The rule

A metric is either **computed from a real data source** (`status: "ok"`,
`value: <0-100>`) or reported **unavailable** (`status: "unavailable"`,
`value: null`, plus a `reason`). The endpoint previously returned hardcoded
constants (`98 / 92 / 85 / 60`); those were removed. Placeholder constants are
never presented as live measurements. When any metric is unavailable, the
top-level `status` is `"degraded"` (otherwise `"ok"`).

Legacy flat fields (`integrity_score`, `consensus_score`, `compliance_score`,
`detection_rate`) are kept for backward compatibility and are `null` when the
metric is unavailable.

## Per-metric source table (current state)

| Metric | Data source | Current status | How computed |
| --- | --- | --- | --- |
| `integrity` | `AuditStore::verify_integrity()` — SHA-256 hash-chain check over the persisted audit log (`SqliteAuditStore`; trivially true for the non-persistent `InMemoryAuditStore`) | `ok` (measured) | `true` → 100, `false` → 0 (tamper reported loudly, not hidden); backend error → `unavailable` |
| `compliance` | Audit log outcomes via `AuditStore::query` (scan capped at 5000 entries) | `ok` when entries exist, else `unavailable` | `round(100 * success / total)` over scanned entries; denials and errors count against the score; empty log → `unavailable` ("no audit entries recorded yet") |
| `consensus` | **None** — no subsystem records consensus rounds or votes | `unavailable` | No numerator/denominator exists anywhere in the codebase; a score would be invented |
| `detection` | **None** — no countable detector pass/fail tallies | `unavailable` | Guardrail checks return in-memory `GuardrailResult` values and no producer emits countable `guardrail_violation` audit actions, so no rate can be formed |

## What would promote a metric to `ok`

- `consensus`: a subsystem starts persisting consensus rounds/votes
  (proposal id, participants, outcome) somewhere queryable; the metric then
  computes agreement share from that store.
- `detection`: detectors emit countable evaluation tallies (evaluated total +
  flagged count) or start logging `guardrail_violation` audit actions with a
  defined evaluated population; the metric then computes
  `flagged / evaluated`.
- `compliance`: already live; needs only audit traffic.

## Verification

- `test_admin_cognitive_endpoints`: empty store is `degraded`, no flat field
  equals any old constant (98/92/85/60), unavailable metrics carry reasons.
- `test_cognitive_compliance_computed_from_audit_log`: 3 successes + 1 denial
  → `compliance_score == 75` with detail `"3/4 ..."`.
- `test_cognitive_integrity_zero_on_broken_chain`: `verify_integrity() == false`
  → `integrity_score == 0` with a `BROKEN` detail, not a reassuring constant.
