# Interop: your traces in, your dashboards out

Two commands, one mapping:

```bash
ocx-spec import trace.json --out bundle/     # OTLP → sealed audit chain
ocx-spec export bundle/events.jsonl          # audit chain → OTLP spans
```

The point is that you do not have to adopt the runtime to get the evidence, and
you do not have to give up the trace viewer you already use.

## Import

```bash
ocx-spec import docs/spec/examples/otel-trace.json --out bundle --key demo
```

```
imported-bf0fec7d  imported_trace   source=sha256:bf0fec7d50513702…

  node                   status       model@provider              tok-in  tok-out
  collect_profile        completed    gpt-4o@openai_eu               548      127
  assess                 completed    claude-sonnet@anthropic_eu     310      301
  auto_register          failed       gpt-4o@openai_eu               924      369

  spans=3 events=3 head=sha256:bd6f918a4e8fec90…
  written: bundle/events.jsonl
  chain: OK
  signed: yes
  note: an imported chain proves the file is unchanged since import;
        it does not prove the trace itself is true.
```

Accepted shapes, in order of preference:

1. OTLP JSON — `resourceSpans[].scopeSpans[].spans[]`
2. `{"spans": [...]}`
3. a bare array of spans

Anything else is rejected with `unrecognised trace format` rather than being
guessed at.

### Attribute mapping

Pinned to **`semantic-conventions-genai` v0.1.0** (2026-11-21); why this
exact version, the full correspondence table, and the live-export pipeline
are recorded in `docs/otel-genai.md`. `gen_ai.*` names below are the v0.1.0
canonical keys; `gen_ai.system` survives only as a deprecated duplicate on
export (and a fallback on import) for existing dashboards and archives.

| OTLP | Event field |
|---|---|
| `name` (prefix `opencoordex.` stripped) | `node_id`, `node_title` |
| `status.code` 1 / 2 | `completed` / `failed` |
| `startTimeUnixNano`, `endTimeUnixNano` | `started_at`, `ended_at` (ISO 8601, UTC) |
| `gen_ai.operation.name` (`chat`), `gen_ai.conversation.id` | — (fixed op / `run_id`) |
| `gen_ai.request.model` (+ `gen_ai.response.model` mirror) | `model` |
| `gen_ai.provider.name` (legacy duplicate `gen_ai.system`) | `provider` |
| `gen_ai.usage.input_tokens` / `output_tokens` | `tokens_in` / `tokens_out` |
| `opencoordex.cost_usd` | `cost_usd` (absent → 0 with no price basis) |
| `opencoordex.approver`, `opencoordex.decision` | same fields |

`inputs_digest` is taken over the span's attributes and `outputs_digest` over the
whole span, so the chain binds the bytes that were imported rather than a
paraphrase of them. `workflow_digest` is the digest of the entire input file: two
different trace files can never claim the same provenance.

### What import proves, and what it does not

It proves the file has not changed since it was sealed — including across
signing and anchoring.

It does **not** prove the trace is true. The spans came from someone else's
process; a chain over them is a tamper-evident envelope, not a witness. This is
why imported events carry `price_version = "external"` and are excluded from
cost reconciliation, and why the CLI prints that caveat on every run. A tool that
quietly presented imported traces as witnessed execution would destroy its own
credibility in the first audit that looked closely.

## Export

```bash
ocx-spec export bundle/events.jsonl --out traces.json
```

Produces one span per event, `service.name = opencoordex`, span names prefixed
`opencoordex.`. Attributes carry the node id, status, hash, workflow id and
digest, plus the `gen_ai.*` fields when present. Paste the file into Jaeger,
Tempo, or any OTLP-JSON importer and the audit chain appears on the same timeline
as everything else.

## Round trip

`export` followed by `import` reproduces the same node sequence, statuses,
tokens and models. This is asserted in `crates/spec/src/otel.rs`:

```
export_then_import_round_trips_the_node_sequence ... ok
```

The round trip is the reason both directions live in one module: a mapping that
is only tested one way drifts silently the first time someone changes a field
name.

## Limits

- Spans are sealed in the order they appear in the file. A parent/child tree is
  preserved as data (via `outputs_digest`), not reconstructed as a graph.
- Imported bundles are not signed unless you pass `--key`; without a signature
  the chain proves internal consistency only.
- Cost is only known if the span carries `opencoordex.cost_usd`. Import cannot
  invent a price basis, and `ocx-spec cost` says so instead of printing zero.
