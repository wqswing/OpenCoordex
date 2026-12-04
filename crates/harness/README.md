# multi_agent_harness

Run agent test suites, grade them, keep the evidence. One case in, one
verdict out — and the report says which verdicts are facts and which are
opinions.

## Layers

```text
runner.rs    compat facade: HarnessRunner::new/run_test_case/run_suite
suite.rs     orchestration: bounded concurrency, resume-skip, aggregation
drive.rs     one case executed (the ONLY module touching the runtime)
assert.rs    deterministic verdicts: bytes, no model, no network, no clock
judge.rs     model verdicts: opinions, labelled (score kept, self-judge flagged)
journal.rs   cases.jsonl append + resume (crash recovery, no scheduler)
progress.rs  start/finish/skip events (default: silence)
schema.rs    pure data: Suite, TestCase, results, SuiteRunConfig
```

Depend only downwards. `suite.rs` never touches the controller; `drive.rs`
never decides a verdict.

## Guarantees

- **Same input order out.** Concurrency changes timing, never the report:
  case N is always at index N.
- **Skipped is not passed.** A case the journal already holds is not re-run
  and not counted as a pass; `skipped_cases` says how many.
- **Deterministic verdicts need no model.** `ExactMatch` / `Contains` /
  `Regex` / `JsonSchema` run on bytes. Compiled patterns are cached.
- **Model verdicts are labelled.** `score` is kept (it used to be parsed and
  dropped). `self_judged: Some(true)` means the judge was the same client
  that generated the answer.
- **A deadline is enforced.** Default 300 s per case; exceeding it records
  `Timeout` instead of hanging the suite. `0` disables it (not recommended
  for suites that touch the network).
- **Guardrail interception is an answer, not a crash.** A run blocked with
  `Security violation: ...` keeps flowing so the assertion can confirm the
  refusal; a wrong refusal still fails at the verdict stage.

## Not here

- No scheduler, queue, or background jobs. Runs are synchronous values;
  cancelling means dropping the future.
- No dashboard. Progress is a callback (`progress::tracing_callback()` for
  server logs); the report is the JSON return value.
- Durability is the journal, not a supervisor: one JSON line per finished
  case, malformed tail lines ignored on resume.

## Wiring a guardrail

```rust
let runner = HarnessRunner::new(llm, tools, judge)
    .with_security(Arc::new(PiiScanner::new()))
    .with_progress(multi_agent_harness::progress::tracing_callback());
```

Without `with_security`, guardrail-gated assertions cannot pass — correctly,
because nothing was guarding.

## Resume

```rust
let config = SuiteRunConfig {
    concurrency: 4,
    case_timeout_secs: 120,
    journal_dir: Some("runs/nightly".into()),
};
let runner = HarnessRunner::new(llm, tools, judge).with_config(config);
```

Kill the process at case 400 of 500 and re-run: the first 400 are skipped,
the suite continues at 401. The journal is append-only; two writers to one
directory is not supported.
