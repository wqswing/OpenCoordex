//! `ocx-spec` — offline checker, planner, mock runner and audit toolchain for
//! `opencoordex/v1` workflows.
//!
//! ```text
//! ocx-spec check  <file>...           validate; exit 1 on any error
//! ocx-spec plan   <file>              print execution waves
//! ocx-spec digest <file>              print the audit digest
//! ocx-spec run    <file> [flags]      execute with deterministic mocks
//! ocx-spec demo   [--json]            run the whole governance story
//! ocx-spec verify <events.jsonl>      verify chain, signatures, anchor
//! ocx-spec trace  <events.jsonl>      print a per-node timeline
//! ocx-spec cost   <events.jsonl>      per-model ledger + reconciliation
//! ocx-spec anchor <events.jsonl>      publish the head to the anchor log
//! ocx-spec prove  <events.jsonl>      write a third-party evidence bundle
//! ocx-spec keygen                     print a new Ed25519 keypair
//! ```

use opencoordex_spec::anchor as anchors;
use opencoordex_spec::audit::{self, Event};
use opencoordex_spec::exec::{execute, GatePolicy, RunOptions};
use opencoordex_spec::provider::HttpProvider;
use opencoordex_spec::sign::KeyPair;
use opencoordex_spec::{check, digest, parse, plan, Severity, Workflow};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Rust installs `SIG_IGN` for SIGPIPE, so `ocx-spec trace f | head -3` dies
/// with `panicked at … Broken pipe` — a scary message for a completely normal
/// thing to do. Restoring the default disposition makes the process exit
/// quietly when the reader goes away, like every other Unix filter.
#[cfg(unix)]
fn restore_sigpipe() {
    extern "C" {
        fn signal(sig: i32, handler: usize) -> usize;
    }
    const SIGPIPE: i32 = 13;
    const SIG_DFL: usize = 0;
    // SAFETY: `signal` only stores a disposition; SIG_DFL is always valid.
    unsafe {
        signal(SIGPIPE, SIG_DFL);
    }
}

#[cfg(not(unix))]
fn restore_sigpipe() {}

fn main() -> ExitCode {
    restore_sigpipe();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }
    let cmd = args[0].as_str();
    let rest = &args[1..];

    match cmd {
        "check" => {
            if rest.is_empty() {
                return usage_error();
            }
            cmd_check(rest)
        }
        "plan" => rest.first().map_or_else(usage_error, |f| cmd_plan(f)),
        "digest" => rest.first().map_or_else(usage_error, |f| cmd_digest(f)),
        "run" => {
            if rest.is_empty() {
                return usage_error();
            }
            cmd_run(rest)
        }
        "demo" => cmd_demo(rest),
        "verify" => {
            if rest.is_empty() {
                return usage_error();
            }
            cmd_verify(rest)
        }
        "trace" => rest.first().map_or_else(usage_error, |f| cmd_trace(f)),
        "cost" => {
            if rest.is_empty() {
                return usage_error();
            }
            cmd_cost(rest)
        }
        "anchor" => {
            if rest.is_empty() {
                return usage_error();
            }
            cmd_anchor(rest)
        }
        "prove" => {
            if rest.is_empty() {
                return usage_error();
            }
            cmd_prove(rest)
        }
        "keygen" => cmd_keygen(),
        "pubkey" => rest.first().map_or_else(usage_error, |k| cmd_pubkey(k)),
        "import" => {
            if rest.is_empty() {
                return usage_error();
            }
            cmd_import(rest)
        }
        "export" => {
            if rest.is_empty() {
                return usage_error();
            }
            cmd_export(rest)
        }
        "providers" => {
            if rest.is_empty() {
                return usage_error();
            }
            cmd_providers(rest)
        }
        "diff" => {
            if rest.len() < 2 {
                return usage_error();
            }
            cmd_diff(rest)
        }
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("unknown command {other:?}\n");
            print_usage();
            ExitCode::from(2)
        }
    }
}

fn usage_error() -> ExitCode {
    print_usage();
    ExitCode::from(2)
}

fn print_usage() {
    println!("ocx-spec 0.3.0 — opencoordex/v1 workflow toolchain");
    println!();
    println!("usage:");
    println!("  ocx-spec check  <file>...        validate one or more workflows");
    println!("  ocx-spec plan   <file>           print execution waves");
    println!("  ocx-spec digest <file>           print the audit digest");
    println!("  ocx-spec run    <file> [flags]   execute with deterministic mocks");
    println!("      --seed <n>         reproducibility seed (default 0)");
    println!("      --gate <policy>    approve | reject | alternate (default approve)");
    println!("      --out <dir>        output directory (default ./runs/<run-id>)");
    println!("      --key <hex|demo>   sign every event with this Ed25519 key");
    println!("      --deny-egress      deployment forbids any network egress");
    println!("      --allow-data-classes public,internal   classes allowed to leave");
    println!("      --require-approval-for write_external  effects needing sign-off");
    println!("      --integrations <dir>   price models from integration manifests");
    println!("      --require-residency eu  refuse a model with no provider in that region");
    println!("      --fail <node[@attempt]>  inject a transient failure (repeatable)");
    println!("      --max-usd <usd>    stop when accumulated task spend exceeds this");
    println!("      --endpoint <url>        live OpenAI-compatible endpoint (http:// only)");
    println!("      --api-key-env <VAR>     read the bearer key from env VAR (never inline)");
    println!("      --live-model <m=name>   map a tier model to a deployment (repeatable)");
    println!(
        "  ocx-spec demo   [--json]        run the whole story in a temp dir (no files needed)"
    );
    println!("  ocx-spec verify <events.jsonl> [head-file] [--pubkey <hex>]");
    println!("      --anchors <file>   require the head to be published in the anchor log");
    println!("  ocx-spec trace  <events.jsonl>");
    println!("  ocx-spec cost   <events.jsonl>   per-model ledger + reconciliation");
    println!("  ocx-spec anchor <events.jsonl> [--store anchors.jsonl] [--key <hex|demo>]");
    println!("  ocx-spec prove  <events.jsonl> [--out dir] [--pubkey <hex>] [--anchors <file>]");
    println!("  ocx-spec keygen                  print a new Ed25519 keypair");
    println!("  ocx-spec pubkey <hex|demo>       derive the public key from a secret");
    println!("  ocx-spec diff <before> <after> [--check]   semantic workflow diff");
    println!("  ocx-spec import <trace.json> [--out DIR] [--key <hex|demo>]");
    println!("                                   seal an OTLP trace into an audit chain");
    println!("  ocx-spec export <events.jsonl> [--out FILE]");
    println!("                                   render a chain as OTLP spans for your APM");
    println!("  ocx-spec providers <dir>         list declared integrations and models");
}

fn load(path: &Path) -> Result<Workflow, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse(&text).map_err(|e| format!("{}: {e}", path.display()))
}

// ---------------------------------------------------------------------------
// check
// ---------------------------------------------------------------------------

fn cmd_check(files: &[String]) -> ExitCode {
    let mut errors = 0usize;
    let mut warnings = 0usize;

    for raw in files {
        match load(Path::new(raw)) {
            Err(e) => {
                println!("FAIL  {raw}");
                println!("      parse error: {e}");
                errors += 1;
            }
            Ok(wf) => {
                let diags = check(&wf);
                let errs: Vec<_> = diags
                    .iter()
                    .filter(|d| d.severity == Severity::Error)
                    .collect();
                let warns: Vec<_> = diags
                    .iter()
                    .filter(|d| d.severity == Severity::Warning)
                    .collect();

                println!("{}  {raw}", if errs.is_empty() { "PASS" } else { "FAIL" });
                println!(
                    "      id={} version={} nodes={} gates={} terminals={} digest={}",
                    wf.metadata.id,
                    wf.metadata.version,
                    wf.spec.nodes.len(),
                    wf.spec.nodes.iter().filter(|n| n.kind() == "gate").count(),
                    wf.spec
                        .nodes
                        .iter()
                        .filter(|n| n.kind() == "terminal")
                        .count(),
                    short(&digest(&wf)),
                );
                for w in &warns {
                    println!("      ! [{}] {}", w.code, describe(w));
                }
                for e in errs.iter() {
                    println!("      x [{}] {}", e.code, describe(e));
                }
                errors += errs.len();
                warnings += warns.len();
            }
        }
    }

    println!();
    println!(
        "{} — {errors} error(s), {warnings} warning(s)",
        if errors == 0 { "ALL PASS" } else { "FAILED" }
    );
    if errors == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

// ---------------------------------------------------------------------------
// plan / digest
// ---------------------------------------------------------------------------

fn cmd_plan(raw: &str) -> ExitCode {
    let wf = match load(Path::new(raw)) {
        Ok(wf) => wf,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let errs = check(&wf)
        .into_iter()
        .filter(|d| d.severity == Severity::Error)
        .count();
    if errs > 0 {
        eprintln!("refusing to plan {raw}: {errs} validation error(s). Run `check` first.");
        return ExitCode::FAILURE;
    }
    match plan(&wf) {
        Err(e) => {
            eprintln!("plan failed: {e}");
            ExitCode::FAILURE
        }
        Ok(waves) => {
            println!(
                "{} @ {}  ({})",
                wf.metadata.id,
                wf.metadata.version,
                short(&digest(&wf))
            );
            println!("{} wave(s):", waves.len());
            for (i, wave) in waves.iter().enumerate() {
                println!("  wave {i}: {}", wave.join(", "));
            }
            ExitCode::SUCCESS
        }
    }
}

fn cmd_digest(raw: &str) -> ExitCode {
    match load(Path::new(raw)) {
        Ok(wf) => {
            if std::env::args().any(|a| a == "--canonical") {
                let value = serde_json::to_value(&wf).unwrap_or(serde_json::Value::Null);
                println!("{}", opencoordex_spec::canonical::to_string(&value));
            }
            println!("{}", digest(&wf));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

// ---------------------------------------------------------------------------
// run
// ---------------------------------------------------------------------------

fn cmd_run(args: &[String]) -> ExitCode {
    let file = &args[0];
    let mut opts = RunOptions::default();
    let mut out_dir: Option<PathBuf> = None;
    let mut key: Option<KeyPair> = None;
    let mut endpoint: Option<String> = None;
    let mut api_key_env: Option<String> = None;
    let mut live_models: BTreeMap<String, String> = BTreeMap::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--seed" => {
                let v = match args.get(i + 1).and_then(|s| s.parse::<u64>().ok()) {
                    Some(v) => v,
                    None => {
                        eprintln!("--seed needs an unsigned integer");
                        return ExitCode::from(2);
                    }
                };
                opts.seed = v;
                i += 2;
            }
            "--gate" => {
                let v = match args.get(i + 1) {
                    Some(v) => v,
                    None => {
                        eprintln!("--gate needs a policy");
                        return ExitCode::from(2);
                    }
                };
                match GatePolicy::parse(v) {
                    Ok(p) => opts.gate_policy = p,
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            "--out" => {
                out_dir = args.get(i + 1).map(PathBuf::from);
                if out_dir.is_none() {
                    eprintln!("--out needs a directory");
                    return ExitCode::from(2);
                }
                i += 2;
            }
            "--key" => {
                let v = match args.get(i + 1) {
                    Some(v) => v,
                    None => {
                        eprintln!("--key needs a hex secret or `demo`");
                        return ExitCode::from(2);
                    }
                };
                match parse_key(v) {
                    Ok(k) => {
                        key = Some(k);
                        i += 2;
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::from(2);
                    }
                }
            }
            "--deny-egress" => {
                opts.egress.allow_network = false;
                i += 1;
            }
            "--allow-data-classes" => match args.get(i + 1) {
                Some(v) => {
                    opts.egress.allowed_data_classes = v
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    i += 2;
                }
                None => {
                    eprintln!("--allow-data-classes needs a comma-separated list");
                    return ExitCode::from(2);
                }
            },
            "--require-approval-for" => match args.get(i + 1) {
                Some(v) => {
                    opts.egress.require_approval_for = v
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    i += 2;
                }
                None => {
                    eprintln!("--require-approval-for needs a comma-separated list");
                    return ExitCode::from(2);
                }
            },
            "--integrations" => match args.get(i + 1) {
                Some(v) => {
                    let reg = opencoordex_spec::registry::Registry::load_dir(Path::new(v));
                    if !reg.is_ok() {
                        eprintln!("integration manifests in {v} are not valid:");
                        for e in &reg.errors {
                            eprintln!("  x {}: {}", e.source, e.message);
                        }
                        return ExitCode::from(2);
                    }
                    opts.routes = reg
                        .models()
                        .into_iter()
                        .map(|e| opencoordex_spec::exec::ModelRoute {
                            model: e.model,
                            provider: e.provider,
                            residency: e.residency,
                            price: e.price,
                        })
                        .collect();
                    opts.prices = reg.price_map();
                    i += 2;
                }
                None => {
                    eprintln!("--integrations needs a directory");
                    return ExitCode::from(2);
                }
            },
            "--require-residency" => match args.get(i + 1) {
                Some(v) => {
                    opts.required_residency = Some(v.clone());
                    i += 2;
                }
                None => {
                    eprintln!("--require-residency needs a region code (e.g. eu)");
                    return ExitCode::from(2);
                }
            },
            "--endpoint" => match args.get(i + 1) {
                Some(v) => {
                    endpoint = Some(v.clone());
                    i += 2;
                }
                None => {
                    eprintln!("--endpoint needs a URL, e.g. http://127.0.0.1:8080/v1");
                    return ExitCode::from(2);
                }
            },
            "--api-key-env" => match args.get(i + 1) {
                Some(v) => {
                    // The value is a variable *name*. Refusing anything that
                    // looks like a credential keeps keys out of shell history
                    // and process listings.
                    if !is_env_var_name(v) || looks_like_key(v) {
                        eprintln!(
                            "--api-key-env takes the name of an environment variable \
                             (e.g. OPENAI_API_KEY), never the key itself"
                        );
                        return ExitCode::from(2);
                    }
                    api_key_env = Some(v.clone());
                    i += 2;
                }
                None => {
                    eprintln!("--api-key-env needs an environment variable name");
                    return ExitCode::from(2);
                }
            },
            "--live-model" => match args.get(i + 1) {
                Some(v) => match v.split_once('=') {
                    Some((model, deployment))
                        if !model.trim().is_empty() && !deployment.trim().is_empty() =>
                    {
                        let model = model.trim().to_string();
                        let deployment = deployment.trim().to_string();
                        if live_models.insert(model.clone(), deployment).is_some() {
                            eprintln!("--live-model given more than once for {model:?}");
                            return ExitCode::from(2);
                        }
                        i += 2;
                    }
                    _ => {
                        eprintln!("--live-model needs model=deployment, e.g. gpt-4o=my-deployment");
                        return ExitCode::from(2);
                    }
                },
                None => {
                    eprintln!("--live-model needs model=deployment");
                    return ExitCode::from(2);
                }
            },
            "--fail" => match args.get(i + 1) {
                Some(v) => {
                    opts.fail.push(v.clone());
                    i += 2;
                }
                None => {
                    eprintln!("--fail needs a node id or node@attempt");
                    return ExitCode::from(2);
                }
            },
            "--max-usd" => match args.get(i + 1).and_then(|v| v.parse::<f64>().ok()) {
                Some(v) if v.is_finite() && v >= 0.0 => {
                    opts.max_usd = Some(v);
                    i += 2;
                }
                _ => {
                    eprintln!("--max-usd needs a non-negative number");
                    return ExitCode::from(2);
                }
            },
            "--journal" => match args.get(i + 1) {
                Some(v) => {
                    opts.journal = Some(PathBuf::from(v));
                    i += 2;
                }
                None => {
                    eprintln!("--journal needs a directory");
                    return ExitCode::from(2);
                }
            },
            "--resume" => match args.get(i + 1) {
                Some(v) => {
                    opts.resume = Some(PathBuf::from(v));
                    i += 2;
                }
                None => {
                    eprintln!("--resume needs the directory written by --journal");
                    return ExitCode::from(2);
                }
            },
            other => {
                eprintln!("unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
    }

    // Live mode is all-or-nothing: endpoint + key variable must arrive
    // together, and a key literal is never accepted. A misconfiguration is a
    // usage error (exit 2), not a silent mock run.
    if endpoint.is_none() && api_key_env.is_some() {
        eprintln!("--api-key-env needs --endpoint (live mode is opt-in)");
        return ExitCode::from(2);
    }
    if endpoint.is_none() && !live_models.is_empty() {
        eprintln!("--live-model needs --endpoint");
        return ExitCode::from(2);
    }
    opts.provider = match (&endpoint, &api_key_env) {
        (Some(url), Some(var)) => {
            if let Err(e) = HttpProvider::check_endpoint(url) {
                eprintln!("{e}");
                return ExitCode::from(2);
            }
            let secret = match std::env::var(var) {
                Ok(value) if !value.trim().is_empty() => value,
                Ok(_) => {
                    eprintln!("environment variable {var} is empty");
                    return ExitCode::from(2);
                }
                Err(_) => {
                    eprintln!(
                        "environment variable {var} is not set \
                         (ocx-spec reads keys from the environment only)"
                    );
                    return ExitCode::from(2);
                }
            };
            Some(std::sync::Arc::new(HttpProvider::new(
                url.clone(),
                secret,
                live_models.clone(),
                std::time::Duration::from_secs(60),
            )))
        }
        (Some(_), None) => {
            eprintln!("--endpoint also needs --api-key-env <VAR> (no key literal is accepted)");
            return ExitCode::from(2);
        }
        (None, _) => None,
    };

    let wf = match load(Path::new(file)) {
        Ok(wf) => wf,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };

    let mut report = match execute(&wf, &opts) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("run failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(k) = &key {
        for event in &mut report.events {
            event.sig = Some(k.sign_bytes(event.hash.as_bytes()));
        }
    }

    let dir = out_dir.unwrap_or_else(|| PathBuf::from("runs").join(&report.run_id));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("cannot create {}: {e}", dir.display());
        return ExitCode::FAILURE;
    }
    let events_path = dir.join("events.jsonl");
    let head_path = dir.join("head.txt");
    if let Err(e) = std::fs::write(&events_path, audit::to_jsonl(&report.events)) {
        eprintln!("cannot write {}: {e}", events_path.display());
        return ExitCode::FAILURE;
    }
    let head_body = format!(
        "run_id={}\nworkflow={}@{}\ndigest={}\nevents={}\nhead={}\n",
        report.run_id,
        report.workflow_id,
        report.workflow_version,
        report.workflow_digest,
        report.events.len(),
        report.head_hash
    );
    let _ = std::fs::write(&head_path, head_body);

    println!(
        "{}  {} @ {}   digest={}",
        report.run_id,
        report.workflow_id,
        report.workflow_version,
        short(&report.workflow_digest)
    );
    println!();
    println!(
        "  {:<3} {:<22} {:<9} {:<18} {:>7} {:>8} {:>9}  note",
        "#", "node", "kind", "status", "tok-in", "tok-out", "cost"
    );
    for (i, s) in report.steps.iter().enumerate() {
        let note = s
            .decision
            .clone()
            .or_else(|| s.edge_label.clone())
            .unwrap_or_default();
        println!(
            "  {:<3} {:<22} {:<9} {:<18} {:>7} {:>8} {:>9}  {}",
            i + 1,
            truncate(&s.node_id, 22),
            s.kind,
            s.status,
            s.tokens_in,
            s.tokens_out,
            format!("${:.4}", s.cost_usd),
            note
        );
    }
    println!();
    let total_tokens: u64 = report
        .steps
        .iter()
        .map(|s| s.tokens_in + s.tokens_out)
        .sum();
    let total_cost: f64 = report.steps.iter().map(|s| s.cost_usd).sum();
    println!(
        "  events={} tokens={} cost=${:.4}",
        report.events.len(),
        total_tokens,
        total_cost
    );
    println!("  terminals reached: {:?}", report.terminals);
    println!("  head={}", report.head_hash);
    println!("  written: {}", events_path.display());

    match audit::verify_chain(&report.events) {
        Ok(()) => {
            println!("  chain: OK");
            if let Some(k) = &key {
                println!("  signed: ed25519:{}…", &k.public_hex()[..12]);
            }
            if let Some(d) = &report.denied {
                println!("  DENIED at {}: {}", d.node_id, d.reason);
                println!("  (run halted; the denial itself is in the chain)");
                return ExitCode::FAILURE;
            }
            let compensated = report
                .events
                .iter()
                .filter(|e| e.status == "compensated")
                .count();
            if compensated > 0 {
                println!("  compensated: {compensated} node(s) (see status=compensated)");
            }
            if report.terminals.is_empty() {
                match report.events.iter().find(|e| e.status == "failed") {
                    Some(f) => {
                        println!(
                            "  FAILED at {} (attempt {}): {}",
                            f.node_id,
                            f.attempt,
                            f.note.clone().unwrap_or_default()
                        );
                        println!("  (run halted; the failure itself is in the chain)");
                    }
                    None => println!("  ! run ended without reaching a terminal (dead end)"),
                }
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            println!("  chain: FAILED — {e}");
            ExitCode::FAILURE
        }
    }
}

/// `--api-key-env` accepts a variable name, not a credential.
fn is_env_var_name(value: &str) -> bool {
    let mut chars = value.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Catch the obvious mistake of pasting a key where a variable name belongs.
fn looks_like_key(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.starts_with("sk-") || lower.starts_with("sk_") || lower.starts_with("bearer")
}

// ---------------------------------------------------------------------------
// verify / trace
// ---------------------------------------------------------------------------
fn cmd_verify(args: &[String]) -> ExitCode {
    let raw = &args[0];
    let mut head_file: Option<String> = None;
    let mut pubkey: Option<String> = None;
    let mut anchor_file: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--pubkey" => match args.get(i + 1) {
                Some(v) => {
                    pubkey = Some(v.clone());
                    i += 2;
                }
                None => {
                    eprintln!("--pubkey needs a hex public key");
                    return ExitCode::from(2);
                }
            },
            "--anchors" => match args.get(i + 1) {
                Some(v) => {
                    anchor_file = Some(v.clone());
                    i += 2;
                }
                None => {
                    eprintln!("--anchors needs a file");
                    return ExitCode::from(2);
                }
            },
            other if other.starts_with("--") => {
                eprintln!("unknown flag {other:?}");
                return ExitCode::from(2);
            }
            path => {
                head_file = Some(path.to_string());
                i += 1;
            }
        }
    }

    let text = match std::fs::read_to_string(raw) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{raw}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let events: Vec<Event> = match audit::from_jsonl(&text) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{raw}: {e}");
            return ExitCode::FAILURE;
        }
    };
    if events.is_empty() {
        eprintln!("{raw}: no events");
        return ExitCode::FAILURE;
    }

    let head = events.last().unwrap().hash.clone();

    match audit::verify_chain(&events) {
        Ok(()) => {
            println!(
                "chain OK      events={} head={}",
                events.len(),
                short(&head)
            );
            println!(
                "              run={} workflow={}@{}",
                events[0].run_id, events[0].workflow_id, events[0].workflow_version
            );
        }
        Err(e) => {
            println!("chain BROKEN — {e}");
            return ExitCode::FAILURE;
        }
    }

    if let Some(pk) = &pubkey {
        match audit::verify_signatures(&events, pk) {
            Ok(()) => println!(
                "signatures OK every event signed by ed25519:{}…",
                &pk[..pk.len().min(12)]
            ),
            Err(e) => {
                println!("signatures BROKEN — {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    if let Some(path) = &head_file {
        let body = match std::fs::read_to_string(path) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("{path}: {e}");
                return ExitCode::FAILURE;
            }
        };
        let mut expected_head = None;
        let mut expected_count = None;
        for line in body.lines() {
            if let Some(v) = line.strip_prefix("head=") {
                expected_head = Some(v.trim().to_string());
            }
            if let Some(v) = line.strip_prefix("events=") {
                expected_count = v.trim().parse::<usize>().ok();
            }
        }
        match (expected_head, expected_count) {
            (Some(h), Some(c)) => {
                if h != head {
                    println!("head MISMATCH — file head {h}, recomputed {head}");
                    println!("              (events were appended, rewritten, or truncated)");
                    return ExitCode::FAILURE;
                }
                if c != events.len() {
                    println!(
                        "count MISMATCH — head file says {c}, file has {}",
                        events.len()
                    );
                    return ExitCode::FAILURE;
                }
                println!("head OK       {c} events match the sealed head");
            }
            _ => println!("head file {path} has no head=/events= lines — skipped"),
        }
    }

    if let Some(path) = &anchor_file {
        let anchors = match anchors::load(Path::new(path)) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("{path}: {e}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(e) = anchors::verify_chain(&anchors) {
            println!("anchor log BROKEN — {e}");
            return ExitCode::FAILURE;
        }
        match anchors::find_head(&anchors, &head) {
            Some(a) => println!(
                "anchor OK     seq={} anchored_at={} log_size={}",
                a.seq,
                a.anchored_at,
                anchors.len()
            ),
            None => {
                println!("anchor MISSING — head {head} was never published");
                println!("              (the events may be genuine but unanchored, or replaced)");
                return ExitCode::FAILURE;
            }
        }
    }

    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------
// demo
// ---------------------------------------------------------------------------

/// The reference workflow, compiled into the binary: `demo` must work from any
/// directory, with no checkout or data files around.
///
/// It is read from `testdata/`, not from `docs/spec/examples/`, because the
/// crate has to be buildable on its own: `cargo install`, the Docker image and
/// `cargo package` all see only this directory. `tests/spec.rs` asserts the two
/// copies are byte-identical, so the convenience of a self-contained crate does
/// not turn into a second source of truth.
const DEMO_WORKFLOW: &str = include_str!("../../testdata/vendor-onboarding.yaml");

#[derive(Debug)]
struct DemoCheck {
    name: &'static str,
    ok: bool,
    detail: String,
}

/// Human transcript + machine-readable checks for one `demo` run. Lines are
/// collected so `--json` can suppress them without branching the whole flow.
struct Demo {
    json: bool,
    checks: Vec<DemoCheck>,
    lines: Vec<String>,
}

impl Demo {
    fn new(json: bool) -> Self {
        Self {
            json,
            checks: Vec::new(),
            lines: Vec::new(),
        }
    }

    fn say(&mut self, line: impl Into<String>) {
        if !self.json {
            self.lines.push(line.into());
        }
    }

    fn record(&mut self, name: &'static str, ok: bool, detail: impl Into<String>) {
        self.checks.push(DemoCheck {
            name,
            ok,
            detail: detail.into(),
        });
    }

    fn all_ok(&self) -> bool {
        self.checks.iter().all(|c| c.ok)
    }

    fn finish(self) -> ExitCode {
        let ok = self.all_ok();
        if self.json {
            let checks: Vec<serde_json::Value> = self
                .checks
                .iter()
                .map(|c| {
                    serde_json::json!({
                        "name": c.name,
                        "ok": c.ok,
                        "detail": c.detail,
                    })
                })
                .collect();
            let payload = serde_json::json!({ "checks": checks, "ok": ok });
            match serde_json::to_string_pretty(&payload) {
                Ok(body) => println!("{body}"),
                Err(e) => {
                    eprintln!("demo: cannot render json: {e}");
                    return ExitCode::FAILURE;
                }
            }
        } else {
            for line in &self.lines {
                println!("{line}");
            }
            if !ok {
                println!();
                println!("demo FAILED — these expectations did not hold:");
                for c in self.checks.iter().filter(|c| !c.ok) {
                    println!("  x {}: {}", c.name, c.detail);
                }
            }
        }
        if ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    }
}

fn demo_write(demo: &mut Demo, step: &'static str, path: &Path, body: &str) -> bool {
    match std::fs::write(path, body) {
        Ok(()) => true,
        Err(e) => {
            let detail = format!("cannot write {}: {e}", path.display());
            demo.say(format!("  x {detail}"));
            demo.record(step, false, detail);
            false
        }
    }
}

fn read_events_file(path: &Path) -> Result<Vec<Event>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    audit::from_jsonl(&text).map_err(|e| format!("{}: {e}", path.display()))
}

fn head_of(events: &[Event]) -> String {
    events.last().map(|e| e.hash.clone()).unwrap_or_default()
}

/// Same contract as `verify <events> <head-file>`: the head file must name the
/// last hash and the number of events. `Ok` carries the event count.
fn demo_check_head(head_path: &Path, events: &[Event]) -> Result<usize, String> {
    let body =
        std::fs::read_to_string(head_path).map_err(|e| format!("{}: {e}", head_path.display()))?;
    let mut expected_head = None;
    let mut expected_count = None;
    for line in body.lines() {
        if let Some(v) = line.strip_prefix("head=") {
            expected_head = Some(v.trim().to_string());
        }
        if let Some(v) = line.strip_prefix("events=") {
            expected_count = v.trim().parse::<usize>().ok();
        }
    }
    let computed = head_of(events);
    match (expected_head, expected_count) {
        (Some(head), Some(count)) => {
            if head != computed {
                return Err(format!(
                    "head MISMATCH — file head {head}, recomputed {computed}"
                ));
            }
            if count != events.len() {
                return Err(format!(
                    "count MISMATCH — head file says {count}, file has {}",
                    events.len()
                ));
            }
            Ok(count)
        }
        _ => Err(format!(
            "head file {} has no head=/events= lines",
            head_path.display()
        )),
    }
}

fn demo_hash_prefix(hash: &str, n: usize) -> String {
    let hex = hash.strip_prefix("sha256:").unwrap_or(hash);
    hex.chars().take(n).collect()
}

fn cmd_demo(args: &[String]) -> ExitCode {
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json = true,
            other => {
                eprintln!("unknown argument {other:?} (demo accepts only --json)");
                return ExitCode::from(2);
            }
        }
    }

    let mut demo = Demo::new(json);

    // Work in a fresh directory under the OS temp dir so `demo` never touches
    // the caller's cwd or any file next to it.
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("ocx-spec-demo-{}-{stamp}", std::process::id()));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        let detail = format!("cannot create {}: {e}", dir.display());
        demo.record("workdir", false, detail.clone());
        demo.say(format!("demo: {detail}"));
        return demo.finish();
    }

    demo.say("ocx-spec demo — one command, the whole governance story");
    demo.say("embedded: testdata/vendor-onboarding.yaml (compile-time, no files read)");
    demo.say("");

    // ---- 1. check ---------------------------------------------------------
    let wf = match parse(DEMO_WORKFLOW) {
        Ok(wf) => wf,
        Err(e) => {
            let detail = format!("embedded workflow does not parse: {e}");
            demo.record("check", false, detail.clone());
            demo.say(format!("[1/5] check\n  x {detail}"));
            return demo.finish();
        }
    };
    let diags = check(&wf);
    let errors = diags
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .count();
    let warnings = diags
        .iter()
        .filter(|d| d.severity == Severity::Warning)
        .count();
    let nodes = wf.spec.nodes.len();
    let gates = wf.spec.nodes.iter().filter(|n| n.kind() == "gate").count();
    let terminals = wf
        .spec
        .nodes
        .iter()
        .filter(|n| n.kind() == "terminal")
        .count();
    let wf_digest = digest(&wf);

    demo.say("[1/5] check");
    demo.say(format!(
        "  {}  id={} version={} nodes={} gates={} terminals={} digest={}",
        if errors == 0 { "PASS" } else { "FAIL" },
        wf.metadata.id,
        wf.metadata.version,
        nodes,
        gates,
        terminals,
        short(&wf_digest)
    ));
    demo.say(format!(
        "        ({errors} error(s), {warnings} warning(s))"
    ));
    for d in diags.iter().filter(|d| d.severity == Severity::Error) {
        demo.say(format!("        x [{}] {}", d.code, describe(d)));
    }
    demo.record(
        "check",
        errors == 0,
        format!(
            "{} id={} version={} nodes={} gates={} digest={} errors={errors} warnings={warnings}",
            if errors == 0 { "PASS" } else { "FAIL" },
            wf.metadata.id,
            wf.metadata.version,
            nodes,
            gates,
            short(&wf_digest)
        ),
    );
    if !demo.all_ok() {
        return demo.finish();
    }
    demo.say("");

    // ---- 2. run -----------------------------------------------------------
    demo.say("[2/5] run --seed 2 --key demo");
    let opts = RunOptions {
        seed: 2,
        ..RunOptions::default()
    };
    let key = KeyPair::demo();
    let pubkey = key.public_hex();
    let mut report = match execute(&wf, &opts) {
        Ok(report) => report,
        Err(e) => {
            let detail = format!("run failed: {e}");
            demo.record("run", false, detail.clone());
            demo.say(format!("  x {detail}"));
            return demo.finish();
        }
    };
    for event in &mut report.events {
        event.sig = Some(key.sign_bytes(event.hash.as_bytes()));
    }

    let events_path = dir.join("events.jsonl");
    let head_path = dir.join("head.txt");
    let head_body = format!(
        "run_id={}\nworkflow={}@{}\ndigest={}\nevents={}\nhead={}\n",
        report.run_id,
        report.workflow_id,
        report.workflow_version,
        report.workflow_digest,
        report.events.len(),
        report.head_hash
    );
    if !demo_write(
        &mut demo,
        "run",
        &events_path,
        &audit::to_jsonl(&report.events),
    ) {
        return demo.finish();
    }
    if !demo_write(&mut demo, "run", &head_path, &head_body) {
        return demo.finish();
    }

    let tokens: u64 = report
        .events
        .iter()
        .map(|e| e.tokens_in + e.tokens_out)
        .sum();
    let head_prefix = demo_hash_prefix(&report.head_hash, 12);
    let chain_ok = audit::verify_chain(&report.events).is_ok();
    let run_ok = chain_ok && !report.events.is_empty() && !report.terminals.is_empty();
    demo.say(format!(
        "  events={} tokens={tokens} head={head_prefix}…",
        report.events.len()
    ));
    demo.say(format!("  wrote {}", events_path.display()));
    demo.say(format!("  wrote {}", head_path.display()));
    if !chain_ok {
        demo.say("  ! chain FAILED right after sealing");
    }
    if report.terminals.is_empty() {
        demo.say("  ! run reached no terminal");
    }
    demo.record(
        "run",
        run_ok,
        format!(
            "events={} tokens={tokens} head={head_prefix}… terminals={:?}",
            report.events.len(),
            report.terminals
        ),
    );
    if !demo.all_ok() {
        return demo.finish();
    }
    demo.say("");

    // ---- 3. verify --------------------------------------------------------
    demo.say("[3/5] verify events.jsonl head.txt --pubkey <demo>");
    let events = match read_events_file(&events_path) {
        Ok(events) => events,
        Err(e) => {
            demo.record("verify-chain", false, e.clone());
            demo.say(format!("  x {e}"));
            return demo.finish();
        }
    };
    match audit::verify_chain(&events) {
        Ok(()) => {
            let line = format!(
                "chain OK       events={} head={}",
                events.len(),
                short(&head_of(&events))
            );
            demo.say(format!("  {line}"));
            demo.record("verify-chain", true, line);
        }
        Err(e) => {
            let line = format!("chain BROKEN — {e}");
            demo.say(format!("  {line}"));
            demo.record("verify-chain", false, line);
        }
    }
    match audit::verify_signatures(&events, &pubkey) {
        Ok(()) => {
            let line = format!(
                "signatures OK  every event signed by ed25519:{}…",
                &pubkey[..pubkey.len().min(12)]
            );
            demo.say(format!("  {line}"));
            demo.record("verify-signatures", true, line);
        }
        Err(e) => {
            let line = format!("signatures BROKEN — {e}");
            demo.say(format!("  {line}"));
            demo.record("verify-signatures", false, line);
        }
    }
    match demo_check_head(&head_path, &events) {
        Ok(count) => {
            let line = format!("head OK        {count} events match the sealed head");
            demo.say(format!("  {line}"));
            demo.record("verify-head", true, line);
        }
        Err(e) => {
            demo.say(format!("  {e}"));
            demo.record("verify-head", false, e);
        }
    }
    if !demo.all_ok() {
        return demo.finish();
    }
    demo.say("");

    // ---- 4. tamper --------------------------------------------------------
    demo.say("[4/5] tamper: first event tokens_in = 9999");
    let raw = match std::fs::read_to_string(&events_path) {
        Ok(raw) => raw,
        Err(e) => {
            let detail = format!("{}: {e}", events_path.display());
            demo.record("tamper-detected", false, detail.clone());
            demo.say(format!("  x {detail}"));
            return demo.finish();
        }
    };
    let mut values: Vec<serde_json::Value> = Vec::new();
    for (i, line) in raw.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<serde_json::Value>(line) {
            Ok(value) => values.push(value),
            Err(e) => {
                let detail = format!("line {} is not JSON: {e}", i + 1);
                demo.record("tamper-detected", false, detail.clone());
                demo.say(format!("  x {detail}"));
                return demo.finish();
            }
        }
    }
    if values.is_empty() {
        let detail = "events.jsonl has no lines to tamper with".to_string();
        demo.record("tamper-detected", false, detail.clone());
        demo.say(format!("  x {detail}"));
        return demo.finish();
    }
    values[0]["tokens_in"] = serde_json::json!(9999);
    let mut tampered_body = String::new();
    for value in &values {
        match serde_json::to_string(value) {
            Ok(line) => {
                tampered_body.push_str(&line);
                tampered_body.push('\n');
            }
            Err(e) => {
                let detail = format!("cannot serialise tampered event: {e}");
                demo.record("tamper-detected", false, detail.clone());
                demo.say(format!("  x {detail}"));
                return demo.finish();
            }
        }
    }
    let tampered_path = dir.join("tampered.jsonl");
    if !demo_write(&mut demo, "tamper-detected", &tampered_path, &tampered_body) {
        return demo.finish();
    }
    demo.say(format!("  wrote {}", tampered_path.display()));
    let tampered = match read_events_file(&tampered_path) {
        Ok(events) => events,
        Err(e) => {
            demo.record("tamper-detected", false, e.clone());
            demo.say(format!("  x {e}"));
            return demo.finish();
        }
    };
    match audit::verify_chain(&tampered) {
        Err(e) => {
            let line = format!("chain BROKEN — {e}");
            demo.say(format!("  {line}"));
            demo.record("tamper-detected", true, line);
        }
        Ok(()) => {
            let line =
                "chain still OK after editing tokens_in — tampering NOT detected".to_string();
            demo.say(format!("  ! {line}"));
            demo.record("tamper-detected", false, line);
        }
    }
    if !demo.all_ok() {
        return demo.finish();
    }
    demo.say("");

    // ---- 5. truncate ------------------------------------------------------
    let keep = raw.lines().filter(|l| !l.trim().is_empty()).count().min(2);
    demo.say(format!(
        "[5/5] truncate: keep the first {keep} of {} events",
        events.len()
    ));
    let mut truncated_body = String::new();
    for line in raw.lines().filter(|l| !l.trim().is_empty()).take(keep) {
        truncated_body.push_str(line);
        truncated_body.push('\n');
    }
    let truncated_path = dir.join("truncated.jsonl");
    if !demo_write(
        &mut demo,
        "truncation-detected",
        &truncated_path,
        &truncated_body,
    ) {
        return demo.finish();
    }
    demo.say(format!("  wrote {}", truncated_path.display()));
    let truncated = match read_events_file(&truncated_path) {
        Ok(events) => events,
        Err(e) => {
            demo.record("truncated-chain-ok", false, e.clone());
            demo.say(format!("  x {e}"));
            return demo.finish();
        }
    };
    let trunc_chain = audit::verify_chain(&truncated);
    match &trunc_chain {
        Ok(()) => demo.say(format!(
            "  verify truncated.jsonl          -> chain OK ({} of {} events, internally consistent)",
            truncated.len(),
            events.len()
        )),
        Err(e) => demo.say(format!(
            "  verify truncated.jsonl          -> chain BROKEN — {e}"
        )),
    }
    let trunc_head = demo_check_head(&head_path, &truncated);
    match &trunc_head {
        Ok(count) => demo.say(format!(
            "  verify truncated.jsonl head.txt -> head OK ({count} events) — truncation NOT detected"
        )),
        Err(e) => demo.say(format!("  verify truncated.jsonl head.txt -> {e}")),
    }
    let trunc_chain_ok = trunc_chain.is_ok() && truncated.len() == keep && keep < events.len();
    let trunc_chain_detail = if trunc_chain_ok {
        format!(
            "chain OK events={} of {} (tail removed, chain still verifies)",
            truncated.len(),
            events.len()
        )
    } else {
        format!(
            "expected chain OK over {keep} of {} events, got {:?}",
            events.len(),
            trunc_chain.as_ref().err()
        )
    };
    demo.record("truncated-chain-ok", trunc_chain_ok, trunc_chain_detail);
    match trunc_head {
        Err(e) => demo.record("truncation-detected", true, e),
        Ok(_) => demo.record(
            "truncation-detected",
            false,
            "head.txt matched the truncated file — truncation NOT detected",
        ),
    }
    demo.say("");

    demo.say("proved:     editing an event breaks the hash chain; signatures bind every event to the demo key; head.txt pins the count and final hash.");
    demo.say("not proven: without head.txt, a truncated tail is invisible — the chain only covers the events still present.");
    demo.say("not proven: mock outputs drive control flow only; they say nothing about semantic quality.");
    demo.say("");
    demo.say(format!("files kept at: {}", dir.display()));
    demo.say(format!(
        "verify later:  ocx-spec verify {} {} --pubkey {pubkey}",
        events_path.display(),
        head_path.display()
    ));

    demo.finish()
}

// ---------------------------------------------------------------------------
// anchor / prove / keygen
// ---------------------------------------------------------------------------

fn parse_key(spec: &str) -> Result<KeyPair, String> {
    if spec == "demo" {
        Ok(KeyPair::demo())
    } else {
        KeyPair::from_hex(spec)
    }
}

fn cmd_anchor(args: &[String]) -> ExitCode {
    let raw = &args[0];
    let mut store = PathBuf::from("anchors.jsonl");
    let mut key: Option<KeyPair> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--store" => match args.get(i + 1) {
                Some(v) => {
                    store = PathBuf::from(v);
                    i += 2;
                }
                None => {
                    eprintln!("--store needs a file");
                    return ExitCode::from(2);
                }
            },
            "--key" => match args.get(i + 1) {
                Some(v) => match parse_key(v) {
                    Ok(k) => {
                        key = Some(k);
                        i += 2;
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::from(2);
                    }
                },
                None => {
                    eprintln!("--key needs a hex secret or `demo`");
                    return ExitCode::from(2);
                }
            },
            other => {
                eprintln!("unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
    }

    let text = match std::fs::read_to_string(raw) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{raw}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let events = match audit::from_jsonl(&text) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{raw}: {e}");
            return ExitCode::FAILURE;
        }
    };
    if events.is_empty() {
        eprintln!("{raw}: no events");
        return ExitCode::FAILURE;
    }
    if let Err(e) = audit::verify_chain(&events) {
        println!("refusing to anchor a broken chain — {e}");
        return ExitCode::FAILURE;
    }

    let existing = if store.exists() {
        match anchors::load(&store) {
            Ok(a) => a,
            Err(e) => {
                eprintln!("{}: {e}", store.display());
                return ExitCode::FAILURE;
            }
        }
    } else {
        Vec::new()
    };
    if let Err(e) = anchors::verify_chain(&existing) {
        println!("refusing to append to a broken anchor log — {e}");
        return ExitCode::FAILURE;
    }

    let head = events.last().unwrap().hash.clone();
    if anchors::find_head(&existing, &head).is_some() {
        println!("already anchored: {head}");
        return ExitCode::SUCCESS;
    }

    let (seq, prev) = anchors::tip(&existing);
    let at = now_rfc3339();
    let mut a = anchors::Anchor::new(
        seq,
        &events[0].run_id,
        &events[0].workflow_digest,
        events.len(),
        &head,
        &at,
        &prev,
    );
    a.seal();
    if let Some(k) = &key {
        a.sig = Some(k.sign_bytes(a.hash.as_bytes()));
    }

    if let Err(e) = anchors::append(&store, &a) {
        eprintln!("{e}");
        return ExitCode::FAILURE;
    }

    println!("anchored  seq={seq}  head={}", short(&head));
    println!("          store={}  anchored_at={at}", store.display());
    if let Some(k) = &key {
        println!("          signed by ed25519:{}…", &k.public_hex()[..12]);
    } else {
        println!("          unsigned (someone with write access could append)");
    }
    ExitCode::SUCCESS
}

fn cmd_prove(args: &[String]) -> ExitCode {
    let raw = &args[0];
    let mut out: Option<PathBuf> = None;
    let mut pubkey: Option<String> = None;
    let mut anchor_file: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => match args.get(i + 1) {
                Some(v) => {
                    out = Some(PathBuf::from(v));
                    i += 2;
                }
                None => {
                    eprintln!("--out needs a directory");
                    return ExitCode::from(2);
                }
            },
            "--pubkey" => match args.get(i + 1) {
                Some(v) => {
                    pubkey = Some(v.clone());
                    i += 2;
                }
                None => {
                    eprintln!("--pubkey needs a hex public key");
                    return ExitCode::from(2);
                }
            },
            "--anchors" => match args.get(i + 1) {
                Some(v) => {
                    anchor_file = Some(v.clone());
                    i += 2;
                }
                None => {
                    eprintln!("--anchors needs a file");
                    return ExitCode::from(2);
                }
            },
            other => {
                eprintln!("unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
    }

    let text = match std::fs::read_to_string(raw) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{raw}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let events = match audit::from_jsonl(&text) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{raw}: {e}");
            return ExitCode::FAILURE;
        }
    };
    if events.is_empty() {
        eprintln!("{raw}: no events");
        return ExitCode::FAILURE;
    }
    if let Err(e) = audit::verify_chain(&events) {
        println!("refusing to package a broken chain — {e}");
        return ExitCode::FAILURE;
    }

    let head = events.last().unwrap().hash.clone();
    let dir = out.unwrap_or_else(|| PathBuf::from(format!("proof-{}", events[0].run_id)));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("cannot create {}: {e}", dir.display());
        return ExitCode::FAILURE;
    }

    let sig_status = match &pubkey {
        Some(pk) => match audit::verify_signatures(&events, pk) {
            Ok(()) => "verified".to_string(),
            Err(e) => {
                println!("refusing to package unverifiable signatures — {e}");
                return ExitCode::FAILURE;
            }
        },
        None => "not_checked (no --pubkey given)".to_string(),
    };

    let anchor = anchor_file.as_ref().and_then(|path| {
        anchors::load(Path::new(path))
            .ok()
            .and_then(|list| anchors::find_head(&list, &head).cloned())
    });

    let proof = serde_json::json!({
        "schema": "opencoordex.proof/v1",
        "generated_at": now_rfc3339(),
        "run_id": events[0].run_id,
        "workflow_id": events[0].workflow_id,
        "workflow_version": events[0].workflow_version,
        "workflow_digest": events[0].workflow_digest,
        "events": events.len(),
        "head": head,
        "public_key": pubkey,
        "signatures": sig_status,
        "anchor": anchor,
        "verify_with": [
            "ocx-spec verify events.jsonl head.txt --pubkey <hex> --anchors anchors.jsonl",
            "ocx-spec cost events.jsonl"
        ]
    });

    let write = || -> Result<(), String> {
        std::fs::write(dir.join("events.jsonl"), audit::to_jsonl(&events))
            .map_err(|e| e.to_string())?;
        std::fs::write(
            dir.join("proof.json"),
            serde_json::to_string_pretty(&proof).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        let head_body = format!(
            "run_id={}\nworkflow={}@{}\ndigest={}\nevents={}\nhead={}\n",
            events[0].run_id,
            events[0].workflow_id,
            events[0].workflow_version,
            events[0].workflow_digest,
            events.len(),
            head
        );
        std::fs::write(dir.join("head.txt"), head_body).map_err(|e| e.to_string())?;
        if let Some(pk) = &pubkey {
            std::fs::write(dir.join("public_key.txt"), format!("{pk}\n"))
                .map_err(|e| e.to_string())?;
        }
        let readme = format!(
            "OpenCoordex evidence bundle\n\
             ===========================\n\n\
             run:      {}\n\
             workflow: {} @ {}\n\
             events:   {}\n\
             head:     {}\n\n\
             Verify without trusting anyone:\n\
               1. ocx-spec verify events.jsonl head.txt\n\
               2. ocx-spec verify events.jsonl --pubkey <key from public_key.txt>\n\
               3. ocx-spec verify events.jsonl --anchors <anchor jsonl>   (if included)\n\n\
             The hash chain proves the file is internally consistent.\n\
             The signature proves who produced it.\n\
             The anchor proves it existed before a given time.\n\
             All three are needed; any one alone is a weaker claim.\n",
            events[0].run_id,
            events[0].workflow_id,
            events[0].workflow_version,
            events.len(),
            head
        );
        std::fs::write(dir.join("README.txt"), readme).map_err(|e| e.to_string())?;
        Ok(())
    };

    if let Err(e) = write() {
        eprintln!("write failed: {e}");
        return ExitCode::FAILURE;
    }

    println!("proof bundle  {}", dir.display());
    println!("  events={} head={}", events.len(), short(&head));
    println!("  signatures: {sig_status}");
    println!(
        "  anchor: {}",
        match &anchor {
            Some(a) => format!("seq={} at={}", a.seq, a.anchored_at),
            None => "none (run `ocx-spec anchor` to publish the head)".to_string(),
        }
    );
    ExitCode::SUCCESS
}

fn cmd_import(args: &[String]) -> ExitCode {
    let raw = &args[0];
    let mut out: Option<PathBuf> = None;
    let mut key: Option<KeyPair> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => match args.get(i + 1) {
                Some(v) => {
                    out = Some(PathBuf::from(v));
                    i += 2;
                }
                None => {
                    eprintln!("--out needs a directory");
                    return ExitCode::from(2);
                }
            },
            "--key" => match args.get(i + 1) {
                Some(v) => match parse_key(v) {
                    Ok(k) => {
                        key = Some(k);
                        i += 2;
                    }
                    Err(e) => {
                        eprintln!("{e}");
                        return ExitCode::from(2);
                    }
                },
                None => {
                    eprintln!("--key needs a hex secret or `demo`");
                    return ExitCode::from(2);
                }
            },
            other => {
                eprintln!("unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
    }

    let text = match std::fs::read_to_string(raw) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{raw}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut imported = match opencoordex_spec::otel::import(&text) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{raw}: {e}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(k) = &key {
        for event in &mut imported.events {
            event.sig = Some(k.sign_bytes(event.hash.as_bytes()));
        }
    }

    let run_id = imported.events[0].run_id.clone();
    let digest = imported.events[0].workflow_digest.clone();
    let head = imported
        .events
        .last()
        .map(|e| e.hash.clone())
        .unwrap_or_default();

    let dir = out.unwrap_or_else(|| PathBuf::from("runs").join(&run_id));
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("cannot create {}: {e}", dir.display());
        return ExitCode::FAILURE;
    }
    let events_path = dir.join("events.jsonl");
    if let Err(e) = std::fs::write(&events_path, audit::to_jsonl(&imported.events)) {
        eprintln!("cannot write {}: {e}", events_path.display());
        return ExitCode::FAILURE;
    }
    let head_body = format!(
        "run_id={}\nworkflow=imported_trace@0.0.0\ndigest={}\nevents={}\nhead={}\n",
        run_id,
        digest,
        imported.events.len(),
        head
    );
    let _ = std::fs::write(dir.join("head.txt"), head_body);

    println!("{run_id}  imported_trace   source={}", short(&digest));
    println!();
    println!(
        "  {:<22} {:<12} {:<26} {:>7} {:>8}",
        "node", "status", "model@provider", "tok-in", "tok-out"
    );
    for e in &imported.events {
        let route = match (&e.model, &e.provider) {
            (Some(m), Some(p)) => format!("{m}@{p}"),
            (Some(m), None) => m.clone(),
            _ => "—".to_string(),
        };
        println!(
            "  {:<22} {:<12} {:<26} {:>7} {:>8}",
            truncate(&e.node_id, 22),
            e.status,
            truncate(&route, 26),
            e.tokens_in,
            e.tokens_out
        );
    }
    println!();
    println!(
        "  spans={} events={} head={}",
        imported.spans,
        imported.events.len(),
        short(&head)
    );
    println!("  written: {}", events_path.display());
    println!(
        "  chain: {}",
        if audit::verify_chain(&imported.events).is_ok() {
            "OK"
        } else {
            "BROKEN"
        }
    );
    if key.is_some() {
        println!("  signed: yes");
    }
    // The one sentence that keeps this honest.
    println!("  note: an imported chain proves the file is unchanged since import;");
    println!("        it does not prove the trace itself is true.");

    ExitCode::SUCCESS
}

fn cmd_export(args: &[String]) -> ExitCode {
    let raw = &args[0];
    let mut out: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => match args.get(i + 1) {
                Some(v) => {
                    out = Some(PathBuf::from(v));
                    i += 2;
                }
                None => {
                    eprintln!("--out needs a file");
                    return ExitCode::from(2);
                }
            },
            other => {
                eprintln!("unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
    }

    let text = match std::fs::read_to_string(raw) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{raw}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let events = match audit::from_jsonl(&text) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{raw}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let json = match opencoordex_spec::otel::export(&events) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("{raw}: {e}");
            return ExitCode::FAILURE;
        }
    };

    match out {
        Some(path) => {
            if let Err(e) = std::fs::write(&path, &json) {
                eprintln!("cannot write {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
            eprintln!("{} span(s) written to {}", events.len(), path.display());
        }
        None => println!("{json}"),
    }
    ExitCode::SUCCESS
}

fn cmd_providers(args: &[String]) -> ExitCode {
    let dir = Path::new(&args[0]);
    let reg = opencoordex_spec::registry::Registry::load_dir(dir);

    println!(
        "  {:<15} {:<16} {:<20} {:<12} models",
        "kind", "id", "protocol", "residency"
    );
    for m in &reg.manifests {
        let declared: Vec<_> = reg
            .models()
            .into_iter()
            .filter(|e| e.provider == m.id)
            .collect();
        let models = if m.kind == "model_provider" {
            declared
                .iter()
                .map(|e| match e.price {
                    Some(p) => format!(
                        "{} ${:.2}/${:.2}",
                        e.model, p.input_per_mtok, p.output_per_mtok
                    ),
                    None => format!("{} (unpriced)", e.model),
                })
                .collect::<Vec<_>>()
                .join(", ")
        } else {
            "—".to_string()
        };
        println!(
            "  {:<15} {:<16} {:<20} {:<12} {}",
            m.kind,
            m.id,
            m.protocol,
            m.residency.join(","),
            models
        );
    }

    for e in &reg.errors {
        println!("  x {}: {}", e.source, e.message);
    }
    println!();
    println!(
        "{} integration(s), {} model(s), {} error(s)",
        reg.manifests.len(),
        reg.models().len(),
        reg.errors.len()
    );

    if reg.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn cmd_diff(args: &[String]) -> ExitCode {
    let check_mode = args.iter().any(|a| a == "--check");
    let paths: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    if paths.len() < 2 {
        eprintln!("diff needs two workflow files");
        return ExitCode::from(2);
    }
    let before = match load(Path::new(paths[0])) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let after = match load(Path::new(paths[1])) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };

    let d = match opencoordex_spec::diff::check_pair(&before, &after) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };

    println!(
        "{}  {} -> {}",
        after.metadata.id, d.version_before, d.version_after
    );
    println!(
        "  digest {} -> {}",
        short(&d.digest_before),
        short(&d.digest_after)
    );
    println!();

    for m in &d.metadata {
        println!("  ~ metadata   {m}");
    }
    for p in &d.policy {
        println!("  ~ policy     {p}");
    }
    for l in &d.limits {
        println!("  ~ limits     {l}");
    }

    for c in &d.nodes {
        let sign = match c.change {
            opencoordex_spec::diff::Change::Added => "+",
            opencoordex_spec::diff::Change::Removed => "-",
            opencoordex_spec::diff::Change::Modified => "~",
        };
        println!(
            "  {sign} {:<10} {:<22} {}{}",
            c.kind,
            c.id,
            c.details.join("; "),
            if c.breaking { "   [BREAKING]" } else { "" }
        );
    }

    let total = d.nodes.len() + d.policy.len() + d.limits.len() + d.metadata.len();
    let breaking = d.breaking().len();
    println!();
    println!("{total} change(s), {breaking} breaking");

    if check_mode && !d.is_empty() {
        println!("--check: workflow changed, review required");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn cmd_pubkey(spec: &str) -> ExitCode {
    match parse_key(spec) {
        Ok(k) => {
            println!("{}", k.public_hex());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_keygen() -> ExitCode {
    let kp = KeyPair::generate();
    println!("secret_key (hex, keep offline):");
    println!("{}", kp.secret_hex());
    println!();
    println!("public_key (hex, ship with the audit):");
    println!("{}", kp.public_hex());
    println!();
    println!("Use the secret with `run --key` / `anchor --key`; the public key is");
    println!("what a reviewer needs. Losing the secret only breaks future signing.");
    ExitCode::SUCCESS
}

fn now_rfc3339() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60
    )
}

fn cmd_trace(raw: &str) -> ExitCode {
    let text = match std::fs::read_to_string(raw) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{raw}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let events = match audit::from_jsonl(&text) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{raw}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let ok = audit::verify_chain(&events).is_ok();

    println!(
        "{}  events={}  chain={}",
        events[0].run_id,
        events.len(),
        if ok { "OK" } else { "BROKEN" }
    );
    println!(
        "  {:<22} {:<18} {:<26} {:>9} {:>7} {:>8} {:>9}  hash",
        "node", "status", "model@provider", "time", "tok-in", "tok-out", "cost"
    );
    for e in &events {
        let h = e.hash.strip_prefix("sha256:").unwrap_or(&e.hash);
        // `model@provider` is the routing answer: which integration actually
        // served this call. A model alone cannot prove residency.
        let route = match (&e.model, &e.provider) {
            (Some(m), Some(p)) => format!("{m}@{p}"),
            (Some(m), None) => format!("{m}@—"),
            _ => "—".to_string(),
        };
        let clock = &e.started_at[e.started_at.len().saturating_sub(9)..];
        println!(
            "  {:<22} {:<18} {:<26} {:>9} {:>7} {:>8} {:>9}  {}…",
            truncate(&e.node_id, 22),
            e.status,
            truncate(&route, 26),
            clock,
            e.tokens_in,
            e.tokens_out,
            format!("${:.4}", e.cost_usd),
            &h[..h.len().min(8)]
        );
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

// ---------------------------------------------------------------------------
// cost
// ---------------------------------------------------------------------------

fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn cmd_cost(args: &[String]) -> ExitCode {
    let raw = &args[0];
    let mut integrations: Option<std::path::PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--integrations" => match args.get(i + 1) {
                Some(v) => {
                    integrations = Some(PathBuf::from(v));
                    i += 2;
                }
                None => {
                    eprintln!("--integrations needs a directory");
                    return ExitCode::from(2);
                }
            },
            other => {
                eprintln!("unknown flag {other:?}");
                return ExitCode::from(2);
            }
        }
    }

    let text = match std::fs::read_to_string(raw) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{raw}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let events = match audit::from_jsonl(&text) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{raw}: {e}");
            return ExitCode::FAILURE;
        }
    };
    if events.is_empty() {
        eprintln!("{raw}: no events");
        return ExitCode::FAILURE;
    }

    let ledger = match &integrations {
        Some(dir) => {
            let reg = opencoordex_spec::registry::Registry::load_dir(dir);
            if !reg.is_ok() {
                for e in &reg.errors {
                    eprintln!("  x {}: {}", e.source, e.message);
                }
                return ExitCode::from(2);
            }
            let prices = reg.price_map();
            // Overlay, not replacement: the run priced with
            // `prices → builtin`, so the ledger must do the same or the
            // reconciliation reports drift that does not exist.
            opencoordex_spec::pricing::ledger_with(&events, move |m| {
                prices
                    .get(m)
                    .copied()
                    .or_else(|| opencoordex_spec::pricing::lookup(m))
            })
        }
        None => opencoordex_spec::pricing::ledger(&events),
    };
    let billable = events
        .iter()
        .filter(|e| e.tokens_in > 0 || e.tokens_out > 0)
        .count();
    println!(
        "{}  events={} ({billable} billable)  price_version={}",
        events[0].run_id,
        events.len(),
        ledger.price_versions.join(",")
    );
    println!();
    println!(
        "  {:<18} {:>7} {:>12} {:>12} {:>11}",
        "model", "events", "tok-in", "tok-out", "cost"
    );
    for r in &ledger.rows {
        println!(
            "  {:<18} {:>7} {:>12} {:>12} {:>11}",
            r.model,
            r.events,
            thousands(r.tokens_in),
            thousands(r.tokens_out),
            format!("${:.4}", r.usd)
        );
    }
    // `-0.0000` is what an empty sum looks like; nobody wants to read that in a
    // cost report.
    let total = if ledger.total_usd == 0.0 {
        0.0
    } else {
        ledger.total_usd
    };
    println!(
        "  {:<18} {:>7} {:>12} {:>12} {:>11}",
        "TOTAL",
        ledger.rows.iter().map(|r| r.events).sum::<usize>(),
        thousands(ledger.rows.iter().map(|r| r.tokens_in).sum()),
        thousands(ledger.rows.iter().map(|r| r.tokens_out).sum()),
        format!("${:.4}", total)
    );

    if ledger.external_events > 0 {
        println!(
            "  · {} event(s) came from an external trace: no price basis, excluded from totals",
            ledger.external_events
        );
    }
    if billable == ledger.external_events {
        println!("  (nothing to reconcile — this file contains no locally priced events)");
        return ExitCode::SUCCESS;
    }

    let stored: f64 = events.iter().map(|e| e.cost_usd).sum();
    println!();
    println!("  recomputed=${:.6}  stored=${:.6}", total, stored);

    let mut fail = false;
    if ledger.drift_events > 0 {
        println!(
            "  ! {} event(s) disagree with the price table by >1% — reconcile before quoting",
            ledger.drift_events
        );
        fail = true;
    }
    if ledger.unpriced_events > 0 {
        println!(
            "  ! {} event(s) use a model absent from the table (costed at 0)",
            ledger.unpriced_events
        );
        fail = true;
    }
    if ledger.price_versions.len() > 1 {
        println!(
            "  ! ledger mixes price versions {:?} — split before sending",
            ledger.price_versions
        );
    }
    if !fail {
        println!("  prices consistent with the table ✓");
    }
    if fail {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn describe(d: &opencoordex_spec::Diagnostic) -> String {
    match &d.node {
        Some(n) => format!("{n}: {}", d.message),
        None => d.message.clone(),
    }
}

fn short(d: &str) -> String {
    let s = d.strip_prefix("sha256:").unwrap_or(d);
    format!("sha256:{}…", &s[..s.len().min(16)])
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let t: String = s.chars().take(n.saturating_sub(1)).collect();
        format!("{t}…")
    }
}
