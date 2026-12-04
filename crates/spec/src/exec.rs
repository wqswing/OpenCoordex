//! Deterministic mock runtime (W3).
//!
//! Scope: run a validated workflow from `start` to a terminal, emit one
//! tamper-evident event per node **attempt**, and print a trace. Tool and model
//! calls are **mocked** with deterministic pseudo-random outputs so the same
//! `(workflow, seed, fail list)` always produces the same event hashes.
//!
//! That property is the point: replay must be boring. If a mock run is not
//! reproducible byte-for-byte, a real run's audit trail cannot be trusted
//! either.
//!
//! When [`RunOptions::provider`] is set, `task` nodes call a real
//! OpenAI-compatible endpoint instead of the mock. That mode is **fail-closed**:
//! a transport or protocol error becomes a failed attempt (so `retries` apply)
//! and never falls back to a mock answer. Everything else — gates, joins,
//! terminals — is unchanged.
//!
//! Implemented control flow:
//!
//! * `retries` — `max` retries, filtered by `retryOn`; a business failure is
//!   never retried. Each attempt is its own event, `attempt` from 1.
//! * `onError: compensate:<id>` — run the compensation node once, record one
//!   `status="compensated"` event for the failed node, then follow the
//!   compensation node's `next`. A failing compensation is never compensated
//!   recursively.
//! * `loop` — evaluate `over` once; it must be a JSON array no longer than
//!   `maxIterations`. The body runs once per element with `item`/`index`
//!   bound, and every body event carries `attempt = iteration + 1`.
//! * `RunOptions::fail` — deterministic fault injection (`node` or
//!   `node@attempt`); injected failures are classified `transient`.
//! * `RunOptions::max_usd` — checked after every task; over budget is a
//!   `failed` event with `note="budget_exhausted"` and an immediate stop.
//!
//! Still not implemented here: real approval waiting (gates take the
//! configured mock decision immediately).

use crate::audit::{digest_json, Event, EVENT_SCHEMA, GENESIS};
use crate::expr::{eval_condition, eval_value};
use crate::pricing::Price;
use crate::{digest, Edge, LoopNode, Node, Retries, TaskNode, Workflow};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatePolicy {
    Approve,
    Reject,
    Alternate,
}

impl GatePolicy {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "approve" => Ok(GatePolicy::Approve),
            "reject" => Ok(GatePolicy::Reject),
            "alternate" => Ok(GatePolicy::Alternate),
            other => Err(format!(
                "unknown gate policy {other:?} (approve|reject|alternate)"
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub seed: u64,
    pub gate_policy: GatePolicy,
    pub base_time: String,
    /// Deployment-level boundary policy. Defaults to permissive so the
    /// examples run; tighten it with `--deny-egress` / `--allow-data-classes`.
    pub egress: crate::egress::EgressPolicy,
    /// Prices declared by a deployment's integration manifests. Empty means
    /// "use the built-in table".
    pub prices: BTreeMap<String, crate::pricing::Price>,
    /// Declared model→provider routes, from integration manifests. Empty means
    /// "no manifest knowledge; price from the built-in table".
    pub routes: Vec<ModelRoute>,
    /// When set, only providers declaring this residency may serve a model.
    /// No match is a refusal, never a silent fallback to another region.
    pub required_residency: Option<String>,
    /// Deterministic fault injection: `node_id` fails every attempt of that
    /// node, `node_id@attempt` fails exactly that attempt. Injected failures
    /// are classified `transient`, so a node's `retries` policy applies.
    pub fail: Vec<String>,
    /// Hard spend ceiling for the run. Checked after each task's cost is
    /// accumulated; exceeding it is a `failed` event, never a silent stop.
    pub max_usd: Option<f64>,
    /// When set, `task` nodes call a real OpenAI-compatible endpoint instead of
    /// the deterministic mock. `None` keeps the mock path byte-identical.
    pub provider: Option<std::sync::Arc<crate::provider::HttpProvider>>,
    /// Opt-in durability sidecar: append every event (and every finished
    /// node's output) to this directory as the run progresses. Off by default
    /// so the hot path stays in-memory and byte-for-byte reproducible.
    pub journal: Option<std::path::PathBuf>,
    /// Continue a run whose journal already exists. Implies `journal`.
    pub resume: Option<std::path::PathBuf>,
}

/// One declared way to reach a model: which provider, where it lives, how much.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelRoute {
    pub model: String,
    pub provider: String,
    pub residency: Vec<String>,
    pub price: Option<crate::pricing::Price>,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            seed: 0,
            gate_policy: GatePolicy::Approve,
            base_time: "2026-01-01T00:00:00Z".to_string(),
            egress: crate::egress::EgressPolicy {
                allow_network: true,
                allowed_data_classes: ["public", "internal", "confidential", "restricted"]
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
                allowed_residency: vec!["*".to_string()],
                require_approval_for: Vec::new(),
            },
            prices: BTreeMap::new(),
            routes: Vec::new(),
            required_residency: None,
            fail: Vec::new(),
            max_usd: None,
            provider: None,
            journal: None,
            resume: None,
        }
    }
}

/// Choose a provider for `model` under a required residency.
///
/// Returns `Ok(None)` when nothing is declared about this model (built-in
/// pricing applies) and `Err` when declarations exist but none satisfies the
/// requirement — the latter must stop the run, not fall back to another region.
///
/// `local` satisfies every requirement: if the model runs on this host, the
/// data never crosses a border.
pub fn pick_route<'a>(
    routes: &'a [ModelRoute],
    model: &str,
    required: Option<&str>,
) -> Result<Option<&'a ModelRoute>, String> {
    let candidates: Vec<&ModelRoute> = routes.iter().filter(|r| r.model == model).collect();
    if candidates.is_empty() {
        return Ok(None);
    }

    let required = required.unwrap_or("*");
    if let Some(found) = candidates.iter().find(|r| {
        r.residency
            .iter()
            .any(|res| res == "*" || res == "local" || res == required)
    }) {
        return Ok(Some(found));
    }

    Err(format!(
        "model {model} is declared only in residency {:?}, which does not satisfy {required:?}",
        candidates
            .iter()
            .map(|r| r.residency.join("+"))
            .collect::<Vec<_>>()
    ))
}

/// Why a node attempt failed. Only the first three are retryable; `Business`
/// is an answer, not a hiccup, and retrying it just spends more money to get
/// the same answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    Transient,
    Timeout,
    RateLimited,
    Business,
}

impl FailureKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FailureKind::Transient => "transient",
            FailureKind::Timeout => "timeout",
            FailureKind::RateLimited => "rate_limited",
            FailureKind::Business => "business",
        }
    }

    pub fn retryable(self) -> bool {
        !matches!(self, FailureKind::Business)
    }
}

/// Whether a node's `retries` block permits another attempt after `kind`.
///
/// `retryOn` is optional in the schema. An empty list means "all retryable
/// kinds"; `business` is excluded in every case, including an empty list.
pub fn should_retry(retries: Option<&Retries>, kind: FailureKind) -> bool {
    if !kind.retryable() {
        return false;
    }
    match retries {
        Some(r) if r.max > 0 => {
            if r.retry_on.is_empty() {
                true
            } else {
                r.retry_on.iter().any(|k| k == kind.as_str())
            }
        }
        _ => false,
    }
}

/// Seconds the mock clock advances before the next attempt.
///
/// The schema calls this field `backoff` with a strategy (`fixed`, `linear`,
/// `exponential`), not a millisecond count. The mock never sleeps — it only
/// advances `started_at`, so the event chain stays deterministic.
fn backoff_seconds(strategy: Option<&str>, retry: u32) -> u64 {
    const BASE: u64 = 5;
    match strategy.unwrap_or("exponential") {
        "fixed" => BASE,
        "linear" => BASE * u64::from(retry),
        // 5s, 10s, 20s, … capped at 320s so a long retry chain cannot push
        // the mock clock a whole day forward.
        _ => BASE << retry.saturating_sub(1).min(6),
    }
}

#[derive(Debug, Clone)]
pub struct Step {
    pub node_id: String,
    pub title: String,
    pub kind: String,
    pub status: String,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub cost_usd: f64,
    pub decision: Option<String>,
    pub edge_label: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Denial {
    pub node_id: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct RunReport {
    pub run_id: String,
    pub workflow_id: String,
    pub workflow_version: String,
    pub workflow_digest: String,
    pub events: Vec<Event>,
    pub steps: Vec<Step>,
    pub terminals: Vec<String>,
    pub head_hash: String,
    /// Set when the run stopped because the egress policy refused a node.
    pub denied: Option<Denial>,
}

fn hash64(s: &str) -> u64 {
    // FNV-1a: tiny, deterministic, no dependency.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h
}

fn add_seconds(base: &str, seconds: u64) -> String {
    // base is expected as YYYY-MM-DDTHH:MM:SSZ; only time-of-day is advanced,
    // which is sufficient for runs shorter than a day.
    let (date, rest) = match base.split_once('T') {
        Some(v) => v,
        None => return base.to_string(),
    };
    let hms = rest.trim_end_matches('Z');
    let mut parts = hms.split(':');
    let h: u64 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let m: u64 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let s: u64 = parts.next().and_then(|p| p.parse().ok()).unwrap_or(0);
    let total = (h * 3600 + m * 60 + s + seconds) % 86_400;
    format!(
        "{date}T{:02}:{:02}:{:02}Z",
        total / 3600,
        (total % 3600) / 60,
        total % 60
    )
}

/// Deterministic stand-in for tool/model output.
///
/// Every task gets the same field surface so any condition in the examples
/// can be exercised. The values are derived from `(seed, node)` and carry no
/// semantic meaning — they exist to drive branches, not to simulate quality.
fn mock_outputs(node_id: &str, uses: &str, seed: u64) -> Value {
    let h = hash64(&format!("{seed}:{node_id}:{uses}"));
    let risk = (h % 1000) as f64 / 1000.0;
    let amount = 800 + (h / 1000) % 19_000;
    let matched = !(h / 7).is_multiple_of(3);
    let recovered = (h / 11).is_multiple_of(2);
    json!({
        "risk": risk,
        "amount": amount,
        "matched": matched,
        "recovered": recovered,
        "ok": matched,
        "value": format!("mock:{uses}"),
    })
}

/// Prompt sent to a live provider for one task node.
///
/// Deterministic and free of secrets: only the node's own declarations and its
/// `with` parameters, which the workflow author already made auditable.
fn live_prompt(wf: &Workflow, t: &TaskNode) -> String {
    let params = t
        .with
        .as_ref()
        .map(|m| serde_json::to_string(m).unwrap_or_else(|_| "{}".to_string()))
        .unwrap_or_else(|| "{}".to_string());
    format!(
        "Execute node {id} ({title}) of workflow {wf_id}@{version}.\n\
         Tool: {uses}\n\
         Parameters: {params}\n\
         Return the node's result as plain text.",
        id = t.id,
        title = t.title,
        wf_id = wf.metadata.id,
        version = wf.metadata.version,
        uses = t.uses,
    )
}

fn node_tier(n: &Node, policy_default: Option<&str>) -> String {
    if let Node::Task(t) = n {
        if let Some(cap) = &t.capability {
            if let Some(tier) = cap.get("llm.tier") {
                return tier.clone();
            }
        }
    }
    policy_default.unwrap_or("standard").to_string()
}

/// Upper bound on node executions implied by the workflow itself.
///
/// `maxIterations` has no schema ceiling, so a fixed `nodes.len() * 4` guard
/// would reject a perfectly valid 100-item loop as a "cycle". Retries and
/// loop bodies multiply the bound; the recursion is cycle-guarded anyway
/// because this runs before the scheduler and must not itself hang.
fn execution_bound(wf: &Workflow) -> usize {
    fn cost<'a>(id: &str, index: &HashMap<&'a str, &'a Node>, seen: &mut HashSet<String>) -> usize {
        if !seen.insert(id.to_string()) {
            return 1;
        }
        let node = match index.get(id) {
            Some(n) => *n,
            None => {
                seen.remove(id);
                return 1;
            }
        };
        let own = 1 + node.retries().map(|r| r.max as usize).unwrap_or(0);
        let total = match node {
            Node::Loop(l) => {
                let body: usize = l.body.iter().map(|b| cost(b, index, seen)).sum();
                own + 2 + (l.max_iterations as usize).saturating_mul(body)
            }
            _ => own,
        };
        seen.remove(id);
        total
    }

    let index: HashMap<&str, &Node> = wf.spec.nodes.iter().map(|n| (n.id(), n)).collect();
    let mut seen = HashSet::new();
    let mut total = 0usize;
    for n in &wf.spec.nodes {
        total = total.saturating_add(cost(n.id(), &index, &mut seen));
    }
    total.saturating_mul(2).saturating_add(32)
}

/// The current loop element. Body expressions may name `item` (and paths into
/// it) and `index`; the evaluator resolves every path through [`Ctx`], so this
/// is the binding hook rather than a special case inside the evaluator.
struct LoopScope {
    item: Value,
    index: u64,
}

struct Ctx<'a> {
    outputs: &'a BTreeMap<String, Value>,
    inputs: &'a Value,
    scope: Option<&'a LoopScope>,
}

impl<'a> Ctx<'a> {
    fn resolve(&self, path: &[String]) -> Option<Value> {
        match path.first().map(String::as_str) {
            Some("nodes") => {
                let id = path.get(1)?;
                let out = self.outputs.get(id)?;
                // Two shapes are legal in the spec:
                //   nodes.<id>.outputs.<field>   (task output)
                //   nodes.<id>.<field>           (gate decision, terminal outcome)
                let rest: &[String] = if path.get(2).map(String::as_str) == Some("outputs") {
                    &path[3..]
                } else {
                    path.get(2..).unwrap_or(&[])
                };
                let mut cur = out;
                for seg in rest {
                    cur = cur.get(seg)?;
                }
                Some(cur.clone())
            }
            Some("inputs") => {
                let mut cur = self.inputs;
                for seg in &path[1..] {
                    cur = cur.get(seg)?;
                }
                Some(cur.clone())
            }
            Some("item") => {
                let scope = self.scope?;
                let mut cur = &scope.item;
                for seg in &path[1..] {
                    cur = cur.get(seg)?;
                }
                Some(cur.clone())
            }
            Some("index") if path.len() == 1 => {
                let scope = self.scope?;
                Some(json!(scope.index))
            }
            _ => None,
        }
    }
}

/// Fire the edges out of `node`, evaluating conditions in declaration order.
///
/// Rule (spec §4.2): if any conditional edge matches, only those fire.
/// Otherwise all unconditional edges fire. A node with conditional edges and
/// no match is a dead end — normal, but reported.
fn next_targets(node: &Node, ctx: &Ctx<'_>) -> Result<Vec<(String, Option<String>)>, String> {
    let edges: Vec<&Edge> = node.edges();
    let mut conditional_hits = Vec::new();
    for e in &edges {
        if let Some(cond) = e.condition() {
            if eval_condition(cond, &|p: &[String]| ctx.resolve(p))
                .map_err(|err| format!("{}: bad condition {cond:?}: {err}", node.id()))?
            {
                conditional_hits.push((e.target().to_string(), e.label().map(str::to_string)));
            }
        }
    }
    if !conditional_hits.is_empty() {
        return Ok(conditional_hits);
    }
    Ok(edges
        .iter()
        .filter(|e| e.condition().is_none())
        .map(|e| (e.target().to_string(), None))
        .collect())
}

type Chosen = Option<(&'static str, Price, Option<String>)>;

enum Prepared {
    Denied(String),
    Ready {
        chosen: Chosen,
        note: Option<String>,
    },
}

/// Where the scheduler goes after a node finished.
enum NextFrom<'a> {
    /// Follow the node's own `next` edges.
    Node,
    /// Follow the compensation node's `next` edges (the failed node's own
    /// edges are not used).
    Compensated(&'a Node),
    /// The node ended the branch without a successor (terminal).
    Stop,
    /// Stop the whole run (hard failure or policy denial).
    Abort,
}

/// How a node's events should number attempts.
#[derive(Clone, Copy)]
enum AttemptMode {
    /// Normal node: the event's `attempt` is the retry counter.
    Retry,
    /// Loop body: every event in this iteration carries the iteration number.
    Iteration(u32),
}

struct Runner<'a> {
    wf: &'a Workflow,
    opts: &'a RunOptions,
    index: HashMap<&'a str, &'a Node>,
    join_waits: HashMap<&'a str, Vec<String>>,
    policy: crate::egress::EgressPolicy,
    run_id: String,
    wf_digest: String,
    inputs: Value,
    outputs: BTreeMap<String, Value>,
    events: Vec<Event>,
    steps: Vec<Step>,
    terminals: Vec<String>,
    denied: Option<Denial>,
    completed: HashSet<String>,
    prev_hash: String,
    /// Monotonic node slot. Times are derived from it plus a retry delay, so
    /// no wall clock enters an event.
    node_slot: usize,
    spent: f64,
    gate_seen: usize,
    /// Present only when `--journal` / `--resume` asked for durability.
    journal: Option<crate::journal::Journal>,
    /// A journal write failed. Kept here so `record` can stay infallible for
    /// the callers that predate the sidecar; `run` turns it into a hard stop.
    journal_error: Option<String>,
}

impl<'a> Runner<'a> {
    fn new(wf: &'a Workflow, opts: &'a RunOptions) -> Result<Self, String> {
        let index: HashMap<&str, &Node> = wf.spec.nodes.iter().map(|n| (n.id(), n)).collect();
        let mut join_waits: HashMap<&str, Vec<String>> = HashMap::new();
        for n in &wf.spec.nodes {
            if let Node::Join(j) = n {
                join_waits.insert(j.id.as_str(), j.wait_for.clone());
            }
        }

        let wf_digest = digest(wf);
        let run_id = format!("run-{:016x}", hash64(&format!("{wf_digest}:{}", opts.seed)));

        // The deployment policy plus anything the workflow itself demands.
        let mut policy = opts.egress.clone();
        if let Some(p) = &wf.spec.policy {
            for effect in &p.require_approval_for {
                if !policy.require_approval_for.contains(effect) {
                    policy.require_approval_for.push(effect.clone());
                }
            }
        }

        let mut runner = Self {
            wf,
            opts,
            index,
            join_waits,
            policy,
            run_id,
            wf_digest: wf_digest.clone(),
            inputs: json!({}),
            outputs: BTreeMap::new(),
            events: Vec::new(),
            steps: Vec::new(),
            terminals: Vec::new(),
            denied: None,
            completed: HashSet::new(),
            prev_hash: GENESIS.to_string(),
            node_slot: 0,
            spent: 0.0,
            gate_seen: 0,
            journal: None,
            journal_error: None,
        };

        // Durability is bolted on here and nowhere else: with neither flag the
        // runner below is exactly the in-memory engine it was before.
        if let Some(dir) = &opts.resume {
            if wf.spec.nodes.iter().any(|n| matches!(n, Node::Loop(_))) {
                return Err(
                    "resume is not supported for workflows containing `loop` nodes:                      iterations are not individually identifiable in the journal"
                        .to_string(),
                );
            }
            let resumed = crate::journal::load(dir, &wf_digest)?;
            runner.prev_hash = resumed
                .events
                .last()
                .map(|e| e.hash.clone())
                .unwrap_or_else(|| GENESIS.to_string());
            runner.events = resumed.events;
            runner.outputs = resumed.outputs;
            runner.terminals = resumed.terminals;
            runner.spent = resumed.spent;
            runner.node_slot = runner.events.len();
            runner.completed = resumed.completed.into_iter().collect();
            // Rebuild the human table for the part that already ran, so the
            // report describes the whole run rather than just the tail.
            runner.steps = runner
                .events
                .iter()
                .map(|e| Step {
                    node_id: e.node_id.clone(),
                    title: e.node_title.clone(),
                    kind: String::new(),
                    status: e.status.clone(),
                    tokens_in: e.tokens_in,
                    tokens_out: e.tokens_out,
                    cost_usd: e.cost_usd,
                    decision: e.decision.clone(),
                    edge_label: e.note.clone(),
                })
                .collect();
            runner.journal = Some(crate::journal::Journal::open(dir)?);
        } else if let Some(dir) = &opts.journal {
            runner.journal = Some(crate::journal::Journal::create(dir)?);
        }

        Ok(runner)
    }

    fn finish(self) -> RunReport {
        RunReport {
            run_id: self.run_id,
            workflow_id: self.wf.metadata.id.clone(),
            workflow_version: self.wf.metadata.version.clone(),
            workflow_digest: self.wf_digest,
            events: self.events,
            steps: self.steps,
            terminals: self.terminals,
            head_hash: self.prev_hash,
            denied: self.denied,
        }
    }

    fn times(&self, extra_delay: u64) -> (String, String) {
        let start = (self.node_slot as u64) * 7 + extra_delay;
        (
            add_seconds(&self.opts.base_time, start),
            add_seconds(&self.opts.base_time, start + 3),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn record(
        &mut self,
        node: &Node,
        attempt: u32,
        status: &str,
        extra_delay: u64,
        out: &Value,
        tokens_in: u64,
        tokens_out: u64,
        cost: f64,
        model: Option<String>,
        provider: Option<String>,
        decision: Option<String>,
        approver: Option<String>,
        note: Option<String>,
    ) {
        let (started_at, ended_at) = self.times(extra_delay);
        let mut event = Event {
            schema: EVENT_SCHEMA.to_string(),
            run_id: self.run_id.clone(),
            workflow_id: self.wf.metadata.id.clone(),
            workflow_version: self.wf.metadata.version.clone(),
            workflow_digest: self.wf_digest.clone(),
            node_id: node.id().to_string(),
            node_title: node.title().to_string(),
            attempt,
            status: status.to_string(),
            started_at,
            ended_at,
            inputs_digest: digest_json(&self.inputs),
            outputs_digest: digest_json(out),
            model,
            provider,
            tokens_in,
            tokens_out,
            cost_usd: cost,
            price_version: crate::pricing::PRICE_VERSION.to_string(),
            approver,
            decision: decision.clone(),
            note: note.clone(),
            prev_hash: self.prev_hash.clone(),
            hash: String::new(),
            sig: None,
        };
        event.seal();
        self.prev_hash = event.hash.clone();
        if let Some(journal) = &mut self.journal {
            let written = journal.append_event(&event).and_then(|_| {
                journal.append_state(&crate::journal::NodeState {
                    node_id: node.id().to_string(),
                    status: status.to_string(),
                    output: out.clone(),
                    tokens_in,
                    tokens_out,
                    cost_usd: cost,
                })
            });
            if let Err(e) = written {
                // Durability was asked for and cannot be honoured: stop rather
                // than continue a run whose journal silently lags behind.
                self.journal_error = Some(e);
            }
        }
        self.events.push(event);

        self.steps.push(Step {
            node_id: node.id().to_string(),
            title: node.title().to_string(),
            kind: node.kind().to_string(),
            status: status.to_string(),
            tokens_in,
            tokens_out,
            cost_usd: cost,
            decision,
            // The human trace has no separate note column; surface the event
            // note here so `failed` / `compensated` rows explain themselves.
            // A firing edge label overwrites it in the scheduler.
            edge_label: note,
        });
    }

    /// Does the fault list fail this node on this attempt?
    fn injected(&self, node_id: &str, attempt: u32) -> bool {
        self.opts.fail.iter().any(|f| match f.split_once('@') {
            Some((id, n)) => id == node_id && n.parse::<u32>().ok() == Some(attempt),
            None => f == node_id,
        })
    }

    fn join_ready(&self, id: &str) -> bool {
        match self.join_waits.get(id) {
            Some(waits) => waits.iter().all(|w| self.completed.contains(w)),
            None => true,
        }
    }

    // -----------------------------------------------------------------------
    // Egress / pricing preparation and nominal task execution
    // -----------------------------------------------------------------------

    fn prepare_task(&self, node: &Node) -> Prepared {
        let Node::Task(t) = node else {
            return Prepared::Ready {
                chosen: None,
                note: None,
            };
        };
        let mut note: Option<String> = None;

        let data_class = node.data_class().unwrap_or("internal");
        let intent = crate::egress::Intent {
            node_id: t.id.as_str(),
            data_class,
            effects: &t.effects,
            target: None,
            target_residency: None,
        };
        let (decision, reason) = crate::egress::decide(&self.policy, &intent);
        let deny: Option<String> = match decision {
            crate::egress::Decision::Allow => None,
            crate::egress::Decision::Deny => Some(reason.to_string()),
            crate::egress::Decision::RequireApproval => match self.opts.gate_policy {
                GatePolicy::Approve => {
                    note = Some(format!("approval granted (mock): {reason}"));
                    None
                }
                _ => Some(reason.to_string()),
            },
        };
        if let Some(reason) = deny {
            return Prepared::Denied(reason);
        }

        // Residency routing: once a deployment declares where providers live,
        // serving from a different region is a refusal, not a fallback.
        let tier = node_tier(
            node,
            self.wf
                .spec
                .policy
                .as_ref()
                .and_then(|p| p.default_llm_tier.as_deref()),
        );
        let model = crate::pricing::model_for_tier(&tier);
        let chosen: Chosen = match pick_route(
            &self.opts.routes,
            model,
            self.opts.required_residency.as_deref(),
        ) {
            Ok(Some(route)) => {
                let price = route
                    .price
                    .or_else(|| self.opts.prices.get(model).copied())
                    .or_else(|| crate::pricing::lookup(model))
                    .unwrap_or_else(|| crate::pricing::tier_price(&tier));
                Some((model, price, Some(route.provider.clone())))
            }
            Ok(None) => {
                // No manifest says anything about this model. If the
                // deployment declares residency requirements *and* has
                // manifests, silence is not permission: we cannot prove
                // where an undeclared model runs, so refuse.
                let strict = self.opts.required_residency.is_some() && !self.opts.routes.is_empty();
                if strict {
                    let who = self.opts.required_residency.as_deref().unwrap_or("*");
                    return Prepared::Denied(format!(
                        "model {model} is not declared by any integration manifest, \
                             so residency {who:?} cannot be proven"
                    ));
                }
                let price = self
                    .opts
                    .prices
                    .get(model)
                    .copied()
                    .or_else(|| crate::pricing::lookup(model))
                    .unwrap_or_else(|| crate::pricing::tier_price(&tier));
                Some((model, price, None))
            }
            Err(reason) => return Prepared::Denied(reason),
        };

        Prepared::Ready { chosen, note }
    }

    /// The mocked task itself: tokens, cost and output. No event is written.
    fn nominal_task(
        &self,
        node: &Node,
        t: &TaskNode,
        chosen: &Chosen,
    ) -> Result<(u64, u64, f64, Option<String>, Value), String> {
        let (model, price) = match chosen {
            Some((m, p, _)) => (*m, *p),
            None => {
                let tier = node_tier(
                    node,
                    self.wf
                        .spec
                        .policy
                        .as_ref()
                        .and_then(|p| p.default_llm_tier.as_deref()),
                );
                let m = crate::pricing::model_for_tier(&tier);
                let p = self
                    .opts
                    .prices
                    .get(m)
                    .copied()
                    .or_else(|| crate::pricing::lookup(m))
                    .unwrap_or_else(|| crate::pricing::tier_price(&tier));
                (m, p)
            }
        };
        // Live mode replaces output **and** token counts: a live event must
        // never carry hash-derived usage. A provider error is returned, not
        // swallowed, so `retries` can apply to it like any other failure.
        let (tin, tout, out) = match &self.opts.provider {
            Some(provider) => {
                let completion = provider.complete(model, &live_prompt(self.wf, t))?;
                let resolved = provider.resolve_model(model);
                let text = completion.text;
                let out = json!({
                    "text": text.clone(),
                    "value": text,
                    "ok": true,
                    "model": resolved,
                });
                (completion.tokens_in, completion.tokens_out, out)
            }
            None => {
                let h = hash64(&format!("{}:{}:{}", self.opts.seed, t.id, t.uses));
                let tin = 300 + h % 900;
                let tout = 100 + (h / 9) % 400;
                (tin, tout, mock_outputs(&t.id, &t.uses, self.opts.seed))
            }
        };
        let cost = (tin as f64 / 1_000_000.0) * price.input_per_mtok
            + (tout as f64 / 1_000_000.0) * price.output_per_mtok;
        Ok((tin, tout, cost, Some(model.to_string()), out))
    }

    // -----------------------------------------------------------------------
    // Node execution
    // -----------------------------------------------------------------------

    fn run_node(&mut self, node: &'a Node, mode: AttemptMode) -> Result<NextFrom<'a>, String> {
        self.node_slot += 1;
        match node {
            Node::Task(t) => self.run_task(node, t, mode),
            Node::Gate(_) => {
                self.gate_seen += 1;
                let approve = match self.opts.gate_policy {
                    GatePolicy::Approve => true,
                    GatePolicy::Reject => false,
                    GatePolicy::Alternate => self.gate_seen % 2 == 1,
                };
                let decision = if approve { "approved" } else { "rejected" };
                let out = json!({ "decision": decision });
                self.record(
                    node,
                    event_attempt(mode, 1),
                    "completed",
                    0,
                    &out,
                    0,
                    0,
                    0.0,
                    None,
                    None,
                    Some(decision.to_string()),
                    Some("mock:approver".to_string()),
                    None,
                );
                self.outputs.insert(node.id().to_string(), out);
                Ok(NextFrom::Node)
            }
            Node::Join(_) => {
                let out = json!({});
                self.record(
                    node,
                    event_attempt(mode, 1),
                    "completed",
                    0,
                    &out,
                    0,
                    0,
                    0.0,
                    None,
                    None,
                    None,
                    None,
                    None,
                );
                self.outputs.insert(node.id().to_string(), out);
                Ok(NextFrom::Node)
            }
            Node::Terminal(t) => {
                let out = json!({ "outcome": t.outcome });
                self.terminals.push(t.id.clone());
                self.record(
                    node,
                    event_attempt(mode, 1),
                    &format!("terminal:{}", t.outcome),
                    0,
                    &out,
                    0,
                    0,
                    0.0,
                    None,
                    None,
                    None,
                    None,
                    None,
                );
                self.outputs.insert(node.id().to_string(), out);
                Ok(NextFrom::Stop)
            }
            Node::Loop(l) => self.run_loop(node, l, mode),
        }
    }

    fn run_task(
        &mut self,
        node: &'a Node,
        t: &'a TaskNode,
        mode: AttemptMode,
    ) -> Result<NextFrom<'a>, String> {
        let (chosen, approval_note) = match self.prepare_task(node) {
            Prepared::Denied(reason) => {
                let out = json!({ "denied": &reason });
                self.record(
                    node,
                    1,
                    "denied",
                    0,
                    &out,
                    0,
                    0,
                    0.0,
                    None,
                    None,
                    None,
                    None,
                    Some(reason.clone()),
                );
                // The human trace shows the reason in the note column, the
                // same way it did before retries existed.
                if let Some(step) = self.steps.last_mut() {
                    step.edge_label = Some(reason.clone());
                }
                self.denied = Some(Denial {
                    node_id: t.id.clone(),
                    reason,
                });
                return Ok(NextFrom::Abort);
            }
            Prepared::Ready { chosen, note } => (chosen, note),
        };

        let retries = t.retries.as_ref();
        let max_attempts = 1 + retries.map(|r| r.max).unwrap_or(0);
        let backoff = retries.and_then(|r| r.backoff.as_deref());
        let provider = chosen.as_ref().and_then(|(_, _, p)| p.clone());
        let mut delay = 0u64;
        let mut attempt = 1u32;

        loop {
            let shown_attempt = event_attempt(mode, attempt);

            if self.injected(&t.id, attempt) {
                let reason = "injected failure (transient)";
                self.record(
                    node,
                    shown_attempt,
                    "failed",
                    delay,
                    &json!({ "error": "injected failure" }),
                    0,
                    0,
                    0.0,
                    None,
                    None,
                    None,
                    None,
                    Some(reason.to_string()),
                );
                if attempt < max_attempts && should_retry(retries, FailureKind::Transient) {
                    delay += backoff_seconds(backoff, attempt);
                    attempt += 1;
                    continue;
                }
                return self.after_final_failure(node, t, shown_attempt, reason);
            }

            let nominal = match self.nominal_task(node, t, &chosen) {
                Ok(v) => v,
                Err(reason) => {
                    self.record(
                        node,
                        shown_attempt,
                        "failed",
                        delay,
                        &json!({ "error": &reason }),
                        0,
                        0,
                        0.0,
                        None,
                        provider.clone(),
                        None,
                        None,
                        Some(reason.clone()),
                    );
                    if attempt < max_attempts && should_retry(retries, FailureKind::Transient) {
                        delay += backoff_seconds(backoff, attempt);
                        attempt += 1;
                        continue;
                    }
                    return self.after_final_failure(node, t, shown_attempt, &reason);
                }
            };
            let (tin, tout, cost, model, out) = nominal;
            self.spent += cost;

            let mut status = "completed";
            let mut note = approval_note.clone();
            if let Some(provider) = &self.opts.provider {
                // The note names the *deployment* that actually answered, not
                // the canonical model: the deployment is what a provider
                // administrator can look up.
                let live = match &model {
                    Some(m) => format!("live:{}", provider.resolve_model(m)),
                    None => "live".to_string(),
                };
                note = Some(match note.take() {
                    Some(prev) => format!("{prev}; {live}"),
                    None => live,
                });
            }
            if let Some(limit) = self.opts.max_usd {
                if self.spent > limit {
                    status = "failed";
                    note = Some("budget_exhausted".to_string());
                }
            }

            self.record(
                node,
                shown_attempt,
                status,
                delay,
                &out,
                tin,
                tout,
                cost,
                model,
                provider.clone(),
                None,
                None,
                note,
            );
            self.outputs.insert(t.id.clone(), out);

            if status == "failed" {
                return Ok(NextFrom::Abort);
            }
            return Ok(NextFrom::Node);
        }
    }

    /// A task exhausted its attempts (or failed without retrying). Apply its
    /// `onError` policy.
    fn after_final_failure(
        &mut self,
        node: &'a Node,
        t: &'a TaskNode,
        attempt: u32,
        reason: &str,
    ) -> Result<NextFrom<'a>, String> {
        match t.on_error.as_deref() {
            Some(spec) if spec.starts_with("compensate:") => {
                let comp_id = &spec["compensate:".len()..];
                let comp = *self
                    .index
                    .get(comp_id)
                    .ok_or_else(|| format!("compensate target {comp_id:?} does not exist"))?;
                self.run_compensation(node, comp, attempt, reason)
            }
            // `continue` means the workflow declared the failure tolerable and
            // wants the normal edges taken. `fail` (and absence) stops.
            Some("continue") => Ok(NextFrom::Node),
            _ => Ok(NextFrom::Abort),
        }
    }

    /// Run the compensation node once and record exactly one
    /// `status="compensated"` event for the node that failed.
    fn run_compensation(
        &mut self,
        orig: &'a Node,
        comp: &'a Node,
        attempt: u32,
        reason: &str,
    ) -> Result<NextFrom<'a>, String> {
        // A compensation is not retried and does not recursively compensate.
        // A failure here still has to reach the chain: the `compensated`
        // event records that the compensation itself did not hold.
        let side_effect = if self.injected(comp.id(), 1) {
            Err("injected failure".to_string())
        } else if matches!(comp, Node::Loop(_)) {
            Err(format!(
                "loop node {:?} cannot be a compensation target",
                comp.id()
            ))
        } else {
            self.run_side_effect(comp)
        };
        let (out, comp_error) = match side_effect {
            Ok(value) => (value, None),
            Err(error) => (json!({ "error": &error }), Some(error)),
        };
        self.outputs.insert(comp.id().to_string(), out.clone());

        // The compensation is its own act: give it a fresh clock slot after
        // the failed attempt rather than reusing the failure's timestamps.
        self.node_slot += 1;

        let mut note = format!("compensated by {}", comp.id());
        if let Some(error) = &comp_error {
            note.push_str(&format!(" (compensation failed: {error})"));
        }
        note.push_str(": ");
        note.push_str(reason);

        self.record(
            orig,
            attempt,
            "compensated",
            0,
            &out,
            0,
            0,
            0.0,
            None,
            None,
            None,
            None,
            Some(note),
        );

        if comp_error.is_some() {
            return Ok(NextFrom::Abort);
        }
        if let Node::Terminal(t) = comp {
            self.terminals.push(t.id.clone());
            // The terminal ran as the compensation target; it must not be
            // executed a second time if another branch also points at it.
            self.completed.insert(t.id.clone());
            return Ok(NextFrom::Stop);
        }
        Ok(NextFrom::Compensated(comp))
    }

    /// Execute a node for its effect only (compensation). No event is written
    /// here; the caller records the `compensated` event for the original node.
    fn run_side_effect(&mut self, node: &'a Node) -> Result<Value, String> {
        match node {
            Node::Task(t) => {
                let chosen = match self.prepare_task(node) {
                    Prepared::Denied(reason) => return Err(reason),
                    Prepared::Ready { chosen, note } => {
                        let _ = note; // approval is not re-reported on the compensation event
                        chosen
                    }
                };
                // A live provider failure inside a compensation propagates: the
                // caller records it in the `compensated` event's note and never
                // compensates again.
                let (_tin, _tout, cost, _model, out) = self.nominal_task(node, t, &chosen)?;
                self.spent += cost;
                Ok(out)
            }
            Node::Gate(_) => {
                self.gate_seen += 1;
                let approve = match self.opts.gate_policy {
                    GatePolicy::Approve => true,
                    GatePolicy::Reject => false,
                    GatePolicy::Alternate => self.gate_seen % 2 == 1,
                };
                Ok(json!({
                    "decision": if approve { "approved" } else { "rejected" }
                }))
            }
            Node::Join(_) => Ok(json!({})),
            Node::Terminal(t) => Ok(json!({ "outcome": t.outcome })),
            Node::Loop(_) => Err(format!(
                "loop node {:?} cannot be a compensation target",
                node.id()
            )),
        }
    }

    // -----------------------------------------------------------------------
    // Loops
    // -----------------------------------------------------------------------

    fn run_loop(
        &mut self,
        node: &'a Node,
        l: &'a LoopNode,
        mode: AttemptMode,
    ) -> Result<NextFrom<'a>, String> {
        let shown_attempt = event_attempt(mode, 1);

        let value = {
            let ctx = Ctx {
                outputs: &self.outputs,
                inputs: &self.inputs,
                scope: None,
            };
            eval_value(&l.over, &|p: &[String]| ctx.resolve(p))
                .map_err(|e| format!("loop {:?}: bad over expression {:?}: {e}", l.id, l.over))?
        };

        let items = match value {
            Value::Array(items) => items,
            _ => {
                self.node_slot += 1;
                self.record(
                    node,
                    shown_attempt,
                    "failed",
                    0,
                    &json!({ "error": "loop_over_not_a_list" }),
                    0,
                    0,
                    0.0,
                    None,
                    None,
                    None,
                    None,
                    Some("loop_over_not_a_list".to_string()),
                );
                return Ok(NextFrom::Abort);
            }
        };

        if items.len() > l.max_iterations as usize {
            self.node_slot += 1;
            self.record(
                node,
                shown_attempt,
                "failed",
                0,
                &json!({ "error": "loop_exceeds_max_iterations" }),
                0,
                0,
                0.0,
                None,
                None,
                None,
                None,
                Some(format!(
                    "loop_exceeds_max_iterations: {} items > maxIterations {}",
                    items.len(),
                    l.max_iterations
                )),
            );
            return Ok(NextFrom::Abort);
        }

        for (iteration, item) in items.iter().enumerate() {
            if !self.run_body_iteration(l, item, iteration)? {
                self.node_slot += 1;
                self.record(
                    node,
                    shown_attempt,
                    "failed",
                    0,
                    &json!({ "error": "loop_body_failed" }),
                    0,
                    0,
                    0.0,
                    None,
                    None,
                    None,
                    None,
                    Some(format!(
                        "loop_body_failed: iteration {} aborted the run",
                        iteration + 1
                    )),
                );
                return Ok(NextFrom::Abort);
            }
        }

        // Emit the loop summary after its body so timestamps stay monotonic:
        // every body event carries an earlier slot than this one.
        self.node_slot += 1;
        let out = json!({});
        self.record(
            node,
            shown_attempt,
            "completed",
            0,
            &out,
            0,
            0,
            0.0,
            None,
            None,
            None,
            None,
            Some(format!("iterations={}", items.len())),
        );
        self.outputs.insert(l.id.clone(), out);
        Ok(NextFrom::Node)
    }

    /// Run one iteration of a loop body, in dependency order. Returns `false`
    /// when a body node aborted the run.
    fn run_body_iteration(
        &mut self,
        l: &'a LoopNode,
        item: &Value,
        iteration: usize,
    ) -> Result<bool, String> {
        let body: HashSet<&str> = l.body.iter().map(String::as_str).collect();

        // Body members with no predecessor inside the body start the iteration.
        // Declaration order is the deterministic tie-break.
        let mut starts: Vec<String> = Vec::new();
        for id in &l.body {
            let has_pred = l.body.iter().any(|p| {
                p != id
                    && self
                        .index
                        .get(p.as_str())
                        .map(|n| n.edges().iter().any(|e| e.target() == id))
                        .unwrap_or(false)
            });
            if !has_pred {
                starts.push(id.clone());
            }
        }
        if starts.is_empty() {
            return Err(format!(
                "loop {:?}: body has no entry node (internal cycle?)",
                l.id
            ));
        }

        let scope = LoopScope {
            item: item.clone(),
            index: iteration as u64,
        };
        let mut queue: VecDeque<String> = starts.into();
        let mut done: HashSet<String> = HashSet::new();
        let mut waiting: Vec<String> = Vec::new();
        let max_runs = (l.body.len() + 2) * 8;
        let mut runs = 0usize;

        while !queue.is_empty() {
            if runs > max_runs {
                return Err(format!(
                    "loop {:?}: body exceeded {max_runs} steps (cycle?)",
                    l.id
                ));
            }
            let id = queue.pop_front().unwrap();
            if done.contains(&id) || !body.contains(id.as_str()) {
                continue;
            }
            let node = *self
                .index
                .get(id.as_str())
                .ok_or_else(|| format!("unknown body node {id:?}"))?;

            // A join inside the body waits on this iteration's completions,
            // not on last iteration's.
            if let Node::Join(j) = node {
                let ready = j.wait_for.iter().all(|w| {
                    if body.contains(w.as_str()) {
                        done.contains(w)
                    } else {
                        self.completed.contains(w)
                    }
                });
                if !ready {
                    if !waiting.contains(&id) {
                        waiting.push(id.clone());
                    }
                    if queue.is_empty() {
                        let ready_now = waiting.iter().find(|w| match self.index.get(w.as_str()) {
                            Some(Node::Join(jj)) => jj.wait_for.iter().all(|x| {
                                if body.contains(x.as_str()) {
                                    done.contains(x)
                                } else {
                                    self.completed.contains(x)
                                }
                            }),
                            _ => true,
                        });
                        if let Some(next) = ready_now.cloned() {
                            waiting.retain(|w| w != &next);
                            queue.push_back(next);
                        } else {
                            break; // genuinely stuck
                        }
                    }
                    continue;
                }
            }
            waiting.retain(|w| w != &id);

            runs += 1;
            let outcome = self.run_node(node, AttemptMode::Iteration(iteration as u32 + 1))?;
            done.insert(id.clone());

            let source: &Node = match outcome {
                NextFrom::Abort => return Ok(false),
                NextFrom::Stop => continue,
                NextFrom::Node => node,
                NextFrom::Compensated(comp) => comp,
            };

            let targets = {
                let ctx = Ctx {
                    outputs: &self.outputs,
                    inputs: &self.inputs,
                    scope: Some(&scope),
                };
                next_targets(source, &ctx)?
            };
            for (t, label) in targets {
                if let Some(s) = self.steps.last_mut() {
                    if s.node_id == id {
                        s.edge_label = label;
                    }
                }
                // Edges back to the loop itself (and out of the body) are the
                // loop's own control flow; the next iteration or `next` handles
                // them.
                if body.contains(t.as_str()) {
                    queue.push_back(t);
                }
            }
        }
        Ok(true)
    }

    // -----------------------------------------------------------------------
    // Main scheduler
    // -----------------------------------------------------------------------

    fn run(&mut self) -> Result<(), String> {
        let mut queue: VecDeque<String> = VecDeque::new();
        queue.push_back(self.wf.spec.start.clone());
        let mut waiting: Vec<String> = Vec::new();
        // Retries and loops legitimately add executions; this guard only
        // catches runaway cycles that slipped past static validation.
        let max_runs = execution_bound(self.wf);

        while !queue.is_empty() {
            if self.node_slot > max_runs {
                return Err(format!("run exceeded {max_runs} steps (cycle?)"));
            }
            let id = queue.pop_front().unwrap();
            if self.completed.contains(&id) {
                // Resume: the node is already in the chain. Walk past it — its
                // successors still have to be enqueued, or the run would stop
                // at the first node the journal already knows about.
                let done = *self
                    .index
                    .get(id.as_str())
                    .ok_or_else(|| format!("unknown node {id:?}"))?;
                let ctx = Ctx {
                    outputs: &self.outputs,
                    inputs: &self.inputs,
                    scope: None,
                };
                for (target, _label) in next_targets(done, &ctx)? {
                    queue.push_back(target);
                }
                continue;
            }
            let node = *self
                .index
                .get(id.as_str())
                .ok_or_else(|| format!("unknown node {id:?}"))?;

            // Readiness: joins wait for their declared set; everything else is
            // already activated by the edge that enqueued it.
            if !self.join_ready(&id) {
                if !waiting.contains(&id) {
                    waiting.push(id.clone());
                }
                if queue.is_empty() {
                    let ready_now = waiting.iter().find(|w| self.join_ready(w)).cloned();
                    if let Some(next) = ready_now {
                        waiting.retain(|w| w != &next);
                        queue.push_back(next);
                    } else {
                        break; // genuinely stuck (should be caught statically)
                    }
                }
                continue;
            }
            waiting.retain(|w| w != &id);

            let outcome = self.run_node(node, AttemptMode::Retry)?;
            if let Some(e) = self.journal_error.take() {
                return Err(format!("journal write failed: {e}"));
            }
            let source: &Node = match outcome {
                NextFrom::Abort => break,
                NextFrom::Stop => {
                    self.completed.insert(id);
                    continue;
                }
                NextFrom::Node => {
                    self.completed.insert(id.clone());
                    node
                }
                NextFrom::Compensated(comp) => {
                    self.completed.insert(id.clone());
                    // The compensation node ran for its effect, never as a
                    // normal node; don't execute it a second time if a later
                    // edge happens to point at it.
                    self.completed.insert(comp.id().to_string());
                    comp
                }
            };

            let targets = {
                let ctx = Ctx {
                    outputs: &self.outputs,
                    inputs: &self.inputs,
                    scope: None,
                };
                next_targets(source, &ctx)?
            };

            if targets.is_empty() {
                self.steps.push(Step {
                    node_id: format!("{id}::dead_end"),
                    title: "no edge condition matched".to_string(),
                    kind: "note".to_string(),
                    status: "dead_end".to_string(),
                    tokens_in: 0,
                    tokens_out: 0,
                    cost_usd: 0.0,
                    decision: None,
                    edge_label: None,
                });
            }
            for (t, label) in targets {
                if let Some(s) = self.steps.last_mut() {
                    if s.node_id == id {
                        s.edge_label = label;
                    }
                }
                queue.push_back(t);
            }

            // anything waiting may now be ready
            if queue.is_empty() {
                let ready_now: Vec<String> = waiting
                    .iter()
                    .filter(|w| self.join_ready(w))
                    .cloned()
                    .collect();
                for r in ready_now {
                    waiting.retain(|w| w != &r);
                    queue.push_back(r);
                }
            }
        }

        Ok(())
    }
}

fn event_attempt(mode: AttemptMode, retry_attempt: u32) -> u32 {
    match mode {
        AttemptMode::Retry => retry_attempt,
        AttemptMode::Iteration(n) => n,
    }
}

pub fn execute(wf: &Workflow, opts: &RunOptions) -> Result<RunReport, String> {
    // Refuse to run anything that would not pass static validation.
    let errs: Vec<String> = crate::check(wf)
        .into_iter()
        .filter(|d| d.severity == crate::Severity::Error)
        .map(|d| format!("[{}] {}", d.code, d.message))
        .collect();
    if !errs.is_empty() {
        return Err(format!("workflow has {} validation error(s)", errs.len()));
    }

    let mut runner = Runner::new(wf, opts)?;
    runner.run()?;
    Ok(runner.finish())
}
