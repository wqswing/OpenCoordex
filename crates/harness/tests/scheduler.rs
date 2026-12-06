//! The scheduler, proven from the outside.
//!
//! Each test asserts observable behaviour, not shape: completion order under
//! each queue discipline, mid-run cancel/pause effects on real snapshots,
//! and a delayed run staying quiet until its time.

use multi_agent_core::traits::{ChatMessage, LlmClient};
use multi_agent_core::{LlmResponse, LlmUsage};
use multi_agent_harness::scheduler::{QueueKind, RunState, Scheduler, SubmitRequest};
use multi_agent_harness::schema::{OutputAssertion, Suite, SuiteRunConfig, TestCase};
use multi_agent_harness::suite::SuiteContext;
use multi_agent_skills::DefaultToolRegistry;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn case(id: &str) -> TestCase {
    TestCase {
        id: id.to_string(),
        name: id.to_string(),
        description: String::new(),
        prompt: "say done".to_string(),
        expected_output: OutputAssertion::Contains("done".to_string()),
        tags: vec![],
        mock_llm_responses: None,
        mock_tool_outputs: None,
        max_iterations: Some(2),
        token_budget: Some(1000),
    }
}

fn suite_of(ids: &[&str]) -> Suite {
    Suite {
        id: "sched-test".to_string(),
        name: "sched-test".to_string(),
        description: String::new(),
        cases: ids.iter().map(|id| case(id)).collect(),
    }
}

/// Sleeps, then records its tag: completion order is measured, not hoped.
struct TagLlm {
    delay_ms: u64,
    tag: String,
    log: Arc<Mutex<Vec<String>>>,
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl LlmClient for TagLlm {
    async fn complete(&self, _prompt: &str) -> multi_agent_core::Result<LlmResponse> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(self.delay_ms)).await;
        self.log.lock().unwrap().push(self.tag.clone());
        Ok(LlmResponse {
            content: "FINAL ANSWER: done".to_string(),
            finish_reason: "stop".to_string(),
            usage: LlmUsage::default(),
            tool_calls: None,
        })
    }
    async fn chat(&self, _m: &[ChatMessage]) -> multi_agent_core::Result<LlmResponse> {
        self.complete("").await
    }
    async fn embed(&self, _t: &str) -> multi_agent_core::Result<Vec<f32>> {
        Ok(vec![])
    }
}

fn ctx_for(llm: Arc<dyn LlmClient>) -> SuiteContext {
    SuiteContext {
        llm_client: llm,
        tool_registry: Arc::new(DefaultToolRegistry::new()),
        security: None,
        judge_llm: None,
        judge_is_generator: false,
        control: None,
    }
}

fn req(
    suite: Suite,
    llm: Arc<dyn LlmClient>,
    priority: u32,
    run_at: Option<Instant>,
) -> SubmitRequest {
    SubmitRequest {
        suite,
        ctx: ctx_for(llm),
        config: SuiteRunConfig::default(),
        priority,
        run_at,
        progress: None,
    }
}

fn tag_llm(
    tag: &str,
    delay_ms: u64,
    log: &Arc<Mutex<Vec<String>>>,
    calls: &Arc<AtomicUsize>,
) -> Arc<dyn LlmClient> {
    Arc::new(TagLlm {
        delay_ms,
        tag: tag.to_string(),
        log: log.clone(),
        calls: calls.clone(),
    })
}

async fn wait_terminal(sched: &Scheduler, id: &str, timeout: Duration) -> RunState {
    let deadline = Instant::now() + timeout;
    loop {
        let snap = sched
            .snapshot(id)
            .expect("submitted run must have a snapshot");
        match snap.state {
            RunState::Done | RunState::Failed(_) | RunState::Cancelled => return snap.state,
            _ => {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for run {id} to finish"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}

#[tokio::test]
async fn fifo_completes_in_submit_order() {
    let sched = Scheduler::new(QueueKind::Fifo, 1);
    let log = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let tags = ["a", "b", "c"];
    let mut ids = Vec::new();
    for tag in tags {
        let llm = tag_llm(tag, 50, &log, &calls);
        ids.push(sched.submit(req(suite_of(&[tag]), llm, 0, None)).await);
    }
    for id in &ids {
        let state = wait_terminal(&sched, id, Duration::from_secs(20)).await;
        assert_eq!(state, RunState::Done);
    }
    // One worker: the completion order is the submission order.
    assert_eq!(*log.lock().unwrap(), vec!["a", "b", "c"]);
    for id in &ids {
        let snap = sched.snapshot(id).unwrap();
        assert_eq!((snap.done, snap.total), (1, 1));
        assert!(sched.result(id).is_some());
    }
}

#[tokio::test]
async fn priority_runs_high_before_low() {
    let sched = Scheduler::new(QueueKind::Priority, 1);
    let log = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));

    // Occupy the single slot so low/high actually queue behind it.
    let blocker = sched
        .submit(req(
            suite_of(&["blocker"]),
            tag_llm("blocker", 600, &log, &calls),
            0,
            None,
        ))
        .await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while sched.snapshot(&blocker).unwrap().state != RunState::Running {
        assert!(Instant::now() < deadline, "blocker never started");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let low = sched
        .submit(req(
            suite_of(&["low"]),
            tag_llm("low", 10, &log, &calls),
            1,
            None,
        ))
        .await;
    let high = sched
        .submit(req(
            suite_of(&["high"]),
            tag_llm("high", 10, &log, &calls),
            10,
            None,
        ))
        .await;
    for id in [&blocker, &low, &high] {
        assert_eq!(
            wait_terminal(&sched, id, Duration::from_secs(20)).await,
            RunState::Done
        );
    }
    // Submitted low-then-high, completed high-then-low.
    assert_eq!(*log.lock().unwrap(), vec!["blocker", "high", "low"]);
}

#[tokio::test]
async fn cancel_stops_at_case_boundary() {
    let sched = Scheduler::new(QueueKind::Fifo, 1);
    let log = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let ids: Vec<String> = (0..10).map(|i| format!("c{i}")).collect();
    let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    let id = sched
        .submit(req(
            suite_of(&id_refs),
            tag_llm("w", 150, &log, &calls),
            0,
            None,
        ))
        .await;
    // Let real work finish first: cancelling a run that never started proves
    // nothing about boundaries.
    let deadline = Instant::now() + Duration::from_secs(10);
    while sched.snapshot(&id).unwrap().done < 2 {
        assert!(Instant::now() < deadline, "no case finished before cancel");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(sched.cancel(&id));
    assert_eq!(
        wait_terminal(&sched, &id, Duration::from_secs(20)).await,
        RunState::Cancelled
    );
    let snap = sched.snapshot(&id).unwrap();
    assert!(
        snap.done < snap.total,
        "cancelled run must leave work undone: {}/{}",
        snap.done,
        snap.total
    );
    // The partial report is still evidence, and unknown ids are refused.
    assert!(sched.result(&id).is_some());
    assert!(!sched.cancel("sched-does-not-exist"));
}

#[tokio::test]
async fn pause_freezes_progress_and_resume_finishes() {
    let sched = Scheduler::new(QueueKind::Fifo, 1);
    let log = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let id = sched
        .submit(req(
            suite_of(&["p0", "p1", "p2", "p3"]),
            tag_llm("w", 300, &log, &calls),
            0,
            None,
        ))
        .await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while sched.snapshot(&id).unwrap().done < 1 {
        assert!(Instant::now() < deadline, "no case finished before pause");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(sched.pause(&id));
    // Paused becomes visible once a worker hits the next case boundary.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if sched.snapshot(&id).unwrap().state == RunState::Paused {
            break;
        }
        assert!(Instant::now() < deadline, "run never showed Paused");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let frozen = loop {
        let before = sched.snapshot(&id).unwrap().done;
        tokio::time::sleep(Duration::from_millis(400)).await;
        let during = sched.snapshot(&id).unwrap();
        assert_eq!(during.state, RunState::Paused);
        // An in-flight case may still finish right after the pause (pauses
        // land at boundaries, never mid-LLM-call); afterwards nothing may
        // move until resume.
        if before == during.done {
            break during.done;
        }
        assert!(
            Instant::now() < deadline,
            "progress never settled while paused"
        );
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    let held = sched.snapshot(&id).unwrap();
    assert_eq!(held.state, RunState::Paused);
    assert_eq!(held.done, frozen, "progress moved while paused");
    assert!(sched.resume(&id));
    assert_eq!(
        wait_terminal(&sched, &id, Duration::from_secs(20)).await,
        RunState::Done
    );
    let done = sched.snapshot(&id).unwrap();
    assert_eq!((done.done, done.total), (4, 4));
    assert!(!sched.pause("sched-does-not-exist"));
}

#[tokio::test]
async fn sealed_report_is_stored_and_verifies() {
    use multi_agent_harness::sealed::{export_json, verify_report, verify_report_with_key};
    let sched = Scheduler::new(QueueKind::Fifo, 1);
    let log = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let id = sched
        .submit(req(
            suite_of(&["s0", "s1"]),
            tag_llm("w", 10, &log, &calls),
            0,
            None,
        ))
        .await;
    assert_eq!(
        wait_terminal(&sched, &id, Duration::from_secs(20)).await,
        RunState::Done
    );
    let sealed = sched
        .sealed_report(&id)
        .expect("finished run must be sealed");
    assert_eq!(sealed.run_id, id);
    assert_eq!(sealed.suite_id, "sched-test");
    assert_eq!(sealed.cases.len(), 2);
    assert!(sealed.cases.iter().all(|c| !c.skipped && c.passed));
    assert_eq!(verify_report(&sealed), Ok(()));
    // Trust root: the scheduler publishes its public key out of band; the
    // report must claim it and verify against it.
    let trusted = sched.sealing_pubkey();
    assert_eq!(sealed.signer.as_deref(), Some(trusted.as_str()));
    assert_eq!(verify_report_with_key(&sealed, &trusted), Ok(()));
    // The exportable artefact carries digests, never the prompt text.
    let exported = export_json(&sealed);
    assert!(!exported.contains("say done"));
    assert!(verify_report(&multi_agent_harness::sealed::import_json(&exported).unwrap()).is_ok());
    // Unknown ids have no sealed report, like they have no result.
    assert!(sched.sealed_report("sched-does-not-exist").is_none());
}
#[tokio::test]
async fn delayed_does_not_start_before_run_at() {
    let sched = Scheduler::new(QueueKind::Delayed, 1);
    let log = Arc::new(Mutex::new(Vec::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let id = sched
        .submit(req(
            suite_of(&["d0"]),
            tag_llm("w", 10, &log, &calls),
            0,
            Some(Instant::now() + Duration::from_millis(700)),
        ))
        .await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    let snap = sched.snapshot(&id).unwrap();
    assert_eq!(snap.state, RunState::Queued);
    assert_eq!(calls.load(Ordering::SeqCst), 0, "delayed run started early");
    assert!(sched.result(&id).is_none());
    assert_eq!(
        wait_terminal(&sched, &id, Duration::from_secs(20)).await,
        RunState::Done
    );
}
