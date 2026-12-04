use opencoordex_spec::anchor::{self, Anchor};
use opencoordex_spec::audit::{self, verify_signatures, Event};
use opencoordex_spec::exec::{execute, GatePolicy, RunOptions};
use opencoordex_spec::sign::KeyPair;
use opencoordex_spec::{parse, Workflow};

fn load(name: &str) -> Workflow {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata")
        .join(name);
    let text = std::fs::read_to_string(&path).unwrap();
    parse(&text).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn signed_run() -> (KeyPair, Vec<Event>) {
    let wf = load("vendor-onboarding.yaml");
    let mut report = execute(
        &wf,
        &RunOptions {
            seed: 0,
            gate_policy: GatePolicy::Approve,
            base_time: "2026-01-01T00:00:00Z".to_string(),
            ..RunOptions::default()
        },
    )
    .unwrap();
    let kp = KeyPair::demo();
    for e in &mut report.events {
        e.sig = Some(kp.sign_bytes(e.hash.as_bytes()));
    }
    (kp, report.events)
}

#[test]
fn signing_does_not_break_the_chain() {
    let (kp, events) = signed_run();
    assert_eq!(audit::verify_chain(&events), Ok(()));
    assert_eq!(verify_signatures(&events, &kp.public_hex()), Ok(()));
}

#[test]
fn signatures_are_over_the_hash_and_detect_tampering() {
    let (kp, mut events) = signed_run();
    events[2].tokens_out += 1;
    // The body hash check catches it first…
    assert!(audit::verify_chain(&events).is_err());
    // …and even if the attacker recomputed the hash, the signature would not
    // match because they lack the private key.
    events[2].seal();
    assert!(verify_signatures(&events, &kp.public_hex()).is_err());
}

#[test]
fn a_foreign_key_does_not_verify() {
    let (_kp, events) = signed_run();
    let attacker = KeyPair::from_seed(&[42u8; 32]);
    assert!(verify_signatures(&events, &attacker.public_hex()).is_err());
}

#[test]
fn unsigned_events_are_reported_not_silently_accepted() {
    let wf = load("invoice-exception.yaml");
    let report = execute(
        &wf,
        &RunOptions {
            seed: 0,
            gate_policy: GatePolicy::Approve,
            base_time: "2026-01-01T00:00:00Z".to_string(),
            ..RunOptions::default()
        },
    )
    .unwrap();
    let err = verify_signatures(&report.events, &KeyPair::demo().public_hex())
        .expect_err("unsigned events must fail signature verification");
    assert!(err.contains("unsigned"), "got {err}");
}

#[test]
fn anchor_log_appends_and_verifies_on_disk() {
    let (_kp, events) = signed_run();
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let path = dir.join("anchors-test.jsonl");
    let _ = std::fs::remove_file(&path);

    let head = events.last().unwrap().hash.clone();
    let (seq, prev) = anchor::tip(&[]);
    let mut a = Anchor::new(
        seq,
        &events[0].run_id,
        &events[0].workflow_digest,
        events.len(),
        &head,
        "2026-01-01T00:00:00Z",
        &prev,
    );
    a.seal();
    anchor::append(&path, &a).unwrap();

    let (seq2, prev2) = anchor::tip(&[a.clone()]);
    let mut b = Anchor::new(
        seq2,
        "run-other",
        "sha256:x",
        1,
        "sha256:other",
        "2026-01-01T00:00:01Z",
        &prev2,
    );
    b.seal();
    anchor::append(&path, &b).unwrap();

    let loaded = anchor::load(&path).unwrap();
    assert_eq!(loaded.len(), 2);
    assert_eq!(anchor::verify_chain(&loaded), Ok(()));
    assert!(anchor::find_head(&loaded, &head).is_some());
    assert!(anchor::find_head(&loaded, "sha256:nope").is_none());
}

#[test]
fn anchor_tampering_is_detected_on_disk() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
    let path = dir.join("anchors-tamper.jsonl");
    let _ = std::fs::remove_file(&path);

    let mut a = Anchor::new(
        0,
        "run-1",
        "sha256:wf",
        3,
        "sha256:aa",
        "t0",
        anchor::GENESIS,
    );
    a.seal();
    anchor::append(&path, &a).unwrap();

    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replace("\"events\":3", "\"events\":4");
    std::fs::write(&path, text).unwrap();

    let loaded = anchor::load(&path).unwrap();
    assert!(anchor::verify_chain(&loaded).is_err());
}
