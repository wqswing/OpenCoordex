//! The product promise is "what we wrote can be verified later". Every other
//! test checks the in-memory structs; these check the *file*.
//!
//! This suite exists because a real bug shipped without it: `cost_usd` values
//! like 0.0048224999999999995 were serialised, then parsed back one ULP off,
//! so `run` printed `chain: OK` while `verify` on the same file said BROKEN.
//! Five of sixteen seeds were affected. serde_json's `float_roundtrip` feature
//! is what makes the read-back exact; these tests are what keep it honest.

use opencoordex_spec::audit::{self, from_jsonl, to_jsonl, verify_signatures};
use opencoordex_spec::exec::{execute, GatePolicy, RunOptions};
use opencoordex_spec::sign::KeyPair;
use opencoordex_spec::{parse, Workflow};

fn wf() -> Workflow {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/vendor-onboarding.yaml");
    parse(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn run(seed: u64) -> opencoordex_spec::exec::RunReport {
    execute(
        &wf(),
        &RunOptions {
            seed,
            gate_policy: GatePolicy::Approve,
            base_time: "2026-01-01T00:00:00Z".to_string(),
            ..RunOptions::default()
        },
    )
    .unwrap()
}

#[test]
fn every_seed_survives_a_write_then_read() {
    for seed in 0..=20 {
        let report = run(seed);
        let text = to_jsonl(&report.events);
        let back = from_jsonl(&text).unwrap_or_else(|e| panic!("seed {seed}: {e}"));

        assert_eq!(
            back.len(),
            report.events.len(),
            "seed {seed}: event count changed on read"
        );
        audit::verify_chain(&back).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        assert_eq!(
            back.last().unwrap().hash,
            report.head_hash,
            "seed {seed}: head changed after roundtrip"
        );
        for (a, b) in report.events.iter().zip(back.iter()) {
            assert_eq!(
                a.cost_usd.to_bits(),
                b.cost_usd.to_bits(),
                "seed {seed}: cost of {} is not bit-identical after JSON roundtrip",
                a.node_id
            );
        }
    }
}

#[test]
fn signed_files_verify_after_read_back() {
    let kp = KeyPair::demo();
    for seed in [0u64, 1, 5, 10] {
        let mut report = run(seed);
        for e in &mut report.events {
            e.sig = Some(kp.sign_bytes(e.hash.as_bytes()));
        }
        let back = from_jsonl(&to_jsonl(&report.events)).unwrap();
        audit::verify_chain(&back).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        verify_signatures(&back, &kp.public_hex()).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
    }
}

#[test]
fn head_file_matches_the_written_events() {
    // Mirrors what `ocx-spec run` writes and `verify` reads.
    let report = run(5);
    let text = to_jsonl(&report.events);
    let back = from_jsonl(&text).unwrap();
    let head_body = format!(
        "run_id={}\nevents={}\nhead={}\n",
        report.run_id,
        back.len(),
        back.last().unwrap().hash
    );
    assert!(head_body.contains(&report.head_hash));
}
