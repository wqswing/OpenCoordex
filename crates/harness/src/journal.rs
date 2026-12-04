//! Durable record of finished cases: crash recovery without a scheduler.
//!
//! One JSON object per line in `<dir>/cases.jsonl`, appended as each case
//! finishes. A re-run loads the finished case ids and skips them, so a suite
//! killed at case 400 of 500 resumes at 401 instead of restarting.
//!
//! Deliberately boring: no database, no server, no lock file. Two processes
//! appending to the same journal would interleave lines but never corrupt one
//! — still, one writer per directory is the supported shape.

use crate::schema::TestCaseResult;
use std::collections::HashSet;
use std::path::Path;

pub const JOURNAL_FILE: &str = "cases.jsonl";

pub fn append(dir: &Path, result: &TestCaseResult) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let mut line = serde_json::to_string(result).unwrap_or_else(|_| "{}".to_string());
    line.push('\n');
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(JOURNAL_FILE))?;
    file.write_all(line.as_bytes())?;
    file.flush()
}

/// Case ids with a finished record (`Passed`, `Failed`, `Timeout` or
/// `Error` — anything but "never ran"). Malformed lines are ignored rather
/// than failing the whole resume: a half-written tail line from a kill -9 must
/// not block recovery of the other 499 cases.
pub fn load_completed(dir: &Path) -> HashSet<String> {
    let mut done = HashSet::new();
    let Ok(text) = std::fs::read_to_string(dir.join(JOURNAL_FILE)) else {
        return done;
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(line) {
            if let Some(id) = value.get("test_case_id").and_then(|v| v.as_str()) {
                done.insert(id.to_string());
            }
        }
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::RunStatus;

    fn result(id: &str) -> TestCaseResult {
        TestCaseResult {
            test_case_id: id.to_string(),
            name: id.to_string(),
            status: RunStatus::Passed,
            actual_output: "ok".to_string(),
            steps: 1,
            latency_ms: 1,
            tokens_used: 30,
            history: Vec::new(),
            failure_reason: None,
            score: None,
            mocked: true,
            self_judged: None,
        }
    }

    #[test]
    fn append_then_resume_skips_finished_cases() {
        let dir = std::env::temp_dir().join(format!("harness-journal-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        append(&dir, &result("a")).unwrap();
        append(&dir, &result("b")).unwrap();
        // A torn tail line must not break the resume.
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join(JOURNAL_FILE))
            .unwrap();
        f.write_all(b"{\"test_case_id\": \"c").unwrap();

        let done = load_completed(&dir);
        assert!(done.contains("a") && done.contains("b"));
        assert!(!done.contains("c"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_journal_means_nothing_completed() {
        let dir =
            std::env::temp_dir().join(format!("harness-journal-missing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(load_completed(&dir).is_empty());
    }
}
