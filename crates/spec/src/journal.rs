//! Optional durability sidecar.
//!
//! The default runner is deliberately **not** durable: events are buffered and
//! written once when the run returns. That keeps the hot path free of I/O and
//! keeps `run` byte-for-byte reproducible, which is what the rest of the
//! toolchain relies on.
//!
//! `--journal DIR` bolts durability on from the outside. Two append-only files
//! are kept next to the run's output:
//!
//! * `events.jsonl` — one sealed event per line, flushed as it is produced;
//! * `state.jsonl` — one line per finished node with its output, so a resumed
//!   run can rebuild the expression context instead of re-executing.
//!
//! `--resume DIR` reads both and skips nodes that already finished. Nothing in
//! the event schema changes: the journal is a copy of what the run produced,
//! not a second representation of it.
//!
//! Limits, stated up front:
//!
//! * A resumed run must be the **same workflow** (digest compared) with the
//!   **same seed**; otherwise the chain would mix two histories.
//! * `loop` is refused: iterations are not individually identifiable in the
//!   journal, so resuming mid-loop could silently skip work.
//! * A node that was mid-flight (no state line) is re-executed; that is the
//!   only safe default for an at-least-once system.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::audit::Event;

pub const EVENTS_FILE: &str = "events.jsonl";
pub const STATE_FILE: &str = "state.jsonl";

/// One finished node, as the resumed run needs to see it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeState {
    pub node_id: String,
    pub status: String,
    pub output: Value,
    #[serde(default)]
    pub tokens_in: u64,
    #[serde(default)]
    pub tokens_out: u64,
    #[serde(default)]
    pub cost_usd: f64,
}

pub struct Journal {
    events: File,
    state: File,
    path: PathBuf,
}

impl Journal {
    /// Open (or create) the journal in `dir`, truncating any previous run.
    pub fn create(dir: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let events = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(dir.join(EVENTS_FILE))
            .map_err(|e| format!("{}: {e}", dir.join(EVENTS_FILE).display()))?;
        let state = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(dir.join(STATE_FILE))
            .map_err(|e| format!("{}: {e}", dir.join(STATE_FILE).display()))?;
        Ok(Self {
            events,
            state,
            path: dir.to_path_buf(),
        })
    }

    /// Open an existing journal for appending (used by `--resume`).
    pub fn open(dir: &Path) -> Result<Self, String> {
        let events = OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(EVENTS_FILE))
            .map_err(|e| format!("{}: {e}", dir.join(EVENTS_FILE).display()))?;
        let state = OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(STATE_FILE))
            .map_err(|e| format!("{}: {e}", dir.join(STATE_FILE).display()))?;
        Ok(Self {
            events,
            state,
            path: dir.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append_event(&mut self, event: &Event) -> Result<(), String> {
        // One `write_all` per line: a crash can only lose the tail, never
        // corrupt a line that is already on disk.
        let mut line = serde_json::to_string(event).map_err(|e| e.to_string())?;
        line.push('\n');
        self.events
            .write_all(line.as_bytes())
            .and_then(|_| self.events.flush())
            .map_err(|e| format!("journal {}: {e}", self.path.join(EVENTS_FILE).display()))
    }

    pub fn append_state(&mut self, state: &NodeState) -> Result<(), String> {
        let mut line = serde_json::to_string(state).map_err(|e| e.to_string())?;
        line.push('\n');
        self.state
            .write_all(line.as_bytes())
            .and_then(|_| self.state.flush())
            .map_err(|e| format!("journal {}: {e}", self.path.join(STATE_FILE).display()))
    }
}

/// What a resumed run needs from disk before it starts.
pub struct Resumed {
    pub events: Vec<Event>,
    pub outputs: BTreeMap<String, Value>,
    pub terminals: Vec<String>,
    pub spent: f64,
    pub completed: Vec<String>,
}

pub fn load(dir: &Path, expect_digest: &str) -> Result<Resumed, String> {
    let events_path = dir.join(EVENTS_FILE);
    let text = std::fs::read_to_string(&events_path)
        .map_err(|e| format!("{}: {e}", events_path.display()))?;
    if text.trim().is_empty() {
        return Err(format!(
            "{} is empty; nothing to resume",
            events_path.display()
        ));
    }
    let events = crate::audit::from_jsonl(&text)?;

    if let Some(first) = events.first() {
        if first.workflow_digest != expect_digest {
            return Err(format!(
                "journal belongs to workflow {} ({}), not the one being resumed; \
                 resuming would splice two histories into one chain",
                first.workflow_id, first.workflow_digest
            ));
        }
    }
    // The prefix must itself be a valid chain, otherwise resuming would
    // launder a corrupted file into a "complete" record.
    crate::audit::verify_chain(&events)?;

    let mut outputs = BTreeMap::new();
    let mut terminals = Vec::new();
    let mut completed = Vec::new();
    let mut spent = 0.0f64;

    if let Ok(state_text) = std::fs::read_to_string(dir.join(STATE_FILE)) {
        for line in state_text.lines().filter(|l| !l.trim().is_empty()) {
            let st: NodeState = serde_json::from_str(line)
                .map_err(|e| format!("{}: {e}", dir.join(STATE_FILE).display()))?;
            spent += st.cost_usd;
            if st.status.starts_with("terminal:") {
                terminals.push(st.node_id.clone());
            }
            completed.push(st.node_id.clone());
            outputs.insert(st.node_id, st.output);
        }
    }

    Ok(Resumed {
        events,
        outputs,
        terminals,
        spent,
        completed,
    })
}
