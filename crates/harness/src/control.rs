//! Run control: pause and cancel at case boundaries.
//!
//! A run is never killed mid-LLM-call. `RunControl` is checked before each
//! case starts: paused runs wait, cancelled runs stop spawning. In-flight
//! cases always finish — at-least-once, never "probably done".

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::Notify;

/// Shared handle consulted at every case boundary. Cheap to clone, safe to
/// share across the dispatcher, the workers and the HTTP layer.
#[derive(Debug, Default)]
pub struct RunControl {
    paused: AtomicBool,
    cancelled: AtomicBool,
    changed: Notify,
}

impl RunControl {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            paused: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
            changed: Notify::new(),
        })
    }

    pub fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
        self.changed.notify_waiters();
    }

    pub fn resume(&self) {
        self.paused.store(false, Ordering::SeqCst);
        self.changed.notify_waiters();
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        // Wake paused waiters so a paused-then-cancelled run actually stops.
        self.changed.notify_waiters();
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// Block while paused. Returns `true` if the run was cancelled while
    /// waiting — the caller must stop, not run another case.
    pub async fn wait_if_paused(&self) -> bool {
        loop {
            if self.is_cancelled() {
                return true;
            }
            if !self.is_paused() {
                return false;
            }
            self.changed.notified().await;
        }
    }
}
