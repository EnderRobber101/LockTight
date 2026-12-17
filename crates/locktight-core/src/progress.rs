//! Lock-free progress counters shared between the engine and a UI (CLI ticker, later SwiftUI).

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Default)]
pub struct Progress {
    pub bytes_read: AtomicU64,
    pub bytes_uploaded: AtomicU64,
    pub bytes_downloaded: AtomicU64,
    pub files_done: AtomicU64,
    pub total_bytes: AtomicU64,
    pub total_files: AtomicU64,
    phase: Mutex<String>,
}

impl Progress {
    pub fn set_phase(&self, p: impl Into<String>) {
        *self.phase.lock().unwrap() = p.into();
    }
    pub fn phase(&self) -> String {
        self.phase.lock().unwrap().clone()
    }
    pub fn add(counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, Ordering::Relaxed);
    }
    pub fn get(counter: &AtomicU64) -> u64 {
        counter.load(Ordering::Relaxed)
    }
    pub fn reset(&self) {
        for c in [
            &self.bytes_read,
            &self.bytes_uploaded,
            &self.bytes_downloaded,
            &self.files_done,
            &self.total_bytes,
            &self.total_files,
        ] {
            c.store(0, Ordering::Relaxed);
        }
    }
}
