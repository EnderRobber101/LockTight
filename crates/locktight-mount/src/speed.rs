//! Internet speed modes: how hard LockTight uses the connection.
//!
//! | Mode | Downloads at once | Uploads at once | Read-ahead | Cache |
//! |---|---|---|---|---|
//! | Slow | 2 | 1 (streamed, no spool) | none | kept until full |
//! | Normal | 4 | 2 | grows to 64 MiB | idle pages leave after 7 days |
//! | Fast | 16 | 8 | grows to 256 MiB | idle pages leave after 7 days |
//!
//! Fast is meant to fill a 1 Gbps line: Google serves each connection at a limited rate, so
//! speed comes from many connections at once (like rclone's `--transfers` and
//! `--multi-thread-streams`). Uploads in parallel need finished blobs to wait somewhere while
//! the next one is packed: an encrypted spool on this Mac of up to `uploads + 1` blobs.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Speed {
    Slow,
    Normal,
    Fast,
}

impl Speed {
    /// `standard` is the old name of Normal.
    pub fn parse(s: &str) -> Option<Speed> {
        match s {
            "slow" => Some(Speed::Slow),
            "normal" | "standard" => Some(Speed::Normal),
            "fast" => Some(Speed::Fast),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Speed::Slow => "slow",
            Speed::Normal => "normal",
            Speed::Fast => "fast",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Speed::Slow => "Slow Internet",
            Speed::Normal => "Normal",
            Speed::Fast => "Fast",
        }
    }

    /// Download requests at once.
    pub fn downloads(self) -> usize {
        match self {
            Speed::Slow => 2,
            Speed::Normal => 4,
            Speed::Fast => 16,
        }
    }

    /// Blob uploads at once.
    pub fn uploads(self) -> usize {
        match self {
            Speed::Slow => 1,
            Speed::Normal => 2,
            Speed::Fast => 8,
        }
    }

    fn code(self) -> usize {
        self as usize
    }

    fn from_code(c: usize) -> Speed {
        match c {
            0 => Speed::Slow,
            2 => Speed::Fast,
            _ => Speed::Normal,
        }
    }
}

/// A speed shared between threads.
pub struct SpeedCell(AtomicUsize);

impl SpeedCell {
    pub fn new(s: Speed) -> Self {
        SpeedCell(AtomicUsize::new(s.code()))
    }
    pub fn get(&self) -> Speed {
        Speed::from_code(self.0.load(Ordering::Relaxed))
    }
    pub fn set(&self, s: Speed) {
        self.0.store(s.code(), Ordering::Relaxed);
    }
}

/// A limit on work running at once that can be changed while work runs: lowering it lets
/// running work finish and holds back new work until it fits.
pub struct Limiter {
    active: Mutex<usize>,
    limit: AtomicUsize,
    notify: tokio::sync::Notify,
}

pub struct LimitGuard<'a>(&'a Limiter);

/// A [`LimitGuard`] that can move into a spawned task.
pub struct OwnedLimitGuard(std::sync::Arc<Limiter>);

impl Limiter {
    pub fn new(limit: usize) -> Self {
        Limiter {
            active: Mutex::new(0),
            limit: AtomicUsize::new(limit.max(1)),
            notify: tokio::sync::Notify::new(),
        }
    }

    pub fn limit(&self) -> usize {
        self.limit.load(Ordering::Relaxed)
    }

    pub fn set(&self, limit: usize) {
        self.limit.store(limit.max(1), Ordering::Relaxed);
        self.notify.notify_waiters();
    }

    pub async fn acquire(&self) -> LimitGuard<'_> {
        loop {
            // Created before the check, so a release in between is not missed.
            let notified = self.notify.notified();
            {
                let mut a = self.active.lock().unwrap();
                if *a < self.limit() {
                    *a += 1;
                    return LimitGuard(self);
                }
            }
            notified.await;
        }
    }
}

impl Limiter {
    pub async fn acquire_owned(self: std::sync::Arc<Self>) -> OwnedLimitGuard {
        std::mem::forget(self.acquire().await);
        OwnedLimitGuard(self)
    }

    fn release(&self) {
        *self.active.lock().unwrap() -= 1;
        self.notify.notify_waiters();
    }
}

impl Drop for LimitGuard<'_> {
    fn drop(&mut self) {
        self.0.release();
    }
}

impl Drop for OwnedLimitGuard {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_limit_holds_and_can_change_while_work_runs() {
        let l = Arc::new(Limiter::new(3));
        let now = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let run = |n: usize| {
            let mut v = Vec::new();
            for _ in 0..n {
                let (l, now, peak) = (l.clone(), now.clone(), peak.clone());
                v.push(tokio::spawn(async move {
                    let _g = l.acquire().await;
                    let c = now.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(c, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    now.fetch_sub(1, Ordering::SeqCst);
                }));
            }
            v
        };
        for t in run(20) {
            t.await.unwrap();
        }
        assert_eq!(peak.load(Ordering::SeqCst), 3);
        peak.store(0, Ordering::SeqCst);
        l.set(8);
        for t in run(40) {
            t.await.unwrap();
        }
        assert_eq!(peak.load(Ordering::SeqCst), 8);
        peak.store(0, Ordering::SeqCst);
        l.set(1);
        for t in run(5) {
            t.await.unwrap();
        }
        assert_eq!(peak.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn names_round_trip() {
        for s in [Speed::Slow, Speed::Normal, Speed::Fast] {
            assert_eq!(Speed::parse(s.as_str()), Some(s));
            let c = SpeedCell::new(s);
            assert_eq!(c.get(), s);
        }
        assert_eq!(Speed::parse("standard"), Some(Speed::Normal));
        assert!(Speed::Fast.downloads() >= 16 && Speed::Fast.uploads() >= 8);
    }
}
