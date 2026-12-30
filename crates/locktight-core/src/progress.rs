//! Lock-free progress counters shared between the engine and a UI, and the pause and stop
//! switch of a running upload.

use crate::backend::RetryPolicy;
use crate::error::{Error, Result};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::sync::watch;

#[derive(Default)]
pub struct Progress {
    pub bytes_read: AtomicU64,
    pub bytes_uploaded: AtomicU64,
    pub bytes_downloaded: AtomicU64,
    pub files_done: AtomicU64,
    pub total_bytes: AtomicU64,
    pub total_files: AtomicU64,
    phase: Mutex<String>,
    pub control: JobControl,
    /// Someone waits for the newest file list while a long job has the vault. A check looks for it
    /// before its next blob, and clears this when that is done.
    pub newer_list_wanted: AtomicBool,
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
    pub fn sub(counter: &AtomicU64, n: u64) {
        let mut now = counter.load(Ordering::Relaxed);
        while let Err(v) = counter.compare_exchange_weak(
            now,
            now.saturating_sub(n),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            now = v;
        }
    }
    pub fn get(counter: &AtomicU64) -> u64 {
        counter.load(Ordering::Relaxed)
    }
    /// Zero the counters. The pause and stop switch keeps its state.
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Wish {
    #[default]
    Run,
    Pause,
    Stop,
}

#[derive(Clone, Copy, Debug, Default)]
struct Switch {
    /// A job that can be paused and stopped is running.
    open: bool,
    /// It is past the point of no return, and has not ended yet.
    closed: bool,
    wish: Wish,
}

/// Pause, continue and stop for one running upload.
///
/// Whoever runs the job calls [`JobControl::open`] first and [`JobControl::end`] after it. The
/// upload code calls [`JobControl::checkpoint`] before each piece, so a pause takes effect when
/// the pieces being sent have arrived; a stop interrupts them. Just before the vault records the
/// new files it calls [`JobControl::close`], and from then on the job can only finish. While the
/// switch is closed (every other job, and the command line) checkpoints do nothing.
pub struct JobControl {
    state: watch::Sender<Switch>,
    sending: AtomicU64,
}

impl Default for JobControl {
    fn default() -> Self {
        JobControl {
            state: watch::Sender::new(Switch::default()),
            sending: AtomicU64::new(0),
        }
    }
}

/// One piece on its way to storage.
pub struct Sending<'a>(&'a JobControl);

impl Drop for Sending<'_> {
    fn drop(&mut self) {
        self.0.sending.fetch_sub(1, Ordering::SeqCst);
    }
}

impl JobControl {
    pub fn open(&self) {
        self.state.send_replace(Switch {
            open: true,
            ..Switch::default()
        });
        crate::power::set_paused(false);
    }

    pub fn end(&self) {
        self.state.send_replace(Switch::default());
        crate::power::set_paused(false);
    }

    fn set(&self, wish: Wish) -> bool {
        let done = self.state.send_if_modified(|s| {
            // A stop is final: nothing un-stops a job.
            if !s.open || s.wish == Wish::Stop {
                return false;
            }
            s.wish = wish;
            true
        });
        if done {
            crate::power::set_paused(wish == Wish::Pause);
        }
        done
    }

    /// Ask the job to pause. False if there is none, or it is past the point of stopping.
    pub fn pause(&self) -> bool {
        self.set(Wish::Pause)
    }

    pub fn resume(&self) -> bool {
        self.set(Wish::Run)
    }

    pub fn stop(&self) -> bool {
        self.set(Wish::Stop)
    }

    /// Whether pausing and stopping are possible right now.
    pub fn is_open(&self) -> bool {
        self.state.borrow().open
    }

    pub fn pause_requested(&self) -> bool {
        self.state.borrow().wish == Wish::Pause
    }

    /// Paused, with nothing left on its way.
    pub fn is_paused(&self) -> bool {
        self.pause_requested() && self.sending.load(Ordering::SeqCst) == 0
    }

    pub fn is_stopping(&self) -> bool {
        self.state.borrow().wish == Wish::Stop
    }

    /// Past [`JobControl::close`], until the job has ended.
    pub fn is_finishing(&self) -> bool {
        self.state.borrow().closed
    }

    /// Wait here while the job is paused. `Error::Cancelled` once it is stopped.
    pub async fn checkpoint(&self) -> Result<()> {
        if self.state.borrow().wish == Wish::Run {
            return Ok(());
        }
        let mut rx = self.state.subscribe();
        let wish = rx
            .wait_for(|s| s.wish != Wish::Pause)
            .await
            .map(|s| s.wish)
            .unwrap_or_default();
        match wish {
            Wish::Stop => Err(Error::Cancelled),
            _ => Ok(()),
        }
    }

    /// Resolves when the job is stopped (never, otherwise).
    pub async fn stopped(&self) {
        let mut rx = self.state.subscribe();
        let _ = rx.wait_for(|s| s.wish == Wish::Stop).await;
    }

    /// Run `f`, giving it up as soon as the job is stopped.
    pub async fn unless_stopped<T>(&self, f: impl Future<Output = Result<T>>) -> Result<T> {
        tokio::select! {
            biased;
            _ = self.stopped() => Err(Error::Cancelled),
            r = f => r,
        }
    }

    /// Run `f` to its end even if the job is stopped, unless storage is out of reach (no
    /// connection, or Google refuses the sign-in): giving up
    /// on the last piece of a file, or on the vault's lock, could leave it behind in storage.
    pub async fn unless_stopped_offline<T>(&self, f: impl Future<Output = Result<T>>) -> Result<T> {
        let give_up = async {
            self.stopped().await;
            while !crate::backend::cut_off() {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            }
        };
        tokio::select! {
            biased;
            _ = give_up => Err(Error::Cancelled),
            r = f => r,
        }
    }

    /// The point of no return: waits out a pause, fails if the job was stopped, and otherwise
    /// refuses every later pause or stop.
    pub async fn close(&self) -> Result<()> {
        loop {
            self.checkpoint().await?;
            let mut closed = false;
            self.state.send_if_modified(|s| {
                closed = s.wish == Wish::Run;
                if closed {
                    s.open = false;
                    s.closed = true;
                }
                closed
            });
            if closed {
                return Ok(());
            }
        }
    }

    /// `policy` for a step of this job. While the job can be stopped by a person, it waits for
    /// a lost connection or a new Google sign-in as long as it takes, and then goes on where
    /// it was; otherwise it gives up when `policy` says so.
    pub fn policy(&self, policy: RetryPolicy) -> RetryPolicy {
        if self.is_open() {
            policy.patient()
        } else {
            policy
        }
    }

    /// Mark one piece as on its way, until the guard is dropped.
    pub fn sending(&self) -> Sending<'_> {
        self.sending.fetch_add(1, Ordering::SeqCst);
        Sending(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn pause_waits_stop_is_final_and_close_is_the_last_chance() {
        let c = Arc::new(JobControl::default());
        // No job: nothing to pause, and checkpoints pass.
        assert!(!c.pause() && !c.stop());
        c.checkpoint().await.unwrap();
        c.close().await.unwrap();

        c.open();
        assert!(c.pause());
        let s = c.sending();
        assert!(
            c.pause_requested() && !c.is_paused(),
            "a piece is on its way"
        );
        drop(s);
        assert!(c.is_paused());
        let w = tokio::spawn({
            let c = c.clone();
            async move { c.checkpoint().await }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!w.is_finished());
        assert!(c.resume());
        w.await.unwrap().unwrap();

        // Closing waits for a pause to end, then refuses pause and stop.
        c.pause();
        let w = tokio::spawn({
            let c = c.clone();
            async move { c.close().await }
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(!w.is_finished());
        c.resume();
        w.await.unwrap().unwrap();
        assert!(!c.pause() && !c.stop() && !c.is_open() && c.is_finishing());
        c.end();
        assert!(!c.is_finishing());

        // A stop ends a pause, cannot be taken back, and wins over close.
        c.open();
        c.pause();
        assert!(c.stop());
        assert!(!c.resume());
        assert!(matches!(c.checkpoint().await, Err(Error::Cancelled)));
        assert!(matches!(c.close().await, Err(Error::Cancelled)));
        assert!(c.is_stopping() && !c.is_finishing());
        let r = c
            .unless_stopped(async {
                std::future::pending::<()>().await;
                Ok(())
            })
            .await;
        assert!(matches!(r, Err(Error::Cancelled)));
        c.end();
        assert!(!c.is_stopping());
    }
}
