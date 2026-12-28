//! What apps do in the folder at the moment. Locking takes the folder away from them. So the
//! automatic lock waits while files are being copied, and the Mac does not go to sleep from
//! idleness then.

use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// An app that copies many files makes short pauses between them. After this long without any
/// data, nothing is being copied any more.
pub const QUIET: Duration = Duration::from_secs(60);
/// A piece of an offline file can take minutes on a slow connection.
pub const QUIET_DOWNLOAD: Duration = Duration::from_secs(300);

/// When data last moved: milliseconds since `start`, and one more (0: not yet). The time that the
/// Mac sleeps does not count, so a copy that sleep interrupted can go on.
pub struct Activity {
    start: Instant,
    read: AtomicU64,
    written: AtomicU64,
    offline: AtomicU64,
    /// Bytes of what is kept offline that are still being downloaded.
    left: AtomicU64,
}

/// The part of the status that is about it, in seconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
pub struct InUse {
    /// Since an app last read what is in a file. `None`: not since the vault was unlocked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_ago: Option<u64>,
    /// Since an app last changed something.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub written_ago: Option<u64>,
    /// How much of what is kept offline is still being downloaded, in bytes, and how long ago
    /// the last piece of it came.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline_left: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline_ago: Option<u64>,
}

impl Default for Activity {
    fn default() -> Activity {
        Activity {
            start: Instant::now(),
            read: AtomicU64::new(0),
            written: AtomicU64::new(0),
            offline: AtomicU64::new(0),
            left: AtomicU64::new(0),
        }
    }
}

impl Activity {
    fn now(&self) -> u64 {
        self.start.elapsed().as_millis() as u64 + 1
    }

    fn ago(&self, at: &AtomicU64) -> Option<Duration> {
        let at = at.load(Ordering::Relaxed);
        (at > 0).then(|| Duration::from_millis(self.now().saturating_sub(at)))
    }

    /// An app reads from a file called `name`. What macOS keeps for itself does not count: it
    /// looks at that whenever a window shows the folder.
    pub fn read(&self, name: &str) {
        if !locktight_core::consts::is_macos_clutter(name) {
            self.read.store(self.now(), Ordering::Relaxed);
        }
    }

    /// An app writes to `name`, or makes, moves or deletes it.
    pub fn written(&self, name: &str) {
        if !locktight_core::consts::is_macos_clutter(name) {
            self.written.store(self.now(), Ordering::Relaxed);
        }
    }

    /// So many bytes of what is kept offline are going to be downloaded.
    pub fn downloading(&self, bytes: u64) -> Downloading<'_> {
        self.left.fetch_add(bytes, Ordering::Relaxed);
        self.offline.store(self.now(), Ordering::Relaxed);
        Downloading {
            all: self,
            left: AtomicU64::new(bytes),
        }
    }

    pub fn in_use(&self) -> InUse {
        let left = self.left.load(Ordering::Relaxed);
        InUse {
            read_ago: self.ago(&self.read).map(|d| d.as_secs()),
            written_ago: self.ago(&self.written).map(|d| d.as_secs()),
            offline_left: (left > 0).then_some(left),
            offline_ago: self
                .ago(&self.offline)
                .filter(|_| left > 0)
                .map(|d| d.as_secs()),
        }
    }

    /// Whether something is being copied or downloaded.
    pub fn moving(&self) -> bool {
        let within = |at, quiet| self.ago(at).is_some_and(|d| d < quiet);
        within(&self.read, QUIET)
            || within(&self.written, QUIET)
            || self.left.load(Ordering::Relaxed) > 0 && within(&self.offline, QUIET_DOWNLOAD)
    }
}

/// One download of what is kept offline. When it ends, however it ends, nothing is left of it.
pub struct Downloading<'a> {
    all: &'a Activity,
    left: AtomicU64,
}

impl Downloading<'_> {
    /// So many bytes are done: here now, or given up.
    pub fn done(&self, bytes: u64, here: bool) {
        let was = self.left.load(Ordering::Relaxed);
        let less = bytes.min(was);
        self.left.fetch_sub(less, Ordering::Relaxed);
        self.all.left.fetch_sub(less, Ordering::Relaxed);
        if here {
            self.all.offline.store(self.all.now(), Ordering::Relaxed);
        }
    }
}

impl Drop for Downloading<'_> {
    fn drop(&mut self) {
        self.all
            .left
            .fetch_sub(*self.left.get_mut(), Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_macos_keeps_for_itself_does_not_count() {
        let a = Activity::default();
        assert_eq!(a.in_use(), InUse::default());
        a.read(".DS_Store");
        a.read("._photo.jpg");
        a.written(".DS_Store");
        assert_eq!(a.in_use(), InUse::default());
        assert!(!a.moving());
        a.read("photo.jpg");
        assert_eq!(a.in_use().read_ago, Some(0));
        assert_eq!(a.in_use().written_ago, None);
        assert!(a.moving());
        let a = Activity::default();
        a.written("photo.jpg");
        assert_eq!(a.in_use().written_ago, Some(0));
        assert!(a.moving());
    }

    #[test]
    fn it_is_over_after_a_while() {
        let ago = |s| Instant::now().checked_sub(Duration::from_secs(s)).unwrap();
        let mut a = Activity::default();
        a.read("film.mov");
        a.start = ago(59);
        assert!(a.moving());
        a.start = ago(61);
        assert_eq!(a.in_use().read_ago, Some(61));
        assert!(!a.moving());
    }

    #[test]
    fn a_download_counts_until_it_ends() {
        let mut a = Activity::default();
        let d = a.downloading(100);
        let e = a.downloading(50);
        d.done(30, true);
        assert_eq!(a.in_use().offline_left, Some(120));
        assert_eq!(a.in_use().offline_ago, Some(0));
        assert!(a.moving());
        d.done(1000, false);
        assert_eq!(a.in_use().offline_left, Some(50));
        drop((d, e));
        assert_eq!(a.in_use(), InUse::default());
        assert!(!a.moving());
        // A piece takes longer than the pauses of a copy.
        std::mem::forget(a.downloading(10));
        a.start = Instant::now()
            .checked_sub(QUIET + Duration::from_secs(9))
            .unwrap();
        assert!(a.moving());
        a.start = Instant::now()
            .checked_sub(QUIET_DOWNLOAD + Duration::from_secs(9))
            .unwrap();
        assert!(!a.moving());
    }
}
