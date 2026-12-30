//! WebDAV locks, for clients that change a file only while they hold a lock on it. Finder is one.
//!
//! They live in memory and end on their own after ten minutes. They count for everyone who comes
//! through sharing, also through another share with the same folder in it. They do not count for
//! this Mac: its owner can always change a file in Finder.

use crate::{Result, ShareError};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_LOCKS: usize = 1000;
pub const LONGEST: Duration = Duration::from_secs(600);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lock {
    /// The vault path.
    pub path: String,
    /// It holds for everything below too.
    pub deep: bool,
    pub token: String,
    pub share_id: String,
    pub until: Instant,
}

/// What somebody wants to do to a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Touch {
    /// Change what is in it.
    Contents,
    /// Add it to its folder.
    Add,
    /// Take it away with everything in it.
    Remove,
}

#[derive(Default)]
pub struct LockTable {
    locks: Mutex<Vec<Lock>>,
}

pub(crate) fn below(path: &str, above: &str) -> bool {
    match path.strip_prefix(above.trim_end_matches('/')) {
        Some(rest) => rest.len() > 1 && rest.starts_with('/'),
        None => false,
    }
}

fn parent(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some(("", _)) | None => "/",
        Some((p, _)) => p,
    }
}

impl Lock {
    fn covers(&self, path: &str) -> bool {
        self.path == path || (self.deep && below(path, &self.path))
    }

    /// Seconds until it ends.
    pub fn seconds(&self) -> u64 {
        self.until
            .saturating_duration_since(Instant::now())
            .as_secs()
            + 1
    }
}

fn new_token() -> Result<String> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).map_err(|e| ShareError::Crypto(e.to_string()))?;
    // A random UUID (RFC 9562, version 4).
    raw[6] = raw[6] & 0x0f | 0x40;
    raw[8] = raw[8] & 0x3f | 0x80;
    let h = hex::encode(raw);
    Ok(format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

impl LockTable {
    fn valid(&self) -> std::sync::MutexGuard<'_, Vec<Lock>> {
        let mut g = self.locks.lock().unwrap();
        let now = Instant::now();
        g.retain(|l| l.until > now);
        g
    }

    pub fn is_empty(&self) -> bool {
        self.locks.lock().unwrap().is_empty()
    }

    pub fn acquire(&self, share_id: &str, path: &str, deep: bool, time: Duration) -> Result<Lock> {
        let mut g = self.valid();
        if g.iter()
            .any(|l| l.covers(path) || (deep && below(&l.path, path)))
        {
            return Err(ShareError::Locked("another client has a lock on it".into()));
        }
        if g.len() >= MAX_LOCKS {
            return Err(ShareError::Locked("there are too many locks".into()));
        }
        let lock = Lock {
            path: path.to_string(),
            deep,
            token: new_token()?,
            share_id: share_id.to_string(),
            until: Instant::now() + time.min(LONGEST),
        };
        g.push(lock.clone());
        Ok(lock)
    }

    /// Let a lock last longer.
    pub fn refresh(
        &self,
        share_id: &str,
        path: &str,
        tokens: &[String],
        time: Duration,
    ) -> Option<Lock> {
        let mut g = self.valid();
        let lock = g
            .iter_mut()
            .find(|l| l.share_id == share_id && l.covers(path) && tokens.contains(&l.token))?;
        lock.until = Instant::now() + time.min(LONGEST);
        Some(lock.clone())
    }

    /// Returns whether there was such a lock.
    pub fn release(&self, share_id: &str, path: &str, token: &str) -> bool {
        let mut g = self.valid();
        let before = g.len();
        g.retain(|l| !(l.share_id == share_id && l.token == token && l.covers(path)));
        g.len() < before
    }

    /// An error if somebody else has a lock that forbids this. `tokens` are the locks that the
    /// client says it has.
    pub fn check(&self, path: &str, touch: Touch, tokens: &[String]) -> Result<()> {
        let folder = parent(path);
        let stands_in_the_way = |l: &Lock| {
            !tokens.contains(&l.token)
                && (l.covers(path)
                    || (touch != Touch::Contents && l.path == folder)
                    || (touch == Touch::Remove && below(&l.path, path)))
        };
        match self.valid().iter().any(stands_in_the_way) {
            true => Err(ShareError::Locked("another client has a lock on it".into())),
            false => Ok(()),
        }
    }

    /// Does a client that shows this token have its way with `path`? It does not if somebody else
    /// has a lock there. A lock that has run out while nobody else took one is as good as valid:
    /// a Mac that was asleep would lose what it wants to save otherwise.
    pub fn accepts(&self, path: &str, token: &str) -> bool {
        let g = self.valid();
        let mut there = g.iter().filter(|l| l.covers(path)).peekable();
        match there.peek() {
            Some(_) => there.any(|l| l.token == token),
            None => token.starts_with("urn:uuid:"),
        }
    }

    /// The locks that hold for `path`.
    pub fn on(&self, path: &str) -> Vec<Lock> {
        let g = self.valid();
        g.iter().filter(|l| l.covers(path)).cloned().collect()
    }

    /// `path` is not there any more, or is something else now.
    pub fn forget(&self, path: &str) {
        self.valid()
            .retain(|l| l.path != path && !below(&l.path, path));
    }

    /// A share was switched off or changed.
    pub fn forget_share(&self, share_id: &str) {
        self.valid().retain(|l| l.share_id != share_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_lock_is_refused_and_a_refresh_keeps_the_token() {
        let t = LockTable::default();
        let a = t.acquire("s", "/a/b.txt", false, LONGEST).unwrap();
        assert!(a.token.starts_with("urn:uuid:") && a.token.len() == 45);
        assert!(t.acquire("s", "/a/b.txt", false, LONGEST).is_err());
        assert!(t.acquire("other", "/a/b.txt", false, LONGEST).is_err());
        assert!(t.acquire("s", "/a", true, LONGEST).is_err());
        // The folder alone, and a name that only begins the same.
        t.acquire("s", "/a", false, LONGEST).unwrap();
        t.acquire("s", "/a/b.txt.bak", false, LONGEST).unwrap();

        let mine = [a.token.clone()];
        let more = t.refresh("s", "/a/b.txt", &mine, LONGEST).unwrap();
        assert_eq!(more.token, a.token);
        assert_eq!(t.refresh("other", "/a/b.txt", &mine, LONGEST), None);
        assert_eq!(t.refresh("s", "/a/b.txt", &[], LONGEST), None);

        assert!(!t.release("s", "/a/b.txt", "urn:uuid:nothing"));
        assert!(!t.release("other", "/a/b.txt", &a.token));
        assert!(t.release("s", "/a/b.txt", &a.token));
        t.acquire("s", "/a/b.txt", false, LONGEST).unwrap();
    }

    #[test]
    fn locks_forbid_what_they_should() {
        let t = LockTable::default();
        let l = t.acquire("s", "/a/dir", true, LONGEST).unwrap();
        let mine = [l.token.clone()];
        for (path, touch, free) in [
            ("/a/dir/x", Touch::Contents, false),
            ("/a/dir/x", Touch::Add, false),
            ("/a/dir/deep/x", Touch::Remove, false),
            ("/a/dir", Touch::Remove, false),
            ("/a", Touch::Remove, false),
            ("/a", Touch::Contents, true),
            ("/a/other", Touch::Add, true),
            ("/a/dirx", Touch::Remove, true),
        ] {
            assert_eq!(t.check(path, touch, &[]).is_ok(), free, "{path} {touch:?}");
            assert!(t.check(path, touch, &mine).is_ok(), "{path} {touch:?}");
        }
        t.forget("/a");
        assert!(t.is_empty());
        // Not deep: only what belongs to the folder itself.
        t.acquire("s", "/a/dir", false, LONGEST).unwrap();
        assert!(t.check("/a/dir/x", Touch::Contents, &[]).is_ok());
        assert!(t.check("/a/dir/x", Touch::Add, &[]).is_err());
        assert!(t.check("/a/dir/x", Touch::Remove, &[]).is_err());
        t.forget_share("s");
        assert!(t.is_empty());
    }

    #[test]
    fn locks_end_on_their_own() {
        let t = LockTable::default();
        let l = t.acquire("s", "/a", false, Duration::ZERO).unwrap();
        assert!(t.on("/a").is_empty());
        assert!(t.check("/a", Touch::Contents, &[]).is_ok());
        assert!(t.accepts("/a", &l.token));
        // Now somebody else has one.
        let other = t.acquire("s", "/a", false, LONGEST).unwrap();
        assert!(!t.accepts("/a", &l.token) && t.accepts("/a", &other.token));
    }

    #[test]
    fn there_can_only_be_so_many() {
        let t = LockTable::default();
        for n in 0..MAX_LOCKS {
            t.acquire("s", &format!("/{n}"), false, LONGEST).unwrap();
        }
        assert!(t.acquire("s", "/more", false, LONGEST).is_err());
    }
}
