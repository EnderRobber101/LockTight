//! The small files that macOS makes for itself: `._name` with the tags of `name`, `.DS_Store` and
//! the like. They never reach the vault, but a Mac has to find them for a while.
//!
//! A Mac that copies a file with tags makes a `._` file, and sometimes reads it again right after
//! that. If it is gone by then, the whole copy ends with an error. So these files are held in memory
//! until nobody has used them for ten minutes. Lists do not show them.

use crate::fs::{EntryKind, EntryMeta};
use crate::locks::below;
use crate::tracker::unix_now;
use bytes::Bytes;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, UNIX_EPOCH};

/// A bigger one is taken, and not held.
pub const LARGEST: usize = 1024 * 1024;
/// All of them together.
const TOTAL: usize = 8 * 1024 * 1024;
const MOST: usize = 4096;
const LONGEST: Duration = Duration::from_secs(600);

/// What it needs in memory.
fn weight(path: &str, item: &Item) -> usize {
    path.len() + item.data.len()
}

struct Item {
    data: Bytes,
    mtime: i64,
    /// The number of the change that made it.
    no: u64,
    used: Instant,
}

#[derive(Default)]
struct Items {
    /// By vault path.
    all: HashMap<String, Item>,
    bytes: usize,
    changes: u64,
}

impl Items {
    fn take(&mut self, path: &str) -> Option<Item> {
        let item = self.all.remove(path)?;
        self.bytes -= weight(path, &item);
        Some(item)
    }

    /// Returns whether there was none at this path.
    fn put(&mut self, path: &str, item: Item) -> bool {
        let old = self.take(path);
        self.bytes += weight(path, &item);
        self.all.insert(path.to_string(), item);
        old.is_none()
    }

    /// The one at this path is used now.
    fn get(&mut self, path: &str) -> Option<&Item> {
        let now = Instant::now();
        if now.duration_since(self.all.get(path)?.used) > LONGEST {
            self.take(path);
        }
        let item = self.all.get_mut(path)?;
        item.used = now;
        Some(item)
    }

    fn take_all(&mut self, which: impl Fn(&str, &Item) -> bool) -> Vec<(String, Item)> {
        let all = self.all.iter().filter(|(p, i)| which(p, i));
        let paths: Vec<String> = all.map(|(p, _)| p.clone()).collect();
        let take = |p: String| self.take(&p).map(|i| (p, i));
        paths.into_iter().filter_map(take).collect()
    }
}

pub struct Clutter {
    /// Another one after every start, because changes are only numbered while sharing is on.
    session: u64,
    items: Mutex<Items>,
}

impl Default for Clutter {
    fn default() -> Clutter {
        Clutter {
            session: UNIX_EPOCH.elapsed().map_or(0, |t| t.as_nanos() as u64),
            items: Mutex::default(),
        }
    }
}

impl Clutter {
    fn items(&self) -> MutexGuard<'_, Items> {
        self.items.lock().unwrap()
    }

    fn etag(&self, item: &Item) -> String {
        format!("\"m{:x}-{:x}\"", self.session, item.no)
    }

    pub fn meta(&self, path: &str) -> Option<EntryMeta> {
        let mut items = self.items();
        let item = items.get(path)?;
        Some(EntryMeta {
            name: path.rsplit('/').next().unwrap_or_default().to_string(),
            kind: EntryKind::File,
            size: item.data.len() as u64,
            mtime: item.mtime,
            etag: self.etag(item),
        })
    }

    pub fn data(&self, path: &str) -> Option<Bytes> {
        self.items().get(path).map(|i| i.data.clone())
    }

    /// A part of the one that `etag` stands for.
    pub fn read(&self, path: &str, etag: &str, offset: u64, len: u64) -> Option<Bytes> {
        let mut items = self.items();
        let item = items.get(path).filter(|i| self.etag(i) == etag)?;
        let at = |n: u64| usize::try_from(n).map_or(item.data.len(), |n| n.min(item.data.len()));
        let (from, to) = (at(offset), at(offset.saturating_add(len)));
        Some(item.data.slice(from..to))
    }

    /// `None`: it is too big, and then there is none any more. Returns whether there was none.
    pub fn put(&self, path: &str, data: Option<Bytes>) -> bool {
        let mut items = self.items();
        let Some(data) = data.filter(|d| d.len() <= LARGEST) else {
            return items.take(path).is_none();
        };
        items.changes += 1;
        let item = Item {
            // Not a view into a bigger buffer of the connection.
            data: Bytes::copy_from_slice(&data),
            mtime: unix_now(),
            no: items.changes,
            used: Instant::now(),
        };
        let new = items.put(path, item);
        while items.bytes > TOTAL || items.all.len() > MOST {
            let oldest = items.all.iter().min_by_key(|(_, i)| (i.used, i.no));
            let Some(path) = oldest.map(|(p, _)| p.clone()) else {
                break;
            };
            items.take(&path);
        }
        new
    }

    pub fn remove(&self, path: &str) {
        self.items().take(path);
    }

    /// Returns whether there was none at the new place.
    pub fn rename(&self, from: &str, to: &str) -> bool {
        let mut items = self.items();
        match items.take(from) {
            Some(item) => items.put(to, item),
            None => items.take(to).is_none(),
        }
    }

    /// The file or folder `path` is deleted, and so is everything that belongs to it.
    pub fn deleted(&self, path: &str) {
        let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
        let companion = format!("{dir}/._{name}");
        self.items()
            .take_all(|p, _| p == companion || below(p, path));
    }

    /// The folder `from` is `to` now. (A Mac moves the `._` file of a file by itself.)
    pub fn moved(&self, from: &str, to: &str) {
        let mut items = self.items();
        for (path, item) in items.take_all(|p, _| below(p, from)) {
            items.put(&format!("{to}{}", &path[from.len()..]), item);
        }
    }

    /// Give back the memory of those that nobody uses any more.
    pub fn tidy(&self) {
        self.tidy_at(Instant::now());
    }

    fn tidy_at(&self, now: Instant) {
        self.items()
            .take_all(|_, i| now.saturating_duration_since(i.used) > LONGEST);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn some(len: usize) -> Option<Bytes> {
        Some(Bytes::from(vec![7; len]))
    }

    fn held(c: &Clutter) -> (usize, usize) {
        let items = c.items();
        let all: usize = items.all.iter().map(|(p, i)| weight(p, i)).sum();
        assert_eq!(items.bytes, all);
        assert!(all <= TOTAL);
        let data = items.all.values().map(|i| i.data.len());
        (items.all.len(), data.sum())
    }

    #[test]
    fn what_was_put_there_is_there() {
        let c = Clutter::default();
        assert!(c.put("/a/._x", some(0)));
        let first = c.meta("/a/._x").unwrap();
        assert_eq!((first.name.as_str(), first.size), ("._x", 0));
        assert!(!c.put("/a/._x", Some(Bytes::from_static(b"tags"))));
        let second = c.meta("/a/._x").unwrap();
        assert_eq!(second.size, 4);
        assert_ne!(first.etag, second.etag);
        let read = |etag: &str, at, len| c.read("/a/._x", etag, at, len);
        assert_eq!(read(&second.etag, 1, 2).unwrap(), "ag");
        assert_eq!(read(&second.etag, 3, u64::MAX).unwrap(), "s");
        assert_eq!(read(&second.etag, 9, 1).unwrap(), "");
        assert_eq!(read(&first.etag, 0, 4), None);
        assert_eq!(c.data("/a/._x").unwrap(), "tags");
        c.remove("/a/._x");
        assert_eq!((c.meta("/a/._x"), held(&c)), (None, (0, 0)));
    }

    #[test]
    fn they_go_with_what_they_belong_to() {
        let c = Clutter::default();
        for path in ["/a/._x", "/a/._xy", "/a/x/._in", "/a/x/y/._deep", "/._a"] {
            c.put(path, Some(Bytes::from(path.to_string())));
        }
        c.moved("/a/x", "/b/new");
        assert_eq!(c.data("/b/new/y/._deep").unwrap(), "/a/x/y/._deep");
        assert_eq!(c.data("/a/x/._in"), None);
        c.deleted("/a/x");
        assert_eq!(c.data("/a/._x"), None);
        assert!(c.data("/a/._xy").is_some());
        c.deleted("/b/new");
        assert_eq!(held(&c).0, 2);
        c.deleted("/a");
        assert_eq!(held(&c), (0, 0));

        c.put("/a/._1", some(1));
        c.put("/a/._2", some(2));
        assert!(!c.rename("/a/._1", "/a/._2"));
        assert_eq!((c.meta("/a/._2").unwrap().size, held(&c)), (1, (1, 1)));
        c.rename("/a/._2", "/a/._2");
        assert_eq!(held(&c), (1, 1));
        // It was forgotten in the meantime, so the old one does not count any more either.
        assert!(!c.rename("/a/._none", "/a/._2"));
        assert_eq!(held(&c), (0, 0));
        assert!(c.rename("/a/._none", "/a/._2"));
    }

    #[test]
    fn they_never_need_much_memory() {
        let c = Clutter::default();
        c.put("/._big", some(LARGEST));
        assert_eq!(held(&c), (1, LARGEST));
        assert!(!c.put("/._big", some(LARGEST + 1)));
        assert_eq!(held(&c), (0, 0));

        for i in 0..20 {
            c.put(&format!("/._{i}"), some(LARGEST));
            c.meta("/._0").unwrap(); // this one is in use
        }
        // Their names need some space as well, so there is not enough for eight.
        assert_eq!(held(&c), (7, 7 * LARGEST));
        for (i, there) in [(0, true), (13, false), (14, true), (19, true)] {
            assert_eq!(c.meta(&format!("/._{i}")).is_some(), there, "{i}");
        }
        for i in 0..3000 {
            c.put(&format!("/{}/._{i}", "long".repeat(1000)), some(0));
        }
        assert!((2000..2100).contains(&held(&c).0));
        for i in 0..MOST + 10 {
            c.put(&format!("/small/._{i}"), some(1));
        }
        assert_eq!(held(&c), (MOST, MOST));

        let now = Instant::now();
        c.tidy_at(now + LONGEST - Duration::from_secs(5));
        assert_eq!(held(&c).0, MOST);
        c.tidy_at(now + LONGEST + Duration::from_secs(1));
        assert_eq!(held(&c), (0, 0));
    }
}
