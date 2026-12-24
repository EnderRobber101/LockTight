//! The two cache tiers (plan §6).
//!
//! * [`RamCache`]: decoded file chunks (decompressed, up to 4 MiB each) and decoded zip pages,
//!   LRU within a byte cap. Absorbs repeated random reads so browsing does not wear the SSD. In
//!   Normal and Fast modes it is released after a few idle minutes.
//! * [`PageCache`]: 1 MiB pages of blob data on the SSD, stored **exactly as on Drive** (AES-GCM
//!   ciphertext frames), so the cache is encrypted at rest with the vault's keys and every page
//!   is authenticated again when it is used. LRU within a byte cap, plus a pinned bucket for
//!   "available offline" files that is never evicted and does **not** count toward the cap:
//!   the owner may keep far more offline than the cache holds (only the Mac's free disk space
//!   limits it, checked before pinning).

use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Frames per cache page: 16 × 64 KiB = 1 MiB of plaintext.
pub const PAGE_FRAMES: u64 = 16;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum RamKey {
    /// A decrypted 1 MiB blob page.
    Page([u8; 16], u64),
    /// A decoded file chunk, by its first stored piece.
    Chunk([u8; 16], u64),
    /// 1 MiB of a decompressed zip entry: (zip node, entry, page).
    ZipPage(i64, u32, u64),
}

struct RamInner {
    map: HashMap<RamKey, (std::sync::Arc<Vec<u8>>, u64)>,
    order: BTreeMap<u64, RamKey>,
    tick: u64,
    bytes: u64,
    cap: u64,
    last_access: Instant,
    hits: u64,
    misses: u64,
}

pub struct RamCache {
    inner: Mutex<RamInner>,
}

#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct RamStats {
    pub bytes: u64,
    pub cap: u64,
    pub entries: usize,
    pub hits: u64,
    pub misses: u64,
}

impl RamCache {
    pub fn new(cap: u64) -> Self {
        RamCache {
            inner: Mutex::new(RamInner {
                map: HashMap::new(),
                order: BTreeMap::new(),
                tick: 0,
                bytes: 0,
                cap,
                last_access: Instant::now(),
                hits: 0,
                misses: 0,
            }),
        }
    }

    pub fn get(&self, k: &RamKey) -> Option<std::sync::Arc<Vec<u8>>> {
        let mut g = self.inner.lock().unwrap();
        g.last_access = Instant::now();
        g.tick += 1;
        let t = g.tick;
        match g.map.get_mut(k) {
            Some((v, tick)) => {
                let old = *tick;
                *tick = t;
                let v = v.clone();
                g.order.remove(&old);
                g.order.insert(t, *k);
                g.hits += 1;
                Some(v)
            }
            None => {
                g.misses += 1;
                None
            }
        }
    }

    pub fn put(&self, k: RamKey, v: std::sync::Arc<Vec<u8>>) {
        let mut g = self.inner.lock().unwrap();
        if v.len() as u64 > g.cap {
            return;
        }
        g.last_access = Instant::now();
        g.tick += 1;
        let t = g.tick;
        let len = v.len() as u64;
        if let Some((old, tick)) = g.map.insert(k, (v, t)) {
            g.bytes -= old.len() as u64;
            g.order.remove(&tick);
        }
        g.bytes += len;
        g.order.insert(t, k);
        while g.bytes > g.cap {
            let Some((&tick, &key)) = g.order.iter().next() else {
                break;
            };
            g.order.remove(&tick);
            if let Some((v, _)) = g.map.remove(&key) {
                g.bytes -= v.len() as u64;
            }
        }
    }

    pub fn set_cap(&self, cap: u64) {
        self.inner.lock().unwrap().cap = cap;
        self.put_nothing();
    }

    fn put_nothing(&self) {
        let mut g = self.inner.lock().unwrap();
        while g.bytes > g.cap {
            let Some((&tick, &key)) = g.order.iter().next() else {
                break;
            };
            g.order.remove(&tick);
            if let Some((v, _)) = g.map.remove(&key) {
                g.bytes -= v.len() as u64;
            }
        }
    }

    pub fn clear(&self) {
        let mut g = self.inner.lock().unwrap();
        g.map.clear();
        g.order.clear();
        g.bytes = 0;
    }

    /// Drop everything if nothing was read for `idle` (Normal and Fast modes return RAM to the system).
    pub fn release_if_idle(&self, idle: Duration) -> bool {
        let mut g = self.inner.lock().unwrap();
        if g.bytes > 0 && g.last_access.elapsed() >= idle {
            g.map.clear();
            g.order.clear();
            g.bytes = 0;
            return true;
        }
        false
    }

    pub fn stats(&self) -> RamStats {
        let g = self.inner.lock().unwrap();
        RamStats {
            bytes: g.bytes,
            cap: g.cap,
            entries: g.map.len(),
            hits: g.hits,
            misses: g.misses,
        }
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct PageStats {
    /// Bytes of ordinary (unpinned) cached pages: what the cap limits.
    pub bytes: u64,
    pub cap: u64,
    pub pages: u64,
    pub pinned_pages: u64,
    pub pinned_bytes: u64,
    pub hits: u64,
    pub misses: u64,
    /// Free space on the disk that holds the cache.
    pub disk_free: Option<u64>,
}

/// Encrypted SSD page cache.
pub struct PageCache {
    dir: PathBuf,
    db: Mutex<Connection>,
    cap: AtomicU64,
    /// Bytes of every cached page, pinned or not.
    used: AtomicU64,
    /// Bytes of pinned pages (part of `used`, never evicted, not limited by `cap`).
    pinned: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl PageCache {
    pub fn open(dir: &Path, cap: u64) -> std::io::Result<PageCache> {
        std::fs::create_dir_all(dir.join("pages"))?;
        let db = Connection::open(dir.join("index.db")).map_err(std::io::Error::other)?;
        db.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA checkpoint_fullfsync=1;
             CREATE TABLE IF NOT EXISTS pages (
                 blob BLOB NOT NULL, page INTEGER NOT NULL, bytes INTEGER NOT NULL,
                 atime INTEGER NOT NULL, pinned INTEGER NOT NULL DEFAULT 0,
                 PRIMARY KEY (blob, page));
             CREATE INDEX IF NOT EXISTS pages_lru ON pages(pinned, atime);
             CREATE TABLE IF NOT EXISTS pins (path TEXT PRIMARY KEY);",
        )
        .map_err(std::io::Error::other)?;
        let (used, pinned): (i64, i64) = db
            .query_row(
                "SELECT COALESCE(SUM(bytes), 0),
                        COALESCE(SUM(CASE WHEN pinned = 1 THEN bytes ELSE 0 END), 0) FROM pages",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(std::io::Error::other)?;
        Ok(PageCache {
            dir: dir.to_path_buf(),
            db: Mutex::new(db),
            cap: AtomicU64::new(cap),
            used: AtomicU64::new(used as u64),
            pinned: AtomicU64::new(pinned as u64),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        })
    }

    /// Bytes of ordinary cached pages, the part the cap limits.
    pub fn cached_bytes(&self) -> u64 {
        self.used
            .load(Ordering::Relaxed)
            .saturating_sub(self.pinned.load(Ordering::Relaxed))
    }

    /// Free space on the disk that holds the cache.
    pub fn disk_free(&self) -> Option<u64> {
        disk_free(&self.dir)
    }

    fn recount_pinned(&self, db: &Connection) {
        let p: i64 = db
            .query_row(
                "SELECT COALESCE(SUM(bytes), 0) FROM pages WHERE pinned = 1",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        self.pinned.store(p as u64, Ordering::Relaxed);
    }

    fn path(&self, blob: &[u8; 16], page: u64) -> PathBuf {
        let h = hex::encode(blob);
        self.dir
            .join("pages")
            .join(&h[..2])
            .join(format!("{h}-{page}"))
    }

    pub fn set_cap(&self, cap: u64) {
        self.cap.store(cap, Ordering::Relaxed);
    }

    pub fn cap(&self) -> u64 {
        self.cap.load(Ordering::Relaxed)
    }

    /// The stored ciphertext of a page, if cached (and readable).
    pub fn get(&self, blob: &[u8; 16], page: u64) -> Option<Vec<u8>> {
        let present = {
            let db = self.db.lock().unwrap();
            let r: Option<i64> = db
                .query_row(
                    "SELECT bytes FROM pages WHERE blob = ?1 AND page = ?2",
                    params![&blob[..], page as i64],
                    |r| r.get(0),
                )
                .optional()
                .ok()
                .flatten();
            if r.is_some() {
                let _ = db.execute(
                    "UPDATE pages SET atime = ?3 WHERE blob = ?1 AND page = ?2",
                    params![&blob[..], page as i64, now_secs()],
                );
            }
            r
        };
        let Some(bytes) = present else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        match std::fs::read(self.path(blob, page)) {
            Ok(b) if b.len() as i64 == bytes => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                Some(b)
            }
            _ => {
                self.remove(blob, page);
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    pub fn contains(&self, blob: &[u8; 16], page: u64) -> bool {
        let db = self.db.lock().unwrap();
        db.query_row(
            "SELECT 1 FROM pages WHERE blob = ?1 AND page = ?2",
            params![&blob[..], page as i64],
            |_| Ok(()),
        )
        .optional()
        .ok()
        .flatten()
        .is_some()
    }

    pub fn put(&self, blob: &[u8; 16], page: u64, ct: &[u8], pinned: bool) {
        let path = self.path(blob, page);
        if let Some(d) = path.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let tmp = path.with_extension("tmp");
        if std::fs::write(&tmp, ct).is_err() || std::fs::rename(&tmp, &path).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return;
        }
        let old: Option<(i64, bool)> =
            {
                let db = self.db.lock().unwrap();
                let old = db
                    .query_row(
                        "SELECT bytes, pinned FROM pages WHERE blob = ?1 AND page = ?2",
                        params![&blob[..], page as i64],
                        |r| Ok((r.get(0)?, r.get::<_, i64>(1)? != 0)),
                    )
                    .optional()
                    .ok()
                    .flatten();
                let _ = db.execute(
                "INSERT INTO pages (blob, page, bytes, atime, pinned) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(blob, page) DO UPDATE SET bytes = excluded.bytes,
                     atime = excluded.atime, pinned = MAX(pinned, excluded.pinned)",
                params![&blob[..], page as i64, ct.len() as i64, now_secs(), pinned as i64],
            );
                old
            };
        let new = ct.len() as u64;
        self.used.fetch_add(new, Ordering::Relaxed);
        let was_pinned = old.is_some_and(|o| o.1);
        if let Some((o, _)) = old {
            self.used.fetch_sub(o as u64, Ordering::Relaxed);
            if was_pinned {
                self.pinned.fetch_sub(o as u64, Ordering::Relaxed);
            }
        }
        if pinned || was_pinned {
            self.pinned.fetch_add(new, Ordering::Relaxed);
        }
        if self.cached_bytes() > self.cap() {
            self.evict(None);
        }
        // The cache never takes the space the Mac needs: near the reserve, older pages go.
        if !pinned
            && self
                .disk_free()
                .is_some_and(|f| f < crate::data::PIN_RESERVE)
        {
            self.evict_to((self.cached_bytes() / 2).max(KEEP_WHEN_LOW), None);
        }
    }

    pub fn remove(&self, blob: &[u8; 16], page: u64) {
        let db = self.db.lock().unwrap();
        let old: Option<(i64, bool)> = db
            .query_row(
                "SELECT bytes, pinned FROM pages WHERE blob = ?1 AND page = ?2",
                params![&blob[..], page as i64],
                |r| Ok((r.get(0)?, r.get::<_, i64>(1)? != 0)),
            )
            .optional()
            .ok()
            .flatten();
        let _ = db.execute(
            "DELETE FROM pages WHERE blob = ?1 AND page = ?2",
            params![&blob[..], page as i64],
        );
        drop(db);
        if let Some((o, was_pinned)) = old {
            self.used.fetch_sub(o as u64, Ordering::Relaxed);
            if was_pinned {
                self.pinned.fetch_sub(o as u64, Ordering::Relaxed);
            }
        }
        let _ = std::fs::remove_file(self.path(blob, page));
    }

    /// Evict unpinned pages, least recently used first, until the unpinned pages fit the cap;
    /// and, when `max_idle` is given (Normal and Fast modes), pages unused for longer than that.
    /// Pinned pages are never evicted and do not count toward the cap.
    pub fn evict(&self, max_idle: Option<Duration>) -> u64 {
        self.evict_to(self.cap(), max_idle)
    }

    /// Give the disk back everything that is not kept offline.
    pub fn clear_unpinned(&self) -> u64 {
        self.evict_to(0, None)
    }

    /// As [`PageCache::evict`], down to `target` bytes of unpinned pages.
    pub fn evict_to(&self, target: u64, max_idle: Option<Duration>) -> u64 {
        let mut victims: Vec<(Vec<u8>, i64, i64)> = Vec::new();
        {
            let db = self.db.lock().unwrap();
            if let Some(idle) = max_idle {
                let cutoff = now_secs() - idle.as_secs() as i64;
                if let Ok(mut st) = db
                    .prepare("SELECT blob, page, bytes FROM pages WHERE pinned = 0 AND atime < ?1")
                    && let Ok(rows) = st.query_map([cutoff], |r| {
                        Ok((r.get::<_, Vec<u8>>(0)?, r.get(1)?, r.get(2)?))
                    })
                {
                    victims.extend(rows.flatten());
                }
            }
            let mut over = self.cached_bytes() as i64
                - victims.iter().map(|v| v.2).sum::<i64>()
                - target as i64;
            if over > 0
                && let Ok(mut st) = db.prepare(
                    "SELECT blob, page, bytes FROM pages WHERE pinned = 0 ORDER BY atime, blob, page",
                )
                && let Ok(rows) = st.query_map([], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))
                })
            {
                let chosen: HashSet<(Vec<u8>, i64)> =
                    victims.iter().map(|v| (v.0.clone(), v.1)).collect();
                for r in rows.flatten() {
                    if over <= 0 {
                        break;
                    }
                    if chosen.contains(&(r.0.clone(), r.1)) {
                        continue;
                    }
                    over -= r.2;
                    victims.push(r);
                }
            }
        }
        let mut freed = 0;
        for (b, p, _) in victims {
            if let Ok(id) = <[u8; 16]>::try_from(b.as_slice()) {
                self.remove(&id, p as u64);
                freed += 1;
            }
        }
        freed
    }

    /// Mark exactly `pages` as pinned (everything else becomes evictable). Returns the pages
    /// that are not cached yet, which the caller downloads with `pinned = true`.
    pub fn set_pinned(&self, pages: &HashSet<([u8; 16], u64)>) -> Vec<([u8; 16], u64)> {
        let mut missing = Vec::new();
        {
            let db = self.db.lock().unwrap();
            let _ = db.execute_batch("BEGIN");
            let _ = db.execute("UPDATE pages SET pinned = 0 WHERE pinned = 1", []);
            for (b, p) in pages {
                let n = db
                    .execute(
                        "UPDATE pages SET pinned = 1 WHERE blob = ?1 AND page = ?2",
                        params![&b[..], *p as i64],
                    )
                    .unwrap_or(0);
                if n == 0 {
                    missing.push((*b, *p));
                }
            }
            let _ = db.execute_batch("COMMIT");
            self.recount_pinned(&db);
        }
        // Pages no longer pinned are ordinary cache again, limited by the cap.
        if self.cached_bytes() > self.cap() {
            self.evict(None);
        }
        missing.sort();
        missing
    }

    /// Mark already-cached pages as pinned.
    pub fn mark_pinned(&self, blob: &[u8; 16], pages: &[u64]) {
        let db = self.db.lock().unwrap();
        for p in pages {
            let _ = db.execute(
                "UPDATE pages SET pinned = 1 WHERE blob = ?1 AND page = ?2",
                params![&blob[..], *p as i64],
            );
        }
        self.recount_pinned(&db);
    }

    pub fn pins(&self) -> Vec<String> {
        let db = self.db.lock().unwrap();
        let mut st = db.prepare("SELECT path FROM pins ORDER BY path").unwrap();
        st.query_map([], |r| r.get(0))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    pub fn add_pin(&self, path: &str) {
        let db = self.db.lock().unwrap();
        let _ = db.execute(
            "INSERT OR IGNORE INTO pins (path) VALUES (?1)",
            params![path],
        );
    }

    pub fn remove_pin(&self, path: &str) -> bool {
        let db = self.db.lock().unwrap();
        db.execute("DELETE FROM pins WHERE path = ?1", params![path])
            .unwrap_or(0)
            > 0
    }

    /// Forget cached pages of blobs that no longer exist (deleted by `gc` or `defrag`).
    pub fn retain_blobs(&self, live: &HashSet<[u8; 16]>) -> u64 {
        let stale: Vec<(Vec<u8>, i64)> = {
            let db = self.db.lock().unwrap();
            let mut st = db.prepare("SELECT blob, page FROM pages").unwrap();
            st.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)))
                .map(|rows| {
                    rows.flatten()
                        .filter(|(b, _)| {
                            <[u8; 16]>::try_from(b.as_slice())
                                .map(|id| !live.contains(&id))
                                .unwrap_or(true)
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        let n = stale.len() as u64;
        for (b, p) in stale {
            if let Ok(id) = <[u8; 16]>::try_from(b.as_slice()) {
                self.remove(&id, p as u64);
            }
        }
        n
    }

    pub fn stats(&self) -> PageStats {
        let db = self.db.lock().unwrap();
        let (pages, pinned_pages, pinned_bytes): (i64, i64, i64) = db
            .query_row(
                "SELECT COUNT(*), COALESCE(SUM(pinned), 0), COALESCE(SUM(CASE WHEN pinned = 1 THEN bytes ELSE 0 END), 0) FROM pages",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap_or((0, 0, 0));
        drop(db);
        PageStats {
            bytes: self.cached_bytes(),
            cap: self.cap(),
            pages: pages as u64,
            pinned_pages: pinned_pages as u64,
            pinned_bytes: pinned_bytes as u64,
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            disk_free: self.disk_free(),
        }
    }
}

pub use locktight_core::safe_write::disk_free;

/// Newest pages the cache keeps on a nearly full disk, so reading still works.
const KEEP_WHEN_LOW: u64 = 64 * 1024 * 1024;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn ram_cache_is_lru_within_its_cap() {
        let c = RamCache::new(10);
        c.put(RamKey::Chunk([1; 16], 0), Arc::new(vec![0; 4]));
        c.put(RamKey::Chunk([2; 16], 0), Arc::new(vec![0; 4]));
        assert!(c.get(&RamKey::Chunk([1; 16], 0)).is_some()); // 1 is now most recent
        c.put(RamKey::Chunk([3; 16], 0), Arc::new(vec![0; 4]));
        assert!(
            c.get(&RamKey::Chunk([2; 16], 0)).is_none(),
            "2 was least recent"
        );
        assert!(c.get(&RamKey::Chunk([1; 16], 0)).is_some());
        assert!(c.get(&RamKey::Chunk([3; 16], 0)).is_some());
        assert_eq!(c.stats().bytes, 8);
        assert!(c.release_if_idle(Duration::ZERO));
        assert_eq!(c.stats().bytes, 0);
    }

    #[test]
    fn page_cache_evicts_lru_but_keeps_pinned_pages() {
        let d = tempfile::tempdir().unwrap();
        let c = PageCache::open(d.path(), 3000).unwrap();
        c.put(&[1; 16], 0, &[1; 1000], false);
        c.put(&[1; 16], 1, &[2; 1000], true);
        c.put(&[1; 16], 2, &[3; 1000], false);
        assert_eq!((c.stats().bytes, c.stats().pinned_bytes), (2000, 1000));
        // Up to the cap of unpinned pages, then the oldest unpinned page goes; the pinned one
        // stays.
        c.put(&[2; 16], 0, &[4; 1000], false);
        c.put(&[2; 16], 1, &[5; 1000], false);
        assert!(c.stats().bytes <= 3000);
        assert!(c.get(&[1; 16], 0).is_none(), "oldest unpinned page evicted");
        assert!(c.get(&[1; 16], 1).is_some(), "pinned page kept");
        assert_eq!(c.get(&[2; 16], 0).unwrap(), vec![4; 1000]);
        // Re-pinning: page 1 unpinned, page 2/0 pinned; a missing page is reported.
        let want: HashSet<_> = [([2u8; 16], 0u64), ([9u8; 16], 5u64)].into_iter().collect();
        assert_eq!(c.set_pinned(&want), vec![([9u8; 16], 5u64)]);
        assert_eq!(c.stats().pinned_pages, 1);
        // Reopen: the index survives.
        drop(c);
        let c = PageCache::open(d.path(), 3000).unwrap();
        assert!(c.get(&[2; 16], 0).is_some());
        let live: HashSet<_> = [[2u8; 16]].into_iter().collect();
        c.retain_blobs(&live);
        assert!(c.get(&[1; 16], 1).is_none());
        assert!(
            c.stats().bytes + c.stats().pinned_bytes <= 2000,
            "only blob 2 is left"
        );
    }

    #[test]
    fn kept_offline_pages_do_not_count_toward_the_cap() {
        let d = tempfile::tempdir().unwrap();
        let c = PageCache::open(d.path(), 2000).unwrap();
        // Pin five times the cap: nothing pinned is evicted, and the cache still has its room.
        for p in 0..10 {
            c.put(&[7; 16], p, &[p as u8; 1000], true);
        }
        let s = c.stats();
        assert_eq!((s.pinned_pages, s.pinned_bytes, s.bytes), (10, 10_000, 0));
        c.put(&[1; 16], 0, &[1; 1000], false);
        c.put(&[1; 16], 1, &[2; 1000], false);
        assert_eq!(
            c.stats().bytes,
            2000,
            "the full cap is still available to the cache"
        );
        assert!(c.get(&[1; 16], 0).is_some() && c.get(&[1; 16], 1).is_some());
        c.put(&[1; 16], 2, &[3; 1000], false);
        assert_eq!(c.stats().bytes, 2000, "over the cap: an unpinned page goes");
        for p in 0..10 {
            assert!(c.get(&[7; 16], p).is_some(), "pinned page {p} kept");
        }
        // Pinning a cached page moves it out of the cache's share; unpinning moves it back
        // and the cap applies again.
        c.mark_pinned(&[1; 16], &[2]);
        assert_eq!((c.stats().bytes, c.stats().pinned_bytes), (1000, 11_000));
        let keep: HashSet<_> = (0..3u64).map(|p| ([7u8; 16], p)).collect();
        assert!(c.set_pinned(&keep).is_empty());
        let s = c.stats();
        assert_eq!(s.pinned_bytes, 3000);
        assert!(
            s.bytes <= 2000,
            "unpinned pages fit the cap again ({})",
            s.bytes
        );
        // The counts survive a reopen.
        drop(c);
        let c = PageCache::open(d.path(), 2000).unwrap();
        assert_eq!(c.stats().pinned_bytes, 3000);
        assert!(c.stats().bytes <= 2000);
        assert!(c.stats().disk_free.is_some());
    }
}
