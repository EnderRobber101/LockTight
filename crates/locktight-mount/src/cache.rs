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

use crate::data::PageId;
use locktight_core::{Error, Result, checked_db, home};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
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

    pub fn has_failed(&self) -> bool {
        self.inner.is_poisoned()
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
///
/// Everything in it can be downloaded again, so a damaged index starts anew from the page files.
/// Only the list of what the person keeps offline is nowhere else: it is in the index and in a
/// small file with a checksum.
pub struct PageCache {
    dir: PathBuf,
    db: Mutex<Connection>,
    pins: Mutex<Pins>,
    /// That list was lost.
    lost_pins: bool,
    cap: AtomicU64,
    /// Bytes of every cached page, pinned or not.
    used: AtomicU64,
    /// Bytes of pinned pages (part of `used`, never evicted, not limited by `cap`).
    pinned: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    /// Tests pretend this much is free (`u64::MAX`: ask the disk).
    pretend_free: AtomicU64,
}

/// Something that the person keeps offline, besides its path. Paths change.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Kept {
    /// The item's lasting number in the vault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<i64>,
    /// The file id of an item that the vault does not have yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new: Option<u64>,
}

/// What the person keeps offline, by the path that it was last seen at.
pub type Offline = BTreeMap<String, Kept>;

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
struct Pins {
    /// Grows with every change. The index has it as its `user_version`.
    rev: i64,
    items: Offline,
}

const PINS: &str = "offline.json";

fn index_at(path: &Path) -> Result<Connection> {
    let db = Connection::open(path)?;
    db.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA checkpoint_fullfsync=1;
         CREATE TABLE IF NOT EXISTS pages (
             blob BLOB NOT NULL, page INTEGER NOT NULL, bytes INTEGER NOT NULL,
             atime INTEGER NOT NULL, pinned INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (blob, page));
         CREATE INDEX IF NOT EXISTS pages_lru ON pages(pinned, atime);
         CREATE TABLE IF NOT EXISTS pins (path TEXT PRIMARY KEY);",
    )?;
    checked_db::check_writable(&db)?;
    let found: String = db.query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))?;
    if found != "ok" {
        return Err(Error::Integrity(found));
    }
    // From a time when this Mac's clock was wrong. Those pages would be the last ones to go, and
    // every new page the first.
    let now = now_secs();
    db.execute("UPDATE pages SET atime = ?1 WHERE atime > ?1", [now])?;
    Ok(db)
}

/// The paths of what is kept offline, and the number of that list.
fn pins_in(db: &Connection) -> Result<(BTreeSet<String>, i64)> {
    let mut st = db.prepare("SELECT path FROM pins")?;
    let l = st.query_map([], |r| r.get(0))?;
    let paths = l.collect::<rusqlite::Result<_>>()?;
    Ok((
        paths,
        db.query_row("PRAGMA user_version", [], |r| r.get(0))?,
    ))
}

fn has_pages(dir: &Path) -> bool {
    let dirs = std::fs::read_dir(dir.join("pages")).into_iter().flatten();
    dirs.flatten()
        .any(|d| std::fs::read_dir(d.path()).is_ok_and(|mut l| l.next().is_some()))
}

/// The pages in one of the folders, with their sizes.
pub(crate) fn files_in(dir: &Path) -> HashMap<PageId, u64> {
    let mut there = HashMap::new();
    for f in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let Ok(m) = f.metadata() else { continue };
        let name = f.file_name();
        let name = name.to_str().unwrap_or_default();
        if let Some(id) = page_of(name) {
            there.insert(id, m.len());
        } else if name.ends_with(".tmp") && m.mtime() < now_secs() - 60 {
            // The program ended while it wrote this page.
            let _ = std::fs::remove_file(f.path());
        }
    }
    there
}

/// Remove the entry of a page. Returns its size and whether it was pinned, once it is gone for
/// good: SQLite hands them out before that, and on a full disk the entry can stay.
fn forget(
    db: &mut Connection,
    blob: &[u8; 16],
    page: u64,
) -> rusqlite::Result<Option<(i64, bool)>> {
    let change = db.transaction()?;
    let old = change
        .query_row(
            "DELETE FROM pages WHERE blob = ?1 AND page = ?2 RETURNING bytes, pinned",
            params![&blob[..], page as i64],
            |r| Ok((r.get(0)?, r.get::<_, i64>(1)? != 0)),
        )
        .optional()?;
    change.commit()?;
    Ok(old)
}

/// The bytes of all pages, and of the pinned ones.
fn sums(db: &Connection) -> Result<(u64, u64)> {
    let (used, pinned): (i64, i64) = db.query_row(
        "SELECT COALESCE(SUM(bytes), 0),
                COALESCE(SUM(CASE WHEN pinned = 1 THEN bytes ELSE 0 END), 0) FROM pages",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok((used as u64, pinned as u64))
}

impl PageCache {
    pub fn open(dir: &Path, cap: u64) -> Result<PageCache> {
        std::fs::create_dir_all(dir.join("pages"))?;
        let path = dir.join("index.db");
        let all = |db: Connection| Ok((pins_in(&db)?, sums(&db)?, db));
        let mut damaged = false;
        let index_at = |p: &Path| checked_db::opened(p, index_at(p));
        let ((paths, rev), (used, pinned), db) = match index_at(&path).and_then(all) {
            Err(e) if checked_db::is_damage(&e) => {
                tracing::warn!("the cache's index is damaged ({e}); making a new one");
                damaged = true;
                checked_db::remove(&path);
                index_at(&path).and_then(all)?
            }
            r => r?,
        };
        let kept = home::load::<Pins>(&dir.join(PINS));
        // Without that file, a good index comes from an older version. An index without pages is
        // new or an earlier state, if there are pages.
        let begun_anew = damaged || used == 0 && has_pages(dir);
        let lost_pins = begun_anew && kept.is_err();
        let whole = kept.is_ok();
        let kept = kept.unwrap_or_default();
        // An index with a smaller number is an earlier state of itself. With the same number and
        // other paths, an older version of LockTight changed it, which knows nothing of the file.
        let items = match whole && begun_anew || rev < kept.rev {
            true => kept.items.clone(),
            false => (paths.iter())
                .map(|p| (p.clone(), kept.items.get(p).cloned().unwrap_or_default()))
                .collect(),
        };
        let same = whole && rev == kept.rev && items == kept.items && paths.len() == items.len();
        let pins = Pins {
            rev: rev.max(kept.rev) + !same as i64,
            items,
        };
        let me = PageCache {
            dir: dir.to_path_buf(),
            db: Mutex::new(db),
            pins: Mutex::new(pins.clone()),
            lost_pins,
            cap: AtomicU64::new(cap),
            used: AtomicU64::new(used),
            pinned: AtomicU64::new(pinned),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            pretend_free: AtomicU64::new(u64::MAX),
        };
        // Reading works without it, on a full disk for example.
        if !same && let Err(e) = me.save_pins(&pins) {
            tracing::warn!("no second copy of what is kept offline: {e}");
        }
        Ok(me)
    }

    /// The list of what is kept offline was lost, so the person has to choose again.
    pub fn lost_pins(&self) -> bool {
        self.lost_pins
    }

    /// Make the index say what is really there. After a crash or a power cut there can be files
    /// that it does not know, which nothing would ever remove, and entries without a file. `keep`
    /// are the pages of what is kept offline.
    ///
    /// The cache is in use meanwhile, so what seems different is looked at again under the lock.
    pub fn compare_with_files(&self, keep: &HashSet<PageId>) -> Result<()> {
        for first in 0..=u8::MAX {
            let there = files_in(&self.dir.join("pages").join(hex::encode([first])));
            let known = {
                let db = self.db.lock().unwrap();
                let mut st = db.prepare_cached(
                    "SELECT blob, page, bytes FROM pages WHERE blob >= ?1 AND blob < ?2",
                )?;
                // Longer than any blob's number, so it comes after all that begin with `first`.
                let end = first.checked_add(1).map_or(vec![u8::MAX; 17], |n| vec![n]);
                let l = st.query_map(params![[first], end], |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })?;
                let mut known: HashMap<PageId, u64> = HashMap::new();
                for r in l {
                    let (blob, page, bytes) = r?;
                    if let Ok(blob) = blob.try_into() {
                        known.insert((blob, page as u64), bytes as u64);
                    }
                }
                known
            };
            let gone = known.iter().filter(|(k, n)| there.get(*k) != Some(*n));
            let new = there.iter().filter(|(k, _)| !known.contains_key(*k));
            let differ: Vec<&PageId> = gone.chain(new).map(|(k, _)| k).collect();
            for part in differ.chunks(500) {
                let mut db = self.db.lock().unwrap();
                let all = db.transaction()?;
                for id in part {
                    self.compare_page(&all, id, keep.contains(*id))?;
                }
                all.commit()?;
                self.recount(&db)?;
            }
        }
        if self.cached_bytes() > self.cap() {
            self.evict(None);
        }
        Ok(())
    }

    fn compare_page(&self, db: &Connection, (blob, page): &PageId, pin: bool) -> Result<()> {
        let path = self.path(blob, *page);
        let file = std::fs::metadata(&path).ok();
        let entry: Option<i64> = db
            .query_row(
                "SELECT bytes FROM pages WHERE blob = ?1 AND page = ?2",
                params![&blob[..], *page as i64],
                |r| r.get(0),
            )
            .optional()?;
        if let (Some(f), None) = (&file, entry) {
            db.execute(
                "INSERT INTO pages (blob, page, bytes, atime, pinned)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    &blob[..],
                    *page as i64,
                    f.len() as i64,
                    f.mtime(),
                    pin as i64
                ],
            )?;
        } else if entry != file.map(|f| f.len() as i64) {
            db.execute(
                "DELETE FROM pages WHERE blob = ?1 AND page = ?2",
                params![&blob[..], *page as i64],
            )?;
            let _ = std::fs::remove_file(path);
        }
        Ok(())
    }

    /// Count the bytes again. Every change of the numbers happens under the lock of the index.
    fn recount(&self, db: &Connection) -> Result<()> {
        let (used, pinned) = sums(db)?;
        self.used.store(used, Ordering::Relaxed);
        self.pinned.store(pinned, Ordering::Relaxed);
        Ok(())
    }

    /// Bytes of ordinary cached pages, the part the cap limits.
    pub fn cached_bytes(&self) -> u64 {
        self.used
            .load(Ordering::Relaxed)
            .saturating_sub(self.pinned.load(Ordering::Relaxed))
    }

    /// Free space on the disk that holds the cache.
    pub fn disk_free(&self) -> Option<u64> {
        match self.pretend_free.load(Ordering::Relaxed) {
            u64::MAX => disk_free(&self.dir),
            free => Some(free),
        }
    }

    /// For tests: act as if this many bytes were free.
    #[doc(hidden)]
    pub fn pretend_free(&self, free: Option<u64>) {
        self.pretend_free
            .store(free.unwrap_or(u64::MAX), Ordering::Relaxed);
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
        if std::fs::write(&tmp, ct).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return;
        }
        {
            // The file and its entry change in one step for everyone else.
            let db = self.db.lock().unwrap();
            if std::fs::rename(&tmp, &path).is_err() {
                let _ = std::fs::remove_file(&tmp);
                return;
            }
            let old: Option<(i64, bool)> = db
                .query_row(
                    "SELECT bytes, pinned FROM pages WHERE blob = ?1 AND page = ?2",
                    params![&blob[..], page as i64],
                    |r| Ok((r.get(0)?, r.get::<_, i64>(1)? != 0)),
                )
                .optional()
                .ok()
                .flatten();
            let noted = db.execute(
                "INSERT INTO pages (blob, page, bytes, atime, pinned) VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(blob, page) DO UPDATE SET bytes = excluded.bytes,
                     atime = excluded.atime, pinned = MAX(pinned, excluded.pinned)",
                params![
                    &blob[..],
                    page as i64,
                    ct.len() as i64,
                    now_secs(),
                    pinned as i64
                ],
            );
            if noted.is_err() {
                // On a full disk. Without an entry nothing would remove the file.
                if old.is_none() {
                    let _ = std::fs::remove_file(&path);
                }
                return;
            }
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
        let mut db = self.db.lock().unwrap();
        // The file first: on a full disk that makes the room to note it. An entry without a file
        // goes when somebody looks for the page.
        let _ = std::fs::remove_file(self.path(blob, page));
        if let Ok(Some((o, was_pinned))) = forget(&mut db, blob, page) {
            self.used.fetch_sub(o as u64, Ordering::Relaxed);
            if was_pinned {
                self.pinned.fetch_sub(o as u64, Ordering::Relaxed);
            }
        }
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
    pub fn set_pinned(&self, pages: &HashSet<PageId>) -> Result<Vec<PageId>> {
        let mut missing = Vec::new();
        {
            let mut db = self.db.lock().unwrap();
            let all = db.transaction()?;
            all.execute("UPDATE pages SET pinned = 0 WHERE pinned = 1", [])?;
            for (b, p) in pages {
                let n = all.execute(
                    "UPDATE pages SET pinned = 1 WHERE blob = ?1 AND page = ?2",
                    params![&b[..], *p as i64],
                )?;
                if n == 0 {
                    missing.push((*b, *p));
                }
            }
            all.commit()?;
            self.recount(&db)?;
        }
        // Pages no longer pinned are ordinary cache again, limited by the cap.
        if self.cached_bytes() > self.cap() {
            self.evict(None);
        }
        missing.sort();
        Ok(missing)
    }

    /// Mark already-cached pages as pinned.
    pub fn mark_pinned(&self, blob: &[u8; 16], pages: &[u64]) -> Result<()> {
        let mut db = self.db.lock().unwrap();
        let all = db.transaction()?;
        for p in pages {
            all.execute(
                "UPDATE pages SET pinned = 1 WHERE blob = ?1 AND page = ?2",
                params![&blob[..], *p as i64],
            )?;
        }
        all.commit()?;
        self.recount(&db)
    }

    pub fn pins(&self) -> Offline {
        self.pins.lock().unwrap().items.clone()
    }

    pub fn change_pins(&self, change: impl FnOnce(&mut Offline)) -> Result<()> {
        let mut pins = self.pins.lock().unwrap();
        let mut new = pins.clone();
        change(&mut new.items);
        if new.items != pins.items {
            new.rev += 1;
            self.save_pins(&new)?;
            *pins = new;
        }
        Ok(())
    }

    /// The paths in the index, and then all of it in a file with a checksum.
    fn save_pins(&self, new: &Pins) -> Result<()> {
        {
            let mut db = self.db.lock().unwrap();
            let all = db.transaction()?;
            all.execute("DELETE FROM pins", [])?;
            for p in new.items.keys() {
                all.execute("INSERT INTO pins (path) VALUES (?1)", [p])?;
            }
            all.pragma_update(None, "user_version", new.rev)?;
            all.commit()?;
        }
        home::save(&self.dir.join(PINS), new)
    }

    /// Forget cached pages of blobs that no longer exist (deleted by `gc` or `defrag`).
    pub fn retain_blobs(&self, live: &HashSet<[u8; 16]>) -> u64 {
        let stale: Vec<(Vec<u8>, i64)> = {
            let db = self.db.lock().unwrap();
            let Ok(mut st) = db.prepare("SELECT blob, page FROM pages") else {
                return 0;
            };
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

    pub fn has_failed(&self) -> bool {
        self.db.is_poisoned() || self.pins.is_poisoned()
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

/// The blob and the page number in the name of a page's file.
fn page_of(name: &str) -> Option<PageId> {
    let (blob, page) = name.split_once('-')?;
    Some((hex::decode(blob).ok()?.try_into().ok()?, page.parse().ok()?))
}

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

    /// This Mac's clock was years ahead for a while. The pages from then are not the newest ones
    /// for years: with that, every page read since would be the first to go.
    #[test]
    fn pages_from_a_wrong_clock_make_room_for_new_ones() {
        let d = tempfile::tempdir().unwrap();
        let old = PageCache::open(d.path(), 100).unwrap();
        for i in 1..=3u8 {
            old.put(&[i; 16], 0, &[i; 40], false);
        }
        let later = now_secs() + 100_000_000;
        old.db
            .lock()
            .unwrap()
            .execute("UPDATE pages SET atime = ?1", [later])
            .unwrap();
        drop(old);
        let c = PageCache::open(d.path(), 100).unwrap();
        std::thread::sleep(Duration::from_millis(1100));
        c.put(&[9; 16], 0, &[9; 40], false);
        c.evict(None);
        assert!(c.get(&[9; 16], 0).is_some(), "the newest page went first");
        assert!(c.cached_bytes() <= 100);
    }

    /// A wrong bit anywhere in the index. The cache goes on, and keeps offline what it kept.
    #[test]
    fn a_wrong_bit_anywhere_in_the_index_does_no_harm() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("index.db");
        {
            let c = PageCache::open(d.path(), 3000).unwrap();
            c.put(&[1; 16], 0, &[1; 10], true);
            c.put(&[2; 16], 0, &[2; 10], false);
            c.change_pins(|p| {
                p.insert("/kept".into(), Kept::default());
            })
            .unwrap();
        }
        let (file, list) = (
            std::fs::read(&p).unwrap(),
            std::fs::read(d.path().join(PINS)).unwrap(),
        );
        let all = std::env::var("EVERY_BIT").is_ok();
        let one =
            |at: usize, bit: u8| 1 << (at % 8) == bit && (file[at] != 0 || at.is_multiple_of(61));
        let flips: Vec<(usize, u8)> = (0..file.len() * 8)
            .map(|i| (i / 8, 1u8 << (i % 8)))
            .filter(|(at, bit)| all || *at < 128 || one(*at, *bit))
            .collect();
        // What is wrong with the cache in folder `d` then.
        let goes_on = |d: &Path, at: usize, bit: u8| -> Result<Option<&str>> {
            let mut b = file.clone();
            b[at] ^= bit;
            let p = d.join("index.db");
            checked_db::remove(&p);
            std::fs::write(&p, b).unwrap();
            std::fs::write(d.join(PINS), &list).unwrap();
            let _ = std::fs::remove_dir_all(d.join("pages"));
            let c = PageCache::open(d, 3000)?;
            if c.lost_pins() || c.pins().keys().ne(["/kept"]) {
                return Ok(Some("what is kept offline"));
            }
            c.compare_with_files(&HashSet::new())?;
            c.put(&[3; 16], 0, &[3; 20], false);
            c.put(&[4; 16], 7, &[4; 30], true);
            if c.get(&[3; 16], 0).is_none() || !c.contains(&[4; 16], 7) {
                return Ok(Some("a page does not stay"));
            }
            if !c.set_pinned(&[([3; 16], 0)].into())?.is_empty() {
                return Ok(Some("a page cannot be kept"));
            }
            c.mark_pinned(&[3; 16], &[0])?;
            c.clear_unpinned();
            if (c.stats().pages, c.stats().pinned_pages) != (1, 1) {
                return Ok(Some("pages do not go"));
            }
            c.change_pins(|p| p.clear())?;
            Ok((!PageCache::open(d, 3000)?.pins().is_empty()).then_some("pins stay"))
        };
        // Most of it is waiting for the disk, so there are some folders at the same time.
        let next = std::sync::atomic::AtomicUsize::new(0);
        let some = || {
            let d = tempfile::tempdir().unwrap();
            let mut bad = Vec::new();
            while let Some((at, bit)) = flips.get(next.fetch_add(1, Ordering::Relaxed)) {
                match goes_on(d.path(), *at, *bit) {
                    Ok(None) => {}
                    Ok(Some(e)) => bad.push(format!("byte {at} ^ {bit}: {e}")),
                    Err(e) => bad.push(format!("byte {at} ^ {bit}: {e}")),
                }
            }
            bad
        };
        let bad: Vec<String> = std::thread::scope(|s| {
            let all: Vec<_> = (0..6).map(|_| s.spawn(some)).collect();
            all.into_iter().flat_map(|t| t.join().unwrap()).collect()
        });
        println!("{} bits, {} bad", flips.len(), bad.len());
        assert!(bad.is_empty(), "{:#?}", &bad[..bad.len().min(40)]);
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
        assert_eq!(c.set_pinned(&want).unwrap(), vec![([9u8; 16], 5u64)]);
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
        c.mark_pinned(&[1; 16], &[2]).unwrap();
        assert_eq!((c.stats().bytes, c.stats().pinned_bytes), (1000, 11_000));
        let keep: HashSet<_> = (0..3u64).map(|p| ([7u8; 16], p)).collect();
        assert!(c.set_pinned(&keep).unwrap().is_empty());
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

    /// Which of the two lists of offline files is the right one.
    #[test]
    fn the_newer_list_of_offline_files_wins() {
        let d = tempfile::tempdir().unwrap();
        let (index, wal) = (d.path().join("index.db"), d.path().join("index.db-wal"));
        let paths = |c: &PageCache| c.pins().into_keys().collect::<Vec<_>>();
        let kept = |uid| Kept {
            uid: Some(uid),
            new: None,
        };
        let c = PageCache::open(d.path(), 1 << 20).unwrap();
        c.put(&[1; 16], 0, b"page", false);
        let keep = |c: &PageCache, path: &str, uid| {
            c.change_pins(|p| {
                p.insert(path.into(), kept(uid));
            })
            .unwrap();
        };
        keep(&c, "/one", 1);
        drop(c);
        let earlier = std::fs::read(&index).unwrap();
        let c = PageCache::open(d.path(), 1 << 20).unwrap();
        assert_eq!(c.pins()["/one"], kept(1));
        keep(&c, "/two", 2);
        drop(c);
        // The index is an earlier state of itself.
        std::fs::write(&index, earlier).unwrap();
        let _ = std::fs::remove_file(&wal);
        let c = PageCache::open(d.path(), 1 << 20).unwrap();
        assert_eq!(paths(&c), ["/one", "/two"]);
        assert!(!c.lost_pins());
        drop(c);
        // An older version of LockTight changed the index and knows nothing of the file.
        let db = Connection::open(&index).unwrap();
        db.execute_batch(
            "DELETE FROM pins WHERE path = '/one'; INSERT INTO pins VALUES ('/three');",
        )
        .unwrap();
        drop(db);
        let c = PageCache::open(d.path(), 1 << 20).unwrap();
        assert_eq!(paths(&c), ["/three", "/two"]);
        assert_eq!(c.pins()["/two"], kept(2));
        drop(c);
        // And both say the same now.
        std::fs::remove_file(&index).unwrap();
        let c = PageCache::open(d.path(), 1 << 20).unwrap();
        assert_eq!(paths(&c), ["/three", "/two"]);
        c.compare_with_files(&HashSet::new()).unwrap();
        drop(c);
        // From an older version, there is no file at all.
        std::fs::remove_file(d.path().join(PINS)).unwrap();
        let c = PageCache::open(d.path(), 1 << 20).unwrap();
        assert_eq!(paths(&c), ["/three", "/two"]);
        assert!(!c.lost_pins());
    }

    /// Readers, the cleanup and the comparison at the same time: the index and the files agree.
    #[test]
    fn the_index_and_the_files_agree_whatever_happens_at_once() {
        let d = tempfile::tempdir().unwrap();
        let c = PageCache::open(d.path(), 40_000).unwrap();
        let end = std::time::Instant::now() + Duration::from_secs(2);
        std::thread::scope(|s| {
            for t in 0..6u64 {
                let c = &c;
                s.spawn(move || {
                    let mut x = t + 1;
                    while std::time::Instant::now() < end {
                        x = x.wrapping_mul(6364136223846793005).wrapping_add(t);
                        let (blob, page) = ([(x >> 60) as u8; 16], (x >> 50) % 8);
                        match t {
                            0 => c.compare_with_files(&HashSet::new()).unwrap(),
                            1 => c.remove(&blob, page),
                            2 => drop(c.get(&blob, page)),
                            _ => c.put(&blob, page, &vec![1; 1000], x % 7 == 0),
                        }
                    }
                });
            }
        });
        let on_disk: u64 = (0..=u8::MAX)
            .map(|b| files_in(&c.dir.join("pages").join(hex::encode([b]))))
            .map(|l| l.values().sum::<u64>())
            .sum();
        let (used, pinned) = sums(&c.db.lock().unwrap()).unwrap();
        assert!(used > 0);
        assert_eq!(on_disk, used);
        let s = c.stats();
        assert_eq!((s.bytes + s.pinned_bytes, s.pinned_bytes), (used, pinned));
    }
}
