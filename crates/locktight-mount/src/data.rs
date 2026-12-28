//! Random-access reads for the mount: file range -> chunks -> 1 MiB blob pages, served from the
//! RAM cache, the local Active Tail, the encrypted SSD page cache, or Drive (in that order).
//!
//! Downloads are frame-aligned `Range` requests of whole pages, decrypted (and so authenticated)
//! before they are cached; a cached page that fails authentication is dropped and fetched again.
//! What storage has damaged fails only the reads that need it.
//! Blob ids are never reused for different contents (the Active Tail is rewritten under a new
//! id), so a cached page can never be stale.

use crate::activity::Activity;
use crate::cache::{PAGE_FRAMES, PageCache, RamCache, RamKey};
use crate::speed::{Limiter, Speed, SpeedCell};
use locktight_core::backend::{DynBackend, RetryPolicy, read_around, read_if_good};
use locktight_core::catalog::Compression;
use locktight_core::consts::FRAME_CIPHERTEXT;
use locktight_core::crypto::VaultKeys;
use locktight_core::format::{Geometry, decrypt_frames};
use locktight_core::local_blob::read_local;
use locktight_core::reader::{BlobLoc, ChunkRef, ReadCtx};
use locktight_core::{Error, Result};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::Semaphore;

/// First read-ahead window for a sequential read (Normal and Fast modes). The window doubles as
/// the read keeps going (twice what was read so far), up to [`READ_AHEAD_PER_STREAM`] times the
/// mode's parallel downloads, so one long file fills every connection while a quick look at the
/// start of many files fetches little.
pub const READ_AHEAD: u64 = 16 * 1024 * 1024;
pub const READ_AHEAD_PER_STREAM: u64 = 16 * 1024 * 1024;
/// Free disk space Keep Offline always leaves on the Mac.
pub const PIN_RESERVE: u64 = 5 * 1024 * 1024 * 1024;
/// At most this many pages per download request.
const MAX_RUN_PAGES: u64 = 16;

pub type PageId = ([u8; 16], u64);

#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct DataStats {
    pub bytes_downloaded: u64,
    pub requests: u64,
    pub prefetched_pages: u64,
}

pub struct Store {
    keys: Arc<VaultKeys>,
    geometry: Geometry,
    backend: DynBackend,
    retry: RetryPolicy,
    blobs: RwLock<Arc<HashMap<[u8; 16], BlobLoc>>>,
    pub pages: Arc<PageCache>,
    pub ram: RamCache,
    inflight: Mutex<HashMap<PageId, Arc<Semaphore>>>,
    downloads: Limiter,
    prefetches: Arc<Limiter>,
    prefetch_jobs: Arc<std::sync::atomic::AtomicUsize>,
    speed: SpeedCell,
    /// Per file: where the last read ended, and where its sequential run began.
    last_end: Mutex<HashMap<u64, (u64, u64)>>,
    bytes_downloaded: AtomicU64,
    requests: AtomicU64,
    prefetched: AtomicU64,
    /// When apps, and the downloads of what is kept offline, last moved data.
    pub activity: Activity,
}

impl Store {
    /// Whether something failed while it changed what is in memory.
    pub fn has_failed(&self) -> bool {
        self.blobs.is_poisoned()
            || self.inflight.is_poisoned()
            || self.last_end.is_poisoned()
            || self.pages.has_failed()
            || self.ram.has_failed()
    }

    pub fn new(ctx: &ReadCtx, cache_dir: &Path, ssd_cap: u64, ram_cap: u64) -> Result<Store> {
        let pages = PageCache::open(cache_dir, ssd_cap)?;
        Ok(Store {
            keys: ctx.keys.clone(),
            geometry: ctx.geometry,
            backend: ctx.backend.clone(),
            // Someone is waiting on a Finder read: fail in about a minute rather than hang
            // while the connection is down.
            retry: ctx.retry.interactive(),
            blobs: RwLock::new(ctx.blobs.clone()),
            pages: Arc::new(pages),
            ram: RamCache::new(ram_cap),
            inflight: Mutex::new(HashMap::new()),
            downloads: Limiter::new(Speed::Normal.downloads()),
            prefetches: Arc::new(Limiter::new(Speed::Normal.downloads() - 1)),
            prefetch_jobs: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            speed: SpeedCell::new(Speed::Normal),
            last_end: Mutex::new(HashMap::new()),
            bytes_downloaded: AtomicU64::new(0),
            requests: AtomicU64::new(0),
            prefetched: AtomicU64::new(0),
            activity: Activity::default(),
        })
    }

    /// Know the blobs of a new catalog version too, before the mount switches to it.
    pub fn add_blobs(&self, new: &HashMap<[u8; 16], BlobLoc>) {
        let mut blobs = self.blobs.write().unwrap();
        let mut all = HashMap::clone(&blobs);
        all.extend(new.iter().map(|(id, loc)| (*id, loc.clone())));
        *blobs = Arc::new(all);
    }

    /// Know only the blobs of the catalog version that the mount shows now. A read that began
    /// before the switch may miss its blob here; it starts again from the new version.
    pub fn set_blobs(&self, blobs: Arc<HashMap<[u8; 16], BlobLoc>>) {
        *self.blobs.write().unwrap() = blobs;
    }

    pub fn dbg(&self, id: &[u8; 16]) -> String {
        match self.blobs.read().unwrap().get(id) {
            Some(b) => format!(
                "local {} id {}",
                b.local.is_some(),
                &b.drive_file_id[..12.min(b.drive_file_id.len())]
            ),
            None => "unknown".into(),
        }
    }

    pub fn blob_ids(&self) -> std::collections::HashSet<[u8; 16]> {
        self.blobs.read().unwrap().keys().copied().collect()
    }

    /// Switch the internet speed mode; running downloads finish, new ones follow the new limit.
    pub fn set_speed(&self, s: Speed) {
        self.speed.set(s);
        self.downloads.set(s.downloads());
        // Read-ahead leaves one connection free for what the owner opens next.
        self.prefetches.set(s.downloads().saturating_sub(1).max(1));
    }

    pub fn speed(&self) -> Speed {
        self.speed.get()
    }

    pub fn is_slow(&self) -> bool {
        self.speed() == Speed::Slow
    }

    pub fn stats(&self) -> DataStats {
        DataStats {
            bytes_downloaded: self.bytes_downloaded.load(Ordering::Relaxed),
            requests: self.requests.load(Ordering::Relaxed),
            prefetched_pages: self.prefetched.load(Ordering::Relaxed),
        }
    }

    fn loc(&self, blob: &[u8; 16]) -> Result<BlobLoc> {
        self.blobs
            .read()
            .unwrap()
            .get(blob)
            .cloned()
            .ok_or_else(|| Error::Integrity(format!("unknown blob {}", hex::encode(blob))))
    }

    fn page_count(&self) -> u64 {
        self.geometry.frame_count().div_ceil(PAGE_FRAMES)
    }

    fn page_frames(&self, page: u64) -> (u64, u64) {
        let f0 = page * PAGE_FRAMES;
        (f0, (f0 + PAGE_FRAMES).min(self.geometry.frame_count()))
    }

    /// Plaintext byte offset where `page` starts in its blob.
    fn page_start(&self, page: u64) -> u64 {
        self.geometry
            .pt_span(page * PAGE_FRAMES, page * PAGE_FRAMES + 1)
            .0
    }

    fn page_size(&self) -> u64 {
        PAGE_FRAMES * locktight_core::consts::FRAME_PLAINTEXT as u64
    }

    fn decrypt_page(&self, blob: &[u8; 16], page: u64, ct: &[u8]) -> Result<Vec<u8>> {
        decrypt_frames(&self.keys, self.geometry, blob, page * PAGE_FRAMES, ct)
    }

    /// The plaintext of one page.
    pub async fn page(&self, blob: [u8; 16], page: u64) -> Result<Arc<Vec<u8>>> {
        if page >= self.page_count() {
            return Err(Error::Integrity("page past the end of the blob".into()));
        }
        let key = RamKey::Page(blob, page);
        if let Some(p) = self.ram.get(&key) {
            return Ok(p);
        }
        let loc = self.loc(&blob)?;
        if let Some(local) = &loc.local {
            let start = self.page_start(page);
            if let Some(p) = read_local(local, start, start + self.page_size()).await {
                return Ok(Arc::new(p));
            }
        }
        for _attempt in 0..2 {
            if let Some(p) = self.ssd_page(blob, page).await? {
                return Ok(p);
            }
            self.fetch_missing(blob, page, page + 1, false).await?;
            if let Some(p) = self.ram.get(&key) {
                return Ok(p);
            }
        }
        // Another reader fetched it but RAM is too small to hold it: read it back from the SSD.
        self.ssd_page(blob, page)
            .await?
            .ok_or_else(|| Error::Backend("page could not be cached".into()))
    }

    async fn ssd_page(&self, blob: [u8; 16], page: u64) -> Result<Option<Arc<Vec<u8>>>> {
        let pc = self.pages.clone();
        let ct = tokio::task::spawn_blocking(move || pc.get(&blob, page))
            .await
            .map_err(|e| Error::Backend(e.to_string()))?;
        let Some(ct) = ct else { return Ok(None) };
        match self.decrypt_page(&blob, page, &ct) {
            Ok(pt) => {
                let pt = Arc::new(pt);
                self.ram.put(RamKey::Page(blob, page), pt.clone());
                Ok(Some(pt))
            }
            Err(_) => {
                tracing::warn!(
                    "cached page {}:{page} failed authentication; fetching it again",
                    hex::encode(blob)
                );
                let pc = self.pages.clone();
                let _ = tokio::task::spawn_blocking(move || pc.remove(&blob, page)).await;
                Ok(None)
            }
        }
    }

    /// Make sure pages `[p0, p1)` of `blob` are on the SSD (downloading the missing ones in as
    /// few requests as possible). Concurrent callers never download the same page twice. An error
    /// about a damaged page comes after all others have been fetched.
    pub async fn fetch_missing(&self, blob: [u8; 16], p0: u64, p1: u64, pin: bool) -> Result<()> {
        let p1 = p1.min(self.page_count());
        if p0 >= p1 {
            return Ok(());
        }
        let loc = self.loc(&blob)?;
        if loc.local.as_ref().is_some_and(|l| !l.is_damaged()) {
            return Ok(());
        }
        // Which pages are already cached? (Pinning re-marks cached pages as pinned.)
        let pc = self.pages.clone();
        let present: Vec<bool> =
            tokio::task::spawn_blocking(move || (p0..p1).map(|p| pc.contains(&blob, p)).collect())
                .await
                .map_err(|e| Error::Backend(e.to_string()))?;

        let mut mine = Mine {
            store: self,
            blob,
            pages: Vec::new(),
        };
        let mut waits: Vec<Arc<Semaphore>> = Vec::new();
        {
            let mut inf = self.inflight.lock().unwrap();
            for (i, p) in (p0..p1).enumerate() {
                if present[i] {
                    continue;
                }
                if let Some(s) = inf.get(&(blob, p)) {
                    waits.push(s.clone());
                } else {
                    inf.insert((blob, p), Arc::new(Semaphore::new(0)));
                    mine.pages.push(p);
                }
            }
        }
        // Download the pages this caller owns, contiguous runs at a time.
        let mut result = Ok(());
        let get = &mine.pages;
        let mut i = 0;
        while i < get.len() {
            let mut j = i + 1;
            while j < get.len() && get[j] == get[j - 1] + 1 && get[j] - get[i] < MAX_RUN_PAGES {
                j += 1;
            }
            let go_on = |r: &Result<()>| r.as_ref().err().is_none_or(Error::is_about_the_object);
            if go_on(&result) {
                let run = (self.download_run(&loc, blob, get[i], get[j - 1] + 1, pin)).await;
                if result.is_ok() || !go_on(&run) {
                    result = run;
                }
            }
            i = j;
        }
        drop(mine);
        for w in waits {
            let _ = w.acquire().await; // returns once the owner closes it
        }
        if pin && present.iter().any(|&x| x) {
            let pc = self.pages.clone();
            let cached: Vec<u64> = (p0..p1).filter(|p| present[(p - p0) as usize]).collect();
            tokio::task::spawn_blocking(move || pc.mark_pinned(&blob, &cached))
                .await
                .map_err(|e| Error::Backend(e.to_string()))??;
        }
        result
    }

    async fn download_run(
        &self,
        loc: &BlobLoc,
        blob: [u8; 16],
        p0: u64,
        p1: u64,
        pin: bool,
    ) -> Result<()> {
        let _permit = self.downloads.acquire().await;
        let g = self.geometry;
        let (f0, _) = self.page_frames(p0);
        let (_, f1) = self.page_frames(p1 - 1);
        let (ct_off, ct_len) = g.ct_span(f0, f1);
        let (ct, unread) = read_around(
            &self.backend,
            &self.retry,
            "read range",
            &loc.drive_file_id,
            (ct_off, ct_len),
            FRAME_CIPHERTEXT,
        )
        .await?;
        self.bytes_downloaded
            .fetch_add(ct.len() as u64, Ordering::Relaxed);
        self.requests.fetch_add(1, Ordering::Relaxed);
        let keys = self.keys.clone();
        type Good = (u64, Vec<u8>, Vec<u8>);
        let (pages, damaged): (Vec<Good>, _) = tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            let mut damaged = None;
            for p in p0..p1 {
                let pf0 = p * PAGE_FRAMES;
                let pf1 = (pf0 + PAGE_FRAMES).min(g.frame_count());
                let (o, l) = g.ct_span(pf0, pf1);
                let s = (o - ct_off) as usize;
                let c = ct[s..s + l as usize].to_vec();
                match decrypt_frames(&keys, g, &blob, pf0, &c) {
                    Ok(pt) => out.push((p, c, pt)),
                    Err(e) => damaged = damaged.or(Some(e)),
                }
            }
            (out, damaged)
        })
        .await
        .map_err(|e| Error::Backend(e.to_string()))?;
        let pc = self.pages.clone();
        let to_store: Vec<(u64, Vec<u8>)> = pages.iter().map(|(p, c, _)| (*p, c.clone())).collect();
        tokio::task::spawn_blocking(move || {
            for (p, c) in to_store {
                pc.put(&blob, p, &c, pin);
            }
        })
        .await
        .map_err(|e| Error::Backend(e.to_string()))?;
        for (p, _, pt) in pages {
            self.ram.put(RamKey::Page(blob, p), Arc::new(pt));
        }
        damaged.map_or(Ok(()), |e| Err(unread.unwrap_or(e)))
    }

    /// Bytes `[from, to)` of a blob, straight from storage. One damaged place spoils a whole page,
    /// but what is asked for may be next to it.
    async fn beside_damage(&self, blob: [u8; 16], from: u64, to: u64) -> Result<Vec<u8>> {
        let loc = self.loc(&blob)?;
        let g = self.geometry;
        let (f0, f1) = g.frames_covering(from, to - from);
        let (id, span) = (&loc.drive_file_id, g.ct_span(f0, f1));
        let ct = read_if_good(&self.backend, &self.retry, "read range", id, span).await??;
        let pt = decrypt_frames(&self.keys, g, &blob, f0, &ct)?;
        let start = g.pt_span(f0, f1).0;
        Ok(pt[(from - start) as usize..(to - start) as usize].to_vec())
    }

    /// Plaintext bytes `[off, off + len)` of a blob.
    async fn blob_range(&self, blob: [u8; 16], off: u64, len: u64) -> Result<Vec<u8>> {
        let ps = self.page_size();
        let mut out = Vec::with_capacity(len as usize);
        if len == 0 {
            return Ok(out);
        }
        let first = off / ps;
        let last = (off + len - 1) / ps;
        if last > first {
            // One request for the whole span instead of one per page.
            match self.fetch_missing(blob, first, last + 1, false).await {
                Err(e) if !e.is_about_the_object() => return Err(e),
                _ => {}
            }
        }
        for p in first..=last {
            let start = self.page_start(p);
            let page = match self.page(blob, p).await {
                Err(e) if e.is_about_the_object() => {
                    let to = (off + len).min(start + self.page_size());
                    out.extend(self.beside_damage(blob, off.max(start), to).await?);
                    continue;
                }
                page => page?,
            };
            let s = off.max(start) - start;
            let e = (off + len).min(start + page.len() as u64) - start;
            if s > e || e as usize > page.len() {
                return Err(Error::Integrity("extent extends past the blob data".into()));
            }
            out.extend_from_slice(&page[s as usize..e as usize]);
        }
        if out.len() as u64 != len {
            return Err(Error::Integrity("extent extends past the blob data".into()));
        }
        Ok(out)
    }

    /// The decoded bytes of one chunk.
    async fn chunk(&self, c: &ChunkRef) -> Result<Arc<Vec<u8>>> {
        let first = &c.pieces[0];
        let key = RamKey::Chunk(first.blob_id, first.blob_offset);
        if let Some(d) = self.ram.get(&key) {
            return Ok(d);
        }
        let mut stored = Vec::with_capacity(c.stored_len() as usize);
        for p in &c.pieces {
            stored.extend(
                self.blob_range(p.blob_id, p.blob_offset, p.compressed_len)
                    .await?,
            );
        }
        let decoded = match c.compression {
            Compression::None => stored,
            Compression::Zstd => {
                let n = c.uncompressed_len as usize;
                tokio::task::spawn_blocking(move || {
                    zstd::bulk::decompress(&stored, n)
                        .map_err(|e| Error::Integrity(format!("zstd: {e}")))
                })
                .await
                .map_err(|e| Error::Backend(e.to_string()))??
            }
            Compression::ZstdCont => {
                return Err(Error::Integrity("chunk starts with a continuation".into()));
            }
        };
        if decoded.len() as u64 != c.uncompressed_len {
            return Err(Error::Integrity(format!(
                "chunk decoded to {} bytes, expected {}",
                decoded.len(),
                c.uncompressed_len
            )));
        }
        let d = Arc::new(decoded);
        self.ram.put(key, d.clone());
        Ok(d)
    }

    /// Read `[off, off + len)` of a file made of `chunks` (sorted by file offset). Returns the
    /// bytes and whether the end of the file was reached.
    pub async fn read(
        self: &Arc<Self>,
        file_key: u64,
        chunks: &Arc<Vec<ChunkRef>>,
        size: u64,
        off: u64,
        len: u32,
    ) -> Result<(Vec<u8>, bool)> {
        if off >= size {
            return Ok((Vec::new(), true));
        }
        let end = (off + len as u64).min(size);
        let mut out = Vec::with_capacity((end - off) as usize);
        let mut i = chunks.partition_point(|c| c.file_offset + c.uncompressed_len <= off);
        while i < chunks.len() && chunks[i].file_offset < end {
            let c = &chunks[i];
            let cs = off.max(c.file_offset);
            let ce = end.min(c.file_offset + c.uncompressed_len);
            if c.compression == Compression::None && c.pieces.len() == 1 {
                // Raw data: read only the bytes asked for.
                let p = &c.pieces[0];
                out.extend(
                    self.blob_range(p.blob_id, p.blob_offset + (cs - c.file_offset), ce - cs)
                        .await?,
                );
            } else {
                let d = self.chunk(c).await?;
                out.extend_from_slice(
                    &d[(cs - c.file_offset) as usize..(ce - c.file_offset) as usize],
                );
            }
            i += 1;
        }
        if out.len() as u64 != end - off {
            return Err(Error::Integrity(format!(
                "file data has a gap at offset {}",
                off + out.len() as u64
            )));
        }
        let run = {
            let mut le = self.last_end.lock().unwrap();
            if le.len() > 1024 {
                le.clear();
            }
            let prev = le.get(&file_key).copied();
            let start = match prev {
                Some((e, start)) if e == off => Some(start),
                _ if off == 0 => Some(0),
                _ => None,
            };
            le.insert(file_key, (end, start.unwrap_or(off)));
            start.map(|st| end - st)
        };
        if let Some(read_so_far) = run
            && end < size
            && !self.is_slow()
        {
            let window = self.read_ahead(read_so_far);
            let pages = pages_of_range(self, chunks, end, (end + window).min(size));
            self.spawn_prefetch(pages);
        }
        Ok((out, end >= size))
    }

    /// How far ahead to fetch after `read_so_far` bytes of one sequential read.
    pub fn read_ahead(&self, read_so_far: u64) -> u64 {
        let max = READ_AHEAD_PER_STREAM * self.speed().downloads() as u64;
        (read_so_far.saturating_mul(2)).clamp(READ_AHEAD, max.max(READ_AHEAD))
    }

    /// Fetch pages in the background (Normal and Fast modes), as many requests at a time as
    /// parallel downloads are allowed. At most a few prefetch jobs are queued; further requests
    /// are dropped (a sequential reader asks again with every read, and pages already fetched
    /// are skipped).
    pub fn spawn_prefetch(self: &Arc<Self>, pages: Vec<PageId>) {
        if self.is_slow() || pages.is_empty() {
            return;
        }
        if self.prefetch_jobs.fetch_add(1, Ordering::SeqCst) >= 4 {
            self.prefetch_jobs.fetch_sub(1, Ordering::SeqCst);
            return;
        }
        let me = self.clone();
        tokio::spawn(async move {
            let mut tasks = Vec::new();
            for (blob, p0, p1) in runs(&pages) {
                if me.is_slow() {
                    break;
                }
                let permit = me.prefetches.clone().acquire_owned().await;
                let m = me.clone();
                tasks.push(tokio::spawn(async move {
                    let _p = permit;
                    if m.fetch_missing(blob, p0, p1, false).await.is_ok() {
                        m.prefetched.fetch_add(p1 - p0, Ordering::Relaxed);
                    }
                }));
            }
            for t in tasks {
                let _ = t.await;
            }
            me.prefetch_jobs.fetch_sub(1, Ordering::SeqCst);
        });
    }

    /// Download and pin pages (for "available offline"), waiting for completion. Runs are
    /// fetched in parallel, as many at a time as parallel downloads are allowed.
    pub async fn pin_pages(&self, pages: &[PageId], go_on: impl Fn() -> bool) -> Result<()> {
        use futures::StreamExt;
        let runs = runs(pages);
        let bytes = |p0: u64, p1: u64| (p1 - p0) * self.page_size();
        let all = runs.iter().map(|(_, p0, p1)| bytes(*p0, *p1)).sum();
        let left = &self.activity.downloading(all);
        // Without a connection, or a sign-in, the other downloads fail too, each after a while.
        let stopped = &AtomicBool::new(false);
        let mut s = futures::stream::iter(runs)
            .map(|(blob, p0, p1)| {
                let more = go_on() && !stopped.load(Ordering::Relaxed);
                async move {
                    let r = match more {
                        true => self.fetch_missing(blob, p0, p1, true).await,
                        false => Ok(()),
                    };
                    if r.as_ref().is_err_and(|e| !e.is_about_the_object()) {
                        stopped.store(true, Ordering::Relaxed);
                    }
                    left.done(bytes(p0, p1), more && r.is_ok());
                    r
                }
            })
            .buffer_unordered(self.speed().downloads());
        let mut first = None;
        while let Some(r) = s.next().await {
            if let Err(e) = r {
                first.get_or_insert(e);
            }
        }
        first.map_or(Ok(()), Err)
    }

    /// The part of `pages` that is not on this Mac in any form.
    fn not_here(&self, pages: Vec<PageId>) -> Vec<PageId> {
        let blobs = self.blobs.read().unwrap().clone();
        let here = |b: &[u8; 16]| {
            let local = blobs.get(b).and_then(|l| l.local.as_ref());
            local.is_some_and(|l| !l.is_damaged())
        };
        pages.into_iter().filter(|(b, _)| !here(b)).collect()
    }

    /// Mark exactly `pages` as kept offline. Returns those that have to be downloaded.
    pub async fn set_pinned(&self, pages: HashSet<PageId>) -> Result<Vec<PageId>> {
        let pc = self.pages.clone();
        let missing = tokio::task::spawn_blocking(move || pc.set_pinned(&pages))
            .await
            .map_err(|e| Error::Backend(e.to_string()))??;
        Ok(self.not_here(missing))
    }

    /// The pages of `pages` not on this Mac yet.
    pub async fn missing_pages(&self, pages: &[PageId]) -> Result<Vec<PageId>> {
        let pc = self.pages.clone();
        let pages = pages.to_vec();
        let missing = tokio::task::spawn_blocking(move || {
            pages
                .into_iter()
                .filter(|(b, p)| !pc.contains(b, *p))
                .collect()
        })
        .await
        .map_err(|e| Error::Backend(e.to_string()))?;
        Ok(self.not_here(missing))
    }

    /// Refuse to keep `need_pages` more pages offline if that would leave less than
    /// [`PIN_RESERVE`] free on the Mac's disk. What is here already takes no more of it.
    pub fn check_room(&self, what: &str, need_pages: usize) -> Result<()> {
        let need = need_pages as u64 * self.page_size();
        match self.pages.disk_free() {
            Some(free) if need > 0 && need.saturating_add(PIN_RESERVE) > free => {
                use locktight_core::preflight::fmt_bytes;
                Err(Error::Invalid(format!(
                    "keeping {what} offline needs about {} more on this Mac, but only {} is free \
                     (keeping files offline always leaves {} free)",
                    fmt_bytes(need),
                    fmt_bytes(free),
                    fmt_bytes(PIN_RESERVE)
                )))
            }
            _ => Ok(()),
        }
    }

    /// Every page a file's data lives in.
    pub fn pages_of_file(&self, chunks: &[ChunkRef]) -> Vec<PageId> {
        let size = chunks
            .last()
            .map(|c| c.file_offset + c.uncompressed_len)
            .unwrap_or(0);
        pages_of_range(self, chunks, 0, size)
    }
}

/// The pages that one caller downloads. Others who want them wait until this is dropped, however
/// the download ends.
struct Mine<'a> {
    store: &'a Store,
    blob: [u8; 16],
    pages: Vec<u64>,
}

impl Drop for Mine<'_> {
    fn drop(&mut self) {
        let mut inf = self.store.inflight.lock().unwrap();
        for p in &self.pages {
            if let Some(s) = inf.remove(&(self.blob, *p)) {
                s.close();
            }
        }
    }
}

/// Pages holding file bytes `[start, end)`.
fn pages_of_range(st: &Store, chunks: &[ChunkRef], start: u64, end: u64) -> Vec<PageId> {
    let ps = st.page_size();
    let mut set = BTreeSet::new();
    let i0 = chunks.partition_point(|c| c.file_offset + c.uncompressed_len <= start);
    for c in chunks[i0..].iter().take_while(|c| c.file_offset < end) {
        let raw = c.compression == Compression::None && c.pieces.len() == 1;
        for p in &c.pieces {
            let (a, b) = if raw {
                let cs = start.max(c.file_offset) - c.file_offset;
                let ce = end.min(c.file_offset + c.uncompressed_len) - c.file_offset;
                (p.blob_offset + cs, p.blob_offset + ce)
            } else {
                (p.blob_offset, p.blob_offset + p.compressed_len)
            };
            if b > a {
                for pg in a / ps..=(b - 1) / ps {
                    set.insert((p.blob_id, pg));
                }
            }
        }
    }
    let mut v: Vec<PageId> = set.into_iter().collect();
    // Keep file order for read-ahead (BTreeSet sorted by blob id; re-sort by first appearance).
    let order: HashMap<[u8; 16], usize> = chunks
        .iter()
        .flat_map(|c| c.pieces.iter().map(|p| p.blob_id))
        .enumerate()
        .fold(HashMap::new(), |mut m, (i, b)| {
            m.entry(b).or_insert(i);
            m
        });
    v.sort_by_key(|(b, p)| (order.get(b).copied().unwrap_or(usize::MAX), *p));
    v
}

/// Group pages into contiguous runs `(blob, first, end)` of at most `MAX_RUN_PAGES`.
fn runs(pages: &[PageId]) -> Vec<([u8; 16], u64, u64)> {
    let mut out: Vec<([u8; 16], u64, u64)> = Vec::new();
    for &(b, p) in pages {
        if let Some(last) = out.last_mut()
            && last.0 == b
            && last.2 == p
            && p - last.1 < MAX_RUN_PAGES
        {
            last.2 = p + 1;
            continue;
        }
        out.push((b, p, p + 1));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_split_on_gaps_blobs_and_size() {
        let a = [1u8; 16];
        let b = [2u8; 16];
        let mut pages = vec![(a, 0), (a, 1), (a, 2), (a, 5), (b, 5), (b, 6)];
        pages.extend((10..30).map(|p| (b, p)));
        let r = runs(&pages);
        assert_eq!(r[0], (a, 0, 3));
        assert_eq!(r[1], (a, 5, 6));
        assert_eq!(r[2], (b, 5, 7));
        assert_eq!(r[3], (b, 10, 26));
        assert_eq!(r[4], (b, 26, 30));
    }
}
