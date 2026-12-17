//! Streaming packer: source files -> 4 MiB chunks -> parallel zstd -> 256 MiB blobs filled to
//! exactly 100% -> AES-256-GCM frames -> concurrent resumable uploads.
//!
//! Nothing is staged on disk: data flows from the source file through RAM to the network. Peak RAM
//! is about one blob of plaintext (kept because the final blob becomes the locally cached Active
//! Tail) plus `upload_concurrency × 2 × upload_chunk` of ciphertext in flight.
//!
//! The packer is synchronous (it runs on a blocking thread) and spawns async upload tasks on the
//! tokio runtime, one per blob, bounded by a semaphore.

use crate::backend::{DynBackend, RetryPolicy, retry, upload_chunk_with_retry};
use crate::catalog::Compression;
use crate::consts::*;
use crate::crypto::VaultKeys;
use crate::error::{Error, Result};
use crate::format::{BlobBuilder, Geometry, UploadChunk};
use crate::progress::Progress;
use rayon::prelude::*;
use sha2::{Digest, Sha512};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::runtime::Handle;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;

/// A chunk that is already encoded (compressed or raw), being relocated by defrag or tail rewrite.
#[derive(Clone, Debug)]
pub struct EncodedChunk {
    pub data: Vec<u8>,
    pub uncompressed_len: u64,
    /// `None` or `Zstd` (never `ZstdCont`).
    pub compression: Compression,
    pub file_offset: u64,
}

pub enum PackSource {
    /// Read, hash and (if worthwhile) compress a local file.
    File { path: PathBuf },
    /// Relocate already-encoded chunks.
    Chunks(Vec<EncodedChunk>),
}

pub struct PackItem {
    /// Opaque key chosen by the caller (identifies the node).
    pub key: u64,
    pub source: PackSource,
}

#[derive(Clone, Debug)]
pub struct PackedExtent {
    pub key: u64,
    pub blob_index: usize,
    pub blob_offset: u64,
    pub stored_len: u64,
    pub uncompressed_len: u64,
    pub compression: Compression,
    pub file_offset: u64,
}

#[derive(Clone, Debug)]
pub struct PackedFile {
    pub key: u64,
    pub size: u64,
    pub sha512: [u8; 64],
}

#[derive(Clone, Debug)]
pub struct PackedBlob {
    pub blob_id: [u8; 16],
    pub used: u64,
    pub drive_file_id: String,
}

#[derive(Debug, Default, Clone)]
pub struct PackStats {
    pub bytes_in: u64,
    pub bytes_stored: u64,
    pub files: u64,
}

pub struct PackOutput {
    pub blobs: Vec<PackedBlob>,
    pub extents: Vec<PackedExtent>,
    pub files: Vec<PackedFile>,
    /// Index into `blobs` of the partially filled final blob (the new Active Tail) and its
    /// plaintext, if the last blob is not exactly full.
    pub tail: Option<(usize, Vec<u8>)>,
    /// Index of the blob that begins with the old tail's plaintext, if it was seeded.
    pub seeded: Option<usize>,
    pub stats: PackStats,
}

#[derive(Clone, Debug)]
pub struct PackerConfig {
    pub geometry: Geometry,
    pub upload_chunk: usize,
    pub upload_concurrency: usize,
    pub zstd_level: i32,
    pub retry: RetryPolicy,
}

/// Extensions whose contents are already compressed; zstd is skipped for them.
const INCOMPRESSIBLE: &[&str] = &[
    "mp4", "m4v", "mkv", "mov", "avi", "webm", "mp3", "m4a", "aac", "ogg", "opus", "flac", "jpg", "jpeg",
    "png", "gif", "heic", "heif", "webp", "avif", "zip", "gz", "tgz", "bz2", "xz", "zst", "7z", "rar", "dmg",
    "pkg", "ipa", "apk", "jar", "docx", "xlsx", "pptx", "pages", "numbers", "key", "br", "lz4", "sparsebundle",
];

pub fn is_compressible_path(path: &Path) -> bool {
    match path.extension().and_then(|e| e.to_str()) {
        Some(ext) => !INCOMPRESSIBLE.contains(&ext.to_ascii_lowercase().as_str()),
        None => true,
    }
}

struct Unit {
    key: u64,
    file_offset: u64,
    /// Raw bytes (files) — hashed and maybe compressed.
    raw: Vec<u8>,
    compressible: bool,
    /// Set by the parallel stage when compression helped, or given up front for relocations.
    encoded: Option<(Vec<u8>, Compression, u64)>,
    /// True for the last unit of a file source.
    file_last: bool,
    from_file: bool,
    /// SHA-512 computed in the parallel stage when the unit is a whole file.
    whole_file_sha: Option<[u8; 64]>,
}

impl Unit {
    fn encode(&mut self, level: i32) {
        if self.from_file && self.file_offset == 0 && self.file_last {
            self.whole_file_sha = Some(Sha512::digest(&self.raw).into());
        }
        if self.encoded.is_some() || self.raw.is_empty() || !self.compressible {
            return;
        }
        if let Ok(c) = zstd::bulk::compress(&self.raw, level)
            && (c.len() as u64) * 100 < (self.raw.len() as u64) * 97
        {
            let n = self.raw.len() as u64;
            self.encoded = Some((c, Compression::Zstd, n));
        }
    }
}

struct CurrentBlob {
    builder: BlobBuilder,
    index: usize,
    tx: Option<mpsc::Sender<UploadChunk>>,
}

struct PendingBlob {
    blob_id: [u8; 16],
    used: u64,
    handle: JoinHandle<Result<String>>,
}

pub struct Packer {
    keys: Arc<VaultKeys>,
    cfg: PackerConfig,
    backend: DynBackend,
    rt: Handle,
    progress: Arc<Progress>,
    sem: Arc<Semaphore>,
    current: Option<CurrentBlob>,
    blobs: Vec<PendingBlob>,
    extents: Vec<PackedExtent>,
    files: Vec<PackedFile>,
    stats: PackStats,
    file_hash: Option<(u64, Sha512, u64)>,
    batch: Vec<Unit>,
    batch_bytes: usize,
    pending_seed: Option<Vec<u8>>,
    seeded: Option<usize>,
}

const BATCH_BYTES: usize = 64 * 1024 * 1024;
const BATCH_UNITS: usize = 1024;

impl Packer {
    pub fn new(keys: Arc<VaultKeys>, cfg: PackerConfig, backend: DynBackend, rt: Handle, progress: Arc<Progress>) -> Self {
        let sem = Arc::new(Semaphore::new(cfg.upload_concurrency.max(1)));
        Packer {
            keys,
            cfg,
            backend,
            rt,
            progress,
            sem,
            current: None,
            blobs: Vec::new(),
            extents: Vec::new(),
            files: Vec::new(),
            stats: PackStats::default(),
            file_hash: None,
            batch: Vec::new(),
            batch_bytes: 0,
            pending_seed: None,
            seeded: None,
        }
    }

    /// Start the first new blob with the old Active Tail's plaintext (byte-for-byte, so existing
    /// extents keep their offsets). Applied lazily: if nothing is ever packed, no blob is written
    /// and the old tail stays as it is.
    pub fn seed_tail(&mut self, plaintext: Vec<u8>) {
        assert!((plaintext.len() as u64) < self.cfg.geometry.capacity());
        self.pending_seed = Some(plaintext);
    }

    /// Bytes still free in the blob being filled (or a whole blob if none is open).
    pub fn current_remaining(&self) -> u64 {
        self.current.as_ref().map(|c| c.builder.remaining()).unwrap_or(self.cfg.geometry.capacity())
    }

    pub fn add_items(&mut self, items: Vec<PackItem>) -> Result<()> {
        for item in items {
            self.add_item(item)?;
        }
        self.flush_batch()
    }

    pub fn add_item(&mut self, item: PackItem) -> Result<()> {
        match item.source {
            PackSource::File { path } => self.add_file(item.key, &path),
            PackSource::Chunks(chunks) => {
                for c in chunks {
                    debug_assert!(c.compression != Compression::ZstdCont);
                    let n = c.data.len();
                    self.push_unit(Unit {
                        key: item.key,
                        file_offset: c.file_offset,
                        raw: Vec::new(),
                        compressible: false,
                        encoded: Some((c.data, c.compression, c.uncompressed_len)),
                        file_last: false,
                        from_file: false,
                        whole_file_sha: None,
                    }, n)?;
                }
                Ok(())
            }
        }
    }

    fn add_file(&mut self, key: u64, path: &Path) -> Result<()> {
        let mut f = std::fs::File::open(path)
            .map_err(|e| Error::Io(std::io::Error::new(e.kind(), format!("{}: {e}", path.display()))))?;
        let compressible = is_compressible_path(path);
        let mut offset = 0u64;
        // Read one chunk ahead so the last unit can be flagged.
        let mut cur = read_chunk(&mut f, path)?;
        loop {
            let next = if cur.len() == CHUNK_SIZE { read_chunk(&mut f, path)? } else { Vec::new() };
            let last = next.is_empty();
            let n = cur.len();
            Progress::add(&self.progress.bytes_read, n as u64);
            self.push_unit(Unit {
                key,
                file_offset: offset,
                raw: cur,
                compressible,
                encoded: None,
                file_last: last,
                from_file: true,
                whole_file_sha: None,
            }, n)?;
            offset += n as u64;
            if last {
                return Ok(());
            }
            cur = next;
        }
    }

    fn push_unit(&mut self, u: Unit, n: usize) -> Result<()> {
        self.batch.push(u);
        self.batch_bytes += n;
        if self.batch_bytes >= BATCH_BYTES || self.batch.len() >= BATCH_UNITS {
            self.flush_batch()?;
        }
        Ok(())
    }

    fn flush_batch(&mut self) -> Result<()> {
        if self.batch.is_empty() {
            return Ok(());
        }
        let level = self.cfg.zstd_level;
        let mut batch = std::mem::take(&mut self.batch);
        self.batch_bytes = 0;
        batch.par_iter_mut().for_each(|u| u.encode(level));
        for u in batch {
            self.consume_unit(u)?;
        }
        Ok(())
    }

    fn consume_unit(&mut self, mut u: Unit) -> Result<()> {
        if u.from_file {
            let hashed_in_parallel = u.whole_file_sha.is_some();
            if !hashed_in_parallel {
                match &mut self.file_hash {
                    Some((k, h, n)) if *k == u.key => {
                        h.update(&u.raw);
                        *n += u.raw.len() as u64;
                    }
                    _ => {
                        let mut h = Sha512::new();
                        h.update(&u.raw);
                        self.file_hash = Some((u.key, h, u.raw.len() as u64));
                    }
                }
            }
            self.stats.bytes_in += u.raw.len() as u64;
        }
        let encoded = u.encoded.take();
        let (payload, comp, ulen): (&[u8], Compression, u64) = match &encoded {
            Some((d, c, n)) => (d, *c, *n),
            None => (&u.raw, Compression::None, u.raw.len() as u64),
        };
        if !payload.is_empty() {
            self.stats.bytes_stored += payload.len() as u64;
            self.add_payload(u.key, u.file_offset, payload, ulen, comp)?;
        }
        if u.from_file && u.file_last {
            let (size, sha) = match u.whole_file_sha {
                Some(sha) => (u.raw.len() as u64, sha),
                None => {
                    let (_, h, n) = self.file_hash.take().expect("file hash state");
                    (n, h.finalize().into())
                }
            };
            self.files.push(PackedFile { key: u.key, size, sha512: sha });
            self.stats.files += 1;
            Progress::add(&self.progress.files_done, 1);
        }
        Ok(())
    }

    fn add_payload(&mut self, key: u64, file_offset: u64, data: &[u8], uncompressed_len: u64, comp: Compression) -> Result<()> {
        let mut rest = data;
        let mut first = true;
        let mut none_offset = file_offset;
        while !rest.is_empty() {
            self.ensure_current()?;
            let cur = self.current.as_mut().unwrap();
            let take = (cur.builder.remaining() as usize).min(rest.len());
            let blob_offset = cur.builder.used();
            cur.builder.append(&rest[..take]);
            let (c, ulen, foff) = match comp {
                Compression::None => (Compression::None, take as u64, none_offset),
                Compression::Zstd if first => (Compression::Zstd, uncompressed_len, file_offset),
                Compression::Zstd => (Compression::ZstdCont, 0, file_offset),
                Compression::ZstdCont => return Err(Error::Invalid("cannot pack a ZSTD_CONT chunk".into())),
            };
            self.extents.push(PackedExtent {
                key,
                blob_index: cur.index,
                blob_offset,
                stored_len: take as u64,
                uncompressed_len: ulen,
                compression: c,
                file_offset: foff,
            });
            none_offset += take as u64;
            rest = &rest[take..];
            first = false;
            let chunks = cur.builder.drain_ready();
            let full = cur.builder.remaining() == 0;
            self.send(chunks)?;
            if full {
                self.seal_current()?;
            }
        }
        Ok(())
    }

    fn ensure_current(&mut self) -> Result<()> {
        if self.current.is_some() {
            return Ok(());
        }
        let builder = BlobBuilder::new(&self.keys, self.cfg.geometry, self.cfg.upload_chunk);
        let permit = self
            .rt
            .block_on(self.sem.clone().acquire_owned())
            .map_err(|_| Error::Backend("upload semaphore closed".into()))?;
        let (tx, rx) = mpsc::channel::<UploadChunk>(2);
        let blob_id = builder.blob_id;
        let backend = self.backend.clone();
        let policy = self.cfg.retry;
        let total = self.cfg.geometry.blob_size;
        let progress = self.progress.clone();
        let handle = self.rt.spawn(async move {
            let r = upload_blob(backend, policy, blob_id, total, rx, progress).await;
            drop(permit);
            r
        });
        let index = self.blobs.len();
        self.blobs.push(PendingBlob { blob_id, used: 0, handle });
        let mut builder = builder;
        if let Some(seed) = self.pending_seed.take() {
            builder.append(&seed);
            self.seeded = Some(index);
        }
        self.current = Some(CurrentBlob { builder, index, tx: Some(tx) });
        Ok(())
    }

    fn send(&mut self, chunks: Vec<UploadChunk>) -> Result<()> {
        let cur = self.current.as_mut().unwrap();
        for c in chunks {
            let tx = cur.tx.as_ref().unwrap();
            if tx.blocking_send(c).is_err() {
                // The upload task failed; its error is reported by `finish`.
                return Err(Error::Backend("blob upload task stopped".into()));
            }
        }
        Ok(())
    }

    fn seal_current(&mut self) -> Result<Option<Vec<u8>>> {
        let Some(cur) = self.current.take() else { return Ok(None) };
        let CurrentBlob { builder, index, tx } = cur;
        let used = builder.used();
        let (chunks, plaintext) = builder.finish();
        let tx = tx.unwrap();
        for c in chunks {
            if tx.blocking_send(c).is_err() {
                return Err(Error::Backend("blob upload task stopped".into()));
            }
        }
        drop(tx);
        self.blobs[index].used = used;
        Ok(Some(plaintext))
    }

    /// Seal the last blob as the Active Tail, wait for every upload, and return the layout.
    pub fn finish(mut self) -> Result<PackOutput> {
        let result = (|| -> Result<Option<(usize, Vec<u8>)>> {
            self.flush_batch()?;
            let idx = self.current.as_ref().map(|c| c.index);
            let tail = self.seal_current()?;
            Ok(idx.zip(tail))
        })();
        let tail = match result {
            Ok(t) => t,
            Err(e) => {
                self.abort();
                return Err(e);
            }
        };
        let blobs = std::mem::take(&mut self.blobs);
        let rt = self.rt.clone();
        let results: Vec<(PendingBlob, Result<String>)> = rt.block_on(async {
            let mut out = Vec::new();
            for mut b in blobs {
                let r = (&mut b.handle).await.unwrap_or_else(|e| Err(Error::Backend(e.to_string())));
                out.push((b, r));
            }
            out
        });
        let mut first_err = None;
        let mut done = Vec::new();
        for (b, r) in results {
            match r {
                Ok(id) => done.push(PackedBlob { blob_id: b.blob_id, used: b.used, drive_file_id: id }),
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        if let Some(e) = first_err {
            // Best effort: remove blobs that did upload so they don't become orphans.
            let backend = self.backend.clone();
            rt.block_on(async {
                for b in &done {
                    let _ = backend.delete(&b.drive_file_id).await;
                }
            });
            return Err(e);
        }
        Ok(PackOutput {
            blobs: done,
            extents: std::mem::take(&mut self.extents),
            files: std::mem::take(&mut self.files),
            tail,
            seeded: self.seeded,
            stats: self.stats.clone(),
        })
    }

    /// Stop all uploads and delete blobs that already finished.
    pub fn abort(&mut self) {
        self.current = None; // drops the sender; the task aborts its upload
        let blobs = std::mem::take(&mut self.blobs);
        let backend = self.backend.clone();
        self.rt.block_on(async {
            for b in blobs {
                if let Ok(Ok(id)) = b.handle.await {
                    let _ = backend.delete(&id).await;
                }
            }
        });
    }
}

fn read_chunk(f: &mut std::fs::File, path: &Path) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut n = 0;
    while n < CHUNK_SIZE {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(r) => n += r,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(std::io::Error::new(e.kind(), format!("{}: {e}", path.display())))),
        }
    }
    buf.truncate(n);
    Ok(buf)
}

async fn upload_blob(
    backend: DynBackend,
    policy: RetryPolicy,
    blob_id: [u8; 16],
    total: u64,
    mut rx: mpsc::Receiver<UploadChunk>,
    progress: Arc<Progress>,
) -> Result<String> {
    let mut up = retry(&policy, "begin upload", || backend.begin_blob(&blob_id, total)).await?;
    let mut complete = false;
    while let Some(chunk) = rx.recv().await {
        if let Err(e) = upload_chunk_with_retry(&policy, &mut up, &chunk).await {
            up.abort().await;
            return Err(e);
        }
        Progress::add(&progress.bytes_uploaded, chunk.data.len() as u64);
        if chunk.last {
            complete = true;
            break;
        }
    }
    if !complete {
        up.abort().await;
        return Err(Error::Cancelled);
    }
    crate::backend::finish_with_retry(&policy, &mut up).await
}

/// Group a file's chunk keys -> count, for callers that need per-key extent ordering.
pub fn extents_by_key(extents: &[PackedExtent]) -> HashMap<u64, Vec<&PackedExtent>> {
    let mut m: HashMap<u64, Vec<&PackedExtent>> = HashMap::new();
    for e in extents {
        m.entry(e.key).or_default().push(e);
    }
    m
}
