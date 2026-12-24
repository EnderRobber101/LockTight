//! Streaming packer: source files -> 4 MiB chunks -> parallel zstd -> 256 MiB blobs filled to
//! exactly 100% -> AES-256-GCM frames -> concurrent resumable uploads.
//!
//! Blobs are filled one after another, so parallel uploads need somewhere for a finished blob to
//! wait while the next one is packed. With a spool folder (`PackerConfig::spool`) and more than
//! one upload allowed, each blob's **ciphertext** (exactly the bytes Drive gets) is written to
//! `<spool>/<blob>.blob`, and up to `upload_concurrency` finished blobs upload at once while the
//! next is packed; each file is removed as soon as its upload ends. At most
//! `upload_concurrency + 1` blobs are on disk at a time. Without a spool, data flows from the
//! source file through RAM to the network, and the packer waits on the blob it is filling, so in
//! practice one blob uploads at a time.
//!
//! Peak RAM is about one blob of plaintext (kept because the final blob becomes the locally
//! cached Active Tail) plus one `upload_chunk` per running upload (spool) or
//! `upload_concurrency × 2 × upload_chunk` (streaming).
//!
//! The packer is synchronous (it runs on a blocking thread) and spawns async upload tasks on the
//! tokio runtime, one per blob, bounded by a semaphore.

use crate::backend::{
    DynBackend, ObjectSource, RetryPolicy, delete_unfinished, retry, send_object, send_piece,
};
use crate::catalog::Compression;
use crate::consts::*;
use crate::crypto::VaultKeys;
use crate::error::{Error, Result};
use crate::format::{BlobBuilder, Geometry, UploadChunk};
use crate::parity::ParityTxn;
use crate::progress::Progress;
use crate::stable::{CHANGED_SINCE, CLONE_FIRST, KEPT_CHANGING, Reviewed, Stamp, clone_of};
use rayon::prelude::*;
use sha2::{Digest, Sha512};
use std::collections::HashMap;
use std::io::Read;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::runtime::Handle;
use tokio::sync::{Semaphore, mpsc, oneshot};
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
    /// Read, hash and (if worthwhile) compress a local file. With `reviewed`, only that version
    /// of it: a file that is another one by now is left out.
    File {
        path: PathBuf,
        reviewed: Option<Reviewed>,
    },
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
    /// Modification time and permissions of the file at the moment its contents were read.
    pub mtime: i64,
    pub mode: u32,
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
    /// Files that could not be read, or kept changing while they were: key and reason. Nothing
    /// in the layout refers to them.
    pub left_out: Vec<(u64, String)>,
    /// Index into `blobs` of the partially filled final blob (the new Active Tail) and its
    /// plaintext, if the last blob is not exactly full.
    pub tail: Option<(usize, Vec<u8>)>,
    /// Index of the blob that begins with the old tail's plaintext, if it was seeded.
    pub seeded: Option<usize>,
    pub stats: PackStats,
    /// The parity transaction every sealed blob was folded into (the tail is not).
    pub parity: Option<ParityTxn>,
}

#[derive(Clone, Debug)]
pub struct PackerConfig {
    pub geometry: Geometry,
    pub upload_chunk: usize,
    pub upload_concurrency: usize,
    pub zstd_level: i32,
    pub retry: RetryPolicy,
    /// Folder where finished blobs (ciphertext) wait for their upload, so several upload at
    /// once and a blob whose upload was lost can be sent again. `None`: stream each blob
    /// straight from RAM (one upload at a time in practice).
    pub spool: Option<PathBuf>,
    /// Folder for a clone of a file that changed while it was being read (see `stable`).
    pub clones: Option<PathBuf>,
}

/// Extensions whose contents are already compressed; zstd is skipped for them.
const INCOMPRESSIBLE: &[&str] = &[
    "mp4",
    "m4v",
    "mkv",
    "mov",
    "avi",
    "webm",
    "mp3",
    "m4a",
    "aac",
    "ogg",
    "opus",
    "flac",
    "jpg",
    "jpeg",
    "png",
    "gif",
    "heic",
    "heif",
    "webp",
    "avif",
    "zip",
    "gz",
    "tgz",
    "bz2",
    "xz",
    "zst",
    "7z",
    "rar",
    "dmg",
    "pkg",
    "ipa",
    "apk",
    "jar",
    "docx",
    "xlsx",
    "pptx",
    "pages",
    "numbers",
    "key",
    "br",
    "lz4",
    "sparsebundle",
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
    /// The file's time and permissions (files only).
    meta: (i64, u32),
}

/// How reading one source file ended. Failures to write or upload are errors instead: those stop
/// the whole job.
enum ReadEnd {
    Done,
    /// It changed while it was being read.
    Changed,
    /// It is not the version that was reviewed.
    NotReviewed,
    Failed(std::io::Error),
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
    sink: Sink,
}

/// Where the chunks of the blob being filled go.
enum Sink {
    /// Straight to its upload task.
    Stream(mpsc::Sender<UploadChunk>),
    /// To a spool file; `ready` starts the upload once the blob is complete.
    Spool {
        file: std::fs::File,
        written: u64,
        ready: oneshot::Sender<()>,
    },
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
    /// Spool mode: blobs on disk (the one being filled plus finished ones waiting or uploading).
    slots: Arc<Semaphore>,
    /// Spool mode: set when an upload fails, so packing stops early.
    failed: Arc<AtomicBool>,
    /// A copy of the first spooled upload's error, so packing stops with the real reason (a
    /// lost connection, say) rather than a generic one.
    first_err: Arc<std::sync::Mutex<Option<Error>>>,
    current: Option<CurrentBlob>,
    blobs: Vec<PendingBlob>,
    extents: Vec<PackedExtent>,
    files: Vec<PackedFile>,
    left_out: Vec<(u64, String)>,
    stats: PackStats,
    file_hash: Option<(u64, Sha512, u64)>,
    /// The hash each file must have, for those that were read for the review.
    expected: HashMap<u64, [u8; 64]>,
    batch: Vec<Unit>,
    batch_bytes: usize,
    pending_seed: Option<Vec<u8>>,
    seeded: Option<usize>,
    parity: Option<ParityTxn>,
}

const BATCH_BYTES: usize = 64 * 1024 * 1024;
const BATCH_UNITS: usize = 1024;

impl Packer {
    pub fn new(
        keys: Arc<VaultKeys>,
        cfg: PackerConfig,
        backend: DynBackend,
        rt: Handle,
        progress: Arc<Progress>,
    ) -> Self {
        let n = cfg.upload_concurrency.max(1);
        let sem = Arc::new(Semaphore::new(n));
        let mut cfg = cfg;
        if let Some(d) = &cfg.spool {
            // Leftovers of an interrupted run (the vault's write lock makes this the only
            // packer using the folder).
            let ok = std::fs::create_dir_all(d).is_ok();
            if let Ok(rd) = std::fs::read_dir(d) {
                for e in rd.flatten() {
                    if e.path().extension().is_some_and(|x| x == "blob") {
                        let _ = std::fs::remove_file(e.path());
                    }
                }
            }
            if !ok {
                cfg.spool = None;
            }
        }
        if let Some(d) = &cfg.clones {
            crate::stable::clean_clones(d);
        }
        Packer {
            keys,
            cfg,
            backend,
            rt,
            progress,
            sem,
            slots: Arc::new(Semaphore::new(n + 1)),
            failed: Arc::new(AtomicBool::new(false)),
            first_err: Arc::new(std::sync::Mutex::new(None)),
            current: None,
            blobs: Vec::new(),
            extents: Vec::new(),
            files: Vec::new(),
            left_out: Vec::new(),
            stats: PackStats::default(),
            file_hash: None,
            expected: HashMap::new(),
            batch: Vec::new(),
            batch_bytes: 0,
            pending_seed: None,
            seeded: None,
            parity: None,
        }
    }

    /// Fold every blob's ciphertext into `txn` as it is uploaded. The final blob, if it becomes
    /// the Active Tail, is taken back out in [`Packer::finish`].
    pub fn set_parity(&mut self, txn: Option<ParityTxn>) {
        self.parity = txn;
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
        self.current
            .as_ref()
            .map(|c| c.builder.remaining())
            .unwrap_or(self.cfg.geometry.capacity())
    }

    pub fn add_items(&mut self, items: Vec<PackItem>) -> Result<()> {
        for item in items {
            self.add_item(item)?;
        }
        self.flush_batch()
    }

    pub fn add_item(&mut self, item: PackItem) -> Result<()> {
        match item.source {
            PackSource::File { path, reviewed } => self.add_file(item.key, &path, reviewed),
            PackSource::Chunks(chunks) => {
                for c in chunks {
                    debug_assert!(c.compression != Compression::ZstdCont);
                    let n = c.data.len();
                    self.push_unit(
                        Unit {
                            key: item.key,
                            file_offset: c.file_offset,
                            raw: Vec::new(),
                            compressible: false,
                            encoded: Some((c.data, c.compression, c.uncompressed_len)),
                            file_last: false,
                            from_file: false,
                            whole_file_sha: None,
                            meta: (0, 0),
                        },
                        n,
                    )?;
                }
                Ok(())
            }
        }
    }

    /// Read, compress and place one file, as it was at one moment (see `stable`). A file that
    /// cannot be read, or that never holds still, is left out; the others go on.
    fn add_file(&mut self, key: u64, path: &Path, reviewed: Option<Reviewed>) -> Result<()> {
        // Looked at before it is opened: something else may have its name by now.
        let is_reviewed = || match &reviewed {
            None => Ok(true),
            Some(r) => std::fs::metadata(path).map(|m| m.is_file() && r.may_be(&(&m).into())),
        };
        match is_reviewed() {
            Ok(true) => {}
            Ok(false) => return self.leave_out(key, CHANGED_SINCE),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return self.leave_out(key, "it is no longer there");
            }
            Err(e) => return self.leave_out(key, &e.to_string()),
        }
        if let Some(h) = reviewed.and_then(|r| r.sha512) {
            self.expected.insert(key, h);
        }
        let big = std::fs::metadata(path).is_ok_and(|m| m.len() >= CLONE_FIRST);
        for attempt in 0..2 {
            let clone = match &self.cfg.clones {
                Some(dir) if big || attempt == 1 => clone_of(path, dir),
                _ => None,
            };
            if let Some(c) = &clone {
                // Untouched after the clone was made, so the clone is the reviewed version.
                if !is_reviewed().unwrap_or(false) {
                    return self.leave_out(key, CHANGED_SINCE);
                }
                if let ReadEnd::Done = self.read_file(key, path, c.path(), None)? {
                    return Ok(());
                }
                // Not readable as a clone: try the file itself.
                self.forget(key);
            }
            match self.read_file(key, path, path, reviewed)? {
                ReadEnd::Done => return Ok(()),
                ReadEnd::Changed => self.forget(key),
                ReadEnd::NotReviewed => {
                    self.forget(key);
                    return self.leave_out(key, CHANGED_SINCE);
                }
                ReadEnd::Failed(e) => {
                    self.forget(key);
                    return self.leave_out(key, &e.to_string());
                }
            }
        }
        self.leave_out(key, KEPT_CHANGING)
    }

    fn leave_out(&mut self, key: u64, why: &str) -> Result<()> {
        self.left_out.push((key, why.to_string()));
        Ok(())
    }

    /// `path` names the file (for its type); its contents are read from `from`.
    fn read_file(
        &mut self,
        key: u64,
        path: &Path,
        from: &Path,
        reviewed: Option<Reviewed>,
    ) -> Result<ReadEnd> {
        macro_rules! source {
            ($e:expr) => {
                match $e {
                    Ok(v) => v,
                    Err(e) => return Ok(ReadEnd::Failed(e)),
                }
            };
        }
        let mut f = source!(std::fs::File::open(from));
        let before = source!(Stamp::of(&f));
        if reviewed.is_some_and(|r| !r.may_be(&before)) {
            return Ok(ReadEnd::NotReviewed);
        }
        let meta = (before.mtime(), before.mode());
        let compressible = is_compressible_path(path);
        let mut offset = 0u64;
        // Read one chunk ahead so the last unit can be flagged.
        let mut cur = source!(read_chunk(&mut f));
        loop {
            self.rt.block_on(self.progress.control.checkpoint())?;
            let next = if cur.len() == CHUNK_SIZE {
                source!(read_chunk(&mut f))
            } else {
                Vec::new()
            };
            let last = next.is_empty();
            let n = cur.len();
            if last {
                let after = source!(Stamp::of(&f));
                if reviewed.is_some_and(|r| !r.may_be(&after)) {
                    return Ok(ReadEnd::NotReviewed);
                }
                if !after.same_contents(&before) {
                    return Ok(ReadEnd::Changed);
                }
            }
            Progress::add(&self.progress.bytes_read, n as u64);
            self.push_unit(
                Unit {
                    key,
                    file_offset: offset,
                    raw: cur,
                    compressible,
                    encoded: None,
                    file_last: last,
                    from_file: true,
                    whole_file_sha: None,
                    meta,
                },
                n,
            )?;
            offset += n as u64;
            if last {
                return Ok(ReadEnd::Done);
            }
            cur = next;
        }
    }

    /// Take back everything packed for `key`, a file whose last chunk was never packed. Bytes
    /// already placed in a blob stay there, unused, until Clean Up repacks it.
    fn forget(&mut self, key: u64) {
        let mut read = 0;
        self.batch.retain(|u| {
            let ours = u.key == key;
            if ours {
                read += u.raw.len() as u64;
                self.batch_bytes -= u.raw.len();
            }
            !ours
        });
        if let Some((_, _, n)) = self.file_hash.take_if(|(k, _, _)| *k == key) {
            read += n;
            self.stats.bytes_in -= n;
        }
        // This file's extents are the newest ones.
        while let Some(e) = self.extents.pop_if(|e| e.key == key) {
            self.stats.bytes_stored -= e.stored_len;
        }
        Progress::sub(&self.progress.bytes_read, read);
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
            if self.expected.remove(&u.key).is_some_and(|h| h != sha) {
                // These are not the contents that were reviewed. What is in the blob already
                // stays there unused.
                self.stats.bytes_in -= size;
                while let Some(e) = self.extents.pop_if(|e| e.key == u.key) {
                    self.stats.bytes_stored -= e.stored_len;
                }
                return self.leave_out(u.key, CHANGED_SINCE);
            }
            self.files.push(PackedFile {
                key: u.key,
                size,
                sha512: sha,
                mtime: u.meta.0,
                mode: u.meta.1,
            });
            self.stats.files += 1;
            Progress::add(&self.progress.files_done, 1);
        }
        Ok(())
    }

    fn add_payload(
        &mut self,
        key: u64,
        file_offset: u64,
        data: &[u8],
        uncompressed_len: u64,
        comp: Compression,
    ) -> Result<()> {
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
                Compression::ZstdCont => {
                    return Err(Error::Invalid("cannot pack a ZSTD_CONT chunk".into()));
                }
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

    /// Why a spooled upload failed (the first one), for stopping the packing.
    fn upload_failure(&self) -> Error {
        self.first_err
            .lock()
            .unwrap()
            .as_ref()
            .map(copy_err)
            .unwrap_or_else(|| Error::Backend("a blob upload failed".into()))
    }

    fn ensure_current(&mut self) -> Result<()> {
        if self.current.is_some() {
            return Ok(());
        }
        let builder = BlobBuilder::new(&self.keys, self.cfg.geometry, self.cfg.upload_chunk);
        let blob_id = builder.blob_id;
        let backend = self.backend.clone();
        let policy = self.cfg.retry;
        let total = self.cfg.geometry.blob_size;
        let progress = self.progress.clone();
        let (sink, handle) = if let Some(dir) = self.cfg.spool.clone() {
            if self.failed.load(Ordering::SeqCst) {
                return Err(self.upload_failure());
            }
            // Wait for room on disk: the blob being filled plus `n` waiting or uploading.
            let slot = self
                .rt
                .block_on(self.slots.clone().acquire_owned())
                .map_err(|_| Error::Backend("upload semaphore closed".into()))?;
            if self.failed.load(Ordering::SeqCst) {
                return Err(self.upload_failure());
            }
            let path = dir.join(format!("{}.blob", hex::encode(blob_id)));
            let file = {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)?
            };
            let (ready, ready_rx) = oneshot::channel::<()>();
            let sem = self.sem.clone();
            let failed = self.failed.clone();
            let first_err = self.first_err.clone();
            let chunk = self.cfg.upload_chunk;
            let handle = self.rt.spawn(async move {
                let r = async {
                    ready_rx.await.map_err(|_| Error::Cancelled)?;
                    let _permit = sem
                        .acquire_owned()
                        .await
                        .map_err(|_| Error::Backend("upload semaphore closed".into()))?;
                    upload_spooled(backend, policy, blob_id, total, &path, chunk, progress).await
                }
                .await;
                let _ = tokio::fs::remove_file(&path).await;
                if let Err(e) = &r {
                    first_err.lock().unwrap().get_or_insert_with(|| copy_err(e));
                    failed.store(true, Ordering::SeqCst);
                }
                drop(slot);
                r
            });
            (
                Sink::Spool {
                    file,
                    written: 0,
                    ready,
                },
                handle,
            )
        } else {
            let permit = self
                .rt
                .block_on(self.sem.clone().acquire_owned())
                .map_err(|_| Error::Backend("upload semaphore closed".into()))?;
            let (tx, rx) = mpsc::channel::<UploadChunk>(2);
            let handle = self.rt.spawn(async move {
                let r = upload_blob(backend, policy, blob_id, total, rx, progress).await;
                drop(permit);
                r
            });
            (Sink::Stream(tx), handle)
        };
        let index = self.blobs.len();
        self.blobs.push(PendingBlob {
            blob_id,
            used: 0,
            handle,
        });
        let mut builder = builder;
        if let Some(seed) = self.pending_seed.take() {
            builder.append(&seed);
            self.seeded = Some(index);
        }
        self.current = Some(CurrentBlob {
            builder,
            index,
            sink,
        });
        Ok(())
    }

    fn send(&mut self, chunks: Vec<UploadChunk>) -> Result<()> {
        let cur = self.current.as_mut().unwrap();
        if let Some(p) = &mut self.parity {
            for c in &chunks {
                p.fold_chunk(cur.index, c)?;
            }
        }
        write_chunks(&mut cur.sink, chunks)
    }

    fn seal_current(&mut self) -> Result<Option<Vec<u8>>> {
        let Some(cur) = self.current.take() else {
            return Ok(None);
        };
        let CurrentBlob {
            builder,
            index,
            mut sink,
        } = cur;
        let used = builder.used();
        let (chunks, plaintext) = builder.finish();
        if let Some(p) = &mut self.parity {
            for c in &chunks {
                p.fold_chunk(index, c)?;
            }
        }
        write_chunks(&mut sink, chunks)?;
        match sink {
            Sink::Stream(tx) => drop(tx),
            Sink::Spool {
                mut file, ready, ..
            } => {
                file.flush()?;
                drop(file);
                let _ = ready.send(()); // the upload starts now
            }
        }
        self.blobs[index].used = used;
        Ok(Some(plaintext))
    }

    /// Seal the last blob as the Active Tail, wait for every upload, and return the layout.
    pub fn finish(mut self) -> Result<PackOutput> {
        let result = (|| -> Result<Option<(usize, Vec<u8>)>> {
            self.flush_batch()?;
            let idx = self.current.as_ref().map(|c| c.index);
            let tail = self.seal_current()?;
            let tail = idx.zip(tail);
            if let (Some(p), Some((i, pt))) = (&mut self.parity, &tail) {
                p.unfold_new_blob(
                    *i,
                    &self.keys,
                    self.cfg.geometry,
                    self.cfg.upload_chunk,
                    self.blobs[*i].blob_id,
                    pt,
                )?;
            }
            Ok(tail)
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
                let r = (&mut b.handle)
                    .await
                    .unwrap_or_else(|e| Err(Error::Backend(e.to_string())));
                out.push((b, r));
            }
            out
        });
        let mut first_err = None;
        let mut done = Vec::new();
        for (b, r) in results {
            match r {
                Ok(id) => done.push(PackedBlob {
                    blob_id: b.blob_id,
                    used: b.used,
                    drive_file_id: id,
                }),
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        if let Some(e) = first_err {
            // Best effort: remove blobs that did upload so they don't become orphans.
            let ids: Vec<String> = done.into_iter().map(|b| b.drive_file_id).collect();
            rt.block_on(delete_unfinished(&self.backend, &ids));
            return Err(e);
        }
        Ok(PackOutput {
            blobs: done,
            extents: std::mem::take(&mut self.extents),
            files: std::mem::take(&mut self.files),
            left_out: std::mem::take(&mut self.left_out),
            tail,
            seeded: self.seeded,
            stats: self.stats.clone(),
            parity: self.parity.take(),
        })
    }

    /// Stop all uploads and delete blobs that already finished.
    pub fn abort(&mut self) {
        self.current = None; // drops the sender; the task aborts its upload
        let blobs = std::mem::take(&mut self.blobs);
        let backend = self.backend.clone();
        self.rt.block_on(async {
            let mut ids = Vec::new();
            for b in blobs {
                if let Ok(Ok(id)) = b.handle.await {
                    ids.push(id);
                }
            }
            delete_unfinished(&backend, &ids).await;
        });
    }
}

fn write_chunks(sink: &mut Sink, chunks: Vec<UploadChunk>) -> Result<()> {
    for c in chunks {
        match sink {
            Sink::Stream(tx) => {
                if tx.blocking_send(c).is_err() {
                    // The upload task failed; its error is reported by `finish`.
                    return Err(Error::Backend("blob upload task stopped".into()));
                }
            }
            Sink::Spool { file, written, .. } => {
                if c.offset != *written {
                    return Err(Error::Backend(format!(
                        "blob chunk at {} after {} bytes",
                        c.offset, written
                    )));
                }
                file.write_all(&c.data)?;
                *written += c.data.len() as u64;
            }
        }
    }
    Ok(())
}

/// Upload one finished blob from its spool file, in `chunk`-sized pieces.
async fn upload_spooled(
    backend: DynBackend,
    policy: RetryPolicy,
    blob_id: [u8; 16],
    total: u64,
    path: &Path,
    chunk: usize,
    progress: Arc<Progress>,
) -> Result<String> {
    let f = tokio::fs::File::open(path).await?;
    let len = f.metadata().await?.len();
    if len != total {
        return Err(Error::Backend(format!(
            "spooled blob is {len} bytes, expected {total}"
        )));
    }
    send_object(
        &backend,
        &policy,
        &blob_id,
        total,
        chunk,
        &progress,
        &mut SpoolFile(f),
    )
    .await
}

struct SpoolFile(tokio::fs::File);

#[async_trait::async_trait]
impl ObjectSource for SpoolFile {
    async fn read(&mut self, offset: u64, n: usize) -> Result<bytes::Bytes> {
        use tokio::io::{AsyncReadExt, AsyncSeekExt};
        if offset == 0 {
            self.0.rewind().await?;
        }
        let mut buf = vec![0u8; n];
        self.0.read_exact(&mut buf).await?;
        Ok(buf.into())
    }
}

/// Start a blob upload, once the job is not paused.
async fn begin(
    backend: &DynBackend,
    policy: &RetryPolicy,
    blob_id: &[u8; 16],
    total: u64,
    progress: &Progress,
) -> Result<Box<dyn crate::backend::BlobUpload>> {
    progress.control.checkpoint().await?;
    progress
        .control
        .unless_stopped(retry(policy, "begin upload", || {
            backend.begin_blob(blob_id, total)
        }))
        .await
}

fn read_chunk(f: &mut std::fs::File) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut n = 0;
    while n < CHUNK_SIZE {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(r) => n += r,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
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
    let mut up = begin(&backend, &policy, &blob_id, total, &progress).await?;
    let mut complete = false;
    while let Some(chunk) = rx.recv().await {
        send_piece(&policy, &mut up, &chunk, &progress).await?;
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

/// The same error again, for reporting it in two places. Kinds that decide what happens next
/// (a lost connection, a retryable error, a cancel) keep their kind; others keep their text.
fn copy_err(e: &Error) -> Error {
    match e {
        Error::Network(m) => Error::Network(m.clone()),
        Error::Transient(m) => Error::Transient(m.clone()),
        Error::Auth(m) => Error::Auth(m.clone()),
        Error::NoRoom(m) => Error::NoRoom(m.clone()),
        Error::SignedOut => Error::SignedOut,
        Error::ApiOff => Error::ApiOff,
        Error::Cancelled => Error::Cancelled,
        other => Error::Backend(other.to_string()),
    }
}
