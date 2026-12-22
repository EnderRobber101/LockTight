//! Parallel ranged reader: extents -> coalesced frame-aligned slices -> concurrent HTTP `Range`
//! fetches (6-8 in flight) -> AES-GCM decrypt -> zstd decode -> sink, with SHA-512 verification.
//!
//! Slices are planned in *need order* (file by file, chunk by chunk), so each file's bytes arrive
//! in order and can be hashed as they stream, while neighbouring files packed together in a blob
//! collapse into a single 16 MiB request. Data for the Active Tail is served from the local cache.

use crate::backend::{DynBackend, RetryPolicy, retry};
use crate::catalog::{Compression, ExtentRow};
use crate::consts::*;
use crate::crypto::VaultKeys;
use crate::error::{Error, Result};
use crate::format::{Geometry, decrypt_frames};
use crate::local_blob::{LocalBlob, read_local};
use crate::progress::Progress;
use bytes::Bytes;
use futures::StreamExt;
use sha2::{Digest, Sha512};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Clone)]
pub struct BlobLoc {
    pub drive_file_id: String,
    pub seq: i64,
    /// Plaintext of the blob when this Mac has it (the Active Tail).
    pub local: Option<Arc<LocalBlob>>,
}

#[derive(Clone)]
pub struct ReadCtx {
    pub keys: Arc<VaultKeys>,
    pub geometry: Geometry,
    pub backend: DynBackend,
    pub retry: RetryPolicy,
    pub concurrency: usize,
    pub slice_size: usize,
    pub blobs: Arc<HashMap<[u8; 16], BlobLoc>>,
    pub progress: Arc<Progress>,
}

/// One independently decodable unit: a zstd frame (possibly split across blobs) or a raw run.
#[derive(Clone, Debug)]
pub struct ChunkRef {
    pub file_offset: u64,
    pub uncompressed_len: u64,
    pub compression: Compression,
    pub pieces: Vec<ExtentRow>,
}

impl ChunkRef {
    pub fn stored_len(&self) -> u64 {
        self.pieces.iter().map(|p| p.compressed_len).sum()
    }
}

/// Group a file's extents (in extent_index order) into decodable chunks.
pub fn chunks_of(extents: &[ExtentRow]) -> Result<Vec<ChunkRef>> {
    let mut out: Vec<ChunkRef> = Vec::new();
    for e in extents {
        match e.compression {
            Compression::ZstdCont => {
                let last = out
                    .last_mut()
                    .filter(|c| c.compression == Compression::Zstd)
                    .ok_or_else(|| {
                        Error::Integrity(format!("orphan ZSTD_CONT extent in node {}", e.node_id))
                    })?;
                last.pieces.push(e.clone());
            }
            c => out.push(ChunkRef {
                file_offset: e.file_offset,
                uncompressed_len: e.uncompressed_len,
                compression: c,
                pieces: vec![e.clone()],
            }),
        }
    }
    Ok(out)
}

struct Piece {
    chunk: usize,
    blob: [u8; 16],
    offset: u64,
    len: u64,
    last_in_chunk: bool,
}

struct Slice {
    blob: [u8; 16],
    f0: u64,
    f1: u64,
    pieces: Vec<usize>,
}

/// Merge neighbouring pieces into frame-aligned slices of at most `slice_size` plaintext bytes,
/// bridging gaps of up to 1 MiB (cheaper to over-read than to issue another request).
fn plan_slices(geometry: Geometry, pieces: &[Piece], slice_size: usize) -> Vec<Slice> {
    let max_frames = (slice_size / FRAME_PLAINTEXT).max(1) as u64;
    let gap_frames = (1024 * 1024 / FRAME_PLAINTEXT) as u64;
    let mut out: Vec<Slice> = Vec::new();
    for (i, p) in pieces.iter().enumerate() {
        let (f0, f1) = geometry.frames_covering(p.offset, p.len);
        if let Some(cur) = out.last_mut()
            && cur.blob == p.blob
            && f0 >= cur.f0
            && f0 <= cur.f1 + gap_frames
            && f1.max(cur.f1) - cur.f0 <= max_frames
        {
            cur.f1 = cur.f1.max(f1);
            cur.pieces.push(i);
            continue;
        }
        out.push(Slice {
            blob: p.blob,
            f0,
            f1,
            pieces: vec![i],
        });
    }
    out
}

async fn fetch_slice(ctx: ReadCtx, blob: [u8; 16], f0: u64, f1: u64) -> Result<(u64, Bytes)> {
    let g = ctx.geometry;
    let (pt_start, pt_len) = g.pt_span(f0, f1);
    let loc = ctx
        .blobs
        .get(&blob)
        .ok_or_else(|| Error::Integrity(format!("unknown blob {}", hex::encode(blob))))?;
    if let Some(local) = &loc.local
        && let Some(pt) = read_local(local, pt_start, pt_start + pt_len).await
    {
        return Ok((pt_start, Bytes::from(pt)));
    }
    let (ct_off, ct_len) = g.ct_span(f0, f1);
    let id = loc.drive_file_id.clone();
    let ct = retry(&ctx.retry, "read range", || {
        ctx.backend.read_range(&id, ct_off, ct_len)
    })
    .await?;
    Progress::add(&ctx.progress.bytes_downloaded, ct.len() as u64);
    let keys = ctx.keys.clone();
    let pt = tokio::task::spawn_blocking(move || decrypt_frames(&keys, g, &blob, f0, &ct))
        .await
        .map_err(|e| Error::Backend(e.to_string()))??;
    Ok((pt_start, Bytes::from(pt)))
}

pub type ChunkCallback = Box<dyn FnMut(usize, &[u8]) -> Result<()> + Send>;

/// Fetch the stored bytes of each chunk (concatenating split pieces) and hand them to
/// `on_chunk(chunk_index, bytes)` in order, on a blocking thread.
pub async fn stream_chunks(
    ctx: &ReadCtx,
    chunks: Arc<Vec<ChunkRef>>,
    mut on_chunk: ChunkCallback,
) -> Result<()> {
    let mut pieces = Vec::new();
    for (ci, c) in chunks.iter().enumerate() {
        let n = c.pieces.len();
        for (pi, p) in c.pieces.iter().enumerate() {
            // `slice_size` is a soft cap: a larger piece simply gets a slice of its own.
            if p.compressed_len > ctx.geometry.capacity() {
                return Err(Error::Integrity("extent larger than a blob".into()));
            }
            pieces.push(Piece {
                chunk: ci,
                blob: p.blob_id,
                offset: p.blob_offset,
                len: p.compressed_len,
                last_in_chunk: pi + 1 == n,
            });
        }
    }
    let slices = plan_slices(ctx.geometry, &pieces, ctx.slice_size);
    let pieces = Arc::new(pieces);
    let fetch_order: Vec<([u8; 16], u64, u64)> =
        slices.iter().map(|s| (s.blob, s.f0, s.f1)).collect();
    let slice_pieces: Vec<Vec<usize>> = slices.into_iter().map(|s| s.pieces).collect();

    let (tx, mut rx) = tokio::sync::mpsc::channel::<(usize, u64, Bytes)>(ctx.concurrency.max(1));
    let pieces_c = pieces.clone();
    let consumer = tokio::task::spawn_blocking(move || -> Result<()> {
        let mut partial: HashMap<usize, Vec<u8>> = HashMap::new();
        while let Some((si, pt_start, data)) = rx.blocking_recv() {
            for &pi in &slice_pieces[si] {
                let p = &pieces_c[pi];
                let s = (p.offset - pt_start) as usize;
                let e = s + p.len as usize;
                if e > data.len() {
                    return Err(Error::Integrity(
                        "extent extends past the end of the blob data".into(),
                    ));
                }
                let bytes = &data[s..e];
                let single = p.last_in_chunk && !partial.contains_key(&p.chunk);
                if single {
                    on_chunk(p.chunk, bytes)?;
                } else {
                    let buf = partial.entry(p.chunk).or_default();
                    buf.extend_from_slice(bytes);
                    if p.last_in_chunk {
                        let buf = partial.remove(&p.chunk).unwrap();
                        on_chunk(p.chunk, &buf)?;
                    }
                }
            }
        }
        if !partial.is_empty() {
            return Err(Error::Integrity("incomplete split chunk".into()));
        }
        Ok(())
    });

    let c2 = ctx.clone();
    let mut stream = futures::stream::iter(fetch_order.into_iter().enumerate())
        .map(move |(i, (b, f0, f1))| {
            let c = c2.clone();
            tokio::spawn(async move { fetch_slice(c, b, f0, f1).await.map(|(s, d)| (i, s, d)) })
        })
        .buffered(ctx.concurrency.max(1));
    let mut fetch_err = None;
    while let Some(r) = stream.next().await {
        match r.map_err(|e| Error::Backend(e.to_string())).and_then(|x| x) {
            Ok((i, s, d)) => {
                if tx.send((i, s, d)).await.is_err() {
                    break; // consumer failed; its error wins
                }
            }
            Err(e) => {
                fetch_err = Some(e);
                break;
            }
        }
    }
    drop(tx);
    drop(stream);
    let consumed = consumer.await.map_err(|e| Error::Backend(e.to_string()))?;
    match (fetch_err, consumed) {
        (_, Err(e)) => Err(e),
        (Some(e), Ok(())) => Err(e),
        (None, Ok(())) => Ok(()),
    }
}

/// A file to read back.
#[derive(Clone, Debug)]
pub struct ReadFile {
    pub key: u64,
    pub size: u64,
    pub sha512: Option<Vec<u8>>,
    pub extents: Vec<ExtentRow>,
}

pub trait ReadSink: Send {
    fn write(&mut self, key: u64, offset: u64, data: &[u8]) -> Result<()>;
    /// Called once per file after all bytes were written. `sha_ok` is `None` if no hash was
    /// recorded for the file.
    fn finish(&mut self, key: u64, size: u64, sha_ok: Option<bool>) -> Result<()>;
}

struct FileState {
    key: u64,
    size: u64,
    expected: Option<Vec<u8>>,
    written: u64,
    hasher: Sha512,
}

/// Read whole files, verifying SHA-512 end to end, into `sink`. Returns the sink.
pub async fn read_files<S: ReadSink + 'static>(
    ctx: &ReadCtx,
    mut files: Vec<ReadFile>,
    mut sink: S,
) -> Result<S> {
    // Files in physical order so directory restores read blobs sequentially.
    let first_loc = |f: &ReadFile| {
        f.extents
            .first()
            .map(|e| {
                (
                    ctx.blobs.get(&e.blob_id).map(|b| b.seq).unwrap_or(i64::MAX),
                    e.blob_offset,
                )
            })
            .unwrap_or((i64::MIN, 0))
    };
    files.sort_by_key(|f| first_loc(f));

    let mut chunks = Vec::new();
    let mut chunk_file = Vec::new();
    let mut states = Vec::new();
    for (fi, f) in files.iter().enumerate() {
        let mut cs = chunks_of(&f.extents)?;
        cs.sort_by_key(|c| c.file_offset);
        let mut expect = 0u64;
        for c in &cs {
            if c.file_offset != expect {
                return Err(Error::Integrity(format!(
                    "extent map of file {} has a gap or overlap",
                    f.key
                )));
            }
            expect += c.uncompressed_len;
        }
        if expect != f.size {
            return Err(Error::Integrity(format!(
                "extents of file {} cover {expect} of {} bytes",
                f.key, f.size
            )));
        }
        for c in cs {
            chunks.push(c);
            chunk_file.push(fi);
        }
        states.push(FileState {
            key: f.key,
            size: f.size,
            expected: f.sha512.clone(),
            written: 0,
            hasher: Sha512::new(),
        });
    }
    // Empty files complete immediately.
    for st in states.iter_mut().filter(|s| s.size == 0) {
        let ok = st
            .expected
            .as_ref()
            .map(|e| e[..] == Sha512::digest([])[..]);
        sink.finish(st.key, 0, ok)?;
    }

    let shared = Arc::new(std::sync::Mutex::new((sink, states)));
    let chunks = Arc::new(chunks);
    let chunks_c = chunks.clone();
    let shared_c = shared.clone();
    let progress = ctx.progress.clone();
    let cb: ChunkCallback = Box::new(move |ci, stored| {
        let c = &chunks_c[ci];
        let decoded;
        let data: &[u8] = match c.compression {
            Compression::None => stored,
            Compression::Zstd => {
                decoded = zstd::bulk::decompress(stored, c.uncompressed_len as usize)
                    .map_err(|e| Error::Integrity(format!("zstd decode failed: {e}")))?;
                &decoded
            }
            Compression::ZstdCont => {
                return Err(Error::Integrity("unexpected ZSTD_CONT head".into()));
            }
        };
        if data.len() as u64 != c.uncompressed_len {
            return Err(Error::Integrity(
                "decoded chunk has the wrong length".into(),
            ));
        }
        let mut g = shared_c.lock().unwrap();
        let (sink, states) = &mut *g;
        let st = &mut states[chunk_file[ci]];
        sink.write(st.key, c.file_offset, data)?;
        st.hasher.update(data);
        st.written += data.len() as u64;
        if st.written == st.size {
            let digest = std::mem::take(&mut st.hasher).finalize();
            let ok = st.expected.as_ref().map(|e| e[..] == digest[..]);
            sink.finish(st.key, st.size, ok)?;
            Progress::add(&progress.files_done, 1);
        }
        Ok(())
    });
    stream_chunks(ctx, chunks, cb).await?;
    let (sink, states) = Arc::try_unwrap(shared)
        .map_err(|_| Error::Backend("reader state still shared".into()))?
        .into_inner()
        .unwrap();
    if let Some(st) = states.iter().find(|s| s.written != s.size) {
        return Err(Error::Integrity(format!(
            "file {} was only partially read",
            st.key
        )));
    }
    Ok(sink)
}

/// Writes files under a destination folder without following links: each file goes to a new
/// private temp file, is read back and checked against its SHA-512, and is then published with
/// one rename that never replaces anything unless overwrite was chosen (see `safe_write`).
pub struct FileSink {
    root: crate::safe_write::DestRoot,
    targets: HashMap<u64, FileTarget>,
    open: HashMap<u64, crate::safe_write::TempFile>,
    overwrite: bool,
}

pub struct FileTarget {
    /// Relative to the destination folder.
    pub rel: PathBuf,
    pub mode: u32,
    pub mtime: i64,
    pub sha512: Option<Vec<u8>>,
    pub attrs: crate::attrs::Attrs,
}

impl FileSink {
    pub fn new(
        root: crate::safe_write::DestRoot,
        targets: HashMap<u64, FileTarget>,
        overwrite: bool,
    ) -> Self {
        FileSink {
            root,
            targets,
            open: HashMap::new(),
            overwrite,
        }
    }

    fn file(&mut self, key: u64) -> Result<&crate::safe_write::TempFile> {
        if !self.open.contains_key(&key) {
            let t = self
                .targets
                .get(&key)
                .ok_or_else(|| Error::Invalid(format!("no target for {key}")))?;
            let f = self.root.create_temp(&t.rel)?;
            self.open.insert(key, f);
        }
        Ok(self.open.get(&key).unwrap())
    }
}

impl ReadSink for FileSink {
    fn write(&mut self, key: u64, offset: u64, data: &[u8]) -> Result<()> {
        use std::os::unix::fs::FileExt;
        self.file(key)?.file().write_all_at(data, offset)?;
        Ok(())
    }

    fn finish(&mut self, key: u64, _size: u64, sha_ok: Option<bool>) -> Result<()> {
        self.file(key)?;
        // Dropping the temp file (on any error below) removes it: no partial plaintext stays.
        let f = self.open.remove(&key).unwrap();
        let t = &self.targets[&key];
        if sha_ok == Some(false) {
            drop(f);
            return Err(Error::Integrity(format!(
                "SHA-512 mismatch for {}",
                self.root.path().join(&t.rel).display()
            )));
        }
        let mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(t.mtime.max(0) as u64);
        f.publish(t.sha512.as_deref(), t.mode, mtime, &t.attrs, self.overwrite)
    }
}

/// Only checks hashes; used by `verify` and by defrag's read-back verification.
#[derive(Default)]
pub struct VerifySink {
    pub ok: Vec<u64>,
    pub bad: Vec<u64>,
    pub unhashed: Vec<u64>,
    /// Files that could not be read at all (a frame failed authentication, or a blob is
    /// missing), with the reason. Filled only by [`verify_files`].
    pub unreadable: Vec<(u64, String)>,
}

/// Verify whole files (SHA-512 end to end) and name every damaged one. All files are read in
/// one parallel stream; if that stops at damage, the files are read again one by one so that a
/// damaged file does not hide the state of the others. Network failures that outlast the retry
/// policy still end the verification.
pub async fn verify_files(ctx: &ReadCtx, files: Vec<ReadFile>) -> Result<VerifySink> {
    match read_files(ctx, files.clone(), VerifySink::default()).await {
        Ok(s) => Ok(s),
        Err(Error::Integrity(_) | Error::NotFound(_)) => {
            let mut all = VerifySink::default();
            for f in files {
                let key = f.key;
                match read_files(ctx, vec![f], VerifySink::default()).await {
                    Ok(one) => {
                        all.ok.extend(one.ok);
                        all.bad.extend(one.bad);
                        all.unhashed.extend(one.unhashed);
                    }
                    Err(e @ (Error::Integrity(_) | Error::NotFound(_))) => {
                        all.unreadable.push((key, e.to_string()));
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(all)
        }
        Err(e) => Err(e),
    }
}

impl ReadSink for VerifySink {
    fn write(&mut self, _key: u64, _offset: u64, _data: &[u8]) -> Result<()> {
        Ok(())
    }
    fn finish(&mut self, key: u64, _size: u64, sha_ok: Option<bool>) -> Result<()> {
        match sha_ok {
            Some(true) => self.ok.push(key),
            Some(false) => self.bad.push(key),
            None => self.unhashed.push(key),
        }
        Ok(())
    }
}

/// Collects file contents in memory (tests).
#[derive(Default)]
pub struct MemSink {
    pub files: HashMap<u64, Vec<u8>>,
    pub bad: Vec<u64>,
}

impl ReadSink for MemSink {
    fn write(&mut self, key: u64, offset: u64, data: &[u8]) -> Result<()> {
        let v = self.files.entry(key).or_default();
        let end = offset as usize + data.len();
        if v.len() < end {
            v.resize(end, 0);
        }
        v[offset as usize..end].copy_from_slice(data);
        Ok(())
    }
    fn finish(&mut self, key: u64, _size: u64, sha_ok: Option<bool>) -> Result<()> {
        self.files.entry(key).or_default();
        if sha_ok == Some(false) {
            self.bad.push(key);
        }
        Ok(())
    }
}
