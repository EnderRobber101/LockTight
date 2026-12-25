//! The plaintext of a blob that this Mac already has, so reading it needs no download.
//!
//! The Active Tail can be almost a whole blob (256 MiB). It is in `tail.bin` anyway, so an
//! unlocked vault reads it from there and keeps only one checksum per MiB in memory. The file was
//! checked against its SHA-512 when it was opened; the checksums catch damage after that. A
//! damaged copy is not used again: reads go to Drive, and the next upload fetches a new one.

use crate::consts::BLOB_HEADER_LEN;
use crate::crypto::VaultKeys;
use crate::format::{BlobHeader, Geometry, decrypt_frames};
use crate::{Error, Result};
use bytes::Bytes;
use sha2::{Digest, Sha256, Sha512};
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const PART: usize = 1 << 20;

pub enum LocalBlob {
    Memory(Bytes),
    File(FileCopy),
    Sealed(SealedCopy),
}

pub struct FileCopy {
    /// Stays readable when `tail.bin` is replaced or removed.
    file: File,
    len: u64,
    sums: Vec<[u8; 32]>,
    damaged: AtomicBool,
}

/// A whole blob in a file, encrypted as in storage, such as one that a repair just rebuilt.
pub struct SealedCopy {
    file: File,
    keys: Arc<VaultKeys>,
    geometry: Geometry,
    blob_id: [u8; 16],
}

impl LocalBlob {
    /// The file at `path`, if it is exactly the one with this length and SHA-512.
    pub fn open(path: &Path, len: u64, sha512_hex: &str) -> Option<LocalBlob> {
        let file = File::open(path).ok()?;
        if file.metadata().ok()?.len() != len {
            return None;
        }
        let mut whole = Sha512::new();
        let mut sums = Vec::with_capacity(len.div_ceil(PART as u64) as usize);
        let mut buf = vec![0u8; PART.min(len as usize)];
        let mut at = 0u64;
        while at < len {
            let n = (len - at).min(PART as u64) as usize;
            file.read_exact_at(&mut buf[..n], at).ok()?;
            whole.update(&buf[..n]);
            sums.push(Sha256::digest(&buf[..n]).into());
            at += n as u64;
        }
        (hex::encode(whole.finalize()) == sha512_hex).then(|| Self::file(file, len, sums))
    }

    /// The file at `path`, which was just written with `data`.
    pub fn written(path: &Path, data: &[u8]) -> Result<LocalBlob> {
        let sums = data
            .chunks(PART)
            .map(|p| Sha256::digest(p).into())
            .collect();
        Ok(Self::file(File::open(path)?, data.len() as u64, sums))
    }

    /// The encrypted blob in the file at `path`, after its header and every frame were checked.
    pub fn sealed(
        path: &Path,
        keys: Arc<VaultKeys>,
        geometry: Geometry,
        blob_id: [u8; 16],
    ) -> Result<LocalBlob> {
        let file = File::open(path)?;
        if file.metadata()?.len() != geometry.blob_size {
            return Err(Error::Integrity("the blob has the wrong size".into()));
        }
        let mut header = [0u8; BLOB_HEADER_LEN];
        file.read_exact_at(&mut header, 0)?;
        if BlobHeader::decode(&keys, &header)?.blob_id != blob_id {
            return Err(Error::Integrity("it names another blob".into()));
        }
        let copy = SealedCopy {
            file,
            keys,
            geometry,
            blob_id,
        };
        for at in (0..geometry.capacity()).step_by(16 * PART) {
            copy.read(at, (at + 16 * PART as u64).min(geometry.capacity()))?;
        }
        Ok(LocalBlob::Sealed(copy))
    }

    fn file(file: File, len: u64, sums: Vec<[u8; 32]>) -> LocalBlob {
        LocalBlob::File(FileCopy {
            file,
            len,
            sums,
            damaged: AtomicBool::new(false),
        })
    }

    pub fn len(&self) -> u64 {
        match self {
            LocalBlob::Memory(v) => v.len() as u64,
            LocalBlob::File(f) => f.len,
            LocalBlob::Sealed(s) => s.geometry.capacity(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether a read found damage. The copy must not be used any more.
    pub fn is_damaged(&self) -> bool {
        matches!(self, LocalBlob::File(f) if f.damaged.load(Ordering::Relaxed))
    }

    /// The bytes `start..end`, or fewer if the blob's contents end before that.
    pub fn read(&self, start: u64, end: u64) -> Result<Vec<u8>> {
        let end = end.min(self.len());
        let start = start.min(end);
        match self {
            LocalBlob::Memory(v) => Ok(v[start as usize..end as usize].to_vec()),
            LocalBlob::File(f) => f.read(start, end).inspect_err(|e| {
                tracing::warn!("this Mac's copy of the Active Tail is not used any more: {e}");
                f.damaged.store(true, Ordering::Relaxed);
            }),
            LocalBlob::Sealed(s) => s.read(start, end),
        }
    }

    /// All of it, in a buffer that has room for `room` bytes.
    pub fn read_all(&self, room: usize) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(room.max(self.len() as usize));
        for at in (0..self.len()).step_by(16 * PART) {
            out.extend_from_slice(&self.read(at, at + 16 * PART as u64)?);
        }
        Ok(out)
    }
}

impl SealedCopy {
    fn read(&self, start: u64, end: u64) -> Result<Vec<u8>> {
        if start == end {
            return Ok(Vec::new());
        }
        let g = self.geometry;
        let (first, last) = g.frames_covering(start, end - start);
        let (at, len) = g.ct_span(first, last);
        let mut ct = vec![0u8; len as usize];
        self.file.read_exact_at(&mut ct, at)?;
        let mut pt = decrypt_frames(&self.keys, g, &self.blob_id, first, &ct)?;
        let (from, _) = g.pt_span(first, last);
        pt.truncate((end - from) as usize);
        pt.drain(..(start - from) as usize);
        Ok(pt)
    }
}

impl FileCopy {
    fn read(&self, start: u64, end: u64) -> Result<Vec<u8>> {
        if start == end {
            return Ok(Vec::new());
        }
        // Whole parts, because the checksums are of whole parts.
        let p = PART as u64;
        let (from, to) = (
            start / p * p,
            end.div_ceil(p).saturating_mul(p).min(self.len),
        );
        let mut buf = vec![0u8; (to - from) as usize];
        self.file.read_exact_at(&mut buf, from)?;
        for (part, sum) in buf.chunks(PART).zip(&self.sums[(from / p) as usize..]) {
            if Sha256::digest(part)[..] != sum[..] {
                return Err(Error::Integrity("tail.bin was changed or damaged".into()));
            }
        }
        buf.truncate((end - from) as usize);
        buf.drain(..(start - from) as usize);
        Ok(buf)
    }
}

/// [`LocalBlob::read`] without blocking the other tasks. `None` if the copy is damaged.
pub async fn read_local(blob: &Arc<LocalBlob>, start: u64, end: u64) -> Option<Vec<u8>> {
    if blob.is_damaged() {
        return None;
    }
    let b = blob.clone();
    tokio::task::spawn_blocking(move || b.read(start, end).ok())
        .await
        .ok()?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_match_and_damage_is_noticed() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("tail.bin");
        let data: Vec<u8> = (0..3 * PART + 777)
            .map(|i| (i / 3 + i / 5003) as u8)
            .collect();
        std::fs::write(&p, &data).unwrap();
        let sha = hex::encode(Sha512::digest(&data));
        let n = data.len() as u64;
        assert!(LocalBlob::open(&p, n, &sha.replace('a', "b")).is_none());
        assert!(LocalBlob::open(&p, n - 1, &sha).is_none());

        let m = PART as u64;
        for b in [
            LocalBlob::open(&p, n, &sha).unwrap(),
            LocalBlob::written(&p, &data).unwrap(),
            LocalBlob::Memory(data.clone().into()),
        ] {
            assert_eq!(b.read_all(5 * PART).unwrap(), data);
            assert!(b.read_all(5 * PART).unwrap().capacity() >= 5 * PART);
            for (s, e) in [
                (0, n),
                (0, 1),
                (5, 5),
                (m - 1, m + 1),
                (m, 2 * m),
                (2 * m + 9, n + 50),
                (n, n + 1),
                (n + 5, n + 9),
            ] {
                let want = &data[s.min(n) as usize..e.min(n) as usize];
                assert_eq!(b.read(s, e).unwrap(), want, "{s}..{e}");
            }
        }

        // Replaced by a new file, as an upload does: the open copy still reads the old one.
        let b = LocalBlob::open(&p, n, &sha).unwrap();
        crate::home::write_atomic(&p, b"new").unwrap();
        assert_eq!(b.read(0, n).unwrap(), data);

        // Changed in place: only the damaged part fails, and the copy says so from then on.
        std::fs::write(&p, &data).unwrap();
        let b = LocalBlob::open(&p, n, &sha).unwrap();
        let w = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        w.write_all_at(&[data[m as usize + 7] ^ 1], m + 7).unwrap();
        assert!(b.read(0, 100).is_ok() && !b.is_damaged());
        assert!(b.read(m, m + 1).is_err() && b.is_damaged());
        // Cut short.
        let b = LocalBlob::written(&p, &data).unwrap();
        w.set_len(m).unwrap();
        assert!(b.read(2 * m, n).is_err() && b.is_damaged());
    }

    #[test]
    fn an_encrypted_copy_is_checked_and_read_in_parts() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("one.blob");
        let keys = Arc::new(VaultKeys::new(
            crate::crypto::SecretKey32::random(),
            [9; 16],
        ));
        let g = Geometry::new(3 << 20).unwrap();
        let id = keys.names().new_blob_id();
        let data: Vec<u8> = (0..2 * PART + 777).map(|i| (i / 3) as u8).collect();
        let bytes = crate::format::BlobBytes::new(&keys, g, id, &data);
        let stored = bytes.read(0, g.blob_size as usize);
        std::fs::write(&p, &stored).unwrap();

        let b = LocalBlob::sealed(&p, keys.clone(), g, id).unwrap();
        assert_eq!(b.len(), g.capacity());
        let mut whole = data.clone();
        whole.resize(g.capacity() as usize, 0);
        assert_eq!(b.read_all(0).unwrap(), whole);
        let n = g.capacity();
        for (s, e) in [
            (0, 1),
            (7, 7),
            (65_535, 65_537),
            (99, 2_000_000),
            (n - 3, n + 9),
        ] {
            let want = &whole[s as usize..e.min(n) as usize];
            assert_eq!(b.read(s, e).unwrap(), want, "{s}..{e}");
        }

        // Another blob's name, one wrong bit anywhere, or a wrong size is noticed at once.
        assert!(LocalBlob::sealed(&p, keys.clone(), g, [7; 16]).is_err());
        for at in [0, 40, 64, 1 << 20, stored.len() - 1] {
            let mut bad = stored.to_vec();
            bad[at] ^= 1;
            std::fs::write(&p, &bad).unwrap();
            assert!(LocalBlob::sealed(&p, keys.clone(), g, id).is_err(), "{at}");
        }
        std::fs::write(&p, &stored[..stored.len() - 1]).unwrap();
        assert!(LocalBlob::sealed(&p, keys, g, id).is_err());
    }
}
