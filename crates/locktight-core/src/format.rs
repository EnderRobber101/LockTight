//! The uniform encrypted blob format.
//!
//! ```text
//! [ Blob header: 64 bytes, authenticated as AAD of every frame ]
//!   blob_id (16, = the file name) | AES-256-GCM(magic "LTB1" | suite | flags | zeros) (48)
//! [ Frame 0 | Frame 1 | ... | Frame N-1 ]  each = AES-256-GCM(64 KiB plaintext) || 16-byte tag
//! ```
//!
//! The last frame is shortened so the blob is *exactly* `blob_size` bytes. With the production
//! size of 256 MiB that is 4094 full frames plus one 65,488-byte frame, giving a plaintext
//! capacity of 268,369,872 bytes per blob. Unused capacity is zero-filled before encryption, so
//! every blob looks like 256 MiB of random data regardless of how full it is.

use crate::consts::*;
use crate::crypto::{FrameCipher, HEADER_FRAME_INDEX, VaultKeys};
use crate::error::{Error, Result};
use bytes::Bytes;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Geometry {
    pub blob_size: u64,
}

impl Geometry {
    pub const PRODUCTION: Geometry = Geometry {
        blob_size: PRODUCTION_BLOB_SIZE,
    };

    pub fn new(blob_size: u64) -> Result<Self> {
        let h = BLOB_HEADER_LEN as u64;
        let fct = FRAME_CIPHERTEXT as u64;
        if blob_size < h + fct {
            return Err(Error::Invalid(format!(
                "blob size {blob_size} is too small"
            )));
        }
        let rem = (blob_size - h) % fct;
        if rem != 0 && rem <= TAG_LEN as u64 {
            return Err(Error::Invalid(format!(
                "blob size {blob_size} leaves a {rem}-byte final frame (must be 0 or > {TAG_LEN})"
            )));
        }
        Ok(Geometry { blob_size })
    }

    fn body(&self) -> u64 {
        self.blob_size - BLOB_HEADER_LEN as u64
    }

    pub fn frame_count(&self) -> u64 {
        let fct = FRAME_CIPHERTEXT as u64;
        self.body().div_ceil(fct)
    }

    /// Plaintext bytes that fit in one blob.
    pub fn capacity(&self) -> u64 {
        let fct = FRAME_CIPHERTEXT as u64;
        let full = self.body() / fct;
        let rem = self.body() % fct;
        full * FRAME_PLAINTEXT as u64 + if rem > 0 { rem - TAG_LEN as u64 } else { 0 }
    }

    pub fn frame_pt_len(&self, i: u64) -> usize {
        let n = self.frame_count();
        assert!(i < n, "frame index out of range");
        if i + 1 < n {
            FRAME_PLAINTEXT
        } else {
            let rem = self.body() % FRAME_CIPHERTEXT as u64;
            if rem == 0 {
                FRAME_PLAINTEXT
            } else {
                rem as usize - TAG_LEN
            }
        }
    }

    pub fn frame_ct_offset(&self, i: u64) -> u64 {
        BLOB_HEADER_LEN as u64 + i * FRAME_CIPHERTEXT as u64
    }

    /// Frames `[first, last)` that cover plaintext bytes `[off, off + len)`.
    pub fn frames_covering(&self, off: u64, len: u64) -> (u64, u64) {
        let fpt = FRAME_PLAINTEXT as u64;
        let first = off / fpt;
        let last = if len == 0 {
            first
        } else {
            (off + len - 1) / fpt + 1
        };
        (first, last.min(self.frame_count()))
    }

    /// Ciphertext byte span of frames `[first, last)`.
    pub fn ct_span(&self, first: u64, last: u64) -> (u64, u64) {
        let start = self.frame_ct_offset(first);
        let end = if last == self.frame_count() {
            self.blob_size
        } else {
            self.frame_ct_offset(last)
        };
        (start, end - start)
    }

    /// Plaintext byte span of frames `[first, last)`.
    pub fn pt_span(&self, first: u64, last: u64) -> (u64, u64) {
        let fpt = FRAME_PLAINTEXT as u64;
        let start = first * fpt;
        let end = if last == self.frame_count() {
            self.capacity()
        } else {
            last * fpt
        };
        (start, end - start)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobHeader {
    pub suite: u16,
    pub flags: u16,
    pub blob_id: [u8; 16],
}

impl BlobHeader {
    pub fn v1(blob_id: [u8; 16]) -> Self {
        BlobHeader {
            suite: SUITE_V1,
            flags: 0,
            blob_id,
        }
    }

    /// `blob_id (16) || AES-GCM(blob_key, magic | suite | flags | zeros) (32 + 16 tag)`.
    /// The blob id is the file name anyway; everything else is encrypted.
    pub fn encode(&self, keys: &VaultKeys) -> [u8; BLOB_HEADER_LEN] {
        let mut fields = [0u8; BLOB_HEADER_LEN - 16 - TAG_LEN];
        fields[0..4].copy_from_slice(&BLOB_MAGIC);
        fields[4..6].copy_from_slice(&self.suite.to_be_bytes());
        fields[6..8].copy_from_slice(&self.flags.to_be_bytes());
        let mut h = [0u8; BLOB_HEADER_LEN];
        h[..16].copy_from_slice(&self.blob_id);
        FrameCipher::new(&keys.blob_key(&self.blob_id), &self.blob_id).encrypt_frame(
            HEADER_FRAME_INDEX,
            &fields,
            &mut h[16..],
        );
        h
    }

    pub fn decode(keys: &VaultKeys, b: &[u8]) -> Result<Self> {
        if b.len() < BLOB_HEADER_LEN {
            return Err(Error::Integrity("blob is shorter than its header".into()));
        }
        let blob_id: [u8; 16] = b[..16].try_into().unwrap();
        let mut fields = [0u8; BLOB_HEADER_LEN - 16 - TAG_LEN];
        FrameCipher::new(&keys.blob_key(&blob_id), &blob_id)
            .decrypt_frame(HEADER_FRAME_INDEX, &b[16..BLOB_HEADER_LEN], &mut fields)
            .map_err(|_| {
                Error::Integrity("blob header does not decrypt (not this vault's blob)".into())
            })?;
        if fields[0..4] != BLOB_MAGIC || fields[8..].iter().any(|&x| x != 0) {
            return Err(Error::Integrity("blob header is malformed".into()));
        }
        let suite = u16::from_be_bytes([fields[4], fields[5]]);
        if suite != SUITE_V1 {
            return Err(Error::Integrity(format!("unsupported blob suite {suite}")));
        }
        Ok(BlobHeader {
            suite,
            flags: u16::from_be_bytes([fields[6], fields[7]]),
            blob_id,
        })
    }

    pub fn cipher(&self, keys: &VaultKeys) -> FrameCipher {
        FrameCipher::new(&keys.blob_key(&self.blob_id), &self.encode(keys))
    }
}

/// Minimum number of frames encrypted per parallel batch while streaming.
const ENCRYPT_BATCH_FRAMES: u64 = 64;

/// Incrementally fills, encrypts and emits one blob as resumable-upload chunks.
///
/// Plaintext is retained for the life of the builder (at most one blob's capacity) because the
/// final blob of an upload becomes the locally cached Active Tail.
pub struct BlobBuilder {
    pub blob_id: [u8; 16],
    geometry: Geometry,
    cipher: FrameCipher,
    plaintext: Vec<u8>,
    frames_encrypted: u64,
    ct_pending: Vec<u8>,
    ct_emitted: u64,
    chunk_size: usize,
}

/// One resumable-upload chunk: byte offset within the blob and the bytes.
#[derive(Clone, Debug)]
pub struct UploadChunk {
    pub offset: u64,
    pub data: Bytes,
    pub last: bool,
}

impl BlobBuilder {
    pub fn new(keys: &VaultKeys, geometry: Geometry, chunk_size: usize) -> Self {
        Self::with_id(keys, geometry, chunk_size, keys.names().new_blob_id())
    }

    /// `blob_id` must come from [`crate::names::Names::new_blob_id`]: it is also the keyed file name.
    pub fn with_id(
        keys: &VaultKeys,
        geometry: Geometry,
        chunk_size: usize,
        blob_id: [u8; 16],
    ) -> Self {
        assert!(
            chunk_size.is_multiple_of(DRIVE_CHUNK_ALIGN),
            "upload chunk must be a multiple of 256 KiB"
        );
        let header = BlobHeader::v1(blob_id);
        let mut ct_pending =
            Vec::with_capacity(chunk_size + FRAME_CIPHERTEXT * ENCRYPT_BATCH_FRAMES as usize);
        ct_pending.extend_from_slice(&header.encode(keys));
        BlobBuilder {
            blob_id,
            geometry,
            cipher: header.cipher(keys),
            plaintext: Vec::new(),
            frames_encrypted: 0,
            ct_pending,
            ct_emitted: 0,
            chunk_size,
        }
    }

    pub fn used(&self) -> u64 {
        self.plaintext.len() as u64
    }

    pub fn remaining(&self) -> u64 {
        self.geometry.capacity() - self.used()
    }

    pub fn plaintext(&self) -> &[u8] {
        &self.plaintext
    }

    pub fn append(&mut self, data: &[u8]) {
        assert!(data.len() as u64 <= self.remaining(), "blob overflow");
        if self.plaintext.capacity() == 0 {
            self.plaintext
                .reserve_exact(self.geometry.capacity() as usize);
        }
        self.plaintext.extend_from_slice(data);
    }

    fn encrypt_frames(&mut self, upto: u64) {
        let first = self.frames_encrypted;
        if upto <= first {
            return;
        }
        let (pt_off, pt_len) = self.geometry.pt_span(first, upto);
        let (_, ct_len) = self.geometry.ct_span(first, upto);
        let start = self.ct_pending.len();
        self.ct_pending.resize(start + ct_len as usize, 0);
        let pt = &self.plaintext[pt_off as usize..(pt_off + pt_len) as usize];
        let out = &mut self.ct_pending[start..];
        let cipher = &self.cipher;
        out.par_chunks_mut(FRAME_CIPHERTEXT)
            .zip(pt.par_chunks(FRAME_PLAINTEXT))
            .enumerate()
            .for_each(|(k, (o, p))| cipher.encrypt_frame(first + k as u64, p, o));
        self.frames_encrypted = upto;
    }

    fn take_chunks(&mut self, flush_all: bool) -> Vec<UploadChunk> {
        let mut out = Vec::new();
        while self.ct_pending.len() >= self.chunk_size {
            let rest = self.ct_pending.split_off(self.chunk_size);
            let data = std::mem::replace(&mut self.ct_pending, rest);
            let offset = self.ct_emitted;
            self.ct_emitted += data.len() as u64;
            let last = self.ct_emitted == self.geometry.blob_size;
            out.push(UploadChunk {
                offset,
                data: Bytes::from(data),
                last,
            });
        }
        if flush_all && !self.ct_pending.is_empty() {
            let data = std::mem::take(&mut self.ct_pending);
            let offset = self.ct_emitted;
            self.ct_emitted += data.len() as u64;
            out.push(UploadChunk {
                offset,
                data: Bytes::from(data),
                last: true,
            });
        }
        out
    }

    /// Encrypt frames that are completely filled and return any full upload chunks.
    pub fn drain_ready(&mut self) -> Vec<UploadChunk> {
        let full_frames = self.used() / FRAME_PLAINTEXT as u64;
        let full_frames = full_frames.min(self.geometry.frame_count() - 1);
        if full_frames >= self.frames_encrypted + ENCRYPT_BATCH_FRAMES {
            self.encrypt_frames(full_frames);
        }
        self.take_chunks(false)
    }

    /// Zero-pad to capacity, encrypt the rest and return the remaining chunks plus the
    /// (unpadded) plaintext.
    pub fn finish(mut self) -> (Vec<UploadChunk>, Vec<u8>) {
        let used = self.plaintext.len();
        self.plaintext.resize(self.geometry.capacity() as usize, 0);
        self.encrypt_frames(self.geometry.frame_count());
        let chunks = self.take_chunks(true);
        debug_assert_eq!(self.ct_emitted, self.geometry.blob_size);
        self.plaintext.truncate(used);
        (chunks, self.plaintext)
    }
}

/// Decrypt frames `[first, first + n)` from their contiguous ciphertext `ct`.
pub fn decrypt_frames(
    keys: &VaultKeys,
    geometry: Geometry,
    blob_id: &[u8; 16],
    first: u64,
    ct: &[u8],
) -> Result<Vec<u8>> {
    let n_frames = {
        let mut n = 0u64;
        let mut consumed = 0usize;
        while consumed < ct.len() {
            consumed += geometry.frame_pt_len(first + n) + TAG_LEN;
            n += 1;
        }
        if consumed != ct.len() {
            return Err(Error::Integrity("ciphertext is not frame aligned".into()));
        }
        n
    };
    let (_, pt_len) = geometry.pt_span(first, first + n_frames);
    let mut pt = vec![0u8; pt_len as usize];
    let cipher = BlobHeader::v1(*blob_id).cipher(keys);
    pt.par_chunks_mut(FRAME_PLAINTEXT)
        .zip(ct.par_chunks(FRAME_CIPHERTEXT))
        .enumerate()
        .try_for_each(|(k, (o, c))| cipher.decrypt_frame(first + k as u64, c, o))?;
    Ok(pt)
}

pub fn blob_name(blob_id: &[u8; 16]) -> String {
    uuid::Uuid::from_bytes(*blob_id).hyphenated().to_string()
}

pub fn parse_blob_name(name: &str) -> Option<[u8; 16]> {
    uuid::Uuid::parse_str(name).ok().map(|u| *u.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SecretKey32;

    #[test]
    fn production_geometry() {
        let g = Geometry::PRODUCTION;
        assert_eq!(g.frame_count(), 4095);
        assert_eq!(g.capacity(), 268_369_872);
        assert_eq!(g.frame_pt_len(4094), 65_488);
        let (off, len) = g.ct_span(0, g.frame_count());
        assert_eq!(off, 64);
        assert_eq!(off + len, PRODUCTION_BLOB_SIZE);
    }

    #[test]
    fn small_geometry_round_trip() {
        let keys = VaultKeys::new(SecretKey32::random(), [9; 16]);
        let g = Geometry::new(2 * 1024 * 1024).unwrap();
        let mut b = BlobBuilder::new(&keys, g, DRIVE_CHUNK_ALIGN);
        let data: Vec<u8> = (0..1_000_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let mut chunks = Vec::new();
        for piece in data.chunks(77_777) {
            b.append(piece);
            chunks.extend(b.drain_ready());
        }
        let id = b.blob_id;
        let (rest, pt) = b.finish();
        chunks.extend(rest);
        assert_eq!(pt, data);
        let mut blob = Vec::new();
        for c in &chunks {
            assert_eq!(c.offset, blob.len() as u64);
            blob.extend_from_slice(&c.data);
        }
        assert!(chunks.last().unwrap().last);
        assert_eq!(blob.len() as u64, g.blob_size);
        assert_eq!(BlobHeader::decode(&keys, &blob).unwrap().blob_id, id);
        assert!(
            !blob[..BLOB_HEADER_LEN].windows(4).any(|w| w == BLOB_MAGIC),
            "header must not show the magic"
        );
        let stranger = VaultKeys::new(SecretKey32::random(), [9; 16]);
        assert!(BlobHeader::decode(&stranger, &blob).is_err());
        assert_eq!(
            keys.names().decode_bytes(&id),
            Some(crate::names::ObjectName::Blob(id))
        );
        // Decrypt a middle range.
        let (f0, f1) = g.frames_covering(300_000, 200_000);
        let (co, cl) = g.ct_span(f0, f1);
        let pt = decrypt_frames(&keys, g, &id, f0, &blob[co as usize..(co + cl) as usize]).unwrap();
        let (po, _) = g.pt_span(f0, f1);
        let s = (300_000 - po) as usize;
        assert_eq!(&pt[s..s + 200_000], &data[300_000..500_000]);
        // Padding decrypts to zeros; whole blob decrypts.
        let (co, cl) = g.ct_span(0, g.frame_count());
        let all = decrypt_frames(&keys, g, &id, 0, &blob[co as usize..(co + cl) as usize]).unwrap();
        assert_eq!(all.len() as u64, g.capacity());
        assert!(all[data.len()..].iter().all(|&x| x == 0));
        // Splicing a frame from another position is rejected.
        let mut bad = blob.clone();
        let f = FRAME_CIPHERTEXT;
        let (a, b2) = (64, 64 + f);
        let tmp = bad[a..a + f].to_vec();
        bad.copy_within(b2..b2 + f, a);
        bad[b2..b2 + f].copy_from_slice(&tmp);
        assert!(decrypt_frames(&keys, g, &id, 0, &bad[64..64 + 2 * f]).is_err());
    }

    #[test]
    #[ignore = "benchmark; run with --release -- --ignored"]
    fn bench_encrypt_production_blob() {
        let keys = VaultKeys::new(SecretKey32::random(), [9; 16]);
        let g = Geometry::PRODUCTION;
        let data = vec![0x5au8; g.capacity() as usize];
        let t = std::time::Instant::now();
        let mut b = BlobBuilder::new(&keys, g, DEFAULT_UPLOAD_CHUNK);
        let mut n = 0usize;
        for piece in data.chunks(4 << 20) {
            b.append(piece);
            n += b.drain_ready().iter().map(|c| c.data.len()).sum::<usize>();
        }
        let id = b.blob_id;
        let (rest, _) = b.finish();
        n += rest.iter().map(|c| c.data.len()).sum::<usize>();
        let enc = t.elapsed();
        assert_eq!(n as u64, g.blob_size);
        let mut blob = Vec::with_capacity(n);
        let mut b = BlobBuilder::with_id(&keys, g, DEFAULT_UPLOAD_CHUNK, id);
        b.append(&data);
        for c in b.finish().0 {
            blob.extend_from_slice(&c.data);
        }
        let t = std::time::Instant::now();
        let pt = decrypt_frames(&keys, g, &id, 0, &blob[64..]).unwrap();
        let dec = t.elapsed();
        assert_eq!(pt.len(), data.len());
        let gbps = |d: std::time::Duration| g.blob_size as f64 / d.as_secs_f64() / 1e9;
        eprintln!(
            "encrypt 256 MiB: {enc:?} ({:.2} GB/s); decrypt: {dec:?} ({:.2} GB/s)",
            gbps(enc),
            gbps(dec)
        );
    }
}
