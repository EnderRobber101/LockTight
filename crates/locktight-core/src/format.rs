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
use sha2::{Digest, Sha512};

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

/// The stored bytes of one blob, made from its plaintext when they are needed, and the same ones
/// every time. What was never filled counts as zeros. So a blob that is mostly empty takes little
/// memory, and one that is sent again needs no second copy.
pub struct BlobBytes<P> {
    geometry: Geometry,
    header: [u8; BLOB_HEADER_LEN],
    cipher: FrameCipher,
    plaintext: P,
}

impl<P: AsRef<[u8]> + Sync> BlobBytes<P> {
    /// `blob_id` must come from [`crate::names::Names::new_blob_id`]: it is also the keyed file name.
    pub fn new(keys: &VaultKeys, geometry: Geometry, blob_id: [u8; 16], plaintext: P) -> Self {
        let filled = plaintext.as_ref().len() as u64;
        assert!(filled <= geometry.capacity(), "blob overflow");
        let header = BlobHeader::v1(blob_id);
        BlobBytes {
            geometry,
            header: header.encode(keys),
            cipher: header.cipher(keys),
            plaintext,
        }
    }

    /// Frames `[first, last)` that hold the stored bytes `[offset, end)`.
    fn frames(&self, offset: u64, end: u64) -> (u64, u64) {
        let frame = FRAME_CIPHERTEXT as u64;
        let body = |at: u64| at.saturating_sub(BLOB_HEADER_LEN as u64);
        (body(offset) / frame, body(end).div_ceil(frame))
    }

    /// The `n` bytes at `offset`.
    pub fn read(&self, offset: u64, n: usize) -> Bytes {
        let end = offset + n as u64;
        assert!(end <= self.geometry.blob_size, "past the end of the blob");
        let (first, last) = self.frames(offset, end);
        let (mut start, len) = self.geometry.ct_span(first, last);
        let mut out = Vec::new();
        if offset < BLOB_HEADER_LEN as u64 {
            out.reserve_exact(BLOB_HEADER_LEN + len as usize);
            out.extend_from_slice(&self.header);
            start = 0;
        }
        let body = out.len();
        out.resize(body + len as usize, 0);
        out[body..]
            .par_chunks_mut(FRAME_CIPHERTEXT)
            .enumerate()
            .for_each(|(k, o)| self.encrypt_frame(first + k as u64, o));
        Bytes::from(out).slice((offset - start) as usize..(end - start) as usize)
    }

    fn encrypt_frame(&self, i: u64, out: &mut [u8]) {
        let len = self.geometry.frame_pt_len(i);
        let at = i as usize * FRAME_PLAINTEXT;
        let filled = self.plaintext.as_ref().get(at..).unwrap_or_default();
        // The padding is made in `out`. A buffer on the stack would be there once for every piece
        // of work that this thread of the pool has begun, and its stack is small.
        let (text, padding) = out[..len].split_at_mut(filled.len().min(len));
        text.copy_from_slice(&filled[..text.len()]);
        padding.fill(0);
        self.cipher.encrypt_in_place(i, out);
    }

    /// All stored bytes from `offset` on, in pieces of `step`: the offset of each and its bytes.
    pub fn pieces_from(&self, offset: u64, step: usize) -> impl Iterator<Item = (u64, Bytes)> {
        let size = self.geometry.blob_size;
        (offset..size).step_by(step).map(move |at| {
            let n = step.min((size - at) as usize);
            (at, self.read(at, n))
        })
    }

    /// The SHA-512 of all stored bytes, `step` of them in memory at a time.
    pub fn sha512(&self, step: usize) -> [u8; 64] {
        let mut h = Sha512::new();
        for (_, data) in self.pieces_from(0, step) {
            h.update(&data);
        }
        h.finalize().into()
    }

    pub fn into_plaintext(self) -> P {
        self.plaintext
    }
}

/// Fills one blob bit by bit and hands out the upload chunks that are full.
///
/// The plaintext stays in memory (at most one blob's capacity), because the final blob of an
/// upload becomes the locally cached Active Tail.
pub struct BlobBuilder {
    pub blob_id: [u8; 16],
    bytes: BlobBytes<Vec<u8>>,
    /// Bytes handed out so far.
    emitted: u64,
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

    /// `blob_id` as for [`BlobBytes::new`].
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
        BlobBuilder {
            blob_id,
            bytes: BlobBytes::new(keys, geometry, blob_id, Vec::new()),
            emitted: 0,
            chunk_size,
        }
    }

    pub fn used(&self) -> u64 {
        self.bytes.plaintext.len() as u64
    }

    pub fn remaining(&self) -> u64 {
        self.bytes.geometry.capacity() - self.used()
    }

    /// The blob begins with these bytes. They are not copied if there is room for a whole blob
    /// behind them.
    pub fn begin_with(&mut self, mut plaintext: Vec<u8>) {
        assert_eq!(self.used(), 0, "the blob has begun already");
        let capacity = self.bytes.geometry.capacity() as usize;
        assert!(plaintext.len() <= capacity, "blob overflow");
        plaintext.reserve_exact(capacity - plaintext.len());
        self.bytes.plaintext = plaintext;
    }

    pub fn append(&mut self, data: &[u8]) {
        assert!(data.len() as u64 <= self.remaining(), "blob overflow");
        let pt = &mut self.bytes.plaintext;
        if pt.capacity() == 0 {
            pt.reserve_exact(self.bytes.geometry.capacity() as usize);
        }
        pt.extend_from_slice(data);
    }

    /// The next chunk, once every frame in it is full. A frame is encrypted with one nonce, so
    /// none may leave this Mac before nothing can be added to it any more.
    pub fn next_full(&mut self) -> Option<UploadChunk> {
        let g = self.bytes.geometry;
        let end = (self.emitted + self.chunk_size as u64).min(g.blob_size);
        let (_, last) = self.bytes.frames(self.emitted, end);
        let (_, needed) = g.pt_span(0, last);
        if self.used() < needed {
            return None;
        }
        self.bytes.chunk_at(&mut self.emitted, self.chunk_size)
    }

    /// The blob takes nothing more. What was not filled counts as zeros.
    pub fn seal(self) -> SealedBlob {
        SealedBlob {
            bytes: self.bytes,
            emitted: self.emitted,
            chunk_size: self.chunk_size,
        }
    }

    /// As [`BlobBuilder::seal`], for a blob that is sent as a whole.
    pub fn into_bytes(self) -> BlobBytes<Vec<u8>> {
        self.bytes
    }
}

impl BlobBytes<Vec<u8>> {
    /// The next chunk after the `emitted` bytes that were handed out, if there is one.
    fn chunk_at(&self, emitted: &mut u64, chunk_size: usize) -> Option<UploadChunk> {
        let (offset, data) = self.pieces_from(*emitted, chunk_size).next()?;
        *emitted += data.len() as u64;
        Some(UploadChunk {
            offset,
            last: *emitted == self.geometry.blob_size,
            data,
        })
    }
}

/// A blob that is done. Hands out the upload chunks that are left.
pub struct SealedBlob {
    bytes: BlobBytes<Vec<u8>>,
    emitted: u64,
    chunk_size: usize,
}

impl Iterator for SealedBlob {
    type Item = UploadChunk;

    fn next(&mut self) -> Option<UploadChunk> {
        self.bytes.chunk_at(&mut self.emitted, self.chunk_size)
    }
}

impl SealedBlob {
    /// What the blob was filled with, without the zeros behind it.
    pub fn into_plaintext(self) -> Vec<u8> {
        self.bytes.into_plaintext()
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

/// Decrypt frames `[first, …)` from their contiguous ciphertext. A frame that fails its tag does
/// not stop the others: its bytes are zeros, and its number is in the second value.
pub(crate) fn decrypt_around(
    cipher: &crate::crypto::FrameCipher,
    geometry: Geometry,
    first: u64,
    ct: &[u8],
) -> (Vec<u8>, Vec<u64>) {
    let n = ct.len().div_ceil(FRAME_CIPHERTEXT) as u64;
    let (_, pt_len) = geometry.pt_span(first, first + n);
    let mut pt = vec![0u8; pt_len as usize];
    let bad = pt
        .par_chunks_mut(FRAME_PLAINTEXT)
        .zip(ct.par_chunks(FRAME_CIPHERTEXT))
        .enumerate()
        .filter_map(|(k, (o, c))| {
            let i = first + k as u64;
            cipher.decrypt_frame(i, c, o).is_err().then(|| {
                o.fill(0);
                i
            })
        })
        .collect();
    (pt, bad)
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

    /// The threads of the pool have 2 MiB of stack, and a thread that waits for a piece of its
    /// work begins another one on top of it.
    #[test]
    fn a_mostly_empty_blob_needs_little_stack() {
        let keys = VaultKeys::new(SecretKey32::random(), [9; 16]);
        let g = Geometry::PRODUCTION;
        let b = BlobBytes::new(&keys, g, [7; 16], b"a small file".to_vec());
        let pool = rayon::ThreadPoolBuilder::new()
            .stack_size(48 * 1024)
            .build()
            .unwrap();
        pool.install(|| {
            rayon::scope(|s| {
                for _ in 0..16 {
                    s.spawn(|_| assert_eq!(b.read(0, 32 << 20).len(), 32 << 20));
                }
            })
        });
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
            chunks.extend(std::iter::from_fn(|| b.next_full()));
        }
        let id = b.blob_id;
        let mut rest = b.seal();
        chunks.extend(&mut rest);
        assert_eq!(rest.into_plaintext(), data);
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
            n += std::iter::from_fn(|| b.next_full())
                .map(|c| c.data.len())
                .sum::<usize>();
        }
        let id = b.blob_id;
        n += b.seal().map(|c| c.data.len()).sum::<usize>();
        let enc = t.elapsed();
        assert_eq!(n as u64, g.blob_size);
        let mut blob = Vec::with_capacity(n);
        for (_, d) in BlobBytes::new(&keys, g, id, &data).pieces_from(0, DEFAULT_UPLOAD_CHUNK) {
            blob.extend_from_slice(&d);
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
