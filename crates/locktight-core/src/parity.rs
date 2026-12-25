//! Reed–Solomon parity over sealed blobs (plan §10).
//!
//! Sealed blobs are grouped into *stripes* of up to `k` data blobs (default 40), each protected by
//! `m` parity objects (default 2) of the same size as a blob. The code is the RAID-6 form of
//! Reed–Solomon over GF(2⁸) (polynomial `x⁸+x⁴+x³+x²+1`, generator `g = 2`):
//!
//! ```text
//! P = ⊕ D_i            Q = ⊕ g^i · D_i            (i = the blob's position in its stripe)
//! ```
//!
//! * Any `m` bad blobs of a stripe (data or parity, wherever they are) can be rebuilt. With `k ≤ 255`
//!   the code is MDS, so this is the minimum possible parity.
//! * Parity is linear, so a blob joins or leaves a stripe by folding its bytes in or out
//!   (`P ^= B`, `Q ^= g^i·B`). Nothing else in the stripe is read. Empty positions count as
//!   all-zero blobs, so a stripe that is not yet full needs no padding of any kind.
//! * Parity is computed over the blobs' *ciphertext*, so it never needs the vault's keys.
//! * **Masking.** Before upload, each parity object is XOR-ed with an AES-256-CTR keystream under a
//!   key derived from the master key and the parity object's own (fresh, random) name. Without
//!   this, a stripe holding one blob would have `P` byte-identical to that blob, which would tell
//!   the storage provider which file is parity. Masked parity is indistinguishable from random and
//!   from every other object, and two versions of it share nothing. The local copy of the open
//!   stripe's parity is kept unmasked.

use crate::consts::KDF_PARITY;
use crate::crypto::{SecretKey32, VaultKeys, hkdf_key};
use crate::error::{Error, Result};
use crate::format::{BlobBytes, Geometry, UploadChunk};
use aes::Aes256;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use rayon::prelude::*;
use std::collections::HashMap;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Largest stripe width the code supports (`g` has order 255 in GF(2⁸)).
pub const MAX_STRIPE_WIDTH: usize = 255;
/// Default stripe width and parity count: Reed–Solomon 40+2, about 5% extra space.
pub const DEFAULT_K: usize = 40;
pub const DEFAULT_M: usize = 2;

// ============================================================================ GF(2^8)

struct Tables {
    exp: [u8; 512],
    log: [u8; 256],
}

fn tables() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for (i, e) in exp.iter_mut().enumerate().take(255) {
            *e = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if x & 0x100 != 0 {
                x ^= 0x11D;
            }
        }
        for i in 255..512 {
            exp[i] = exp[i - 255];
        }
        Tables { exp, log }
    })
}

pub fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let t = tables();
    t.exp[t.log[a as usize] as usize + t.log[b as usize] as usize]
}

pub fn gf_inv(a: u8) -> u8 {
    assert!(a != 0, "zero has no inverse in GF(2^8)");
    let t = tables();
    t.exp[255 - t.log[a as usize] as usize]
}

/// `g^i`: the Q coefficient of stripe position `i`.
pub fn coeff(i: usize) -> u8 {
    tables().exp[i % 255]
}

fn mul_row(c: u8) -> [u8; 256] {
    let mut row = [0u8; 256];
    for (x, r) in row.iter_mut().enumerate() {
        *r = gf_mul(c, x as u8);
    }
    row
}

const PAR_CHUNK: usize = 1 << 20;

/// `dst ^= src`.
pub fn xor_into(dst: &mut [u8], src: &[u8]) {
    assert_eq!(dst.len(), src.len());
    dst.par_chunks_mut(PAR_CHUNK)
        .zip(src.par_chunks(PAR_CHUNK))
        .for_each(|(d, s)| {
            for (a, b) in d.iter_mut().zip(s) {
                *a ^= *b;
            }
        });
}

/// `dst ^= c · src` (byte-wise in GF(2⁸)).
pub fn mul_xor_into(dst: &mut [u8], src: &[u8], c: u8) {
    assert_eq!(dst.len(), src.len());
    match c {
        0 => {}
        1 => xor_into(dst, src),
        _ => {
            let row = mul_row(c);
            dst.par_chunks_mut(PAR_CHUNK)
                .zip(src.par_chunks(PAR_CHUNK))
                .for_each(|(d, s)| {
                    for (a, b) in d.iter_mut().zip(s) {
                        *a ^= row[*b as usize];
                    }
                });
        }
    }
}

/// `buf = c · buf`.
pub fn mul_in_place(buf: &mut [u8], c: u8) {
    if c == 1 {
        return;
    }
    let row = mul_row(c);
    buf.par_chunks_mut(PAR_CHUNK).for_each(|d| {
        for a in d.iter_mut() {
            *a = row[*a as usize];
        }
    });
}

/// Fold `data` (bytes of the blob at stripe position `pos`) into parity buffers covering the same
/// byte range. Folding the same bytes twice cancels out.
pub fn fold(p: &mut [u8], q: Option<&mut [u8]>, pos: usize, data: &[u8]) {
    xor_into(p, data);
    if let Some(q) = q {
        mul_xor_into(q, data, coeff(pos));
    }
}

// ============================================================================ masking

pub fn parity_key(keys: &VaultKeys, parity_id: &[u8; 16]) -> SecretKey32 {
    hkdf_key(keys.master().expose(), parity_id, &[KDF_PARITY])
}

/// XOR `buf`, which sits at byte `offset` of a parity object, with that object's AES-256-CTR
/// keystream (128-bit big-endian block counter starting at 0; the key is unique per object).
/// Applying it twice restores the input.
pub fn mask_xor(key: &SecretKey32, offset: u64, buf: &mut [u8]) {
    let cipher = Aes256::new(&Array::from(*key.expose()));
    const SEG: usize = 64 * 1024;
    // Split at 16-byte block boundaries of the object so every segment starts block-aligned
    // (except possibly the first).
    let head = ((16 - (offset % 16) as usize) % 16).min(buf.len());
    let (first, rest) = buf.split_at_mut(head);
    if !first.is_empty() {
        let block = offset / 16;
        let ks = keystream_block(&cipher, block);
        let skip = (offset % 16) as usize;
        for (i, b) in first.iter_mut().enumerate() {
            *b ^= ks[skip + i];
        }
    }
    let base_block = (offset + head as u64) / 16;
    rest.par_chunks_mut(SEG).enumerate().for_each(|(s, seg)| {
        let first_block = base_block + (s * SEG / 16) as u64;
        let mut blocks: Vec<Array<u8, aes::cipher::consts::U16>> = (0..seg.len().div_ceil(16))
            .map(|j| Array::from(((first_block + j as u64) as u128).to_be_bytes()))
            .collect();
        cipher.encrypt_blocks(&mut blocks);
        for (chunk, ks) in seg.chunks_mut(16).zip(blocks.iter()) {
            for (b, k) in chunk.iter_mut().zip(ks.iter()) {
                *b ^= *k;
            }
        }
    });
}

fn keystream_block(cipher: &Aes256, block: u64) -> [u8; 16] {
    let mut b = Array::from((block as u128).to_be_bytes());
    cipher.encrypt_block(&mut b);
    b.into()
}

// ============================================================================ reconstruction

/// One parity shard of a stripe.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ParityIdx {
    P = 0,
    Q = 1,
}

impl ParityIdx {
    pub fn from_index(i: i64) -> Option<Self> {
        match i {
            0 => Some(ParityIdx::P),
            1 => Some(ParityIdx::Q),
            _ => None,
        }
    }
    pub fn letter(&self) -> &'static str {
        match self {
            ParityIdx::P => "P",
            ParityIdx::Q => "Q",
        }
    }
}

/// What has to be read to rebuild a set of erased shards of one stripe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Need {
    /// Data positions to read (every member that is not erased).
    pub data: Vec<usize>,
    pub p: bool,
    pub q: bool,
}

/// Plan a rebuild. `members` are the stripe's filled positions; `erased` the data positions that
/// are missing or damaged; `p_ok`/`q_ok` whether those parity shards are intact (a shard the
/// stripe does not have counts as not ok); `want_p`/`want_q` whether those parity shards must be
/// rebuilt too. `None` when the damage is more than the parity can cover.
pub fn plan_rebuild(
    members: &[usize],
    erased: &[usize],
    p_ok: bool,
    q_ok: bool,
    want_p: bool,
    want_q: bool,
) -> Option<Need> {
    let data: Vec<usize> = members
        .iter()
        .copied()
        .filter(|i| !erased.contains(i))
        .collect();
    match erased.len() {
        0 => Some(Need {
            data: if want_p || want_q { data } else { Vec::new() },
            p: false,
            q: false,
        }),
        1 if p_ok => Some(Need {
            data,
            p: true,
            q: false,
        }),
        1 if q_ok => Some(Need {
            data,
            p: false,
            q: true,
        }),
        2 if p_ok && q_ok => Some(Need {
            data,
            p: true,
            q: true,
        }),
        _ => None,
    }
}

/// Rebuilds one byte range of a stripe. The members that are there are added one after another, so
/// only one of them has to be in memory.
pub struct Rebuild {
    /// What P and Q would be if the members added so far were all there are.
    p: Vec<u8>,
    q: Vec<u8>,
}

/// Rebuilt data ranges (in the order asked for), and P and Q of the whole stripe.
pub type Rebuilt = (Vec<Vec<u8>>, Vec<u8>, Vec<u8>);

impl Rebuild {
    pub fn new(len: usize) -> Self {
        Rebuild {
            p: vec![0; len],
            q: vec![0; len],
        }
    }

    fn same_length(&self, bytes: &[u8]) -> Result<()> {
        if bytes.len() == self.p.len() {
            return Ok(());
        }
        Err(Error::Invalid(
            "parity rebuild: ranges differ in length".into(),
        ))
    }

    /// The bytes of the member at `position`, which is not erased.
    pub fn add(&mut self, position: usize, data: &[u8]) -> Result<()> {
        self.same_length(data)?;
        fold(&mut self.p, Some(&mut self.q), position, data);
        Ok(())
    }

    /// The bytes at the `erased` data positions. `p` and `q` are the parity bytes that
    /// [`plan_rebuild`] asked for.
    pub fn finish(
        mut self,
        erased: &[usize],
        p: Option<&[u8]>,
        q: Option<&[u8]>,
    ) -> Result<Rebuilt> {
        // What the erased members add to P and to Q.
        let missing = |parity: &[u8], sum: &[u8]| {
            self.same_length(parity)?;
            let mut m = parity.to_vec();
            xor_into(&mut m, sum);
            Ok::<_, Error>(m)
        };
        let rebuilt = match (erased, p, q) {
            ([], ..) => vec![],
            ([_], Some(p), _) => vec![missing(p, &self.p)?],
            ([x], None, Some(q)) => {
                let mut d = missing(q, &self.q)?;
                mul_in_place(&mut d, gf_inv(coeff(*x)));
                vec![d]
            }
            ([x, y], Some(p), Some(q)) => {
                // a = D_x ⊕ D_y, b = g^x·D_x ⊕ g^y·D_y
                // => D_x = (b ⊕ g^y·a) / (g^x ⊕ g^y), D_y = a ⊕ D_x
                let mut a = missing(p, &self.p)?;
                let mut b = missing(q, &self.q)?;
                let (gx, gy) = (coeff(*x), coeff(*y));
                mul_xor_into(&mut b, &a, gy);
                mul_in_place(&mut b, gf_inv(gx ^ gy));
                xor_into(&mut a, &b);
                vec![b, a]
            }
            ([_] | [_, _], ..) => {
                return Err(Error::Integrity(format!(
                    "parity rebuild: {} blob(s) lost, and too little parity is there",
                    erased.len()
                )));
            }
            _ => {
                return Err(Error::Integrity(format!(
                    "parity rebuild: {} blobs of one stripe are lost (at most 2 can be rebuilt)",
                    erased.len()
                )));
            }
        };
        for (position, d) in erased.iter().zip(&rebuilt) {
            fold(&mut self.p, Some(&mut self.q), *position, d);
        }
        Ok((rebuilt, self.p, self.q))
    }
}

// ============================================================================ on-disk parity files

/// A pair of unmasked parity files (P, and Q when `m = 2`) on this Mac, each exactly one blob long.
#[derive(Debug)]
pub struct ParityFiles {
    pub p: PathBuf,
    pub q: Option<PathBuf>,
}

impl ParityFiles {
    /// Create zero-filled (sparse) parity files.
    pub fn create_zeroed(dir: &Path, stem: &str, m: usize, blob_size: u64) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let mk = |suffix: &str| -> Result<PathBuf> {
            let path = dir.join(format!("{stem}-{suffix}.bin"));
            let f = std::fs::File::create(&path)?;
            f.set_len(blob_size)?;
            Ok(path)
        };
        Ok(ParityFiles {
            p: mk("p")?,
            q: if m >= 2 { Some(mk("q")?) } else { None },
        })
    }

    /// Copy (on APFS: clone, no extra space) existing parity files to new paths.
    pub fn clone_to(&self, dir: &Path, stem: &str) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let cp = |src: &Path, suffix: &str| -> Result<PathBuf> {
            let dst = dir.join(format!("{stem}-{suffix}.bin"));
            let _ = std::fs::remove_file(&dst);
            std::fs::copy(src, &dst)?;
            Ok(dst)
        };
        Ok(ParityFiles {
            p: cp(&self.p, "p")?,
            q: match &self.q {
                Some(q) => Some(cp(q, "q")?),
                None => None,
            },
        })
    }

    pub fn path(&self, idx: ParityIdx) -> Option<&Path> {
        match idx {
            ParityIdx::P => Some(&self.p),
            ParityIdx::Q => self.q.as_deref(),
        }
    }

    pub fn indices(&self) -> Vec<ParityIdx> {
        let mut v = vec![ParityIdx::P];
        if self.q.is_some() {
            v.push(ParityIdx::Q);
        }
        v
    }

    /// Fold `data`, the bytes at `offset` of the blob at stripe position `pos`, into both files.
    pub fn fold_at(&self, pos: usize, offset: u64, data: &[u8]) -> Result<()> {
        let rw = |path: &Path, c: u8| -> Result<()> {
            let f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)?;
            let mut buf = vec![0u8; data.len()];
            f.read_exact_at(&mut buf, offset)?;
            mul_xor_into(&mut buf, data, c);
            f.write_all_at(&buf, offset)?;
            Ok(())
        };
        rw(&self.p, 1)?;
        if let Some(q) = &self.q {
            rw(q, coeff(pos))?;
        }
        Ok(())
    }

    /// Fold the parity `other` into this one. Parity adds up blob by blob, so if `other` is the
    /// parity of some of the blobs in this one, this takes them out.
    pub fn fold_parity(&self, other: &ParityFiles) -> Result<()> {
        for idx in self.indices() {
            let (Some(to), Some(from)) = (self.path(idx), other.path(idx)) else {
                return Err(Error::Integrity("parity files do not match".into()));
            };
            let to = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(to)?;
            let from = std::fs::File::open(from)?;
            let size = to.metadata()?.len();
            if from.metadata()?.len() != size {
                return Err(Error::Integrity("parity files do not match".into()));
            }
            let mut off = 0;
            let (mut a, mut b) = (vec![0u8; 1 << 20], vec![0u8; 1 << 20]);
            while off < size {
                let n = (size - off).min(1 << 20) as usize;
                to.read_exact_at(&mut a[..n], off)?;
                from.read_exact_at(&mut b[..n], off)?;
                mul_xor_into(&mut a[..n], &b[..n], 1);
                to.write_all_at(&a[..n], off)?;
                off += n as u64;
            }
        }
        Ok(())
    }

    /// SHA-512 of each file, in index order (P, then Q).
    pub fn sha512s(&self) -> Result<Vec<[u8; 64]>> {
        let mut out = vec![crate::crypto::sha512_file_path(&self.p)?];
        if let Some(q) = &self.q {
            out.push(crate::crypto::sha512_file_path(q)?);
        }
        Ok(out)
    }

    pub fn remove(&self) {
        let _ = std::fs::remove_file(&self.p);
        if let Some(q) = &self.q {
            let _ = std::fs::remove_file(q);
        }
    }

    /// Move both files to new paths (same directory tree, atomic renames).
    pub fn rename_to(self, dir: &Path, stem: &str) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let mv = |src: &Path, suffix: &str| -> Result<PathBuf> {
            let dst = dir.join(format!("{stem}-{suffix}.bin"));
            std::fs::rename(src, &dst)?;
            Ok(dst)
        };
        Ok(ParityFiles {
            p: mv(&self.p, "p")?,
            q: match &self.q {
                Some(q) => Some(mv(q, "q")?),
                None => None,
            },
        })
    }
}

// ============================================================================ transaction

/// Identifies a stripe inside a [`ParityTxn`]: one the catalog already has, or one this
/// transaction opened (numbered in opening order; the catalog assigns its id at commit).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum StripeKey {
    Existing(i64),
    New(usize),
}

/// Parity work for one stripe in a transaction.
#[derive(Debug)]
pub struct StripeWork {
    pub key: StripeKey,
    pub k: usize,
    pub m: usize,
    /// Filled positions after this transaction.
    pub used: Vec<usize>,
    /// Blobs joining: (index of the blob in the pack output, position).
    pub added: Vec<(usize, usize)>,
    /// Members leaving: (blob id, position).
    pub removed: Vec<([u8; 16], usize)>,
    /// Current unmasked parity, including every change made so far.
    pub files: ParityFiles,
    /// Whether new sealed blobs may still join (the open stripe).
    pub accepts_new: bool,
}

impl StripeWork {
    pub fn is_full(&self) -> bool {
        self.used.len() >= self.k
    }
    pub fn changed(&self) -> bool {
        !self.added.is_empty() || !self.removed.is_empty()
    }
    fn next_pos(&self) -> Option<usize> {
        (0..self.k).find(|p| !self.used.contains(p))
    }
}

/// All parity changes of one commit. Sealed blobs are folded in as their ciphertext streams past
/// (so no blob is ever read back to update parity); members that leave are folded out from their
/// downloaded bytes. New blobs fill the open stripe's free positions, then new stripes.
pub struct ParityTxn {
    dir: PathBuf,
    blob_size: u64,
    k: usize,
    m: usize,
    serial: usize,
    new_stripes: usize,
    pub stripes: Vec<StripeWork>,
    slots: HashMap<usize, (StripeKey, usize)>,
    /// Existing stripes that lose every member: their parity is deleted, nothing is downloaded.
    dropped: Vec<(i64, Vec<[u8; 16]>)>,
}

impl ParityTxn {
    /// `k`/`m` apply to stripes this transaction opens. `dir` is scratch space (cleared).
    pub fn new(dir: &Path, blob_size: u64, k: usize, m: usize) -> Result<Self> {
        assert!((1..=2).contains(&m) && (1..=MAX_STRIPE_WIDTH).contains(&k));
        let _ = std::fs::remove_dir_all(dir);
        std::fs::create_dir_all(dir)?;
        Ok(ParityTxn {
            dir: dir.to_path_buf(),
            blob_size,
            k,
            m,
            serial: 0,
            new_stripes: 0,
            stripes: Vec::new(),
            slots: HashMap::new(),
            dropped: Vec::new(),
        })
    }

    /// Drop an existing stripe whose members are all leaving.
    pub fn drop_stripe(&mut self, stripe_id: i64, members: Vec<[u8; 16]>) {
        self.dropped.push((stripe_id, members));
    }

    pub fn dropped(&self) -> &[(i64, Vec<[u8; 16]>)] {
        &self.dropped
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn blob_size(&self) -> u64 {
        self.blob_size
    }

    /// A fresh file stem inside the scratch directory.
    pub fn next_stem(&mut self) -> String {
        self.serial += 1;
        format!("work{}", self.serial)
    }

    /// Bring an existing stripe into the transaction with its current unmasked parity (already
    /// placed in the scratch directory).
    pub fn add_existing(
        &mut self,
        stripe_id: i64,
        k: usize,
        m: usize,
        used: Vec<usize>,
        files: ParityFiles,
        accepts_new: bool,
    ) {
        self.stripes.push(StripeWork {
            key: StripeKey::Existing(stripe_id),
            k,
            m,
            used,
            added: Vec::new(),
            removed: Vec::new(),
            files,
            accepts_new,
        });
    }

    pub fn has(&self, key: StripeKey) -> bool {
        self.stripes.iter().any(|s| s.key == key)
    }

    pub fn get(&self, key: StripeKey) -> Option<&StripeWork> {
        self.stripes.iter().find(|s| s.key == key)
    }

    fn get_mut(&mut self, key: StripeKey) -> Option<&mut StripeWork> {
        self.stripes.iter_mut().find(|s| s.key == key)
    }

    fn slot_for(&mut self, blob_index: usize) -> Result<(StripeKey, usize)> {
        if let Some(&s) = self.slots.get(&blob_index) {
            return Ok(s);
        }
        let open = self
            .stripes
            .iter()
            .rposition(|s| s.accepts_new && !s.is_full());
        let si = match open {
            Some(i) => i,
            None => {
                for s in &mut self.stripes {
                    s.accepts_new = false;
                }
                let stem = self.next_stem();
                let files = ParityFiles::create_zeroed(&self.dir, &stem, self.m, self.blob_size)?;
                let key = StripeKey::New(self.new_stripes);
                self.new_stripes += 1;
                self.stripes.push(StripeWork {
                    key,
                    k: self.k,
                    m: self.m,
                    used: Vec::new(),
                    added: Vec::new(),
                    removed: Vec::new(),
                    files,
                    accepts_new: true,
                });
                self.stripes.len() - 1
            }
        };
        let s = &mut self.stripes[si];
        let pos = s.next_pos().expect("stripe has a free position");
        s.used.push(pos);
        s.added.push((blob_index, pos));
        if s.is_full() {
            s.accepts_new = false;
        }
        let key = s.key;
        self.slots.insert(blob_index, (key, pos));
        Ok((key, pos))
    }

    /// Fold one upload chunk of new blob `blob_index` into its stripe's parity.
    pub fn fold_chunk(&mut self, blob_index: usize, chunk: &UploadChunk) -> Result<()> {
        let (key, pos) = self.slot_for(blob_index)?;
        self.get(key)
            .unwrap()
            .files
            .fold_at(pos, chunk.offset, &chunk.data)
    }

    /// Take a new blob back out: the session's final blob, which became the Active Tail rather
    /// than a sealed blob. Its ciphertext is recomputed from its plaintext (encryption is
    /// deterministic for a given blob id), which reproduces exactly the bytes folded in.
    pub fn unfold_new_blob(
        &mut self,
        blob_index: usize,
        keys: &VaultKeys,
        geometry: Geometry,
        chunk_size: usize,
        blob_id: [u8; 16],
        plaintext: &[u8],
    ) -> Result<()> {
        let Some((key, pos)) = self.slots.remove(&blob_index) else {
            return Ok(());
        };
        let bytes = BlobBytes::new(keys, geometry, blob_id, plaintext);
        let s = self.get_mut(key).unwrap();
        for (offset, data) in bytes.pieces_from(0, chunk_size) {
            s.files.fold_at(pos, offset, &data)?;
        }
        let was_full = s.is_full();
        s.used.retain(|&p| p != pos);
        s.added.retain(|&(bi, _)| bi != blob_index);
        if was_full {
            // It was full only because of this blob: it stays the open stripe.
            s.accepts_new = true;
        }
        if matches!(key, StripeKey::New(_)) && s.added.is_empty() {
            let i = self.stripes.iter().position(|s| s.key == key).unwrap();
            let s = self.stripes.remove(i);
            s.files.remove();
            // The stripe before it (if any) was closed only to open this one.
            if let Some(prev) = self.stripes.last_mut()
                && !prev.is_full()
                && matches!(prev.key, StripeKey::New(_))
            {
                prev.accepts_new = true;
            }
        }
        Ok(())
    }

    /// Fold out `data`, the bytes at `offset` of member `blob_id` (at `pos`) of an existing stripe.
    pub fn unfold_member_chunk(
        &mut self,
        stripe_id: i64,
        pos: usize,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        let s = self
            .get_mut(StripeKey::Existing(stripe_id))
            .ok_or_else(|| Error::Invalid(format!("stripe {stripe_id} is not loaded")))?;
        s.files.fold_at(pos, offset, data)
    }

    /// Record that member `blob_id` has been completely folded out of its stripe.
    pub fn mark_removed(&mut self, stripe_id: i64, blob_id: [u8; 16], pos: usize) {
        if let Some(s) = self.get_mut(StripeKey::Existing(stripe_id)) {
            s.used.retain(|&p| p != pos);
            s.removed.push((blob_id, pos));
        }
    }

    /// Stripes whose parity changed.
    pub fn changed(&self) -> impl Iterator<Item = &StripeWork> {
        self.stripes.iter().filter(|s| s.changed())
    }

    pub fn any_changes(&self) -> bool {
        self.stripes.iter().any(|s| s.changed()) || !self.dropped.is_empty()
    }

    /// Whether this transaction opened a stripe of its own.
    pub fn opened_new(&self) -> bool {
        self.new_stripes > 0
            && self
                .stripes
                .iter()
                .any(|s| matches!(s.key, StripeKey::New(_)))
    }

    /// The stripe new blobs will join after this transaction, if any.
    pub fn final_open(&self) -> Option<&StripeWork> {
        self.stripes
            .iter()
            .rev()
            .find(|s| s.accepts_new && !s.is_full() && !s.used.is_empty())
    }

    pub fn discard(self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rnd(n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed.wrapping_mul(0x9E3779B97F4A7C15) | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    #[test]
    fn gf_field_laws() {
        for a in 1..=255u8 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1);
            assert_eq!(gf_mul(a, 1), a);
            assert_eq!(gf_mul(a, 0), 0);
        }
        // g = 2 generates the whole multiplicative group: positions 0..254 have distinct
        // coefficients, which is what makes every two-erasure case solvable.
        let mut seen = std::collections::HashSet::new();
        for i in 0..255 {
            assert!(seen.insert(coeff(i)));
        }
        assert_eq!(coeff(255), coeff(0));
        // Distributivity spot check.
        for (a, b, c) in [(3u8, 7u8, 200u8), (255, 254, 2), (17, 99, 128)] {
            assert_eq!(gf_mul(a, b ^ c), gf_mul(a, b) ^ gf_mul(a, c));
        }
    }

    fn parity_of(data: &[(usize, Vec<u8>)], len: usize) -> (Vec<u8>, Vec<u8>) {
        let mut p = vec![0u8; len];
        let mut q = vec![0u8; len];
        for (i, d) in data {
            fold(&mut p, Some(&mut q), *i, d);
        }
        (p, q)
    }

    fn rebuild(
        len: usize,
        present: &[(usize, &[u8])],
        erased: &[usize],
        p: Option<&[u8]>,
        q: Option<&[u8]>,
    ) -> Result<Rebuilt> {
        let mut r = Rebuild::new(len);
        for (i, d) in present {
            r.add(*i, d)?;
        }
        r.finish(erased, p, q)
    }

    #[test]
    fn every_one_and_two_erasure_case_is_rebuilt() {
        let len = 4096 + 7;
        // A partial stripe: positions 0..6 filled out of k = 40, plus a far position.
        let positions = [0usize, 1, 2, 3, 4, 5, 6, 39];
        let data: Vec<(usize, Vec<u8>)> = positions
            .iter()
            .map(|&i| (i, rnd(len, i as u64 + 1)))
            .collect();
        let (p, q) = parity_of(&data, len);
        let members: Vec<usize> = positions.to_vec();
        // One data blob lost: with P, or with only Q.
        for &x in &positions {
            let present: Vec<(usize, &[u8])> = data
                .iter()
                .filter(|(i, _)| *i != x)
                .map(|(i, d)| (*i, d.as_slice()))
                .collect();
            let want = &data.iter().find(|(i, _)| *i == x).unwrap().1;
            let need = plan_rebuild(&members, &[x], true, true, false, false).unwrap();
            assert!(need.p && !need.q);
            let (r, np, nq) = rebuild(len, &present, &[x], Some(&p), None).unwrap();
            assert_eq!((&r[0], &np, &nq), (want, &p, &q));
            assert!(rebuild(len, &present, &[x], None, None).is_err());
            let need = plan_rebuild(&members, &[x], false, true, true, false).unwrap();
            assert!(!need.p && need.q);
            let (r, np, nq) = rebuild(len, &present, &[x], None, Some(&q)).unwrap();
            assert_eq!(&r[0], want);
            assert_eq!((np, nq), (p.clone(), q.clone()), "after a data+P loss");
        }
        // Any two data blobs lost.
        for (a, &x) in positions.iter().enumerate() {
            for &y in &positions[a + 1..] {
                let present: Vec<(usize, &[u8])> = data
                    .iter()
                    .filter(|(i, _)| *i != x && *i != y)
                    .map(|(i, d)| (*i, d.as_slice()))
                    .collect();
                assert!(plan_rebuild(&members, &[x, y], true, false, false, false).is_none());
                let need = plan_rebuild(&members, &[x, y], true, true, false, false).unwrap();
                assert!(need.p && need.q && need.data.len() == positions.len() - 2);
                assert!(rebuild(len, &present, &[x, y], Some(&p), None).is_err());
                assert!(rebuild(len, &present, &[x, y], None, Some(&q)).is_err());
                let (r, np, nq) = rebuild(len, &present, &[x, y], Some(&p), Some(&q)).unwrap();
                assert_eq!((np, nq), (p.clone(), q.clone()));
                assert_eq!(&r[0], &data.iter().find(|(i, _)| *i == x).unwrap().1);
                assert_eq!(&r[1], &data.iter().find(|(i, _)| *i == y).unwrap().1);
            }
        }
        // Both parity shards lost: recomputed from the data.
        let present: Vec<(usize, &[u8])> = data.iter().map(|(i, d)| (*i, d.as_slice())).collect();
        let (_, np, nq) = rebuild(len, &present, &[], None, None).unwrap();
        assert_eq!((np, nq), (p.clone(), q.clone()));
        // Three losses are refused, never answered with wrong bytes.
        assert!(plan_rebuild(&members, &[0, 1, 2], true, true, false, false).is_none());
        assert!(rebuild(len, &present[3..], &[0, 1, 2], Some(&p), Some(&q)).is_err());
        // So are ranges of another length.
        let mut r = Rebuild::new(len);
        assert!(r.add(0, &data[0].1[1..]).is_err());
        assert!(r.finish(&[0], Some(&p[1..]), None).is_err());
    }

    #[test]
    fn folding_is_incremental_and_reversible() {
        let len = 1000;
        let a = rnd(len, 1);
        let b = rnd(len, 2);
        let (p_ab, q_ab) = parity_of(&[(0, a.clone()), (5, b.clone())], len);
        // Start from parity of {a}, fold b in at position 5: same as computing over {a, b}.
        let (mut p, mut q) = parity_of(&[(0, a.clone())], len);
        fold(&mut p, Some(&mut q), 5, &b);
        assert_eq!((&p, &q), (&p_ab, &q_ab));
        // Fold b out again.
        fold(&mut p, Some(&mut q), 5, &b);
        assert_eq!(parity_of(&[(0, a)], len), (p, q));
    }

    #[test]
    fn masking_round_trips_at_any_offset_and_hides_equal_content() {
        let k1 = SecretKey32::random();
        let k2 = SecretKey32::random();
        let data = rnd(300_000, 9);
        let mut whole = data.clone();
        mask_xor(&k1, 0, &mut whole);
        assert_ne!(whole, data);
        // Masking in odd-sized, odd-offset pieces gives the same stream.
        let mut pieces = data.clone();
        let mut off = 0usize;
        for n in [1usize, 15, 16, 17, 4093, 65536, 100_000] {
            let end = (off + n).min(pieces.len());
            mask_xor(&k1, off as u64, &mut pieces[off..end]);
            off = end;
        }
        mask_xor(&k1, off as u64, &mut pieces[off..]);
        assert_eq!(pieces, whole);
        mask_xor(&k1, 0, &mut whole);
        assert_eq!(whole, data);
        // The same parity under two object keys shares nothing.
        let mut a = data.clone();
        let mut b = data.clone();
        mask_xor(&k1, 0, &mut a);
        mask_xor(&k2, 0, &mut b);
        let same = a.iter().zip(&b).filter(|(x, y)| x == y).count();
        assert!(same < data.len() / 128, "{same} equal bytes");
    }
}
