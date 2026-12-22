//! Encrypted, signed, size-padded catalog snapshots. On Drive a snapshot is a file with a
//! random-looking name (see [`crate::names`]) and no readable bytes at all:
//!
//! ```text
//! header (128 bytes, authenticated):
//!   salt [32] || AES-GCM(catalog_key(salt), index = HEADER, aad = salt,
//!                         magic "LTC1" | suite u16 | flags u16 | version u64 | parent u64 |
//!                         created_at i64 | vault_id [16] | reserved [32])          (80 + 16 tag)
//! body: AES-256-GCM frames (aad = header) over `body_len` bytes of plaintext:
//!   zstd_len u64 || zstd(SQLite database) || zero padding
//! signature: AES-GCM(index = TRAILER, aad = header) of Ed25519 (64) || ML-DSA-87 (4627),
//!   signed over SHA-512(header || body ciphertext)
//! filler: random bytes up to the file size
//! ```
//!
//! The file size is always a power of two of at least 1 MiB (the same size class as the vault
//! config and the lease), and `body_len` is a function of the file size, so nothing about the
//! layout has to be stored in the clear. The signing key is derived from the master key, so
//! verification never trusts a public key read from Drive. Rollback is caught separately by the
//! local high-water mark.

use crate::consts::*;
use crate::crypto::{
    FrameCipher, HEADER_FRAME_INDEX, HYBRID_SIG_LEN, TRAILER_FRAME_INDEX, VaultKeys, fill_random,
    random_array, sha512,
};
use crate::error::{Error, Result};
use rayon::prelude::*;

pub const SNAPSHOT_HEADER_LEN: usize = 128;
const SALT_LEN: usize = 32;
const FIELDS_LEN: usize = SNAPSHOT_HEADER_LEN - SALT_LEN - TAG_LEN;
const SIG_CT_LEN: usize = HYBRID_SIG_LEN + TAG_LEN;

pub struct SnapshotInfo {
    pub version: u64,
    pub parent: Option<u64>,
    pub created_at: i64,
    pub signature: Vec<u8>,
}

fn framed_len(pt_len: u64) -> u64 {
    let frames = pt_len.div_ceil(FRAME_PLAINTEXT as u64);
    pt_len + frames * TAG_LEN as u64
}

/// Largest body plaintext that fits in a file of `total` bytes.
fn body_len_for_total(total: u64) -> u64 {
    let avail = total.saturating_sub((SNAPSHOT_HEADER_LEN + SIG_CT_LEN) as u64);
    let frame = FRAME_CIPHERTEXT as u64;
    let (full, rem) = (avail / frame, avail % frame);
    full * FRAME_PLAINTEXT as u64 + rem.saturating_sub(TAG_LEN as u64)
}

fn total_for_content(content: usize) -> u64 {
    let mut total = SMALL_OBJECT_SIZE;
    while body_len_for_total(total) < content as u64 + 8 {
        total *= 2;
    }
    total
}

pub fn encode_snapshot(
    keys: &VaultKeys,
    version: u64,
    parent: Option<u64>,
    created_at: i64,
    sqlite: &[u8],
    zstd_level: i32,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let compressed = zstd::bulk::compress(sqlite, zstd_level)?;
    let total = total_for_content(compressed.len());
    let body_len = body_len_for_total(total);
    let salt = random_array::<SALT_LEN>();
    let key = keys.catalog_key(&salt);

    let mut fields = [0u8; FIELDS_LEN];
    fields[0..4].copy_from_slice(&CATALOG_MAGIC);
    fields[4..6].copy_from_slice(&SUITE_V1.to_be_bytes());
    fields[8..16].copy_from_slice(&version.to_be_bytes());
    fields[16..24].copy_from_slice(&parent.unwrap_or(0).to_be_bytes());
    fields[24..32].copy_from_slice(&created_at.to_be_bytes());
    fields[32..48].copy_from_slice(&keys.vault_id());
    let mut header = [0u8; SNAPSHOT_HEADER_LEN];
    header[..SALT_LEN].copy_from_slice(&salt);
    FrameCipher::new(&key, &salt).encrypt_frame(
        HEADER_FRAME_INDEX,
        &fields,
        &mut header[SALT_LEN..],
    );

    let mut pt = vec![0u8; body_len as usize];
    pt[0..8].copy_from_slice(&(compressed.len() as u64).to_be_bytes());
    pt[8..8 + compressed.len()].copy_from_slice(&compressed);

    let cipher = FrameCipher::new(&key, &header);
    let body_end = SNAPSHOT_HEADER_LEN + framed_len(body_len) as usize;
    let mut out = vec![0u8; total as usize];
    out[..SNAPSHOT_HEADER_LEN].copy_from_slice(&header);
    out[SNAPSHOT_HEADER_LEN..body_end]
        .par_chunks_mut(FRAME_CIPHERTEXT)
        .zip(pt.par_chunks(FRAME_PLAINTEXT))
        .enumerate()
        .for_each(|(i, (o, p))| cipher.encrypt_frame(i as u64, p, o));

    let sig = keys
        .signer()
        .sign(SIG_CTX_CATALOG, &sha512(&out[..body_end]))?;
    cipher.encrypt_frame(
        TRAILER_FRAME_INDEX,
        &sig,
        &mut out[body_end..body_end + SIG_CT_LEN],
    );
    fill_random(&mut out[body_end + SIG_CT_LEN..]);
    Ok((out, sig))
}

/// Decrypt, verify the hybrid signature, and return the SQLite bytes.
pub fn decode_snapshot(keys: &VaultKeys, data: &[u8]) -> Result<(SnapshotInfo, Vec<u8>)> {
    let total = data.len() as u64;
    if total < SMALL_OBJECT_SIZE || !total.is_power_of_two() {
        return Err(Error::Integrity(
            "not a LockTight catalog snapshot (wrong size)".into(),
        ));
    }
    let body_len = body_len_for_total(total);
    let body_end = SNAPSHOT_HEADER_LEN + framed_len(body_len) as usize;
    let header = &data[..SNAPSHOT_HEADER_LEN];
    let salt: [u8; SALT_LEN] = header[..SALT_LEN].try_into().unwrap();
    let key = keys.catalog_key(&salt);
    let mut fields = [0u8; FIELDS_LEN];
    FrameCipher::new(&key, &salt)
        .decrypt_frame(HEADER_FRAME_INDEX, &header[SALT_LEN..], &mut fields)
        .map_err(|_| {
            Error::Integrity(
                "catalog snapshot does not decrypt (tampered or another vault's)".into(),
            )
        })?;
    if fields[0..4] != CATALOG_MAGIC {
        return Err(Error::Integrity(
            "catalog snapshot header is malformed".into(),
        ));
    }
    let suite = u16::from_be_bytes([fields[4], fields[5]]);
    if suite != SUITE_V1 {
        return Err(Error::Integrity(format!(
            "unsupported catalog suite {suite}"
        )));
    }
    if fields[32..48] != keys.vault_id() {
        return Err(Error::Integrity(
            "catalog snapshot belongs to a different vault".into(),
        ));
    }
    let cipher = FrameCipher::new(&key, header);
    let mut sig = vec![0u8; HYBRID_SIG_LEN];
    cipher.decrypt_frame(
        TRAILER_FRAME_INDEX,
        &data[body_end..body_end + SIG_CT_LEN],
        &mut sig,
    )?;
    if !keys
        .signer()
        .verifier()
        .verify(SIG_CTX_CATALOG, &sha512(&data[..body_end]), &sig)
    {
        return Err(Error::Integrity(
            "catalog snapshot signature (ML-DSA-87 + Ed25519) is invalid".into(),
        ));
    }
    let version = u64::from_be_bytes(fields[8..16].try_into().unwrap());
    let parent = u64::from_be_bytes(fields[16..24].try_into().unwrap());
    let created_at = i64::from_be_bytes(fields[24..32].try_into().unwrap());
    let body = &data[SNAPSHOT_HEADER_LEN..body_end];
    let mut pt = vec![0u8; body_len as usize];
    pt.par_chunks_mut(FRAME_PLAINTEXT)
        .zip(body.par_chunks(FRAME_CIPHERTEXT))
        .enumerate()
        .try_for_each(|(i, (o, c))| cipher.decrypt_frame(i as u64, c, o))?;
    let zlen = u64::from_be_bytes(pt[0..8].try_into().unwrap()) as usize;
    if zlen + 8 > pt.len() {
        return Err(Error::Integrity(
            "catalog snapshot length field is out of range".into(),
        ));
    }
    let sqlite = zstd::stream::decode_all(&pt[8..8 + zlen])?;
    Ok((
        SnapshotInfo {
            version,
            parent: (parent != 0).then_some(parent),
            created_at,
            signature: sig,
        },
        sqlite,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SecretKey32;

    #[test]
    fn round_trip_and_padding() {
        let keys = VaultKeys::new(SecretKey32::random(), [3; 16]);
        let small = vec![1u8; 1000];
        let mut big = vec![0u8; 3_000_000];
        crate::crypto::fill_random(&mut big);
        let (a, _) = encode_snapshot(&keys, 7, Some(6), 100, &small, 3).unwrap();
        let (b, _) = encode_snapshot(&keys, 8, Some(7), 100, &small[..10], 3).unwrap();
        assert_eq!(
            a.len() as u64,
            SMALL_OBJECT_SIZE,
            "small catalogs are exactly 1 MiB"
        );
        assert_eq!(a.len(), b.len());
        let (c, _) = encode_snapshot(&keys, 9, Some(8), 100, &big, 3).unwrap();
        assert!(c.len() > a.len() && c.len().is_power_of_two());
        let (info, back) = decode_snapshot(&keys, &c).unwrap();
        assert_eq!(info.version, 9);
        assert_eq!(info.parent, Some(8));
        assert_eq!(back, big);
        let (info, back) = decode_snapshot(&keys, &a).unwrap();
        assert_eq!((info.version, back), (7, small.clone()));
        // Nothing readable: no magic, no vault id, no version.
        assert!(!a.windows(4).any(|w| w == CATALOG_MAGIC));
        assert!(!a.windows(16).any(|w| w == [3u8; 16]));
        for off in [
            SNAPSHOT_HEADER_LEN + 5,
            40,
            a.len() - 1 - (a.len() - SNAPSHOT_HEADER_LEN) / 2,
        ] {
            let mut bad = a.clone();
            bad[off] ^= 1;
            assert!(decode_snapshot(&keys, &bad).is_err(), "flip at {off}");
        }
        let other = VaultKeys::new(SecretKey32::random(), [3; 16]);
        assert!(decode_snapshot(&other, &a).is_err());
    }

    #[test]
    fn body_fits_exactly() {
        for total in [SMALL_OBJECT_SIZE, SMALL_OBJECT_SIZE * 4, 256 << 20] {
            let p = body_len_for_total(total);
            let used = SNAPSHOT_HEADER_LEN as u64 + framed_len(p) + SIG_CT_LEN as u64;
            assert!(
                used <= total && used + FRAME_CIPHERTEXT as u64 > total,
                "{total}: {used}"
            );
        }
    }
}
