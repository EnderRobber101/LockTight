//! Encrypted, signed, size-padded catalog snapshots (`catalog/snap_<version>.bin` on Drive).
//!
//! ```text
//! header (128 bytes, cleartext, authenticated):
//!   magic "LTC1" | suite u16 | flags u16 | version u64 | parent u64 | created_at i64 |
//!   salt [32] | padded_len u64 | vault_id [16] | reserved
//! body: AES-256-GCM frames over `padded_len` bytes of plaintext:
//!   zstd_len u64 || zstd(SQLite database) || zero padding
//! signature: Ed25519 (64) || ML-DSA-87 (4627) over SHA-512(header || body)
//! ```
//!
//! `padded_len = max(1 MiB, next_power_of_two(...))`, so the snapshot's size reveals only a coarse
//! power-of-two bucket rather than the number of files in the vault. The signing key is derived
//! from the master key, so the verifier never trusts a public key read from Drive. Rollback is
//! caught separately by the local high-water mark.

use crate::consts::*;
use crate::crypto::{FrameCipher, VaultKeys, random_array, sha512};
use crate::error::{Error, Result};
use rayon::prelude::*;

pub const SNAPSHOT_HEADER_LEN: usize = 128;

pub struct SnapshotInfo {
    pub version: u64,
    pub parent: Option<u64>,
    pub created_at: i64,
    pub signature: Vec<u8>,
}

fn padded_len_for(content: usize) -> u64 {
    let need = (content as u64 + 8).max(CATALOG_MIN_PADDED);
    need.next_power_of_two()
}

fn framed_len(pt_len: u64) -> u64 {
    let frames = pt_len.div_ceil(FRAME_PLAINTEXT as u64);
    pt_len + frames * TAG_LEN as u64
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
    let padded = padded_len_for(compressed.len());
    let salt = random_array::<32>();

    let mut header = [0u8; SNAPSHOT_HEADER_LEN];
    header[0..4].copy_from_slice(&CATALOG_MAGIC);
    header[4..6].copy_from_slice(&SUITE_V1.to_be_bytes());
    header[8..16].copy_from_slice(&version.to_be_bytes());
    header[16..24].copy_from_slice(&parent.unwrap_or(0).to_be_bytes());
    header[24..32].copy_from_slice(&created_at.to_be_bytes());
    header[32..64].copy_from_slice(&salt);
    header[64..72].copy_from_slice(&padded.to_be_bytes());
    header[72..88].copy_from_slice(&keys.vault_id());

    let mut pt = vec![0u8; padded as usize];
    pt[0..8].copy_from_slice(&(compressed.len() as u64).to_be_bytes());
    pt[8..8 + compressed.len()].copy_from_slice(&compressed);

    let cipher = FrameCipher::new(&keys.catalog_key(&salt), &header);
    let mut out = vec![0u8; SNAPSHOT_HEADER_LEN + framed_len(padded) as usize];
    out[..SNAPSHOT_HEADER_LEN].copy_from_slice(&header);
    out[SNAPSHOT_HEADER_LEN..]
        .par_chunks_mut(FRAME_CIPHERTEXT)
        .zip(pt.par_chunks(FRAME_PLAINTEXT))
        .enumerate()
        .for_each(|(i, (o, p))| cipher.encrypt_frame(i as u64, p, o));

    let digest = sha512(&out);
    let sig = keys.signer().sign(SIG_CTX_CATALOG, &digest)?;
    out.extend_from_slice(&sig);
    Ok((out, sig))
}

/// Verify the hybrid signature, decrypt, and return the SQLite bytes.
pub fn decode_snapshot(keys: &VaultKeys, data: &[u8]) -> Result<(SnapshotInfo, Vec<u8>)> {
    use crate::crypto::HYBRID_SIG_LEN;
    if data.len() < SNAPSHOT_HEADER_LEN + HYBRID_SIG_LEN || data[0..4] != CATALOG_MAGIC {
        return Err(Error::Integrity("not a LockTight catalog snapshot".into()));
    }
    let (signed, sig) = data.split_at(data.len() - HYBRID_SIG_LEN);
    let header = &signed[..SNAPSHOT_HEADER_LEN];
    let suite = u16::from_be_bytes([header[4], header[5]]);
    if suite != SUITE_V1 {
        return Err(Error::Integrity(format!("unsupported catalog suite {suite}")));
    }
    if header[72..88] != keys.vault_id() {
        return Err(Error::Integrity("catalog snapshot belongs to a different vault".into()));
    }
    let verifier = keys.signer().verifier();
    if !verifier.verify(SIG_CTX_CATALOG, &sha512(signed), sig) {
        return Err(Error::Integrity("catalog snapshot signature (ML-DSA-87 + Ed25519) is invalid".into()));
    }
    let version = u64::from_be_bytes(header[8..16].try_into().unwrap());
    let parent = u64::from_be_bytes(header[16..24].try_into().unwrap());
    let created_at = i64::from_be_bytes(header[24..32].try_into().unwrap());
    let salt: [u8; 32] = header[32..64].try_into().unwrap();
    let padded = u64::from_be_bytes(header[64..72].try_into().unwrap());
    let body = &signed[SNAPSHOT_HEADER_LEN..];
    if body.len() as u64 != framed_len(padded) {
        return Err(Error::Integrity("catalog snapshot body has the wrong length".into()));
    }
    let cipher = FrameCipher::new(&keys.catalog_key(&salt), header);
    let mut pt = vec![0u8; padded as usize];
    pt.par_chunks_mut(FRAME_PLAINTEXT)
        .zip(body.par_chunks(FRAME_CIPHERTEXT))
        .enumerate()
        .try_for_each(|(i, (o, c))| cipher.decrypt_frame(i as u64, c, o))?;
    let zlen = u64::from_be_bytes(pt[0..8].try_into().unwrap()) as usize;
    if zlen + 8 > pt.len() {
        return Err(Error::Integrity("catalog snapshot length field is out of range".into()));
    }
    let sqlite = zstd::stream::decode_all(&pt[8..8 + zlen])?;
    Ok((
        SnapshotInfo { version, parent: (parent != 0).then_some(parent), created_at, signature: sig.to_vec() },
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
        assert_eq!(a.len(), b.len(), "small catalogs share one size bucket");
        let (c, _) = encode_snapshot(&keys, 9, Some(8), 100, &big, 3).unwrap();
        assert!(c.len() > a.len());
        let (info, back) = decode_snapshot(&keys, &c).unwrap();
        assert_eq!(info.version, 9);
        assert_eq!(info.parent, Some(8));
        assert_eq!(back, big);
        let mut bad = a.clone();
        bad[SNAPSHOT_HEADER_LEN + 5] ^= 1;
        assert!(decode_snapshot(&keys, &bad).is_err());
        let other = VaultKeys::new(SecretKey32::random(), [3; 16]);
        assert!(decode_snapshot(&other, &a).is_err());
    }
}
