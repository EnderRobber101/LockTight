//! Keyed object names. Every file LockTight stores on Drive has a name that looks like a random
//! UUID and reveals nothing (not its type, not a version number, not which vault it belongs to).
//!
//! ```text
//! name = UUID-format( AES-256_k( prefix (7) || kind (1) || payload (8) ) )
//! ```
//!
//! AES-256 on a single block is a pseudorandom permutation, so names are indistinguishable from
//! random to anyone without `k`, and two different (kind, payload) pairs never share a name.
//! Decrypting a name with the vault's key gives back its kind and payload; files of another vault
//! (or anything else) fail the 7-byte prefix check, so several vaults can share one folder.
//!
//! * Blob: payload = 8 random bytes, and the 16-byte name *is* the `blob_id`.
//! * Catalog snapshot: payload = the snapshot version.
//! * Parity: payload = 8 random bytes, and the name is the parity object's id (fresh per upload).
//! * Lease: payload 0.
//! * Vault config: payload 0, under a key derived from the recovery public key, so a new Mac can
//!   find it from the 24 recovery words alone.

use crate::consts::KDF_CONFIG_NAME;
use crate::crypto::{HybridKemPublic, SecretKey32, hkdf_key, random_array, sha512};
use aes::Aes256;
use aes::cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

const PREFIX: [u8; 7] = *b"LTname1";
const KIND_BLOB: u8 = 1;
const KIND_SNAPSHOT: u8 = 2;
const KIND_LOCK: u8 = 3;
const KIND_CONFIG: u8 = 4;
const KIND_PARITY: u8 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectName {
    Blob([u8; 16]),
    Snapshot(u64),
    Lock,
    Config,
    /// A stripe's parity object: payload = 8 random bytes, and the name is the object id.
    Parity([u8; 16]),
}

#[derive(Clone)]
pub struct Names {
    cipher: Aes256,
}

/// UUID-style text form of a 16-byte object name.
pub fn object_name(bytes: &[u8; 16]) -> String {
    uuid::Uuid::from_bytes(*bytes).hyphenated().to_string()
}

pub(crate) fn parse_object_name(name: &str) -> Option<[u8; 16]> {
    if name.len() != 36 {
        return None;
    }
    uuid::Uuid::parse_str(name).ok().map(|u| *u.as_bytes())
}

impl Names {
    pub fn new(key: &SecretKey32) -> Self {
        Names {
            cipher: Aes256::new(&Array::from(*key.expose())),
        }
    }

    /// Names under the key derived from the recovery public key (only used for the vault config).
    pub fn for_recovery(recovery: &HybridKemPublic) -> Self {
        let fp = sha512(&[recovery.mlkem_ek.as_slice(), recovery.x25519_pk.as_slice()].concat());
        Names::new(&hkdf_key(&fp, b"", &[KDF_CONFIG_NAME]))
    }

    fn encode(&self, kind: u8, payload: [u8; 8]) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..7].copy_from_slice(&PREFIX);
        b[7] = kind;
        b[8..].copy_from_slice(&payload);
        let mut block = Array::from(b);
        self.cipher.encrypt_block(&mut block);
        block.into()
    }

    pub fn decode_bytes(&self, bytes: &[u8; 16]) -> Option<ObjectName> {
        let mut block = Array::from(*bytes);
        self.cipher.decrypt_block(&mut block);
        let b: [u8; 16] = block.into();
        if b[..7] != PREFIX {
            return None;
        }
        let payload: [u8; 8] = b[8..].try_into().unwrap();
        match b[7] {
            KIND_BLOB => Some(ObjectName::Blob(*bytes)),
            KIND_SNAPSHOT => Some(ObjectName::Snapshot(u64::from_be_bytes(payload))),
            KIND_LOCK if payload == [0; 8] => Some(ObjectName::Lock),
            KIND_CONFIG if payload == [0; 8] => Some(ObjectName::Config),
            KIND_PARITY => Some(ObjectName::Parity(*bytes)),
            _ => None,
        }
    }

    /// Classify a Drive file name. `None` for anything that is not one of this vault's objects.
    pub fn decode(&self, name: &str) -> Option<ObjectName> {
        self.decode_bytes(&parse_object_name(name)?)
    }

    /// A fresh blob id (which is also the blob's file name).
    pub fn new_blob_id(&self) -> [u8; 16] {
        self.encode(KIND_BLOB, random_array::<8>())
    }

    /// A fresh parity object id (also its file name). Every parity upload gets a new one.
    pub fn new_parity_id(&self) -> [u8; 16] {
        self.encode(KIND_PARITY, random_array::<8>())
    }

    pub fn snapshot(&self, version: u64) -> String {
        object_name(&self.encode(KIND_SNAPSHOT, version.to_be_bytes()))
    }

    pub fn lock(&self) -> String {
        object_name(&self.encode(KIND_LOCK, [0; 8]))
    }

    pub fn config(&self) -> String {
        object_name(&self.encode(KIND_CONFIG, [0; 8]))
    }
}

/// Names keyed by a public key and a label: a backup's settings file can be found from the
/// backup key alone.
pub fn for_public(public: &HybridKemPublic, label: &[u8]) -> Names {
    let fp = sha512(&[public.mlkem_ek.as_slice(), public.x25519_pk.as_slice()].concat());
    Names::new(&hkdf_key(&fp, b"", &[label]))
}

/// The vault config's file name, computable from the recovery words alone.
pub fn config_name(recovery: &HybridKemPublic) -> String {
    Names::for_recovery(recovery).config()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_round_trip_and_stay_private() {
        let a = Names::new(&SecretKey32::random());
        let b = Names::new(&SecretKey32::random());
        let id = a.new_blob_id();
        assert_eq!(a.decode(&object_name(&id)), Some(ObjectName::Blob(id)));
        assert_eq!(a.decode(&a.snapshot(42)), Some(ObjectName::Snapshot(42)));
        assert_eq!(a.decode(&a.lock()), Some(ObjectName::Lock));
        let pid = a.new_parity_id();
        assert_eq!(a.decode(&object_name(&pid)), Some(ObjectName::Parity(pid)));
        assert_eq!(b.decode(&object_name(&pid)), None);
        assert_ne!(a.snapshot(1), a.snapshot(2));
        assert_ne!(a.new_blob_id(), a.new_blob_id());
        // Another vault's key recognises none of them; neither does junk.
        assert_eq!(b.decode(&object_name(&id)), None);
        assert_eq!(b.decode(&a.snapshot(42)), None);
        assert_eq!(b.decode(&a.lock()), None);
        assert_eq!(a.decode("vault.json"), None);
        assert_eq!(a.decode(&uuid::Uuid::new_v4().to_string()), None);
        // Names carry no visible structure.
        assert!(!a.snapshot(7).contains("snap") && a.snapshot(7).len() == 36);
    }
}
