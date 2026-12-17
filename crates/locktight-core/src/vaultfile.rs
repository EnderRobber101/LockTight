//! `vault.json` (stored on Drive and cached locally) and `keyfile.json` (local only).
//!
//! Recovery model: Drive holds the master key sealed to the hybrid ML-KEM-1024 + X25519 public key
//! whose secret half is the printed recovery kit. Nothing on Drive can be attacked by guessing the
//! passphrase; the passphrase only unwraps the local key file on each Mac.

use crate::consts::*;
use crate::crypto::*;
use crate::error::{Error, Result};
use crate::format::Geometry;
use serde::{Deserialize, Serialize};

fn mk_aad(vault_id: &[u8; 16]) -> Vec<u8> {
    [b"locktight/vault-mk/v1".as_slice(), vault_id].concat()
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultConfig {
    pub format: u32,
    pub app: String,
    pub vault_id: String,
    pub suite: u16,
    pub created_at: i64,
    pub geometry: Geometry,
    pub frame_size: u32,
    pub recovery_public: HybridKemPublic,
    pub recovery_envelope: HybridEnvelope,
    #[serde(with = "b64")]
    pub signing_public_ml_dsa_87: Vec<u8>,
    #[serde(with = "b64")]
    pub signing_public_ed25519: Vec<u8>,
    /// HMAC-SHA-512 (key derived from MK) over the canonical JSON of all other fields.
    #[serde(with = "b64", default)]
    pub mac: Vec<u8>,
}

impl VaultConfig {
    pub fn vault_id_bytes(&self) -> Result<[u8; 16]> {
        hex::decode(&self.vault_id)
            .ok()
            .and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
            .ok_or_else(|| Error::Integrity("vault.json has a malformed vault_id".into()))
    }

    pub fn new(keys: &VaultKeys, geometry: Geometry, recovery: &HybridKemPublic, created_at: i64) -> Result<Self> {
        let vault_id = keys.vault_id();
        let envelope = hybrid_seal(recovery, &mk_aad(&vault_id), keys.master().expose())?;
        let (ml, ed) = keys.signer().public_bytes();
        let mut cfg = VaultConfig {
            format: 1,
            app: APP_NAME.into(),
            vault_id: hex::encode(vault_id),
            suite: SUITE_V1,
            created_at,
            geometry,
            frame_size: FRAME_PLAINTEXT as u32,
            recovery_public: recovery.clone(),
            recovery_envelope: envelope,
            signing_public_ml_dsa_87: ml,
            signing_public_ed25519: ed,
            mac: vec![],
        };
        cfg.mac = cfg.compute_mac(keys)?;
        Ok(cfg)
    }

    fn compute_mac(&self, keys: &VaultKeys) -> Result<Vec<u8>> {
        let mut c = self.clone();
        c.mac = vec![];
        let canonical = serde_json::to_vec(&c)?;
        Ok(hmac_sha512(keys.config_mac_key().expose(), &[&canonical]).to_vec())
    }

    /// Check the MAC and that parameters match what this build supports.
    pub fn verify(&self, keys: &VaultKeys) -> Result<()> {
        if !ct_eq(&self.compute_mac(keys)?, &self.mac) {
            return Err(Error::Integrity("vault.json MAC is invalid (tampered or wrong vault)".into()));
        }
        if self.suite != SUITE_V1 || self.frame_size as usize != FRAME_PLAINTEXT {
            return Err(Error::Integrity("vault.json uses unsupported parameters".into()));
        }
        Geometry::new(self.geometry.blob_size)?;
        Ok(())
    }

    /// Recover the master key with the printed recovery kit.
    pub fn open_with_recovery(&self, seed: &RecoverySeed) -> Result<VaultKeys> {
        let vault_id = self.vault_id_bytes()?;
        let secret = seed.kem_secret();
        if secret.public() != self.recovery_public {
            return Err(Error::BadRecoveryKit("these words do not belong to this vault".into()));
        }
        let mk = hybrid_open(&secret, &self.recovery_envelope, &mk_aad(&vault_id))
            .map_err(|_| Error::BadRecoveryKit("could not unwrap the master key".into()))?;
        let arr: [u8; 32] =
            mk.as_slice().try_into().map_err(|_| Error::Integrity("master key has the wrong length".into()))?;
        let keys = VaultKeys::new(SecretKey32::from_bytes(&arr), vault_id);
        self.verify(&keys)?;
        Ok(keys)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyFile {
    pub format: u32,
    pub vault_id: String,
    pub suite: u16,
    pub kdf: KdfParams,
    #[serde(with = "b64")]
    pub salt: Vec<u8>,
    #[serde(with = "b64")]
    pub wrapped_mk: Vec<u8>,
}

impl KeyFile {
    pub fn wrap(keys: &VaultKeys, passphrase: &[u8], kdf: KdfParams) -> Result<Self> {
        let salt = random_array::<32>();
        let kek = kdf.derive(passphrase, &salt)?;
        let aad = [KDF_LOCAL_WRAP, &keys.vault_id()].concat();
        Ok(KeyFile {
            format: 1,
            vault_id: hex::encode(keys.vault_id()),
            suite: SUITE_V1,
            kdf,
            salt: salt.to_vec(),
            wrapped_mk: seal_once(&kek, &aad, keys.master().expose()),
        })
    }

    pub fn unwrap(&self, passphrase: &[u8]) -> Result<VaultKeys> {
        let vault_id: [u8; 16] = hex::decode(&self.vault_id)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::Integrity("key file has a malformed vault id".into()))?;
        let kek = self.kdf.derive(passphrase, &self.salt)?;
        let aad = [KDF_LOCAL_WRAP, &vault_id].concat();
        let mk = open_once(&kek, &aad, &self.wrapped_mk).map_err(|_| Error::BadPassphrase)?;
        let arr: [u8; 32] = mk.as_slice().try_into().map_err(|_| Error::BadPassphrase)?;
        Ok(VaultKeys::new(SecretKey32::from_bytes(&arr), vault_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_and_keyfile() {
        let keys = VaultKeys::new(SecretKey32::random(), random_array());
        let seed = RecoverySeed::generate();
        let cfg = VaultConfig::new(&keys, Geometry::PRODUCTION, &seed.kem_secret().public(), 1).unwrap();
        cfg.verify(&keys).unwrap();
        let json = serde_json::to_vec(&cfg).unwrap();
        let back: VaultConfig = serde_json::from_slice(&json).unwrap();
        back.verify(&keys).unwrap();
        let mut tampered = back.clone();
        tampered.geometry.blob_size = 1 << 20;
        assert!(tampered.verify(&keys).is_err());
        let rec = back.open_with_recovery(&RecoverySeed::from_words(&seed.to_words()).unwrap()).unwrap();
        assert_eq!(rec.master().expose(), keys.master().expose());
        assert!(back.open_with_recovery(&RecoverySeed::generate()).is_err());

        let kf = KeyFile::wrap(&keys, b"correct horse", KdfParams::INSECURE_FAST).unwrap();
        assert_eq!(kf.unwrap(b"correct horse").unwrap().master().expose(), keys.master().expose());
        assert!(matches!(kf.unwrap(b"wrong"), Err(Error::BadPassphrase)));
    }
}
