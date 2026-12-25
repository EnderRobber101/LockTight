//! The vault config (`vault.json` on each Mac; an opaque sealed object on Drive) and
//! `keyfile.json` (local only).
//!
//! Recovery model: Drive holds the whole config, including the master key, sealed to the hybrid
//! ML-KEM-1024 + X25519 public key whose secret half is the printed recovery kit:
//!
//! ```text
//! ML-KEM-1024 ciphertext (1568) || X25519 ephemeral key (32) || AES-256-GCM(padded JSON) (+16)
//! ```
//!
//! exactly 1 MiB, under a name derived from the recovery public key. Nothing on Drive can be
//! attacked by guessing the passphrase; the passphrase only unwraps the local key file on each Mac.

use crate::consts::*;
use crate::crypto::*;
use crate::error::{Error, Result, check_format};
use crate::format::Geometry;
use serde::{Deserialize, Serialize};

/// The newest vault config and key file this build can read.
const VAULT_FORMAT: u32 = 1;
const KEY_FILE_FORMAT: u32 = 1;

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

    pub fn new(
        keys: &VaultKeys,
        geometry: Geometry,
        recovery: &HybridKemPublic,
        created_at: i64,
    ) -> Result<Self> {
        let vault_id = keys.vault_id();
        let envelope = hybrid_seal(recovery, &mk_aad(&vault_id), keys.master().expose())?;
        let (ml, ed) = keys.signer().public_bytes();
        let mut cfg = VaultConfig {
            format: VAULT_FORMAT,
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

    /// Check the format, the MAC and that parameters match what this build supports.
    pub fn verify(&self, keys: &VaultKeys) -> Result<()> {
        // First: a newer format may have fields this build drops, which would break the MAC
        // and look like tampering.
        check_format("this vault", self.format, VAULT_FORMAT)?;
        if !ct_eq(&self.compute_mac(keys)?, &self.mac) {
            return Err(Error::Integrity(
                "vault.json MAC is invalid (tampered or wrong vault)".into(),
            ));
        }
        check_suite("this vault", self.suite)?;
        if self.frame_size as usize != FRAME_PLAINTEXT {
            return Err(Error::Integrity(
                "vault.json uses unsupported parameters".into(),
            ));
        }
        Geometry::new(self.geometry.blob_size)?;
        Ok(())
    }

    /// Recover the master key with the printed recovery kit.
    pub fn open_with_recovery(&self, seed: &RecoverySeed) -> Result<VaultKeys> {
        check_format("this vault", self.format, VAULT_FORMAT)?;
        check_suite("this vault", self.suite)?;
        let vault_id = self.vault_id_bytes()?;
        let secret = seed.kem_secret();
        if secret.public() != self.recovery_public {
            return Err(Error::BadRecoveryKit(
                "these words do not belong to this vault".into(),
            ));
        }
        let mk = hybrid_open(&secret, &self.recovery_envelope, &mk_aad(&vault_id))
            .map_err(|_| Error::BadRecoveryKit("could not unwrap the master key".into()))?;
        let mk = SecretKey32::from_slice(&mk)
            .ok_or_else(|| Error::Integrity("master key has the wrong length".into()))?;
        let keys = VaultKeys::new(mk, vault_id);
        self.verify(&keys)?;
        Ok(keys)
    }
}

const SEALED_CONFIG_OVERHEAD: usize = MLKEM1024_CT_LEN + 32 + TAG_LEN;

impl VaultConfig {
    /// The config as stored on Drive: readable only with the recovery kit.
    pub fn seal_for_drive(&self) -> Result<Vec<u8>> {
        let json = serde_json::to_vec(self)?;
        let pt = pad_to(&json, SMALL_OBJECT_SIZE as usize - SEALED_CONFIG_OVERHEAD)?;
        let env = hybrid_seal(&self.recovery_public, AAD_CONFIG_OBJECT, &pt)?;
        let out = [
            env.mlkem_ct.as_slice(),
            env.x25519_eph.as_slice(),
            env.sealed.as_slice(),
        ]
        .concat();
        debug_assert_eq!(out.len() as u64, SMALL_OBJECT_SIZE);
        Ok(out)
    }

    /// Open the Drive copy with the recovery kit; returns the config and the vault keys.
    pub fn open_from_drive(seed: &RecoverySeed, data: &[u8]) -> Result<(VaultConfig, VaultKeys)> {
        if data.len() <= SEALED_CONFIG_OVERHEAD {
            return Err(Error::Integrity("vault config object is too short".into()));
        }
        let env = HybridEnvelope {
            suite: SUITE_V1,
            mlkem_ct: data[..MLKEM1024_CT_LEN].to_vec(),
            x25519_eph: data[MLKEM1024_CT_LEN..MLKEM1024_CT_LEN + 32].to_vec(),
            sealed: data[MLKEM1024_CT_LEN + 32..].to_vec(),
        };
        let pt = hybrid_open(&seed.kem_secret(), &env, AAD_CONFIG_OBJECT)
            .map_err(|_| Error::BadRecoveryKit("these words do not open this vault".into()))?;
        let cfg: VaultConfig = serde_json::from_slice(unpad(&pt)?)?;
        let keys = cfg.open_with_recovery(seed)?;
        Ok((cfg, keys))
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
    /// The master key also sealed under a random 256-bit quick-unlock key (Touch ID in the Mac
    /// app). The key itself is never stored here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quick: Option<QuickSlot>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct QuickSlot {
    #[serde(with = "b64")]
    pub wrapped_mk: Vec<u8>,
    pub created_at: i64,
}

impl KeyFile {
    fn vault_id_bytes(&self) -> Result<[u8; 16]> {
        hex::decode(&self.vault_id)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::Integrity("key file has a malformed vault id".into()))
    }

    /// Whether this build knows the file's layout and algorithms, before any key is tried.
    fn check_supported(&self) -> Result<()> {
        check_format("this vault's key file", self.format, KEY_FILE_FORMAT)?;
        check_suite("this vault's key file", self.suite)
    }

    /// Add (or replace) the quick-unlock slot; returns the new key, which the caller must keep
    /// somewhere safer than this file.
    pub fn add_quick(&mut self, keys: &VaultKeys, now: i64) -> SecretKey32 {
        let k = SecretKey32::random();
        let aad = [KDF_QUICK_WRAP, &keys.vault_id()].concat();
        self.quick = Some(QuickSlot {
            wrapped_mk: seal_once(&k, &aad, keys.master().expose()),
            created_at: now,
        });
        k
    }

    /// Open the vault keys with the quick-unlock key.
    pub fn unwrap_quick(&self, key: &SecretKey32) -> Result<VaultKeys> {
        self.check_supported()?;
        let slot = self.quick.as_ref().ok_or_else(|| Error::BadPassphrase)?;
        let vault_id = self.vault_id_bytes()?;
        let aad = [KDF_QUICK_WRAP, &vault_id].concat();
        let mk = open_once(key, &aad, &slot.wrapped_mk).map_err(|_| Error::BadPassphrase)?;
        let mk = SecretKey32::from_slice(&mk).ok_or(Error::BadPassphrase)?;
        Ok(VaultKeys::new(mk, vault_id))
    }

    pub fn wrap(keys: &VaultKeys, passphrase: &[u8], kdf: KdfParams) -> Result<Self> {
        let salt = random_array::<32>();
        let kek = kdf.derive(passphrase, &salt)?;
        let aad = [KDF_LOCAL_WRAP, &keys.vault_id()].concat();
        Ok(KeyFile {
            format: KEY_FILE_FORMAT,
            vault_id: hex::encode(keys.vault_id()),
            suite: SUITE_V1,
            kdf,
            salt: salt.to_vec(),
            wrapped_mk: seal_once(&kek, &aad, keys.master().expose()),
            quick: None,
        })
    }

    pub fn unwrap(&self, passphrase: &[u8]) -> Result<VaultKeys> {
        self.check_supported()?;
        let vault_id = self.vault_id_bytes()?;
        let aad = [KDF_LOCAL_WRAP, &vault_id].concat();
        let mk = crate::passphrase::try_spellings(passphrase, |p| {
            let kek = self.kdf.derive(p, &self.salt)?;
            open_once(&kek, &aad, &self.wrapped_mk).map_err(|_| Error::BadPassphrase)
        })?;
        let mk = SecretKey32::from_slice(&mk).ok_or(Error::BadPassphrase)?;
        Ok(VaultKeys::new(mk, vault_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_and_keyfile() {
        let keys = VaultKeys::new(SecretKey32::random(), random_array());
        let seed = RecoverySeed::generate();
        let cfg =
            VaultConfig::new(&keys, Geometry::PRODUCTION, &seed.kem_secret().public(), 1).unwrap();
        cfg.verify(&keys).unwrap();
        let json = serde_json::to_vec(&cfg).unwrap();
        let back: VaultConfig = serde_json::from_slice(&json).unwrap();
        back.verify(&keys).unwrap();
        let mut tampered = back.clone();
        tampered.geometry.blob_size = 1 << 20;
        assert!(tampered.verify(&keys).is_err());
        let rec = back
            .open_with_recovery(&RecoverySeed::from_words(&seed.to_words()).unwrap())
            .unwrap();
        let sealed = cfg.seal_for_drive().unwrap();
        assert_eq!(sealed.len() as u64, SMALL_OBJECT_SIZE);
        assert!(
            !sealed
                .windows(9)
                .any(|w| w == b"vault_id\"" || w == b"LockTight")
        );
        let (cfg2, keys2) = VaultConfig::open_from_drive(&seed, &sealed).unwrap();
        assert_eq!(cfg2, cfg);
        assert_eq!(keys2.master().expose(), keys.master().expose());
        assert!(VaultConfig::open_from_drive(&RecoverySeed::generate(), &sealed).is_err());
        assert_eq!(rec.master().expose(), keys.master().expose());
        assert!(back.open_with_recovery(&RecoverySeed::generate()).is_err());

        let kf = KeyFile::wrap(&keys, b"correct horse", KdfParams::INSECURE_FAST).unwrap();
        assert_eq!(
            kf.unwrap(b"correct horse").unwrap().master().expose(),
            keys.master().expose()
        );
        assert!(matches!(kf.unwrap(b"wrong"), Err(Error::BadPassphrase)));
        // Chosen as one sign, typed as a letter and an accent.
        let accented = "Caf\u{e9}-1".as_bytes();
        let accented = KeyFile::wrap(&keys, accented, KdfParams::INSECURE_FAST).unwrap();
        assert!(accented.unwrap("Cafe\u{301}-1".as_bytes()).is_ok());
        let r = accented.unwrap(b"Cafe-1");
        assert!(matches!(r, Err(Error::BadPassphrase)));

        // Quick unlock: a separate slot, opened only by its own key.
        let mut kf = kf;
        assert!(kf.unwrap_quick(&SecretKey32::random()).is_err());
        let qk = kf.add_quick(&keys, 1);
        let json = serde_json::to_vec(&kf).unwrap();
        let kf: KeyFile = serde_json::from_slice(&json).unwrap();
        assert_eq!(
            kf.unwrap_quick(&qk).unwrap().master().expose(),
            keys.master().expose()
        );
        assert!(matches!(
            kf.unwrap_quick(&SecretKey32::random()),
            Err(Error::BadPassphrase)
        ));
        assert!(kf.unwrap(b"correct horse").is_ok());
        // A newer format says so, rather than "tampered" or "wrong passphrase".
        let mut newer = cfg.clone();
        newer.format = 2;
        assert!(matches!(newer.verify(&keys), Err(Error::NewerVersion(_))));
        let mut newer = kf.clone();
        newer.format = 2;
        assert!(matches!(
            newer.unwrap(b"correct horse"),
            Err(Error::NewerVersion(_))
        ));
        assert!(matches!(
            newer.unwrap_quick(&qk),
            Err(Error::NewerVersion(_))
        ));
        // The slot is bound to this vault id.
        let mut other = kf.clone();
        other.vault_id = hex::encode([7u8; 16]);
        assert!(other.unwrap_quick(&qk).is_err());
    }
}
