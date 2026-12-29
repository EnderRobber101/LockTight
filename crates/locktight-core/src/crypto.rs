//! Cryptographic primitives for LockTight (suite v1).
//!
//! * Master key: 256-bit CSPRNG secret, zeroized on drop, in memory that macOS is asked to keep
//!   out of swap (best effort, see [`SecretKey32`]).
//! * Subkeys: HKDF-SHA-512 with fixed protocol labels.
//! * Bulk encryption: AES-256-GCM over 64 KiB frames (see [`FrameCipher`]).
//! * Key wrapping / recovery: hybrid ML-KEM-1024 + X25519 ([`HybridKemSecret`], [`hybrid_seal`]).
//! * Catalog signatures: hybrid ML-DSA-87 + Ed25519 ([`HybridSigner`]).
//! * Local unlock: Argon2id passphrase KDF ([`KdfParams`]).
//!
//! All algorithm choices sit behind these few types so a future suite (e.g. adding HQC once
//! FIPS 207 is final, or moving to a FIPS-validated library) only changes this module.

use crate::consts::*;
use crate::error::{Error, Result, crypto_err};
use aes_gcm::aead::{AeadInOut, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use hkdf::Hkdf;
use ml_dsa::MlDsa87;
use ml_kem::{Decapsulate, Encapsulate, KeyExport, MlKem1024};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

/// The algorithms that `what` was made with are the ones this build has. Checked before anything
/// is opened, so that a vault from a newer LockTight is never mistaken for a wrong passphrase.
pub fn check_suite(what: &str, suite: u16) -> Result<()> {
    match suite {
        SUITE_V1 => Ok(()),
        n => Err(Error::Crypto(format!(
            "{what} uses encryption that this LockTight does not know (suite {n}). Update LockTight"
        ))),
    }
}

// ------------------------------------------------------------------------------------------------
// Randomness and secret key storage
// ------------------------------------------------------------------------------------------------

/// Fill `buf` from the OS CSPRNG.
pub fn fill_random(buf: &mut [u8]) {
    getrandom::fill(buf).expect("OS random number generator failed");
}

pub fn random_array<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    fill_random(&mut b);
    b
}

/// A 256-bit secret, zeroized on drop.
///
/// Its memory is locked with `mlock`, so that macOS does not write it to the swap file. That is
/// best effort: macOS can refuse (its limit on locked memory), which is counted
/// ([`unlocked_secrets`]) and logged once; the key is used all the same. Values that the
/// algorithms compute from a key (AES round keys, the ML-KEM and ML-DSA private keys) are wiped
/// after use, but not locked. macOS encrypts its swap file.
pub struct SecretKey32 {
    inner: Box<[u8; 32]>,
    locked: bool,
}

static UNLOCKED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many secrets of this process macOS refused to lock into memory.
pub fn unlocked_secrets() -> u64 {
    UNLOCKED.load(std::sync::atomic::Ordering::Relaxed)
}

impl SecretKey32 {
    pub fn random() -> Self {
        let mut s = Self::zeroed();
        fill_random(&mut s.inner[..]);
        s
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        let mut s = Self::zeroed();
        s.inner.copy_from_slice(bytes);
        s
    }

    /// From a decrypted buffer, with no copy in between; `None` if it is not 32 bytes.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        let mut s = Self::zeroed();
        if bytes.len() != s.inner.len() {
            return None;
        }
        s.inner.copy_from_slice(bytes);
        Some(s)
    }

    fn zeroed() -> Self {
        let inner = Box::new([0u8; 32]);
        // SAFETY: the box is a valid 32-byte allocation that lives as long as `self`.
        let locked = unsafe { libc::mlock(inner.as_ptr().cast(), inner.len()) } == 0;
        if !locked && UNLOCKED.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
            tracing::warn!(
                "macOS did not lock a key's memory ({}); it could reach the encrypted swap file",
                std::io::Error::last_os_error()
            );
        }
        SecretKey32 { inner, locked }
    }

    /// Whether macOS keeps this secret out of the swap file.
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    pub fn expose(&self) -> &[u8; 32] {
        &self.inner
    }
}

impl Drop for SecretKey32 {
    fn drop(&mut self) {
        self.inner.zeroize();
        // macOS counts the locks of a memory page: this gives back ours only, so another secret
        // on the same page stays locked. One that was never taken must not be given back.
        if self.locked {
            // SAFETY: same allocation that was locked in `zeroed`.
            unsafe {
                libc::munlock(self.inner.as_ptr().cast(), self.inner.len());
            }
        }
    }
}

impl Clone for SecretKey32 {
    fn clone(&self) -> Self {
        Self::from_bytes(self.expose())
    }
}

impl std::fmt::Debug for SecretKey32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey32(<redacted>)")
    }
}

// ------------------------------------------------------------------------------------------------
// HKDF-SHA-512
// ------------------------------------------------------------------------------------------------

pub fn hkdf_sha512(ikm: &[u8], salt: &[u8], info: &[&[u8]], out: &mut [u8]) {
    let hk = Hkdf::<Sha512>::new(Some(salt), ikm);
    let info_cat: Vec<u8> = info.concat();
    hk.expand(&info_cat, out)
        .expect("HKDF output length is valid");
}

pub fn hkdf_key(ikm: &[u8], salt: &[u8], info: &[&[u8]]) -> SecretKey32 {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf_sha512(ikm, salt, info, &mut out[..]);
    SecretKey32::from_bytes(&out)
}

pub fn sha512(data: &[u8]) -> [u8; 64] {
    Sha512::digest(data).into()
}

/// SHA-512 of a file's contents, streamed.
pub fn sha512_file_path(path: &std::path::Path) -> crate::error::Result<[u8; 64]> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha512::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = match f.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().into())
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// HMAC-SHA-512.
pub fn hmac_sha512(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    use hmac::Mac;
    let mut mac = <hmac::Hmac<Sha512> as hmac::KeyInit>::new_from_slice(key)
        .expect("HMAC accepts any key length");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

// ------------------------------------------------------------------------------------------------
// Vault keys derived from the master key
// ------------------------------------------------------------------------------------------------

/// All keys derived from the vault master key. Holding this struct == vault unlocked.
pub struct VaultKeys {
    mk: SecretKey32,
    vault_id: [u8; 16],
}

impl VaultKeys {
    pub fn new(mk: SecretKey32, vault_id: [u8; 16]) -> Self {
        VaultKeys { mk, vault_id }
    }

    pub fn master(&self) -> &SecretKey32 {
        &self.mk
    }

    pub fn vault_id(&self) -> [u8; 16] {
        self.vault_id
    }

    /// `blob_key = HKDF-SHA-512(MK, salt = blob_id, info = "locktight/blob/v1")`.
    pub fn blob_key(&self, blob_id: &[u8; 16]) -> SecretKey32 {
        hkdf_key(self.mk.expose(), blob_id, &[KDF_BLOB])
    }

    pub fn catalog_key(&self, snapshot_salt: &[u8; 32]) -> SecretKey32 {
        hkdf_key(
            self.mk.expose(),
            snapshot_salt,
            &[KDF_CATALOG, &self.vault_id],
        )
    }

    pub fn config_mac_key(&self) -> SecretKey32 {
        hkdf_key(self.mk.expose(), &self.vault_id, &[KDF_CONFIG_MAC])
    }

    /// Keyed, random-looking names for every object this vault stores on Drive.
    pub fn names(&self) -> crate::names::Names {
        crate::names::Names::new(&hkdf_key(self.mk.expose(), &self.vault_id, &[KDF_NAMES]))
    }

    /// Key for one write of the encrypted lease object (`salt` is fresh per write).
    pub fn lock_key(&self, salt: &[u8; 32]) -> SecretKey32 {
        hkdf_key(self.mk.expose(), salt, &[KDF_LOCK, &self.vault_id])
    }

    /// Key for encrypting local-only WebDAV sharing configuration (`sharing.enc`) on this Mac.
    pub fn sharing_key(&self) -> SecretKey32 {
        hkdf_key(self.mk.expose(), &self.vault_id, &[KDF_LOCAL_SHARING])
    }

    /// The catalog signing keypair is derived from MK, so verification never has to trust a public
    /// key read back from Drive.
    pub fn signer(&self) -> HybridSigner {
        let mldsa_seed = hkdf_key(self.mk.expose(), &self.vault_id, &[KDF_SIG_MLDSA]);
        let ed_seed = hkdf_key(self.mk.expose(), &self.vault_id, &[KDF_SIG_ED25519]);
        HybridSigner::from_seeds(mldsa_seed.expose(), ed_seed.expose())
    }
}

// ------------------------------------------------------------------------------------------------
// AES-256-GCM frame cipher
// ------------------------------------------------------------------------------------------------

/// AES-256-GCM over fixed-size frames. Nonce = 32 zero bits || 64-bit frame index (big endian).
/// AAD = `aad_prefix || frame_index`. The key must be unique per stream (blob or snapshot), which
/// is guaranteed because every blob gets a fresh random `blob_id` and every snapshot a fresh salt.
pub struct FrameCipher {
    cipher: Aes256Gcm,
    aad_prefix: Vec<u8>,
}

impl FrameCipher {
    pub fn new(key: &SecretKey32, aad_prefix: &[u8]) -> Self {
        let cipher = Aes256Gcm::new(key.expose().into());
        FrameCipher {
            cipher,
            aad_prefix: aad_prefix.to_vec(),
        }
    }

    fn nonce_and_aad(&self, index: u64) -> (Nonce<aes_gcm::aead::consts::U12>, Vec<u8>) {
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&index.to_be_bytes());
        let mut aad = Vec::with_capacity(self.aad_prefix.len() + 8);
        aad.extend_from_slice(&self.aad_prefix);
        aad.extend_from_slice(&index.to_be_bytes());
        (n.into(), aad)
    }

    /// Encrypt `pt` as frame `index`; `out` must be `pt.len() + 16` bytes.
    pub fn encrypt_frame(&self, index: u64, pt: &[u8], out: &mut [u8]) {
        debug_assert_eq!(out.len(), pt.len() + TAG_LEN);
        out[..pt.len()].copy_from_slice(pt);
        self.encrypt_in_place(index, out);
    }

    /// Encrypt what is in `frame` as frame `index`. Its last 16 bytes are for the tag.
    pub fn encrypt_in_place(&self, index: u64, frame: &mut [u8]) {
        let (nonce, aad) = self.nonce_and_aad(index);
        let (body, tag_out) = frame.split_at_mut(frame.len() - TAG_LEN);
        let tag = self
            .cipher
            .encrypt_inout_detached(&nonce, &aad, body.into())
            .expect("AES-GCM encryption cannot fail for frame-sized inputs");
        tag_out.copy_from_slice(&tag);
    }

    /// Decrypt frame `index` from `ct` (body || tag) into `out` (`ct.len() - 16` bytes).
    pub fn decrypt_frame(&self, index: u64, ct: &[u8], out: &mut [u8]) -> Result<()> {
        if ct.len() < TAG_LEN || out.len() != ct.len() - TAG_LEN {
            return Err(Error::Integrity("frame has the wrong length".into()));
        }
        let (nonce, aad) = self.nonce_and_aad(index);
        let (body, tag) = ct.split_at(ct.len() - TAG_LEN);
        out.copy_from_slice(body);
        let tag: Tag<aes_gcm::aead::consts::U16> =
            <[u8; 16]>::try_from(tag).expect("tag is 16 bytes").into();
        self.cipher
            .decrypt_inout_detached(&nonce, &aad, out.into(), &tag)
            .map_err(|_| Error::Integrity(format!("AEAD authentication failed for frame {index}")))
    }
}

/// One-shot AES-256-GCM with a single-use key (nonce fixed at zero). Used for key wrapping.
pub fn seal_once(key: &SecretKey32, aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let fc = FrameCipher::new(key, aad);
    let mut out = vec![0u8; pt.len() + TAG_LEN];
    fc.encrypt_frame(0, pt, &mut out);
    out
}

pub fn open_once(key: &SecretKey32, aad: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if ct.len() < TAG_LEN {
        return Err(Error::Integrity("sealed value too short".into()));
    }
    let fc = FrameCipher::new(key, aad);
    let mut out = Zeroizing::new(vec![0u8; ct.len() - TAG_LEN]);
    fc.decrypt_frame(0, ct, &mut out)?;
    Ok(out)
}

/// Frame index reserved for small encrypted header fields that share a stream key with the frames
/// (frames use indices from 0, far below this), so nonces never repeat under one key.
pub const HEADER_FRAME_INDEX: u64 = u64::MAX;
/// Frame index reserved for an encrypted trailer (the catalog signature).
pub const TRAILER_FRAME_INDEX: u64 = u64::MAX - 1;

/// `len (u32 BE) || data || zeros` to exactly `size` bytes, so ciphertext length reveals nothing.
pub fn pad_to(data: &[u8], size: usize) -> Result<Zeroizing<Vec<u8>>> {
    if data.len() + 4 > size {
        return Err(Error::Invalid(format!(
            "{} bytes do not fit in a {size}-byte padded object",
            data.len()
        )));
    }
    let mut out = Zeroizing::new(vec![0u8; size]);
    out[..4].copy_from_slice(&(data.len() as u32).to_be_bytes());
    out[4..4 + data.len()].copy_from_slice(data);
    Ok(out)
}

pub fn unpad(padded: &[u8]) -> Result<&[u8]> {
    if padded.len() < 4 {
        return Err(Error::Integrity("padded object too short".into()));
    }
    let n = u32::from_be_bytes(padded[..4].try_into().unwrap()) as usize;
    padded
        .get(4..4 + n)
        .ok_or_else(|| Error::Integrity("padded object length is out of range".into()))
}

// ------------------------------------------------------------------------------------------------
// Hybrid KEM: ML-KEM-1024 + X25519
// ------------------------------------------------------------------------------------------------

pub const MLKEM1024_EK_LEN: usize = 1568;
pub const MLKEM1024_CT_LEN: usize = 1568;

/// Secret half of a hybrid ML-KEM-1024 + X25519 keypair, deterministically derived from a 32-byte
/// seed (the recovery kit).
pub struct HybridKemSecret {
    mlkem: ml_kem::DecapsulationKey<MlKem1024>,
    x25519: x25519_dalek::StaticSecret,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HybridKemPublic {
    #[serde(with = "b64")]
    pub mlkem_ek: Vec<u8>,
    #[serde(with = "b64")]
    pub x25519_pk: Vec<u8>,
}

/// A value sealed to a [`HybridKemPublic`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HybridEnvelope {
    pub suite: u16,
    #[serde(with = "b64")]
    pub mlkem_ct: Vec<u8>,
    #[serde(with = "b64")]
    pub x25519_eph: Vec<u8>,
    #[serde(with = "b64")]
    pub sealed: Vec<u8>,
}

impl HybridKemSecret {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut mlkem_seed = Zeroizing::new([0u8; 64]);
        hkdf_sha512(seed, b"", &[KDF_RECOVERY_MLKEM], &mut mlkem_seed[..]);
        let mut x_seed = Zeroizing::new([0u8; 32]);
        hkdf_sha512(seed, b"", &[KDF_RECOVERY_X25519], &mut x_seed[..]);
        let mlkem = ml_kem::DecapsulationKey::<MlKem1024>::from_seed((*mlkem_seed).into());
        let x25519 = x25519_dalek::StaticSecret::from(*x_seed);
        HybridKemSecret { mlkem, x25519 }
    }

    pub fn public(&self) -> HybridKemPublic {
        let ek = self.mlkem.encapsulation_key().to_bytes();
        HybridKemPublic {
            mlkem_ek: ek.to_vec(),
            x25519_pk: x25519_dalek::PublicKey::from(&self.x25519)
                .as_bytes()
                .to_vec(),
        }
    }
}

fn hybrid_kek(
    ss_mlkem: &[u8],
    ss_x: &[u8],
    env_mlkem_ct: &[u8],
    env_x_eph: &[u8],
    recipient: &HybridKemPublic,
    aad: &[u8],
) -> SecretKey32 {
    // KEM combiner in the spirit of X-Wing: bind both shared secrets to both ciphertexts and both
    // recipient public keys so neither component can be swapped out independently.
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(ss_mlkem);
    ikm.extend_from_slice(ss_x);
    let ek_hash = sha512(&recipient.mlkem_ek);
    hkdf_key(
        &ikm,
        KDF_HYBRID_KEM,
        &[env_mlkem_ct, env_x_eph, &recipient.x25519_pk, &ek_hash, aad],
    )
}

/// Seal `plaintext` so only the holder of the matching [`HybridKemSecret`] can open it.
pub fn hybrid_seal(
    recipient: &HybridKemPublic,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<HybridEnvelope> {
    let ek_arr =
        ml_kem::Key::<ml_kem::EncapsulationKey<MlKem1024>>::try_from(&recipient.mlkem_ek[..])
            .map_err(|_| Error::Crypto("bad ML-KEM-1024 public key length".into()))?;
    let ek = ml_kem::EncapsulationKey::<MlKem1024>::new(&ek_arr).map_err(crypto_err)?;
    let (ct, mut ss_mlkem) = ek.encapsulate();

    let x_pk_bytes: [u8; 32] = recipient
        .x25519_pk
        .as_slice()
        .try_into()
        .map_err(|_| Error::Crypto("bad X25519 public key length".into()))?;
    let eph = x25519_dalek::StaticSecret::from(*Zeroizing::new(random_array::<32>()));
    let eph_pub = x25519_dalek::PublicKey::from(&eph);
    let ss_x = eph.diffie_hellman(&x25519_dalek::PublicKey::from(x_pk_bytes));
    if !ss_x.was_contributory() {
        return Err(Error::Crypto(
            "X25519 produced a non-contributory shared secret".into(),
        ));
    }

    let kek = hybrid_kek(
        &ss_mlkem,
        ss_x.as_bytes(),
        &ct,
        eph_pub.as_bytes(),
        recipient,
        aad,
    );
    ss_mlkem.as_mut_slice().zeroize();
    Ok(HybridEnvelope {
        suite: SUITE_V1,
        mlkem_ct: ct.to_vec(),
        x25519_eph: eph_pub.as_bytes().to_vec(),
        sealed: seal_once(&kek, aad, plaintext),
    })
}

pub fn hybrid_open(
    secret: &HybridKemSecret,
    env: &HybridEnvelope,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    check_suite("this sealed key", env.suite)?;
    let ct = ml_kem::Ciphertext::<MlKem1024>::try_from(&env.mlkem_ct[..])
        .map_err(|_| Error::Crypto("bad ML-KEM-1024 ciphertext length".into()))?;
    let mut ss_mlkem = secret.mlkem.decapsulate(&ct);
    let eph: [u8; 32] = env
        .x25519_eph
        .as_slice()
        .try_into()
        .map_err(|_| Error::Crypto("bad X25519 ephemeral key length".into()))?;
    let ss_x = secret
        .x25519
        .diffie_hellman(&x25519_dalek::PublicKey::from(eph));
    let kek = hybrid_kek(
        &ss_mlkem,
        ss_x.as_bytes(),
        &env.mlkem_ct,
        &env.x25519_eph,
        &secret.public(),
        aad,
    );
    ss_mlkem.as_mut_slice().zeroize();
    open_once(&kek, aad, &env.sealed)
}

// ------------------------------------------------------------------------------------------------
// Hybrid signatures: ML-DSA-87 + Ed25519
// ------------------------------------------------------------------------------------------------

pub const MLDSA87_SIG_LEN: usize = 4627;
pub const ED25519_SIG_LEN: usize = 64;
pub const HYBRID_SIG_LEN: usize = ED25519_SIG_LEN + MLDSA87_SIG_LEN;

pub struct HybridSigner {
    mldsa: ml_dsa::SigningKey<MlDsa87>,
    ed: ed25519_dalek::SigningKey,
}

#[derive(Clone)]
pub struct HybridVerifier {
    mldsa: ml_dsa::VerifyingKey<MlDsa87>,
    ed: ed25519_dalek::VerifyingKey,
}

impl HybridSigner {
    pub fn from_seeds(mldsa_seed: &[u8; 32], ed_seed: &[u8; 32]) -> Self {
        let mldsa = ml_dsa::SigningKey::<MlDsa87>::from_seed(&(*mldsa_seed).into());
        let ed = ed25519_dalek::SigningKey::from_bytes(ed_seed);
        HybridSigner { mldsa, ed }
    }

    pub fn verifier(&self) -> HybridVerifier {
        HybridVerifier {
            mldsa: self.mldsa.expanded_key().verifying_key(),
            ed: self.ed.verifying_key(),
        }
    }

    /// Returns `ed25519_sig (64) || ml_dsa_87_sig (4627)`.
    pub fn sign(&self, ctx: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
        use ed25519_dalek::Signer;
        let digest = context_digest(ctx, msg);
        let ed_sig = self.ed.sign(&digest);
        let ml_sig = self
            .mldsa
            .expanded_key()
            .sign_deterministic(msg, ctx)
            .map_err(crypto_err)?;
        let mut out = Vec::with_capacity(HYBRID_SIG_LEN);
        out.extend_from_slice(&ed_sig.to_bytes());
        out.extend_from_slice(&ml_sig.encode());
        debug_assert_eq!(out.len(), HYBRID_SIG_LEN);
        Ok(out)
    }

    pub fn public_bytes(&self) -> (Vec<u8>, Vec<u8>) {
        let v = self.verifier();
        (v.mldsa.encode().to_vec(), v.ed.to_bytes().to_vec())
    }
}

impl HybridVerifier {
    /// Both signatures must verify.
    pub fn verify(&self, ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        if sig.len() != HYBRID_SIG_LEN {
            return false;
        }
        let (ed_bytes, ml_bytes) = sig.split_at(ED25519_SIG_LEN);
        let ed_ok = match <[u8; 64]>::try_from(ed_bytes) {
            Ok(b) => {
                let s = ed25519_dalek::Signature::from_bytes(&b);
                self.ed.verify_strict(&context_digest(ctx, msg), &s).is_ok()
            }
            Err(_) => false,
        };
        let ml_ok = match ml_dsa::EncodedSignature::<MlDsa87>::try_from(ml_bytes) {
            Ok(enc) => match ml_dsa::Signature::<MlDsa87>::decode(&enc) {
                Some(s) => self.mldsa.verify_with_context(msg, ctx, &s),
                None => false,
            },
            Err(_) => false,
        };
        ed_ok & ml_ok
    }
}

fn context_digest(ctx: &[u8], msg: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update((ctx.len() as u64).to_be_bytes());
    h.update(ctx);
    h.update(msg);
    h.finalize().into()
}

// ------------------------------------------------------------------------------------------------
// Recovery kit: 32-byte seed <-> 24 words
// ------------------------------------------------------------------------------------------------

/// The printable recovery secret. 256 bits, rendered as a 24-word BIP-39 English mnemonic
/// (the BIP-39 wordlist and checksum are used purely as an encoding; no key stretching).
pub struct RecoverySeed(SecretKey32);

impl RecoverySeed {
    pub fn generate() -> Self {
        RecoverySeed(SecretKey32::random())
    }

    pub fn from_words(words: &str) -> Result<Self> {
        let normalized = words
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        let m = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &normalized)
            .map_err(|e| Error::BadRecoveryKit(e.to_string()))?;
        let entropy = Zeroizing::new(m.to_entropy());
        SecretKey32::from_slice(&entropy)
            .map(RecoverySeed)
            .ok_or_else(|| Error::BadRecoveryKit("expected 24 words".into()))
    }

    pub fn to_words(&self) -> Zeroizing<String> {
        let m = bip39::Mnemonic::from_entropy_in(bip39::Language::English, self.0.expose())
            .expect("32 bytes is valid BIP-39 entropy");
        Zeroizing::new(m.to_string())
    }

    pub fn kem_secret(&self) -> HybridKemSecret {
        HybridKemSecret::from_seed(self.0.expose())
    }
}

// ------------------------------------------------------------------------------------------------
// Argon2id
// ------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    /// 1 GiB, 3 passes, 4 lanes: roughly one second on Apple Silicon.
    pub const INTERACTIVE: KdfParams = KdfParams {
        m_cost_kib: 1024 * 1024,
        t_cost: 3,
        p_cost: 4,
    };
    /// For tests only.
    pub const INSECURE_FAST: KdfParams = KdfParams {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    };

    pub fn derive(&self, passphrase: &[u8], salt: &[u8]) -> Result<SecretKey32> {
        // The numbers can come from a file someone changed, such as a backup key on a USB stick.
        // Without a limit they could ask for more memory or time than the Mac has.
        if self.m_cost_kib > 8 * 1024 * 1024 || self.t_cost > 64 || self.p_cost > 64 {
            return Err(Error::Crypto(
                "the passphrase settings in this file are not plausible".into(),
            ));
        }
        let params = argon2::Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(32))
            .map_err(crypto_err)?;
        let a2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let mut out = Zeroizing::new([0u8; 32]);
        a2.hash_password_into(passphrase, salt, &mut out[..])
            .map_err(crypto_err)?;
        Ok(SecretKey32::from_bytes(&out))
    }
}

// ------------------------------------------------------------------------------------------------
// serde helper
// ------------------------------------------------------------------------------------------------

pub mod b64 {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_round_trip_and_tamper() {
        let key = SecretKey32::random();
        let fc = FrameCipher::new(&key, b"hdr");
        let pt = vec![7u8; 1000];
        let mut ct = vec![0u8; 1016];
        fc.encrypt_frame(5, &pt, &mut ct);
        let mut out = vec![0u8; 1000];
        fc.decrypt_frame(5, &ct, &mut out).unwrap();
        assert_eq!(out, pt);
        // Wrong index (frame swap) fails.
        assert!(fc.decrypt_frame(6, &ct, &mut out).is_err());
        // Bit flip fails.
        ct[10] ^= 1;
        assert!(fc.decrypt_frame(5, &ct, &mut out).is_err());
    }

    #[test]
    fn hybrid_kem_round_trip() {
        let seed = RecoverySeed::generate();
        let words = seed.to_words();
        assert_eq!(words.split(' ').count(), 24);
        let sk = seed.kem_secret();
        let pk = sk.public();
        assert_eq!(pk.mlkem_ek.len(), MLKEM1024_EK_LEN);
        let env = hybrid_seal(&pk, b"aad", b"master key bytes").unwrap();
        assert_eq!(env.mlkem_ct.len(), MLKEM1024_CT_LEN);
        let again = RecoverySeed::from_words(&words).unwrap().kem_secret();
        assert_eq!(
            &hybrid_open(&again, &env, b"aad").unwrap()[..],
            b"master key bytes"
        );
        assert!(hybrid_open(&again, &env, b"other").is_err());
        let wrong = RecoverySeed::generate().kem_secret();
        assert!(hybrid_open(&wrong, &env, b"aad").is_err());
    }

    #[test]
    fn hybrid_signature() {
        let keys = VaultKeys::new(SecretKey32::random(), [1; 16]);
        let s = keys.signer();
        let sig = s.sign(b"ctx", b"message").unwrap();
        let v = s.verifier();
        assert!(v.verify(b"ctx", b"message", &sig));
        assert!(!v.verify(b"ctx", b"messagf", &sig));
        assert!(!v.verify(b"cty", b"message", &sig));
        let mut bad = sig.clone();
        bad[100] ^= 1; // corrupt ML-DSA part only
        assert!(!v.verify(b"ctx", b"message", &bad));
        let mut bad = sig;
        bad[3] ^= 1; // corrupt Ed25519 part only
        assert!(!v.verify(b"ctx", b"message", &bad));
    }

    #[test]
    fn argon2_derives() {
        let a = KdfParams::INSECURE_FAST
            .derive(b"pw", b"saltsaltsaltsalt")
            .unwrap();
        let b = KdfParams::INSECURE_FAST
            .derive(b"pw", b"saltsaltsaltsalt")
            .unwrap();
        let c = KdfParams::INSECURE_FAST
            .derive(b"pw2", b"saltsaltsaltsalt")
            .unwrap();
        assert_eq!(a.expose(), b.expose());
        assert_ne!(a.expose(), c.expose());
    }

    /// Every type that holds a private key wipes itself. This does not compile if a library loses
    /// that (or its `zeroize` feature is turned off).
    #[test]
    fn private_keys_wipe_themselves() {
        fn wipes<T: zeroize::ZeroizeOnDrop>() {}
        wipes::<ml_dsa::SigningKey<MlDsa87>>();
        wipes::<ml_dsa::ExpandedSigningKey<MlDsa87>>();
        wipes::<ml_kem::DecapsulationKey<MlKem1024>>();
        wipes::<ed25519_dalek::SigningKey>();
        wipes::<x25519_dalek::StaticSecret>();
        wipes::<x25519_dalek::SharedSecret>();
        wipes::<Aes256Gcm>();
        wipes::<Sha512>();
    }

    /// And it really happens: the bytes of the keys are gone from where they were.
    #[test]
    fn dropped_signing_keys_leave_nothing_behind() {
        /// The bytes of a value where it lives, before and after it is dropped.
        fn around_drop<T>(value: T) -> (Vec<u8>, Vec<u8>) {
            let mut place = Box::new(std::mem::MaybeUninit::<T>::zeroed());
            place.write(value);
            let look = |p: *const T| -> Vec<u8> {
                // SAFETY: reads the bytes of an allocation of this size that is still ours, one
                // by one and volatile, so the compiler cannot assume what they are.
                (0..std::mem::size_of::<T>())
                    .map(|i| unsafe { std::ptr::read_volatile(p.cast::<u8>().add(i)) })
                    .collect()
            };
            let before = look(place.as_ptr());
            // SAFETY: it was written above and is not used as a value again.
            unsafe { std::ptr::drop_in_place(place.as_mut_ptr()) };
            (before, look(place.as_ptr()))
        }

        let seed = [0x5Cu8; 32];
        let has = |b: &[u8]| b.windows(32).any(|w| w == seed);
        let (before, after) = around_drop(ed25519_dalek::SigningKey::from_bytes(&seed));
        assert!(has(&before) && !has(&after));

        // ML-DSA-87: 23 secret polynomials of 256 numbers (4 bytes each), kept in two forms, and
        // a 32-byte key. What may stay is public (the matrix A, rho and tr).
        let secret = 2 * 23 * 256 * 4 + 32;
        let zeros = |b: &[u8]| b.iter().filter(|&&x| x == 0).count();
        #[allow(deprecated)]
        let key = ml_dsa::ExpandedSigningKey::<MlDsa87>::from_seed(&[0xA7u8; 32].into());
        let (before, after) = around_drop(key);
        assert!(zeros(&before) < secret, "{}", zeros(&before));
        assert!(zeros(&after) >= secret, "{}", zeros(&after));
    }

    #[test]
    fn bad_words_rejected() {
        assert!(RecoverySeed::from_words("abandon abandon abandon").is_err());
    }

    #[test]
    fn a_changed_key_file_cannot_ask_for_all_the_memory() {
        let t = std::time::Instant::now();
        for (m, t_cost, p) in [(u32::MAX, 3, 4), (64, u32::MAX, 1), (1 << 20, 3, 5000)] {
            let k = KdfParams {
                m_cost_kib: m,
                t_cost,
                p_cost: p,
            };
            assert!(k.derive(b"pw", &[0; 16]).is_err());
        }
        assert!(t.elapsed().as_secs() < 5);
        assert!(KdfParams::INSECURE_FAST.derive(b"pw", &[0; 16]).is_ok());
    }
}
