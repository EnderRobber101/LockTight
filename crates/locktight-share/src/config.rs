//! Local Sharing configuration and vault-key encrypted persistence (`sharing.enc`).
//!
//! All sharing settings—including per-share credentials, IP allowlist/blocklist, interface
//! choices, and the self-signed TLS private key—stay strictly on this Mac inside
//! `vaults/<id>/sharing.enc`, encrypted with AES-256-GCM under an HKDF subkey derived from the
//! vault's master key. Nothing in this file is ever uploaded to Google Drive.

use crate::{
    AAD_SHARING_CONFIG, DEFAULT_PORT, KDF_LOCAL_SHARING, Result, SHARING_FILE_MAGIC, ShareError,
};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha512;
use std::collections::HashSet;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

pub const CONFIG_VERSION: u16 = 1;
const MAX_SHARES: usize = 100;
const MAX_LOGIN: usize = 256;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockBehavior {
    /// Safest default: always turn Local Sharing off when the vault locks.
    #[default]
    ResetOff,
    /// Re-enable Local Sharing automatically whenever the vault is unlocked.
    StayOnWhenUnlocked,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AclMode {
    /// Default: block every IP unless explicitly matched by `allowlist`.
    #[default]
    Allowlist,
    /// Allow local/VPN IPs unless matched by `blocklist` (public IPs still rejected unless allowlisted).
    Blocklist,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclConfig {
    #[serde(default)]
    pub mode: AclMode,
    /// Single IPs (e.g. `"192.168.1.42"`, `"100.80.12.5"`) or CIDR ranges (`"100.64.0.0/10"`).
    #[serde(default)]
    pub allowlist: Vec<String>,
    /// Single IPs or CIDR ranges blocked in Blocklist mode (and always blocked even if allowlisted).
    #[serde(default)]
    pub blocklist: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShareMode {
    /// Default: read/list/stream only.
    #[default]
    ReadOnly,
    /// Full WebDAV read, write, mkdir, move, copy, and delete (staged into Finder Changes).
    ReadWrite,
    /// Upload-only: allows creating new files/folders without listing, reading, overwriting, or deleting.
    DropBox,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareEntry {
    pub id: String,
    /// URL path segment (`https://<host>:<port>/<slug>/`).
    pub slug: String,
    /// Exact vault folder path (`"/"` for whole vault, or `"/Movies"`, `"/School/Notes"`).
    pub root_path: String,
    #[serde(default)]
    pub mode: ShareMode,
    pub username: String,
    /// Stored encrypted inside `sharing.enc`; never persisted in plaintext on disk.
    pub password: String,
    /// Individual On/Off toggle for this share.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Populated if the pinned folder was moved, renamed, or deleted (highlights the share in UI).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_reason: Option<String>,
}

/// Without the password, so that it cannot get into a log.
impl std::fmt::Debug for ShareEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShareEntry")
            .field("id", &self.id)
            .field("slug", &self.slug)
            .field("mode", &self.mode)
            .field("enabled", &self.enabled)
            .finish_non_exhaustive()
    }
}

impl Drop for ShareEntry {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

fn default_true() -> bool {
    true
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredTls {
    /// Base64-encoded DER X.509 certificate.
    pub cert_der_b64: String,
    /// Base64-encoded DER PKCS#8 private key (encrypted at rest inside `sharing.enc`).
    pub key_der_b64: String,
    /// Human-readable colon-separated SHA-256 fingerprint (`AA:BB:...`).
    pub fingerprint_sha256: String,
    /// Subject Alternative Names embedded in this certificate.
    #[serde(default)]
    pub sans: Vec<String>,
    /// Unix timestamp (seconds) when generated.
    pub created_at: i64,
    /// Unix timestamp (seconds) of the last moment it is good for.
    #[serde(default)]
    pub expires_at: i64,
}

/// Without the private key.
impl std::fmt::Debug for StoredTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredTls")
            .field("fingerprint_sha256", &self.fingerprint_sha256)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl Drop for StoredTls {
    fn drop(&mut self) {
        self.key_der_b64.zeroize();
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareConfig {
    #[serde(default = "default_version")]
    pub version: u16,
    /// Master Local Sharing toggle (always Off by default).
    #[serde(default)]
    pub enabled: bool,
    /// Fixed configurable HTTPS port per vault (default 8443).
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub lock_behavior: LockBehavior,
    /// Idle auto-off timeout in minutes (`None` = Never).
    #[serde(default = "default_idle_minutes")]
    pub idle_auto_off_minutes: Option<u32>,
    /// Prevent Mac idle sleep while Local Sharing is active (honored only when vault auto-lock is Never).
    #[serde(default)]
    pub prevent_idle_sleep: bool,
    /// Advertise `_webdavs._tcp` via Bonjour/mDNS on local LAN (Off by default).
    #[serde(default)]
    pub advertise_bonjour: bool,
    /// Also let in programs that have TLS 1.2 and nothing newer (Off by default). Version 1.1.0 does
    /// not know this setting and takes TLS 1.3 only, whatever is here.
    #[serde(default)]
    pub allow_tls12: bool,
    /// Empty = listen on all local & VPN interfaces; non-empty = bind only these interface names.
    #[serde(default)]
    pub bind_interfaces: Vec<String>,
    #[serde(default)]
    pub acl: AclConfig,
    #[serde(default)]
    pub shares: Vec<ShareEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<StoredTls>,
}

fn default_version() -> u16 {
    CONFIG_VERSION
}

fn default_port() -> u16 {
    DEFAULT_PORT
}

fn default_idle_minutes() -> Option<u32> {
    Some(60)
}

impl Default for ShareConfig {
    fn default() -> Self {
        ShareConfig {
            version: CONFIG_VERSION,
            enabled: false,
            port: DEFAULT_PORT,
            lock_behavior: LockBehavior::ResetOff,
            idle_auto_off_minutes: Some(60),
            prevent_idle_sleep: false,
            advertise_bonjour: false,
            allow_tls12: false,
            bind_interfaces: Vec::new(),
            acl: AclConfig::default(),
            shares: Vec::new(),
            tls: None,
        }
    }
}

impl ShareConfig {
    /// Validate all fields before saving or applying to a live server.
    pub fn validate(&self) -> Result<()> {
        if self.version != CONFIG_VERSION {
            return Err(ShareError::Invalid(format!(
                "unsupported sharing config version {}",
                self.version
            )));
        }
        if self.port < 1024 {
            return Err(ShareError::Invalid(
                "The port has to be a number from 1024 to 65535.".into(),
            ));
        }
        if let Some(m) = self.idle_auto_off_minutes
            && m == 0
        {
            return Err(ShareError::Invalid(
                "The time until sharing is switched off has to be at least a minute.".into(),
            ));
        }
        for rule in self.acl.allowlist.iter().chain(&self.acl.blocklist) {
            crate::acl::parse_ip_or_cidr(rule)?;
        }
        if self.shares.len() > MAX_SHARES {
            return Err(ShareError::Invalid(format!(
                "There can be at most {MAX_SHARES} shares."
            )));
        }
        let mut seen_slugs = HashSet::new();
        let mut seen_ids = HashSet::new();
        for s in &self.shares {
            if s.id.trim().is_empty() || !seen_ids.insert(s.id.clone()) {
                return Err(ShareError::Invalid(format!(
                    "duplicate or empty share id '{}'",
                    s.id
                )));
            }
            let slug = validate_slug(&s.slug)?;
            if !seen_slugs.insert(slug) {
                return Err(ShareError::Invalid(format!(
                    "Two shares cannot have the same name \"{}\".",
                    s.slug
                )));
            }
            validate_root_path(&s.root_path)?;
            if s.username.trim().is_empty() || s.username.contains(':') {
                return Err(ShareError::Invalid(
                    "A share needs a user name, and there cannot be a colon in it.".into(),
                ));
            }
            if s.password.chars().count() < 8 {
                return Err(ShareError::Invalid(
                    "The password of a share needs at least 8 characters.".into(),
                ));
            }
            // A login goes into one line of a request.
            if [&s.username, &s.password]
                .iter()
                .any(|t| t.len() > MAX_LOGIN || t.chars().any(|c| c.is_control()))
            {
                return Err(ShareError::Invalid(format!(
                    "The user name and the password can have at most {MAX_LOGIN} characters, and \
                     no line breaks."
                )));
            }
        }
        Ok(())
    }

    /// Look up a share by URL slug (case-insensitive).
    pub fn find_share_by_slug(&self, slug: &str) -> Option<&ShareEntry> {
        let low = slug.to_ascii_lowercase();
        self.shares
            .iter()
            .find(|s| s.slug.to_ascii_lowercase() == low)
    }

    /// Effective enabled state on vault unlock, applying `lock_behavior`.
    pub fn state_on_unlock(&mut self) {
        if self.lock_behavior == LockBehavior::ResetOff {
            self.enabled = false;
        }
    }
}

/// Normalize and validate a URL share slug (`[a-z0-9_-]`, 1..=48 chars).
pub fn validate_slug(slug: &str) -> Result<String> {
    let s = slug.trim().to_ascii_lowercase();
    if s.is_empty() || s.len() > 48 {
        return Err(ShareError::Invalid(
            "The name of a share needs 1 to 48 characters.".into(),
        ));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(ShareError::Invalid(
            "The name of a share is a part of its address, so it can only have the letters a to \
             z, digits, \"-\" and \"_\"."
                .into(),
        ));
    }
    Ok(s)
}

/// Normalize and validate an exact vault folder path (`"/"` or `"/A/B"`).
pub fn validate_root_path(path: &str) -> Result<String> {
    if !path.starts_with('/') {
        return Err(ShareError::Invalid(
            "share folder path must start with '/'".into(),
        ));
    }
    if path == "/" {
        return Ok("/".into());
    }
    let trimmed = path.trim_end_matches('/');
    let mut parts = Vec::new();
    for seg in trimmed.split('/').skip(1) {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains('\0') {
            return Err(ShareError::Invalid(format!(
                "invalid segment in share folder path '{path}'"
            )));
        }
        parts.push(seg);
    }
    Ok(format!("/{}", parts.join("/")))
}

/// Derive the 32-byte `sharing.enc` AES-256-GCM key from the vault master key and vault id.
/// Matches `locktight_core::crypto::VaultKeys::sharing_key()`.
pub fn derive_sharing_key(master_key: &[u8; 32], vault_id: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha512>::new(Some(vault_id), master_key);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(KDF_LOCAL_SHARING, &mut out[..])
        .expect("HKDF output length is valid");
    out
}

fn config_aad(vault_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_SHARING_CONFIG.len() + 16);
    aad.extend_from_slice(AAD_SHARING_CONFIG);
    aad.extend_from_slice(vault_id);
    aad
}

/// Encrypt and atomically write `sharing.enc` (mode `0600`).
pub fn save_encrypted_config(
    path: &Path,
    key: &[u8; 32],
    vault_id: &[u8; 16],
    cfg: &ShareConfig,
) -> Result<()> {
    cfg.validate()?;
    let pt =
        Zeroizing::new(serde_json::to_vec(cfg).map_err(|e| ShareError::Invalid(e.to_string()))?);
    let mut nonce_bytes = [0u8; 12];
    getrandom::fill(&mut nonce_bytes).map_err(|e| ShareError::Crypto(e.to_string()))?;
    let cipher = Aes256Gcm::new(key.into());
    let aad = config_aad(vault_id);
    let ct = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            aes_gcm::aead::Payload {
                msg: &pt,
                aad: &aad,
            },
        )
        .map_err(|_| ShareError::Crypto("failed to encrypt sharing config".into()))?;

    let mut blob = Vec::with_capacity(4 + 2 + 12 + ct.len());
    blob.extend_from_slice(&SHARING_FILE_MAGIC);
    blob.extend_from_slice(&CONFIG_VERSION.to_be_bytes());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ct);

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("enc.tmp");
    // One that was left behind could have other permissions.
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&blob)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Read and decrypt `sharing.enc`. Returns `ShareConfig::default()` when missing (v1 compat).
pub fn load_encrypted_config(
    path: &Path,
    key: &[u8; 32],
    vault_id: &[u8; 16],
) -> Result<ShareConfig> {
    let blob = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(ShareConfig::default()),
        Err(e) => return Err(e.into()),
    };
    if blob.len() < 4 + 2 + 12 + 16 {
        return Err(ShareError::Crypto("sharing.enc is truncated".into()));
    }
    if blob[0..4] != SHARING_FILE_MAGIC {
        return Err(ShareError::Crypto("sharing.enc has invalid header".into()));
    }
    let ver = u16::from_be_bytes([blob[4], blob[5]]);
    if ver != CONFIG_VERSION {
        return Err(ShareError::Newer(ver));
    }
    let nonce_arr: [u8; 12] = blob[6..18]
        .try_into()
        .map_err(|_| ShareError::Crypto("invalid nonce length".into()))?;
    let nonce = Nonce::from(nonce_arr);
    let ct = &blob[18..];
    let cipher = Aes256Gcm::new(key.into());
    let aad = config_aad(vault_id);
    let pt = Zeroizing::new(
        cipher
            .decrypt(&nonce, aes_gcm::aead::Payload { msg: ct, aad: &aad })
            .map_err(|_| {
                ShareError::Crypto(
                    "could not decrypt sharing.enc (wrong vault key or tampered file)".into(),
                )
            })?,
    );
    let cfg: ShareConfig =
        serde_json::from_slice(&pt).map_err(|e| ShareError::Invalid(e.to_string()))?;
    cfg.validate()?;
    Ok(cfg)
}
