//! Product naming and on-disk / on-Drive format constants.
//!
//! Display names live here so the product can be renamed in one place. Key-derivation labels and
//! file magic numbers are protocol constants: they are deliberately NOT derived from the display
//! name, so renaming the app never changes keys or breaks existing vaults.

/// Human-facing product name (Finder mount folder, Drive root folder, menu bar).
pub const APP_NAME: &str = "LockTight";
/// Lowercase identifier (CLI binary, Application Support folder contents, Keychain service).
pub const APP_ID: &str = "locktight";
/// macOS bundle identifier (used by the Phase 4 SwiftUI app and the Keychain service name).
pub const BUNDLE_ID: &str = "app.locktight.LockTight";

/// Crypto suite 1: ML-KEM-1024+X25519, ML-DSA-87+Ed25519, AES-256-GCM, HKDF/SHA-512, Argon2id.
pub const SUITE_V1: u16 = 1;

/// Every blob on Drive is exactly this many bytes in production (256 MiB).
pub const PRODUCTION_BLOB_SIZE: u64 = 256 * 1024 * 1024;
/// Plaintext bytes per AEAD frame.
pub const FRAME_PLAINTEXT: usize = 64 * 1024;
/// AES-GCM tag length.
pub const TAG_LEN: usize = 16;
/// Ciphertext bytes per full AEAD frame.
pub const FRAME_CIPHERTEXT: usize = FRAME_PLAINTEXT + TAG_LEN;
/// Cleartext (but authenticated) blob header.
pub const BLOB_HEADER_LEN: usize = 64;
/// Blob header magic.
pub const BLOB_MAGIC: [u8; 4] = *b"LTB1";
/// Catalog snapshot envelope magic.
pub const CATALOG_MAGIC: [u8; 4] = *b"LTC1";

/// Uncompressed size of one compression chunk. Each chunk is an independently decodable extent,
/// which keeps random access into large compressed files cheap and lines up with cache pages.
pub const CHUNK_SIZE: usize = 4 * 1024 * 1024;
/// Google Drive resumable uploads require chunk sizes that are multiples of 256 KiB.
pub const DRIVE_CHUNK_ALIGN: usize = 256 * 1024;
/// Default resumable upload PUT size (32 MiB).
pub const DEFAULT_UPLOAD_CHUNK: usize = 32 * 1024 * 1024;
/// Default HTTP Range slice size for downloads (16 MiB).
pub const DEFAULT_SLICE_SIZE: usize = 16 * 1024 * 1024;

/// Catalog snapshots are padded up to max(this, next power of two) so their size does not reveal
/// the number of files in the vault.
pub const CATALOG_MIN_PADDED: u64 = 1024 * 1024;

// ---- Key-derivation labels (protocol constants; never change) ----
pub const KDF_BLOB: &[u8] = b"locktight/blob/v1";
pub const KDF_CATALOG: &[u8] = b"locktight/catalog/v1";
pub const KDF_CONFIG_MAC: &[u8] = b"locktight/config-mac/v1";
pub const KDF_SIG_MLDSA: &[u8] = b"locktight/sig/ml-dsa-87/v1";
pub const KDF_SIG_ED25519: &[u8] = b"locktight/sig/ed25519/v1";
pub const KDF_RECOVERY_MLKEM: &[u8] = b"locktight/recovery/ml-kem-1024/v1";
pub const KDF_RECOVERY_X25519: &[u8] = b"locktight/recovery/x25519/v1";
pub const KDF_HYBRID_KEM: &[u8] = b"locktight/hybrid-kem/v1";
pub const KDF_LOCAL_WRAP: &[u8] = b"locktight/local-wrap/v1";
pub const SIG_CTX_CATALOG: &[u8] = b"locktight/catalog-signature/v1";

/// Files that macOS litters into folders and that are never uploaded.
pub fn is_macos_clutter(name: &str) -> bool {
    name == ".DS_Store"
        || name.starts_with("._")
        || name == ".Spotlight-V100"
        || name == ".Trashes"
        || name == ".fseventsd"
        || name == ".TemporaryItems"
        || name == "Icon\r"
}
