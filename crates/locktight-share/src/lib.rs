//! Optional WebDAV-over-HTTPS local and VPN (Tailscale/NetBird) sharing engine for LockTight.
//!
//! Designed as a platform-independent Rust crate that wraps a virtual filesystem ([`ShareFs`])
//! behind mandatory TLS (1.3, and 1.2 only if the person allows it), IP Allowlist/Blocklist access
//! control, per-share scoped confinement ([`ScopedFs`]), brute-force rate limiting, and a paginated
//! per-IP connection monitor.

pub mod acl;
mod body;
mod cert;
mod clutter;
pub mod config;
mod cut;
pub mod dates;
pub mod fs;
mod gate;
mod locks;
mod page;
pub mod server;
pub mod tls;
pub mod tracker;
pub mod webdav;
mod xml;

pub use acl::{AclDecision, NetworkClass, classify_ip, normalize_ip};
pub use config::{
    AclConfig, AclMode, LockBehavior, ShareConfig, ShareEntry, ShareMode, StoredTls,
    derive_sharing_key, load_encrypted_config, save_encrypted_config, validate_root_path,
    validate_slug,
};
pub use fs::{EntryKind, EntryMeta, MemoryShareFs, Rel, ScopedFs, ShareFs, TransferKind};
pub use ipnet::IpNet;
pub use server::{
    Events, Listening, ShareEvent, ShareHandle, ShareRuntimeStatus, ShareServer, Timing,
    port_is_free,
};
pub use tls::{GeneratedCert, build_tls_acceptor, generate_self_signed, missing_ips};
pub use tracker::{
    AttemptEvent, AttemptOutcome, ConnectionTracker, IpFilter, IpLogPage, IpLogQuery, IpSort,
    IpSummary,
};

/// HKDF label matching `locktight_core::consts::KDF_LOCAL_SHARING`.
pub const KDF_LOCAL_SHARING: &[u8] = b"locktight/local-sharing/v1";
/// AAD prefix for encrypting `sharing.enc`.
pub const AAD_SHARING_CONFIG: &[u8] = b"locktight/local-sharing-config/v1";
/// Binary file magic for `sharing.enc`.
pub const SHARING_FILE_MAGIC: [u8; 4] = *b"LTSH";
/// Default HTTPS WebDAV port for the first vault.
pub const DEFAULT_PORT: u16 = 8443;
/// Default page size for the paginated per-IP connections log.
pub const DEFAULT_PAGE_SIZE: usize = 50;
/// Maximum unique IPs tracked in memory (LRU eviction beyond this prevents scanner OOM).
pub const MAX_TRACKED_IPS: usize = 10_000;
/// Maximum recent individual attempt events kept per IP.
pub const MAX_EVENTS_PER_IP: usize = 50;
/// Minimum free local disk space required before accepting WebDAV writes (5 GiB).
pub const MIN_FREE_DISK_BYTES: u64 = 5 * 1024 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ShareError {
    #[error("invalid configuration: {0}")]
    Invalid(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("already there: {0}")]
    Exists(String),
    #[error("locked: {0}")]
    Locked(String),
    /// The client said how things have to be, and they are not.
    #[error("a precondition is not met")]
    Precondition,
    /// Not now, but probably in a moment.
    #[error("busy: {0}")]
    Busy(String),
    #[error("insufficient storage: {0}")]
    InsufficientStorage(String),
    #[error("the sharing settings are from a newer LockTight (version {0}); update LockTight")]
    Newer(u16),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("tls error: {0}")]
    Tls(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, ShareError>;
