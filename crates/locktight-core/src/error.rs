use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("catalog database error: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("cryptographic failure: {0}")]
    Crypto(String),
    #[error("wrong passphrase, or the key file is corrupted")]
    BadPassphrase,
    #[error("invalid recovery kit: {0}")]
    BadRecoveryKit(String),
    #[error("integrity check failed: {0}")]
    Integrity(String),
    #[error("storage backend error: {0}")]
    Backend(String),
    #[error("temporary storage backend error (will retry): {0}")]
    Transient(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("already exists: {0}")]
    Exists(String),
    #[error("invalid argument: {0}")]
    Invalid(String),
    #[error("vault is in use by another Mac ({0}); run with --force-unlock if that Mac is gone")]
    Locked(String),
    #[error("rollback detected: {0}")]
    Rollback(String),
    #[error("Google Drive authorization required: {0}")]
    Auth(String),
    #[error("operation cancelled")]
    Cancelled,
}

impl Error {
    /// Whether retrying the same operation may succeed.
    pub fn is_transient(&self) -> bool {
        matches!(self, Error::Transient(_))
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn crypto_err(e: impl std::fmt::Display) -> Error {
    Error::Crypto(e.to_string())
}
