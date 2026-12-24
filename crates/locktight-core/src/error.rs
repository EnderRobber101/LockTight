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
    /// The connection itself failed (no route, refused, timed out, reset mid-transfer). Jobs
    /// wait for it to come back for up to `RetryPolicy::offline_patience`.
    #[error("network error (will retry): {0}")]
    Network(String),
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
    /// Another LockTight process on this Mac (the app, the Finder mount or a Terminal command)
    /// is changing the vault right now.
    #[error(
        "another LockTight operation is changing this vault on this Mac ({0}); try again when it finishes"
    )]
    Busy(String),
    /// This Mac is not the vault's designated writer.
    #[error("this Mac can only read this vault: {0}")]
    ReadOnly(String),
    /// Nobody has shown on this Mac that they have the vault's recovery words.
    #[error(
        "this vault takes no files yet: nobody has shown on this Mac that they have its recovery \
         words. Open LockTight to do it, or run `locktight kit confirm`. Without the words, make \
         new ones with `locktight kit new`"
    )]
    KitPending,
    /// An earlier upload did not finish; it waits for an explicit, reviewed resume.
    #[error("an earlier upload did not finish: {0}")]
    PendingUpload(String),
    /// What was approved no longer matches the vault or the staged changes; nothing was written.
    #[error("{0}")]
    Stale(String),
    /// It cannot be done as it was asked for. The text says why and what to do instead; nothing
    /// was changed.
    #[error("{0}")]
    Refused(String),
    #[error("Google Drive authorization required: {0}")]
    Auth(String),
    /// Google no longer accepts this Mac's sign-in (it expired or was withdrawn). Uploads that
    /// can be paused wait for a new sign-in; everything else stops with this.
    #[error("Google signed LockTight out on this Mac. Sign in with Google again to continue")]
    SignedOut,
    /// The owner's Google Cloud project does not have the Drive API turned on (a setup step).
    #[error(
        "Google Drive is not turned on for your Google Cloud project yet. Turn on the Google Drive \
         API at https://console.cloud.google.com/apis/library/drive.googleapis.com, wait a minute \
         and try again"
    )]
    ApiOff,
    /// The storage provider has no room for what is being uploaded.
    #[error("{0}")]
    NoRoom(String),
    /// The provider no longer knows an upload that was under way. That object is sent again.
    #[error("the storage provider dropped an unfinished upload: {0}")]
    UploadLost(String),
    /// The provider stored something else than what was sent. That copy was removed, so the object
    /// can be sent again.
    #[error("an upload did not arrive as it was sent, so it does not count: {0}")]
    UploadDamaged(String),
    #[error("operation cancelled")]
    Cancelled,
    /// Something on this Mac or in storage has a format this build does not know.
    #[error(
        "{0} was made by a newer version of LockTight. Update LockTight on this Mac to use it; nothing was changed"
    )]
    NewerVersion(String),
}

impl Error {
    /// Whether retrying the same operation may succeed.
    pub fn is_transient(&self) -> bool {
        matches!(self, Error::Transient(_) | Error::Network(_))
    }

    /// The catalog refused an entry that breaks its rules, for example two items with one name in
    /// one folder. It is whole, and nothing was recorded.
    pub fn is_catalog_conflict(&self) -> bool {
        matches!(self, Error::Sql(rusqlite::Error::SqliteFailure(e, _))
            if e.code == rusqlite::ErrorCode::ConstraintViolation)
    }

    /// This Mac's copy of the catalog cannot be read as one, so building it again helps. A full
    /// disk or a file that is in use is something else.
    pub fn is_catalog_damage(&self) -> bool {
        use rusqlite::{Error as Sql, ErrorCode};
        match self {
            // `Unknown` is SQLite's general error: a table or a column that is not there.
            Error::Sql(Sql::SqliteFailure(e, _)) => matches!(
                e.code,
                ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase | ErrorCode::Unknown
            ),
            Error::Sql(
                Sql::SqlInputError { .. }
                | Sql::FromSqlConversionFailure(..)
                | Sql::IntegralValueOutOfRange(..)
                | Sql::InvalidColumnType(..)
                | Sql::QueryReturnedNoRows,
            ) => true,
            _ => false,
        }
    }

    /// The connection failed, as opposed to the server answering with an error.
    pub fn is_network(&self) -> bool {
        matches!(self, Error::Network(_))
    }
}

/// Refuse a format number newer than `known`, before anything else about `what` is judged.
pub(crate) fn check_format(what: &str, format: u32, known: u32) -> Result<()> {
    if format > known {
        return Err(Error::NewerVersion(what.into()));
    }
    Ok(())
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn crypto_err(e: impl std::fmt::Display) -> Error {
    Error::Crypto(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    fn sql(c: &Connection, q: &str) -> Error {
        c.execute_batch(q).unwrap_err().into()
    }

    #[test]
    fn a_conflict_is_not_damage() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE t (a INTEGER UNIQUE); INSERT INTO t VALUES (1);")
            .unwrap();
        let twice = sql(&c, "INSERT INTO t VALUES (1)");
        assert!(twice.is_catalog_conflict() && !twice.is_catalog_damage());
        let missing = sql(&c, "INSERT INTO gone VALUES (1)");
        assert!(missing.is_catalog_damage() && !missing.is_catalog_conflict());

        let tmp = tempfile::tempdir().unwrap();
        let p = tmp.path().join("catalog.db");
        std::fs::write(&p, [7u8; 8192]).unwrap();
        let bad = sql(&Connection::open(&p).unwrap(), "SELECT * FROM t");
        assert!(bad.is_catalog_damage(), "{bad:?}");

        // Nothing is wrong with a catalog that cannot be written just now.
        let ro = Connection::open_with_flags(
            tmp.path().join("no such folder/catalog.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap_err()
        .into();
        assert!(!Error::is_catalog_damage(&ro) && !Error::is_catalog_conflict(&ro));
    }
}
