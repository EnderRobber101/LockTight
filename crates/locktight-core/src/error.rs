use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("{}", io_text(.0))]
    Io(#[from] std::io::Error),
    #[error("{}", sql_text(.0))]
    Sql(rusqlite::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("cryptographic failure: {0}")]
    Crypto(String),
    #[error("wrong passphrase, or the key file is corrupted")]
    BadPassphrase,
    #[error("invalid recovery kit: {0}")]
    BadRecoveryKit(String),
    /// A backup key file with a passphrase of its own, and none was given.
    #[error("this key file is protected with a passphrase, which is needed to open it")]
    KeyPassphraseNeeded,
    #[error("integrity check failed: {0}")]
    Integrity(String),
    #[error("storage backend error: {0}")]
    Backend(String),
    #[error("the storage has a passing problem: {0}")]
    Transient(String),
    /// The connection itself failed (no route, refused, timed out, reset mid-transfer). Jobs
    /// wait for it to come back for up to `RetryPolicy::offline_patience`.
    #[error("the connection failed: {0}")]
    Network(String),
    #[error("not found: {0}")]
    NotFound(String),
    /// The whole place with the vault or the backup is not there now, as when its disk was
    /// unplugged. That says nothing about what is in it.
    #[error("{0}")]
    StorageGone(String),
    /// The place is there, and it has no file of the vault any more: another Mac deleted the
    /// vault, or the folder was emptied.
    #[error("{0}")]
    VaultGone(String),
    #[error("already exists: {0}")]
    Exists(String),
    /// What was asked for cannot be done, as it is or right now.
    #[error("{0}")]
    Invalid(String),
    /// Another Mac is changing the vault, or has begun to while this one was at it.
    #[error("{0}")]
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
    /// The Google sign-in is saved on this Mac, but macOS did not hand it over, for example
    /// because somebody clicked Deny. Google did not end it.
    #[error(
        "macOS did not let LockTight use its saved Google sign-in ({0}). Try again, and click \
         Always Allow when macOS asks. If it does not ask, sign in with Google again"
    )]
    SignInKept(String),
    /// The owner's Google Cloud project does not have the Drive API turned on (a setup step).
    #[error(
        "Google Drive is not turned on for your Google Cloud project yet. Turn on the Google Drive \
         API at https://console.cloud.google.com/apis/library/drive.googleapis.com, wait a minute \
         and try again"
    )]
    ApiOff,
    /// The owner's Google Cloud project has a limit of requests for each day, and it is used up.
    #[error(
        "Google takes no more requests from your Google Cloud project today, because the project \
         has a daily limit. Remove the limit at \
         https://console.cloud.google.com/apis/api/drive.googleapis.com/quotas or try again \
         tomorrow"
    )]
    DailyLimit,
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

impl From<rusqlite::Error> for Error {
    /// SQLite has many names for a file that it cannot write, and "disk I/O error" for all of them.
    /// What macOS just said tells whether there was no room.
    fn from(e: rusqlite::Error) -> Error {
        use rusqlite::{ErrorCode::SystemIoFailure, ffi};
        let why = std::io::Error::last_os_error();
        if e.sqlite_error_code() == Some(SystemIoFailure) && is_full(&why) {
            return Error::Sql(rusqlite::Error::SqliteFailure(
                ffi::Error::new(ffi::SQLITE_FULL),
                None,
            ));
        }
        Error::Sql(e)
    }
}

impl Error {
    /// What kind of error it is, in fixed words that never have the name of a file in them.
    pub fn kind(&self) -> String {
        let words = match self {
            Error::Io(e) => {
                return match e.raw_os_error() {
                    Some(n) => format!("io {n}"),
                    None => format!("io {}", format!("{:?}", e.kind()).to_lowercase()),
                };
            }
            Error::Sql(rusqlite::Error::SqliteFailure(e, _)) => {
                return format!("sql {}", e.extended_code.get());
            }
            Error::Sql(_) => "sql",
            Error::Json(_) => "json",
            Error::Crypto(_) => "crypto",
            Error::BadPassphrase => "wrong passphrase",
            Error::BadRecoveryKit(_) => "bad recovery kit",
            Error::KeyPassphraseNeeded => "key passphrase needed",
            Error::Integrity(_) => "integrity",
            Error::Backend(_) => "backend",
            Error::Transient(_) => "transient",
            Error::Network(_) => "network",
            Error::NotFound(_) => "not found",
            Error::StorageGone(_) => "storage gone",
            Error::VaultGone(_) => "vault gone",
            Error::Exists(_) => "exists",
            Error::Invalid(_) => "invalid",
            Error::Locked(_) => "locked",
            Error::Rollback(_) => "rollback",
            Error::Busy(_) => "busy",
            Error::ReadOnly(_) => "read only",
            Error::KitPending => "kit pending",
            Error::PendingUpload(_) => "pending upload",
            Error::Stale(_) => "stale",
            Error::Refused(_) => "refused",
            Error::Auth(_) => "auth",
            Error::SignedOut => "signed out",
            Error::SignInKept(_) => "sign-in kept",
            Error::ApiOff => "api off",
            Error::DailyLimit => "daily limit",
            Error::NoRoom(_) => "no room",
            Error::UploadLost(_) => "upload lost",
            Error::UploadDamaged(_) => "upload damaged",
            Error::Cancelled => "cancelled",
            Error::NewerVersion(_) => "newer version",
        };
        words.into()
    }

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

    /// A database of LockTight's on this Mac cannot be read as what it is, so another copy of it
    /// helps. A full disk, too many open files or a file that is in use is something else.
    pub fn is_catalog_damage(&self) -> bool {
        use rusqlite::{Error as Sql, ErrorCode, ffi};
        match self {
            // `Unknown` is SQLite's general error: a table or a column that is not there.
            Error::Sql(Sql::SqliteFailure(e, _)) => {
                matches!(
                    e.code,
                    ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase | ErrorCode::Unknown
                ) || matches!(
                    // The disk cannot read it any more, or it ends too early.
                    e.extended_code.get(),
                    ffi::SQLITE_IOERR_READ
                        | ffi::SQLITE_IOERR_SHORT_READ
                        | ffi::SQLITE_IOERR_DATA
                        | ffi::SQLITE_IOERR_CORRUPTFS
                )
            }
            Error::Sql(
                Sql::SqlInputError { .. }
                | Sql::FromSqlConversionFailure(..)
                | Sql::IntegralValueOutOfRange(..)
                | Sql::InvalidColumnType(..)
                | Sql::Utf8Error(..)
                | Sql::QueryReturnedNoRows,
            ) => true,
            _ => false,
        }
    }

    /// The connection failed, as opposed to the server answering with an error.
    pub fn is_network(&self) -> bool {
        matches!(self, Error::Network(_))
    }

    /// Storage as a whole cannot be used now, or the person stopped the job. The next request
    /// would fail as well, and nothing is said about what was asked for.
    pub fn is_out_of_reach(&self) -> bool {
        self.is_transient()
            || matches!(
                self,
                Error::SignedOut
                    | Error::Auth(_)
                    | Error::ApiOff
                    | Error::DailyLimit
                    | Error::Cancelled
                    | Error::StorageGone(_)
            )
    }

    /// One stored object is gone, damaged or cannot be read, for example because the disk is bad
    /// in that place.
    pub fn is_about_the_object(&self) -> bool {
        use std::io::ErrorKind;
        match self {
            Error::Io(e) => {
                matches!(e.kind(), ErrorKind::UnexpectedEof | ErrorKind::InvalidData)
                    || matches!(
                        e.raw_os_error(),
                        Some(libc::EIO | libc::EACCES | libc::EPERM | libc::EISDIR | libc::ELOOP)
                    )
            }
            Error::NotFound(_) | Error::Integrity(_) | Error::Backend(_) => true,
            _ => false,
        }
    }

    /// A disk of this Mac has no room left. The storage having none is `NoRoom`.
    pub fn is_disk_full(&self) -> bool {
        match self {
            Error::Io(e) => is_full(e),
            Error::Sql(e) => is_full_sql(e),
            _ => false,
        }
    }
}

/// No room, or no more room for this user.
pub fn is_full(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::{QuotaExceeded, StorageFull};
    matches!(e.kind(), StorageFull | QuotaExceeded)
}

fn is_full_sql(e: &rusqlite::Error) -> bool {
    use rusqlite::{ErrorCode::DiskFull, ffi::SQLITE_IOERR_SHMSIZE};
    // The second: the file that several connections share cannot grow, so there is no room either.
    e.sqlite_error()
        .is_some_and(|e| e.code == DiskFull || e.extended_code.get() == SQLITE_IOERR_SHMSIZE)
}

/// Some disks can be meant: the one with LockTight's own files, or one to restore to.
fn io_text(e: &std::io::Error) -> String {
    if is_full(e) {
        return "a disk of this Mac is full. Make room on it and try again".into();
    }
    format!("I/O error: {e}")
}

/// The databases are always in LockTight's own folder.
fn sql_text(e: &rusqlite::Error) -> String {
    if is_full_sql(e) {
        return "this Mac's disk is full. Make room on it and try again".into();
    }
    format!("catalog database error: {e}")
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
    fn a_full_disk_is_told_in_plain_words() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch("PRAGMA max_page_count = 4; CREATE TABLE t (a BLOB);")
            .unwrap();
        let sql = sql(&c, "INSERT INTO t VALUES (zeroblob(1000000))");
        let shared = rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_IOERR_SHMSIZE);
        let shared = Error::Sql(rusqlite::Error::SqliteFailure(shared, None));
        let io = Error::Io(std::io::Error::from_raw_os_error(libc::ENOSPC));
        let user = Error::Io(std::io::Error::from_raw_os_error(libc::EDQUOT));
        for e in [sql, shared, io, user] {
            assert!(e.is_disk_full() && !e.is_catalog_damage() && !e.is_catalog_conflict());
            let text = e.to_string();
            assert!(
                text.contains("disk") && text.contains("Make room on it"),
                "{text}"
            );
            assert!(!text.contains("error"), "{text}");
        }
        let other = Error::Io(std::io::Error::from_raw_os_error(libc::EIO));
        assert!(!other.is_disk_full() && other.to_string().starts_with("I/O error"));
        // A file of the database could not be made longer.
        for (errno, full) in [(libc::ENOSPC, true), (libc::EIO, false), (0, false)] {
            let e = rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_IOERR_SHMOPEN);
            // SAFETY: the error number is this thread's own.
            unsafe { *libc::__error() = errno };
            let e = Error::from(rusqlite::Error::SqliteFailure(e, None));
            assert_eq!(e.is_disk_full(), full, "{errno}");
            assert!(!e.is_catalog_damage());
        }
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
