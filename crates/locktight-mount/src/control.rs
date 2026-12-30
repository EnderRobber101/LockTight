//! The control channel between a running mount and the `locktight` CLI (later the menu bar
//! app): JSON lines over a Unix socket in the vault's local folder. The server only talks to
//! processes of the same user (checked with `getpeereid`).

use locktight_core::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// The limit of a commit request: one without is an upload that a person started. (App versions
/// before `scheduled` sent only the number.)
pub(crate) fn scheduled_limit(scheduled: bool, max: Option<usize>) -> Option<usize> {
    max.or(scheduled.then_some(usize::MAX))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Status,
    /// What an upload would do now; with `scheduled`, one that nobody looks at first.
    Changes {
        #[serde(default)]
        scheduled: bool,
    },
    /// Commit staged changes; `token` (from `Changes`) makes sure exactly the previewed
    /// changes are committed. With `background`, returns at once and the result shows up as
    /// `last_job` in `Status`.
    Commit {
        token: Option<u64>,
        #[serde(default)]
        background: bool,
        /// Nobody looked at the changes. Files that are not surely complete are left out.
        #[serde(default)]
        scheduled: bool,
        /// The scheduled upload's limit: refuse (before writing) if the exact plan being
        /// committed deletes or replaces more files than this.
        #[serde(default)]
        max_replaced_or_deleted: Option<usize>,
    },
    /// Plan copying files from this Mac straight into the vault (no staging): returns the
    /// Pre-Flight Diff and a token for `Upload`.
    UploadPlan {
        paths: Vec<PathBuf>,
        dest: String,
    },
    /// Run the upload previewed by `UploadPlan` (in the background).
    Upload {
        token: u64,
    },
    /// Pause the running upload: what is being sent arrives, then nothing more is sent.
    UploadPause,
    /// Continue a paused upload.
    UploadResume,
    /// Stop the running upload. Nothing unfinished is kept in the vault.
    UploadStop,
    /// The data-use notice of a Full Check (or of the rest of a paused one).
    CheckPlan {
        #[serde(default)]
        sample: Option<f64>,
        #[serde(default)]
        restart: bool,
    },
    /// Start or continue the Full Check in the background.
    CheckStart {
        #[serde(default)]
        sample: Option<f64>,
        #[serde(default)]
        max_rate: Option<u64>,
        #[serde(default)]
        restart: bool,
    },
    /// Pause the running check (progress is kept).
    CheckPause,
    /// The storage overview (lists the LockTight folder and asks for the room left).
    Storage,
    /// Preview Clean Up: deleted files removed for good (all, or those deleted more than
    /// `older_than_days` ago) and, with `repack`, half-empty blobs rewritten after that. Returns
    /// a token.
    CleanupPlan {
        #[serde(default)]
        older_than_days: Option<u64>,
        #[serde(default)]
        repack: bool,
    },
    /// Run the Clean Up previewed by `CleanupPlan` (in the background). Its result says in
    /// `repack_left_out` whether the repacking needs another preview.
    Cleanup {
        token: u64,
        #[serde(default)]
        older_than_days: Option<u64>,
        #[serde(default)]
        repack: bool,
    },
    /// Deleted files and folders that can still be restored.
    Deleted,
    /// Restore a deleted file or folder to where it was, or into the top folder (`to_top`).
    /// `uid` and `deleted_at`, as listed by `Deleted`, name exactly one item. Without them it is
    /// the most recently deleted one at `path`.
    Restore {
        path: String,
        #[serde(default)]
        uid: Option<i64>,
        #[serde(default)]
        deleted_at: Option<i64>,
        #[serde(default)]
        to_top: bool,
    },
    /// What Google sees: every file in the LockTight folder, and what it is (decoded here).
    Inspect,
    /// Show parity, or change it (`K+M`, or `off`).
    Parity {
        #[serde(default)]
        set: Option<String>,
    },
    /// Name the vault (an empty name takes it away).
    Name {
        set: String,
    },
    /// Change this Mac's passphrase (the current one is checked first).
    Passwd {
        current: String,
        new: String,
    },
    /// Show that the person has the vault's 24 recovery words. It takes no files before that. The
    /// answer says what became of earlier words: `none`, `stopped` or `unconfirmed`.
    ConfirmKit {
        words: String,
    },
    /// New recovery words for a vault that nobody has the words of. The person asked for them.
    NewKit,
    /// What Resume Upload would publish and remove (an upload an interruption left), with a
    /// token.
    ResumePlan,
    /// Run the resume previewed by `ResumePlan`.
    Resume {
        token: u64,
    },
    /// Preview making this Mac the vault's writer.
    TakeoverPlan,
    /// Make this Mac the writer; `other_mac_stopped` is the person's confirmation that LockTight
    /// has stopped on the previous writer.
    TakeOver {
        token: u64,
        other_mac_stopped: bool,
    },
    /// Preview publishing this Mac's verified catalog because storage lost the current one.
    CatalogRecoveryPlan,
    /// Run the catalog recovery previewed by `CatalogRecoveryPlan`.
    CatalogRecovery {
        token: u64,
    },
    /// What `Repair` would rebuild, with a token.
    RepairPlan,
    /// Run the repair previewed by `RepairPlan` (in the background).
    Repair {
        token: u64,
    },
    /// Keep a held item as it is (of an incomplete file: what is left), so it can be uploaded.
    KeepIncomplete {
        path: String,
    },
    /// The person has seen the status's notes.
    ClearNotes,
    /// Throw away staged changes (all, or one item and everything below it).
    Discard {
        path: Option<String>,
    },
    /// Keep a file or folder on this Mac. With `background`, it is noted at once and downloaded
    /// while the vault is open; `in_use` in the status says how much is left.
    Pin {
        path: String,
        #[serde(default)]
        background: bool,
    },
    Unpin {
        path: String,
    },
    Pins,
    /// Internet speed mode: `mode` is `slow`, `normal` or `fast` (`slow: true` is the older
    /// form of `mode: "slow"`).
    Mode {
        #[serde(default)]
        slow: Option<bool>,
        #[serde(default)]
        mode: Option<String>,
    },
    ZipFolders {
        on: bool,
    },
    Cache {
        ssd_cap: Option<u64>,
        ram_cap: Option<u64>,
        clear: bool,
    },
    Sync,
    /// Everything about Local Sharing, see [`crate::sharing::Ask`].
    Sharing {
        ask: crate::sharing::Ask,
    },
    /// Lock. Refused while a job runs, unless `now`: then the job is stopped, and the process that
    /// holds the keys ends within [`LOCK_AT_ONCE`], whatever it waits for. It has ended when the
    /// vault is locked, not when this is answered.
    Unmount {
        #[serde(default)]
        now: bool,
    },
}

/// How long the process of an open vault may go on after `Unmount { now: true }`.
pub const LOCK_AT_ONCE: std::time::Duration = std::time::Duration::from_secs(12);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Response {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub data: serde_json::Value,
}

/// Where a running mount can be reached (`<vault dir>/mount.json`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MountInfo {
    pub pid: u32,
    pub mountpoint: PathBuf,
    pub socket: PathBuf,
    pub port: u16,
    pub started: i64,
}

pub fn info_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("mount.json")
}

/// The control socket path: in the vault folder if short enough for `sun_path`, else in the
/// per-user temporary folder.
pub fn socket_path(vault_dir: &Path) -> PathBuf {
    let p = vault_dir.join("m.sock");
    if p.as_os_str().len() < 100 {
        return p;
    }
    let h = locktight_core::crypto::sha512(vault_dir.as_os_str().as_encoded_bytes());
    std::env::temp_dir().join(format!("lt-{}.sock", &hex::encode(h)[..16]))
}

fn pid_alive(pid: u32) -> bool {
    // SAFETY: kill with signal 0 only checks whether the process exists.
    unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
}

/// The running mount of a vault, if any.
pub fn running(vault_dir: &Path) -> Option<MountInfo> {
    let b = std::fs::read(info_path(vault_dir)).ok()?;
    let info: MountInfo = serde_json::from_slice(&b).ok()?;
    if pid_alive(info.pid) && std::os::unix::net::UnixStream::connect(&info.socket).is_ok() {
        Some(info)
    } else {
        None
    }
}

/// Send one request to a running mount.
pub async fn request(socket: &Path, req: &Request) -> Result<serde_json::Value> {
    let s = tokio::net::UnixStream::connect(socket)
        .await
        .map_err(|e| Error::NotFound(format!("the mount is not running ({e})")))?;
    let (r, mut w) = s.into_split();
    let mut line = serde_json::to_vec(req)?;
    line.push(b'\n');
    w.write_all(&line).await?;
    let mut reader = BufReader::new(r);
    let mut resp = String::new();
    reader.read_line(&mut resp).await?;
    if resp.is_empty() {
        return Err(Error::Backend("the mount closed the connection".into()));
    }
    let resp: Response = serde_json::from_str(&resp)?;
    if resp.ok {
        Ok(resp.data)
    } else {
        Err(Error::Invalid(
            resp.error.unwrap_or_else(|| "request failed".into()),
        ))
    }
}
