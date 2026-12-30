//! Running a mount: the NFS server on 127.0.0.1, `mount_nfs`, the control socket, background
//! maintenance, and the vault operations behind commit / sync / pin.

use crate::actor::VaultActor;
use crate::approval::{Preview, token};
use crate::commit::{self, Prepared};
use crate::control::{self, MountInfo, Request, Response};
use crate::data::Store;
use crate::fs::{MountFs, NfsFs, State, Unnoted};
use crate::sharing::Sharing;
use crate::stage::Overlay;
use locktight_core::consts::APP_NAME;
use locktight_core::maintenance::{DefragPlan, GcPlan};
use locktight_core::own_places::{Mounted, mounts};
use locktight_core::preflight::{ChangeSet, LeftOut};
use locktight_core::progress::Progress;
use locktight_core::repair::RepairPlan;
use locktight_core::vault::{DeletedId, Follower, PutPlan, SyncOutcome, Vault};
use locktight_core::{Error, Result};
use nfsserve::tcp::{NFSTcp, NFSTcpListener};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use zeroize::Zeroizing;

/// The exit code of a vault's process that had to be ended to lock at once.
const LOCKED_AT_ONCE_EXIT: i32 = 6;
pub const DEFAULT_SSD_CAP: u64 = 10 * 1024 * 1024 * 1024;
pub const DEFAULT_RAM_CAP: u64 = 1024 * 1024 * 1024;
/// Normal and Fast modes return RAM after this long without reads.
const RAM_IDLE: Duration = Duration::from_secs(10 * 60);
/// Normal and Fast modes drop SSD cache pages unused for this long.
const SSD_IDLE: Duration = Duration::from_secs(7 * 24 * 3600);
/// Pull other Macs' changes this often.
const AUTO_SYNC: Duration = Duration::from_secs(10 * 60);
/// How many seconds macOS relies on what it knows about a file or folder in the volume before it
/// asks again: at least, and at most. Its own values are 5 and 60, because a server is usually far
/// away. This one is on the same Mac, and other devices change files too (Local Sharing, other
/// Macs). With 60 seconds, a photo from a phone would show up a minute late.
const ATTR_CACHE: (u32, u32) = (1, 2);

#[derive(Clone, Debug)]
pub struct MountOptions {
    pub mountpoint: PathBuf,
    pub ssd_cap: u64,
    pub ram_cap: u64,
    /// Internet speed mode: parallel downloads and uploads, read-ahead.
    pub speed: crate::speed::Speed,
    pub zip_folders: bool,
    /// Hide the volume from Finder's sidebar (tests).
    pub nobrowse: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct Status {
    pub mountpoint: PathBuf,
    /// Internet speed mode: `slow`, `normal` or `fast`.
    pub mode: &'static str,
    /// What the mode allows at once.
    pub downloads_at_once: usize,
    pub uploads_at_once: usize,
    pub zip_folders: bool,
    pub vault_version: u64,
    pub staged_items: usize,
    pub staged_bytes: u64,
    /// The number of the newest of these changes. Every later one has a higher number, so whoever
    /// remembers this one knows whether something changed since. 0: nothing is staged.
    pub last_change: u64,
    /// Staged items that are held back until the person decides (see `stage`).
    pub incomplete_items: usize,
    /// What happened to staged changes that the person did not do.
    pub notes: Vec<String>,
    pub local_only_items: usize,
    pub committing: bool,
    /// The vault job running now (commit, upload, check, repair), with live progress.
    pub job: Option<JobView>,
    /// How the last job ended.
    pub last_job: Option<JobResult>,
    pub ram: crate::cache::RamStats,
    pub ssd: crate::cache::PageStats,
    pub transfer: crate::data::DataStats,
    /// Work an interruption left (an unpublished catalog, queued deletions, a repair): it waits
    /// for an explicit, reviewed Resume Upload or repair.
    pub pending: locktight_core::writer::PendingWork,
    /// This Mac is the vault's designated writer (otherwise it can only read).
    pub this_mac_writes: bool,
    /// What this Mac knows about the vault's recovery kit. The vault takes no files until it is
    /// confirmed.
    pub kit: locktight_core::kit::KitState,
    /// Google refuses this Mac's sign-in since this Unix time, until someone signs in again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_out_since: Option<i64>,
    /// Room on this Mac for changes that are not uploaded yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk: Option<crate::fs::DiskRoom>,
    /// Why what is kept offline is not all on this Mac.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline_problem: Option<String>,
    /// What apps do in the folder, and what is being downloaded for it.
    pub in_use: crate::activity::InUse,
    pub sharing: crate::sharing::Summary,
}

#[derive(Clone, Debug, Serialize)]
pub struct CommitReport {
    pub version: u64,
    pub changes: ChangeSet,
    pub files_uploaded: u64,
    pub bytes_stored: u64,
    pub blobs_written: usize,
    /// What a scheduled upload left out for now, and how many of these were being saved just then.
    pub waiting: Vec<LeftOut>,
    pub being_saved: usize,
    /// The newest change that it looked at. Those with a higher number came while it ran.
    pub last_change: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct JobView {
    pub kind: String,
    pub started: i64,
    pub phase: String,
    pub bytes_read: u64,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    pub total_bytes: u64,
    pub files_done: u64,
    pub total_files: u64,
    /// The job can be paused and stopped right now (uploads, until they start recording the
    /// files in the vault).
    pub can_pause: bool,
    /// A pause was requested and is taking effect.
    pub pausing: bool,
    /// Paused: nothing is being sent.
    pub paused: bool,
    /// Stopping: removing what was not finished.
    pub stopping: bool,
    /// The job is waiting for a lost Internet connection, since this Unix time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline_since: Option<i64>,
    /// The job is waiting for someone to sign in with Google again.
    pub needs_sign_in: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct JobResult {
    pub kind: String,
    pub ok: bool,
    /// The person stopped it (then `ok` is false, but nothing went wrong).
    pub stopped: bool,
    pub message: String,
    pub finished: i64,
    pub data: serde_json::Value,
}

/// Plan a Clean Up, and the token that approves exactly it. The repacking is planned on what is
/// left after the removal.
async fn plan_cleanup(
    v: &mut Vault,
    older_than_days: Option<u64>,
    repack: bool,
) -> Result<(GcPlan, Option<DefragPlan>, u64)> {
    let (gc, defrag) = loop {
        let gc = v
            .plan_gc_with(older_than_days.map(|d| d as i64 * 86_400), false)
            .await?;
        if !repack {
            break (gc, None);
        }
        match v.plan_defrag_after(&gc, DEFRAG_THRESHOLD, None) {
            // Another program has changed the vault between the two.
            Err(_) if v.version() != gc.version => continue,
            r => break (gc, Some(r?)),
        }
    };
    // Every piece that is moved, and what it costs.
    let work = defrag
        .as_ref()
        .map(|d| format!("{:?} {:?}", d.work(), d.parity));
    let objects: Vec<&str> = gc
        .orphans
        .iter()
        .chain(gc.strays.iter().map(|s| &s.object))
        .map(|o| o.id.as_str())
        .collect();
    let token = token(&(
        "cleanup",
        v.commit_id()?,
        older_than_days,
        &gc.changes,
        &gc.purge,
        objects,
        defrag.as_ref().map(|d| &d.changes),
        work,
    ))?;
    Ok((gc, defrag, token))
}

/// What Clean Up would do, with the token that approves it.
pub async fn preview_cleanup(
    v: &mut Vault,
    older_than_days: Option<u64>,
    repack: bool,
) -> Result<serde_json::Value> {
    let (gc, defrag, token) = plan_cleanup(v, older_than_days, repack).await?;
    let repack_json = defrag.as_ref().map(|d| {
        serde_json::json!({
            "blobs": d.sources.len(),
            "bytes": d.bytes,
            "freed": d.freed.len(),
            "uncovered": d.uncovered,
            "summary": d.changes.summary(),
        })
    });
    Ok(serde_json::json!({
        "token": token,
        "empty": gc.changes.is_empty()
            && defrag.as_ref().is_none_or(|d| d.changes.is_empty()),
        "summary": gc.changes.summary(),
        "diff": gc.changes.render(200),
        "changes": gc.changes,
        "purge_items": gc.purge.len(),
        "blobs_freed": gc.blobs.len() + gc.orphans.len(),
        "orphans": gc.orphans.len(),
        "strays": gc.strays.len(),
        "stray_bytes": gc.strays.iter().map(|s| s.object.size).sum::<u64>(),
        "foreign": gc.foreign,
        "parity_download_bytes": gc.parity.download_bytes
            + defrag.as_ref().map_or(0, |d| d.parity.download_bytes),
        "repack": repack_json,
    }))
}

/// Do the Clean Up that this token approves.
pub async fn run_cleanup(
    v: &mut Vault,
    token: u64,
    older_than_days: Option<u64>,
    repack: bool,
) -> Result<serde_json::Value> {
    let (gc, defrag, now) = plan_cleanup(v, older_than_days, repack).await?;
    if now != token {
        return Err(Error::Stale(
            "what Clean Up would remove changed since the preview; review it again".into(),
        ));
    }
    let r = v.execute_cleanup(gc, defrag, DEFRAG_THRESHOLD).await?;
    let (g, d) = (r.gc, r.defrag);
    Ok(serde_json::json!({
        "purged": g.purged_nodes,
        "blobs_deleted": g.blobs_deleted + g.orphans_deleted + d.blobs_freed,
        "strays_trashed": g.strays_trashed,
        "blobs_written": d.blobs_written,
        "bytes_moved": d.bytes_moved,
        "files_verified": d.files_verified,
        "repack_left_out": r.repack_left_out,
    }))
}

/// Restore the item that a `Restore` request names; returns where it is now.
pub async fn restore_deleted(v: &mut Vault, req: Request) -> Result<serde_json::Value> {
    let Request::Restore {
        path,
        uid,
        deleted_at,
        to_top,
    } = req
    else {
        return Err(Error::Invalid("not a request to restore something".into()));
    };
    let restored = match (uid, deleted_at) {
        (Some(uid), Some(deleted_at)) => v.restore(DeletedId { uid, deleted_at }, to_top).await?,
        (None, None) if !to_top => v.undelete(&path).await?,
        _ => {
            return Err(Error::Invalid(
                "a deleted item is named by its uid and its deleted_at together".into(),
            ));
        }
    };
    Ok(serde_json::json!({ "restored": restored }))
}

/// Confirm the vault's recovery words; says what became of earlier ones.
pub async fn confirm_words(v: &mut Vault, words: &str) -> Result<serde_json::Value> {
    let earlier = v.confirm_recovery_kit(words).await?;
    Ok(serde_json::json!({ "confirmed": true, "earlier_words": earlier }))
}

/// Plan a repair, and the token that approves exactly it.
async fn plan_repair(v: &mut Vault) -> Result<(RepairPlan, u64)> {
    let p = v.plan_repair().await?;
    let token = token(&(
        "repair",
        v.commit_id()?,
        &p.changes,
        unrepairable_json(&p.unrepairable),
    ))?;
    Ok((p, token))
}

/// What the status shows about the vault, read when it can have changed: work an interruption
/// left, whether this Mac writes, and the recovery kit.
type VaultInfo = (
    locktight_core::writer::PendingWork,
    bool,
    locktight_core::kit::KitState,
);

pub struct Mount {
    pub fs: Arc<MountFs>,
    /// Local Sharing. It ends before anything else does.
    pub sharing: Arc<Sharing>,
    vault: VaultActor,
    /// The speed mode the vault's next job runs with (uploads, restores, checks).
    job_speed: Arc<crate::speed::SpeedCell>,
    progress: Arc<Progress>,
    job: Mutex<Option<(String, i64)>>,
    last_job: Mutex<Option<JobResult>>,
    check_cancel: Arc<AtomicBool>,
    pending_upload: Preview<PutPlan>,
    vault_dir: PathBuf,
    /// Keeps every other LockTight process away from the folder until this mount is gone.
    place: Mutex<Option<crate::place::Place>>,
    pub mountpoint: PathBuf,
    pub socket: PathBuf,
    pub port: u16,
    export: String,
    nobrowse: bool,
    committing: AtomicBool,
    mounted: AtomicBool,
    /// The kernel's id of our mount, so that nothing else at the folder is ever unmounted.
    fsid: Mutex<Option<[i32; 2]>>,
    pub shutdown: tokio::sync::Notify,
    /// For tests: how long macOS seems to need before it lets go of the volume.
    unmount_takes_ms: AtomicU64,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    info: Mutex<VaultInfo>,
}

/// Whether this Mac may change the vault: it is the one that writes, and somebody has the recovery
/// words.
fn can_write((_, this_mac_writes, kit): &VaultInfo) -> bool {
    *this_mac_writes && *kit != locktight_core::kit::KitState::Unfinished
}

/// macOS lets a program that an app started have only 256 files and connections open at once.
/// Many devices with several connections each would come close to that.
fn raise_file_limit() {
    const ENOUGH: libc::rlim_t = 10_240;
    let mut l = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: both only read or write the struct.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) == 0 && l.rlim_cur < ENOUGH {
            l.rlim_cur = ENOUGH.min(l.rlim_max);
            if libc::setrlimit(libc::RLIMIT_NOFILE, &l) != 0 {
                tracing::warn!("macOS keeps its limit of open files");
            }
        }
    }
}

fn uid_gid() -> (u32, u32) {
    // SAFETY: getuid/getgid cannot fail.
    unsafe { (libc::getuid(), libc::getgid()) }
}

/// `p` with its parent resolved (`/tmp` → `/private/tmp`), without touching `p` itself, which
/// may be a dead NFS mount.
fn resolved(p: &Path) -> PathBuf {
    match (
        p.parent().and_then(|d| d.canonicalize().ok()),
        p.file_name(),
    ) {
        (Some(d), Some(n)) => d.join(n),
        _ => p.to_path_buf(),
    }
}

/// What is mounted at `p`.
fn mounted_at(p: &Path) -> std::io::Result<Option<Mounted>> {
    let want = resolved(p);
    // The last one: a mount on top of another hides it.
    Ok(mounts()?.into_iter().rev().find(|m| m.on == want))
}

/// A running mount of another vault (a neighbour of `vault_dir`) at `at`.
fn other_mount_at(vault_dir: &Path, at: &Path) -> Option<MountInfo> {
    std::fs::read_dir(vault_dir.parent()?)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p != vault_dir)
        .filter_map(|p| control::running(&p))
        .find(|i| resolved(&i.mountpoint) == at)
}

#[derive(Clone, Copy, PartialEq)]
enum Unmount {
    /// Fails while files are open there.
    Normal,
    /// Also with open files, or without a server.
    Forced,
}

/// How long one try of a normal or a forced unmount may take, and all tries of one lock together.
const UNMOUNT_TRY: Duration = Duration::from_secs(5);
const UNMOUNT_LIMIT: Duration = Duration::from_secs(12);

/// The same for a volume whose process is gone, before an unlock. macOS often refuses `umount`
/// then, and `diskutil` asks the missing server first, which takes it about 10 seconds.
const LEFTOVER_LIMIT: Duration = Duration::from_secs(45);

/// Run a program for at most `limit`. Its output when it failed.
async fn run_within(
    prog: &str,
    args: &[&std::ffi::OsStr],
    limit: Duration,
) -> std::result::Result<(), String> {
    let run = tokio::process::Command::new(prog)
        .args(args)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(limit, run).await {
        Err(_) => Err(format!("{prog} did not end within {} s", limit.as_secs())),
        Ok(Err(e)) => Err(e.to_string()),
        Ok(Ok(o)) if o.status.success() => Ok(()),
        Ok(Ok(o)) => {
            let said = |b: &[u8]| String::from_utf8_lossy(b).trim().to_string();
            Err(match said(&o.stderr) {
                e if e.is_empty() => said(&o.stdout),
                e => e,
            })
        }
    }
}

/// Unmount the volume `id` at `p`, before `until`: `umount`, then `diskutil` (which works through
/// Disk Arbitration, so it still succeeds when macOS's Network Volumes privacy setting keeps this
/// process from touching the mount).
///
/// Always in a process of its own. The kernel can keep a thread in unmount(2) for as long as it
/// likes, and a process with such a thread cannot end, whoever asks: the vault's keys would stay
/// in memory. A helper that hangs holds no keys.
async fn unmount_path(
    p: &Path,
    id: [i32; 2],
    how: Unmount,
    each: Duration,
    until: std::time::Instant,
) -> std::result::Result<(), String> {
    let (umount, diskutil) = ("/sbin/umount", "/usr/sbin/diskutil");
    let tries: &[(&str, &[&str])] = match how {
        Unmount::Normal => &[(umount, &[]), (diskutil, &["unmount"])],
        Unmount::Forced => &[(umount, &["-f"]), (diskutil, &["unmount", "force"])],
    };
    let mut last = String::from("no time was left");
    for (prog, args) in tries {
        // Whatever else may be there by now is not ours to remove.
        match mounted_at(p) {
            Ok(Some(m)) if m.fsid == id => {}
            Ok(_) => return Ok(()),
            Err(e) => return Err(format!("macOS did not say what is mounted: {e}")),
        }
        let left = until.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            break;
        }
        let mut args: Vec<&std::ffi::OsStr> = args.iter().map(|a| a.as_ref()).collect();
        args.push(p.as_os_str());
        let from = std::time::Instant::now();
        let r = run_within(prog, &args, left.min(each)).await;
        let said = r.as_ref().err().map_or("done", String::as_str);
        tracing::debug!("{prog} {args:?}: {said} ({:.1?})", from.elapsed());
        if let Err(e) = r {
            last = e;
        }
    }
    // What counts is the mount table, not what a program said.
    match mounted_at(p) {
        Ok(Some(m)) if m.fsid == id => Err(last),
        Ok(_) => Ok(()),
        Err(e) => Err(format!("macOS did not say what is mounted: {e}")),
    }
}

impl Mount {
    /// Serve `vault` at `opts.mountpoint` (which must be empty or missing).
    pub async fn start(mut vault: Vault, opts: MountOptions) -> Result<Arc<Mount>> {
        let vault_dir = vault.dir().to_path_buf();
        if let Some(i) = control::running(&vault_dir) {
            return Err(Error::Invalid(format!(
                "this vault is already mounted at {} (pid {})",
                i.mountpoint.display(),
                i.pid
            )));
        }
        // The folder is ours from here on, or the start ends here. Nothing at it is touched
        // before that.
        let mp = resolved(&opts.mountpoint);
        let place = crate::place::take(&mp, &vault_dir)?;
        let there = mounted_at(&mp).map_err(|e| {
            Error::Invalid(format!(
                "macOS did not say whether something is mounted at {} ({e}); try again",
                mp.display()
            ))
        })?;
        if let Some(m) = there {
            if m.is_ours() {
                // No process holds the folder, so this was left behind by one that crashed. A
                // LockTight from before that lock says in its vault's folder where it is mounted.
                if let Some(i) = other_mount_at(&vault_dir, &mp) {
                    return Err(Error::Invalid(format!(
                        "another vault is open at {} (pid {}). Lock it first, or choose another \
                         folder",
                        mp.display(),
                        i.pid
                    )));
                }
                tracing::warn!("removing a leftover LockTight mount at {}", mp.display());
                let until = std::time::Instant::now() + LEFTOVER_LIMIT;
                let r = unmount_path(&mp, m.fsid, Unmount::Forced, LEFTOVER_LIMIT, until).await;
                r.map_err(|e| {
                    Error::Invalid(format!(
                        "a leftover LockTight mount at {} could not be removed ({e}); \
                         run `diskutil unmount force {}`",
                        mp.display(),
                        mp.display()
                    ))
                })?;
            } else {
                return Err(Error::Invalid(format!(
                    "something else ({} from {}) is already mounted at {}",
                    m.ty,
                    m.from,
                    mp.display()
                )));
            }
        }
        if mp.is_symlink() {
            return Err(Error::Invalid(format!(
                "{} is a link; choose the folder itself",
                mp.display()
            )));
        }
        if mp.exists() {
            if std::fs::read_dir(&mp)?.next().is_some() {
                return Err(Error::Invalid(format!(
                    "{} is not empty; choose an empty or new folder",
                    mp.display()
                )));
            }
        } else {
            std::fs::create_dir_all(&mp)?;
        }
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&mp, std::fs::Permissions::from_mode(0o700))?;
        }

        let fs = build_fs(&mut vault, &opts).await?;
        vault.follower = Some(follower(&fs));
        let (uid, _) = uid_gid();

        let export = hex::encode(locktight_core::crypto::random_array::<32>());
        let mut listener = NFSTcpListener::bind("127.0.0.1:0", NfsFs(fs.clone()))
            .await
            .map_err(Error::Io)?;
        listener.with_export_name(&export);
        listener.with_allowed_uid(uid);
        let port = listener.get_listen_port();
        let server = tokio::spawn(async move {
            if let Err(e) = listener.handle_forever().await {
                tracing::error!("NFS server stopped: {e}");
            }
        });

        let socket = control::socket_path(&vault_dir);
        let _ = std::fs::remove_file(&socket);
        raise_file_limit();
        let progress = vault.progress.clone();
        let info = (
            vault.pending_work()?,
            vault.writer_status()?.this_mac_writes,
            vault.kit_state(),
        );
        let job_speed = Arc::new(crate::speed::SpeedCell::new(opts.speed));
        let (id, key) = (vault.vault_id(), vault.sharing_key());
        let m = Arc::new(Mount {
            sharing: Sharing::new(fs.clone(), &vault_dir, id, key, can_write(&info)),
            fs,
            vault: VaultActor::spawn(vault, job_speed.clone())?,
            job_speed,
            progress,
            job: Mutex::new(None),
            last_job: Mutex::new(None),
            check_cancel: Arc::new(AtomicBool::new(false)),
            pending_upload: Preview::default(),
            vault_dir: vault_dir.clone(),
            place: Mutex::new(Some(place)),
            mountpoint: mp.clone(),
            socket: socket.clone(),
            port,
            export,
            nobrowse: opts.nobrowse,
            committing: AtomicBool::new(false),
            mounted: AtomicBool::new(false),
            fsid: Mutex::new(None),
            shutdown: tokio::sync::Notify::new(),
            unmount_takes_ms: AtomicU64::new(0),
            tasks: Mutex::new(vec![server]),
            info: Mutex::new(info),
        });
        m.mount_nfs().await?;
        m.start_control()?;
        m.start_background();
        let info = MountInfo {
            pid: std::process::id(),
            mountpoint: mp,
            socket,
            port,
            started: crate::fs::now().0,
        };
        std::fs::write(
            control::info_path(&vault_dir),
            serde_json::to_vec_pretty(&info)?,
        )?;
        m.sharing.unlocked().await;
        Ok(m)
    }

    fn mount_options(&self) -> String {
        let mut o = format!(
            "vers=3,tcp,port={p},mountport={p},soft,intr,timeo=100,retrans=12,locallocks,\
             rsize=1048576,wsize=1048576,dsize=65536,acregmin={min},acregmax={max},acdirmin={min},acdirmax={max}",
            p = self.port,
            min = ATTR_CACHE.0,
            max = ATTR_CACHE.1,
        );
        if self.nobrowse {
            o.push_str(",nobrowse");
        }
        o
    }

    async fn mount_nfs(&self) -> Result<()> {
        self.fs.open_mount_window(true);
        // Named mount first (Finder shows "LockTight"); `mount_nfs` if the kernel refuses it,
        // which works the same but shows the server as 127.0.0.1.
        let res = match self.mount_named().await {
            Ok(()) => Ok(()),
            Err(e) => {
                tracing::warn!("named NFS mount failed ({e}); using mount_nfs");
                self.mount_with_mount_nfs().await
            }
        };
        self.fs.open_mount_window(false);
        res?;
        let id = self.our_volume().ok().flatten();
        *self.fsid.lock().unwrap() = id;
        if let Some(id) = id {
            let at = self.mountpoint.clone();
            let there = move || matches!(mounted_at(&at), Ok(Some(m)) if m.fsid == id);
            self.fs.ask_about_writers(crate::writers::probe(id, there));
        }
        self.mounted.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// "Mounted from" as Finder shows it: server `LockTight`, volume named after the mount
    /// folder (`LockTight:/LockTight` for `~/LockTight`).
    fn display_from(&self) -> String {
        let vol = self
            .mountpoint
            .file_name()
            .map(|n| n.to_string_lossy().replace(['/', ':'], "-"))
            .unwrap_or_else(|| APP_NAME.to_string());
        format!("{APP_NAME}:/{vol}")
    }

    /// `mount(2)` with XDR arguments (see `nfs_args`). Runs on a blocking thread: the kernel
    /// calls back into this process's NFS server (MOUNT, then the root's attributes) before
    /// `mount` returns.
    async fn mount_named(&self) -> Result<()> {
        use crate::nfs_args::*;
        use std::os::unix::ffi::OsStrExt;
        let mut flags = MNT_NODEV | MNT_NOSUID;
        if self.nobrowse {
            flags |= MNT_DONTBROWSE;
        }
        let args = build(&Params {
            address: "127.0.0.1",
            port: self.port,
            export: &self.export,
            server_name: APP_NAME,
            mntfrom: &self.display_from(),
            mntflags: flags,
            read_size: 1 << 20,
            write_size: 1 << 20,
            readdir_size: 65536,
            attr_cache: ATTR_CACHE,
            timeo_tenths: 100,
            retrans: 12,
        });
        let dir = std::ffi::CString::new(self.mountpoint.as_os_str().as_bytes())
            .map_err(|_| Error::Invalid("mount folder path contains a NUL byte".into()))?;
        tokio::task::spawn_blocking(move || {
            let mut args = args;
            // SAFETY: both strings are NUL-terminated and `args` is a complete XDR buffer
            // that stays alive for the call; the kernel copies it in.
            let r = unsafe {
                libc::mount(
                    c"nfs".as_ptr(),
                    dir.as_ptr(),
                    flags as libc::c_int,
                    args.as_mut_ptr().cast(),
                )
            };
            if r == 0 {
                Ok(())
            } else {
                Err(Error::Io(std::io::Error::last_os_error()))
            }
        })
        .await
        .map_err(|e| Error::Backend(format!("mount thread: {e}")))?
    }

    async fn mount_with_mount_nfs(&self) -> Result<()> {
        let out = tokio::process::Command::new("/sbin/mount_nfs")
            .arg("-o")
            .arg(self.mount_options())
            .arg(format!("127.0.0.1:/{}", self.export))
            .arg(&self.mountpoint)
            .output()
            .await?;
        if !out.status.success() {
            return Err(Error::Backend(format!(
                "mount_nfs failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }

    /// The id of the LockTight volume at our folder. While we hold the folder's lock it is ours.
    fn our_volume(&self) -> std::io::Result<Option<[i32; 2]>> {
        let m = mounted_at(&self.mountpoint)?;
        Ok(m.filter(|m| m.is_ours()).map(|m| m.fsid))
    }

    /// Completes if this process failed inside: a request or a job ended half-way through a change
    /// of what it has in memory, so nothing in there can be trusted, and most requests get no
    /// further. What counts is on the disk, and is made to be found by the next start. So the
    /// process has to end, after [`Mount::abandon`].
    pub async fn broken(&self) {
        while !self.vault.has_stopped() && !self.fs.has_failed() {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// Take the volume away without touching anything else. Without a server, macOS and every
    /// program that uses the folder would wait for it for minutes.
    pub async fn abandon(&self) {
        self.sharing.kill();
        let id = *self.fsid.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(id) = id {
            let until = std::time::Instant::now() + UNMOUNT_LIMIT;
            let how = Unmount::Forced;
            if let Err(e) = unmount_path(&self.mountpoint, id, how, UNMOUNT_LIMIT, until).await {
                tracing::warn!("unmounting after an internal error: {e}");
            }
        }
        let _ = std::fs::remove_file(&self.socket);
        let _ = std::fs::remove_file(control::info_path(&self.vault_dir));
    }

    /// For tests: as if macOS needed this long before it lets go of the volume.
    pub fn pretend_slow_unmount(&self, d: Duration) {
        self.unmount_takes_ms
            .store(d.as_millis() as u64, Ordering::Relaxed);
    }

    /// Unmount within a set time (the NFS server keeps running until the kernel lets go).
    pub async fn unmount(&self, force: bool) -> Result<()> {
        if !self.mounted.load(Ordering::SeqCst) {
            return Ok(());
        }
        let pretend = self.unmount_takes_ms.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(pretend)).await;
        if let Err(e) = self.fs.settle_all().and_then(|()| self.fs.note_closed()) {
            tracing::warn!("saving staged changes: {e}");
        }
        let until = std::time::Instant::now() + UNMOUNT_LIMIT;
        // Finder's eject button may have unmounted it, and something else may be there now.
        let id = *self.fsid.lock().unwrap();
        let mut last = String::from("no time was left");
        for attempt in 0..2 {
            let how = if force && attempt == 1 {
                Unmount::Forced
            } else {
                Unmount::Normal
            };
            // The first try of a lock that will be forced leaves time for that.
            let first = std::time::Instant::now() + UNMOUNT_TRY;
            let until = if force && attempt == 0 {
                until.min(first)
            } else {
                until
            };
            let there = matches!(self.our_volume(), Ok(Some(at)) if Some(at) == id);
            let r = match id.map_or_else(|| self.our_volume(), |id| Ok(Some(id))) {
                Ok(Some(id)) => unmount_path(&self.mountpoint, id, how, UNMOUNT_TRY, until).await,
                Ok(None) => Ok(()),
                Err(e) => Err(format!("macOS did not say what is mounted: {e}")),
            };
            match r {
                Ok(()) => {
                    // macOS refuses that while a file is open.
                    if there && matches!(how, Unmount::Normal) {
                        self.fs.all_closed().unwrap_or_else(|e| {
                            tracing::warn!("saving staged changes: {e}");
                        });
                    }
                    self.mounted.store(false, Ordering::SeqCst);
                    return Ok(());
                }
                Err(e) => last = e,
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        Err(Error::Backend(format!(
            "could not unmount {} ({last}); close files that are open there and try again",
            self.mountpoint.display()
        )))
    }

    /// Unmount and stop everything. Without `force`, an error means that the vault is still open.
    ///
    /// With `force` everything stops, whatever macOS does with the volume, so that this process
    /// can end and the keys go with it. If macOS still lists the volume, the reason is returned:
    /// it is empty, and the next unlock removes it.
    ///
    /// Local Sharing ends in every case. If the vault stays open, the caller decides whether it
    /// comes back ([`Sharing::unlocked`]).
    pub async fn stop(&self, force: bool) -> Result<Option<String>> {
        if force {
            self.end_upload();
        }
        self.sharing.locked().await;
        let left = match self.unmount(force).await {
            Ok(()) => None,
            Err(e) if force => Some(e.to_string()),
            Err(e) => return Err(e),
        };
        // An upload still running or paused (the app quit) ends properly, so what it sent is
        // removed now and not left for Clean Up. One that is publishing its list of files gets the
        // time for it, or the next start would ask about an unfinished upload.
        let c = &self.progress.control;
        if c.stop() || c.is_stopping() || c.is_finishing() {
            let until = std::time::Instant::now() + Duration::from_secs(10);
            while self.job.lock().unwrap().is_some() && std::time::Instant::now() < until {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        for t in self.tasks.lock().unwrap().drain(..) {
            t.abort();
        }
        let _ = std::fs::remove_file(&self.socket);
        let _ = std::fs::remove_file(control::info_path(&self.vault_dir));
        // What was written while unmounting, too.
        if let Err(e) = self.fs.settle_all() {
            tracing::warn!("saving staged changes: {e}");
        }
        self.fs.keep_copy(true);
        self.place.lock().unwrap().take();
        Ok(left)
    }

    /// Stop an upload, for a process that ends whatever macOS does with the volume. This comes
    /// before unmounting, which can take macOS many seconds while another network volume hangs: the
    /// upload would go on in that time. Its last step cannot be stopped, and [`Mount::stop`] waits
    /// for that.
    pub fn end_upload(&self) {
        self.progress.control.stop();
    }

    fn start_background(self: &Arc<Self>) {
        self.fs.newer_lists_are_looked_for();
        let me = self.clone();
        let lists = tokio::spawn(async move {
            loop {
                me.fs.newer_list_wanted().await;
                me.look_for_newer_list().await;
                me.fs.looked_for_newer_list();
            }
        });
        let me = self.clone();
        let cache = tokio::spawn(async move {
            let fs = me.fs.clone();
            let _ = tokio::task::spawn_blocking(move || fs.check_cache()).await;
            me.fs.vault_changed();
        });
        let me = self.clone();
        let flush = tokio::spawn(async move {
            let mut last = std::collections::HashMap::new();
            let mut asked = (Vec::new(), 0u32);
            // How many rounds nothing has changed.
            let mut quiet = (0u64, 0u32);
            let mut awake = None;
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                awake = match me.fs.store.activity.moving() {
                    true => awake.or_else(|| Some(locktight_core::power::stay_awake())),
                    false => None,
                };
                let fs = me.fs.clone();
                let r = tokio::task::spawn_blocking(move || {
                    let flushed = fs.st.lock().unwrap().ov.flush();
                    let settled = fs.settle_idle(&mut last);
                    // Asking macOS about open files takes a moment, so an app that keeps one open
                    // for long is asked about less often.
                    let open = fs.st.lock().unwrap().ov.unfinished_here();
                    let mut closed = Ok(());
                    if !open.is_empty() && (open != asked.0 || asked.1.is_multiple_of(5)) {
                        closed = fs.note_closed();
                    }
                    asked = (open, asked.1.wrapping_add(1));
                    let durable = fs.st.lock().unwrap().ov.make_durable();
                    fs.keep_copy(false);
                    let now = fs.st.lock().unwrap().ov.generation();
                    quiet = (now, if now == quiet.0 { quiet.1 + 1 } else { 0 });
                    if quiet.1 == 5 {
                        fs.settle_pins();
                    }
                    let all = flushed.and(settled).and(closed).and(durable);
                    ((last, asked, quiet), all)
                })
                .await;
                match r {
                    Ok((l, r)) => {
                        (last, asked, quiet) = l;
                        if let Err(e) = r {
                            tracing::warn!("saving staged changes: {e}");
                        }
                    }
                    Err(_) => (last, asked, quiet) = Default::default(),
                }
            }
        });
        let me = self.clone();
        let maint = tokio::spawn(async move {
            let mut since_sync = Duration::ZERO;
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                since_sync += Duration::from_secs(60);
                let store = me.fs.store.clone();
                if !store.is_slow() {
                    store.ram.release_if_idle(RAM_IDLE);
                }
                let pc = store.pages.clone();
                let idle = (!store.is_slow()).then_some(SSD_IDLE);
                let _ = tokio::task::spawn_blocking(move || pc.evict(idle)).await;
                me.note_last_upload().await;
                if since_sync >= AUTO_SYNC && !me.committing.load(Ordering::SeqCst) {
                    since_sync = Duration::ZERO;
                    if let Err(e) = me.sync().await {
                        tracing::warn!("background sync: {e}");
                    } else if me.fs.offline_problem().is_some() {
                        // There is a connection now, or room.
                        me.fs.repin_background();
                    }
                }
            }
        });
        let sharing = tokio::spawn(self.sharing.clone().keep());
        self.tasks
            .lock()
            .unwrap()
            .extend([flush, maint, cache, lists, sharing]);
    }

    pub fn status(&self) -> Status {
        let disk = self.fs.disk_room();
        let st = self.fs.st.lock().unwrap();
        let waiting = st.waiting();
        // Each lock is taken and released in its own statement: a guard used inside the
        // struct literal below would live to its end and deadlock `job_view`.
        let job = self.job_view();
        let last_job = self.last_job.lock().unwrap().clone();
        let (pending, this_mac_writes, kit) = self.info.lock().unwrap().clone();
        Status {
            mountpoint: self.mountpoint.clone(),
            mode: self.fs.store.speed().as_str(),
            downloads_at_once: self.fs.store.speed().downloads(),
            uploads_at_once: self.job_speed.get().uploads(),
            zip_folders: self.fs.zip_folders.load(Ordering::Relaxed),
            vault_version: st.cat.meta_u64("snapshot_version").unwrap_or(0),
            staged_items: waiting.items,
            staged_bytes: st.ov.staged_bytes(),
            last_change: waiting.last_change,
            incomplete_items: st.ov.incomplete().len(),
            notes: st.ov.notes().to_vec(),
            local_only_items: waiting.local,
            committing: job.as_ref().is_some_and(|j| j.kind == "commit"),
            job,
            last_job,
            ram: self.fs.store.ram.stats(),
            ssd: self.fs.store.pages.stats(),
            transfer: self.fs.store.stats(),
            pending,
            this_mac_writes,
            kit,
            signed_out_since: locktight_core::backend::signed_out_since(),
            disk,
            offline_problem: self.fs.offline_problem(),
            in_use: self.fs.store.activity.in_use(),
            sharing: self.sharing.summary(),
        }
    }

    /// Re-read what the status shows about pending work and write access.
    async fn refresh_info(&self) {
        let r = self
            .vault
            .run(|v| {
                Box::pin(async move {
                    let writes = v.writer_status()?.this_mac_writes;
                    let info = (v.pending_work()?, writes, v.kit_state());
                    Ok((info, v.take_notes()))
                })
            })
            .await;
        if let Ok((i, notes)) = r {
            self.sharing.set_writable(can_write(&i));
            *self.info.lock().unwrap() = i;
            for n in notes {
                if let Err(e) = self.fs.st.lock().unwrap().ov.add_note(n) {
                    tracing::warn!("keeping a note: {e}");
                }
            }
        }
    }

    /// Pull changes other Macs committed.
    pub async fn sync(&self) -> Result<serde_json::Value> {
        if self.committing.load(Ordering::SeqCst) {
            return Err(self.busy());
        }
        let fs = self.fs.clone();
        // A sync runs every 10 minutes anyway, so it does not wait for a lost connection: it would
        // hold up the jobs queued behind it.
        let (out, notes, changed) = self
            .vault
            .run(move |v| {
                Box::pin(async move { without_patience(v, async |v| take_in(v, &fs).await).await })
            })
            .await?;
        if changed {
            self.fs.vault_changed();
        }
        self.refresh_info().await;
        Ok(serde_json::json!({ "outcome": out, "notes": notes }))
    }

    /// The data of a file is gone from storage. Another Mac may have moved it since the last sync.
    async fn look_for_newer_list(&self) {
        let wanted = &self.progress.newer_list_wanted;
        let checks = || matches!(&*self.job.lock().unwrap(), Some((job, _)) if job == "check");
        wanted.store(true, Ordering::SeqCst);
        // A check has the vault for hours. It looks for the list itself.
        while checks() && wanted.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        if !wanted.swap(false, Ordering::SeqCst) || self.committing.load(Ordering::SeqCst) {
            return;
        }
        let looked = self
            .vault
            .run(|v| Box::pin(without_patience(v, async |v| v.look_for_newer_list().await)));
        if let Err(e) = looked.await {
            tracing::info!("looking for a newer file list: {e}");
        }
        self.refresh_info().await;
    }

    /// The Pre-Flight Diff of everything staged.
    pub async fn changes(&self, scheduled: bool) -> Result<Prepared> {
        self.note_last_upload().await;
        preview_for(&self.fs, scheduled)
    }

    /// If an upload ended while this Mac's disk had no room to note that, the folder still shows
    /// the state before it. Try again.
    async fn note_last_upload(&self) {
        let waits = self.fs.st.lock().unwrap().unnoted.is_some();
        if !waits || self.committing.load(Ordering::SeqCst) {
            return;
        }
        let fs = self.fs.clone();
        let done = self.vault.run(move |v| {
            Box::pin(async move {
                show_newer_vault(v, &fs, false).await;
                Ok(())
            })
        });
        if done.await.is_ok() {
            self.fs.vault_changed();
        }
    }

    /// The person has seen the status's notes.
    pub fn clear_notes(&self) -> Result<()> {
        self.fs.st.lock().unwrap().ov.clear_notes()
    }

    /// Keep a held item as it is: it can be uploaded again after this.
    pub fn keep_incomplete(&self, path: &str) -> Result<serde_json::Value> {
        self.refuse_if_busy()?;
        let bytes = self.fs.keep_incomplete(path)?;
        Ok(serde_json::json!({ "path": path, "bytes": bytes }))
    }

    pub async fn commit(&self, token: Option<u64>, limit: Option<usize>) -> Result<CommitReport> {
        self.begin_job("commit")?;
        let r = self.commit_inner(token, limit).await;
        let data = r
            .as_ref()
            .ok()
            .and_then(|c| serde_json::to_value(c).ok())
            .unwrap_or_default();
        self.end_job("commit", &r, data);
        if r.is_ok() {
            self.fs.vault_changed();
        }
        self.refresh_info().await;
        r
    }

    // ---- vault jobs: one at a time, shown in `Status` with live progress -------------------

    /// The job that runs, in words.
    fn what_runs(&self) -> &'static str {
        let job = self.job.lock().unwrap();
        match job.as_ref().map(|(kind, _)| kind.as_str()) {
            Some("upload" | "commit" | "resume") => "an upload",
            Some("cleanup") => "a cleanup",
            Some("check") => "a check",
            Some("repair") => "a repair",
            _ => "another job",
        }
    }

    fn busy(&self) -> Error {
        let what = self.what_runs();
        Error::Invalid(format!("{what} is running; try again when it is done"))
    }

    fn begin_job(&self, kind: &str) -> Result<()> {
        if self.committing.swap(true, Ordering::SeqCst) {
            return Err(self.busy());
        }
        self.progress.reset();
        self.progress.set_phase(kind);
        if matches!(kind, "upload" | "commit") {
            self.progress.control.open();
        }
        *self.job.lock().unwrap() = Some((kind.to_string(), crate::fs::now().0));
        Ok(())
    }

    fn end_job<T>(&self, kind: &str, r: &Result<T>, data: serde_json::Value) {
        let stopped = self.progress.control.is_stopping() && matches!(r, Err(Error::Cancelled));
        self.progress.control.end();
        if let Err(e) = r
            && !stopped
        {
            tracing::warn!(kind = %format!("{kind}: {}", e.kind()), "{kind}: {e}");
        }
        *self.last_job.lock().unwrap() = Some(JobResult {
            kind: kind.to_string(),
            ok: r.is_ok(),
            stopped,
            message: match r {
                Ok(_) => String::new(),
                Err(_) if stopped && kind == "upload" => {
                    "Stopped. Nothing from this upload was added to the vault.".into()
                }
                Err(_) if stopped => "Stopped. Nothing was changed in the vault. All your changes \
                     are still on this Mac, waiting to be uploaded."
                    .into(),
                Err(e) => e.to_string(),
            },
            finished: crate::fs::now().0,
            data,
        });
        *self.job.lock().unwrap() = None;
        self.committing.store(false, Ordering::SeqCst);
    }

    fn job_view(&self) -> Option<JobView> {
        let (kind, started) = self.job.lock().unwrap().clone()?;
        let p = &self.progress;
        let c = &p.control;
        let paused = c.is_paused();
        Some(JobView {
            can_pause: c.is_open() && !c.is_stopping(),
            pausing: (kind == "check" && self.check_cancel.load(Ordering::Relaxed))
                || (c.pause_requested() && !paused),
            paused,
            stopping: c.is_stopping(),
            kind,
            started,
            phase: p.phase(),
            bytes_read: Progress::get(&p.bytes_read),
            bytes_uploaded: Progress::get(&p.bytes_uploaded),
            bytes_downloaded: Progress::get(&p.bytes_downloaded),
            total_bytes: Progress::get(&p.total_bytes),
            files_done: Progress::get(&p.files_done),
            total_files: Progress::get(&p.total_files),
            offline_since: locktight_core::backend::offline_since(),
            needs_sign_in: c.is_open() && locktight_core::backend::signed_out_since().is_some(),
        })
    }

    /// Run `f` on the vault in the background as job `kind`; its result becomes `last_job`.
    fn spawn_job<F>(self: &Arc<Self>, kind: &'static str, f: F) -> Result<()>
    where
        F: for<'a> FnOnce(
                &'a mut Vault,
                Arc<MountFs>,
            )
                -> futures::future::LocalBoxFuture<'a, Result<serde_json::Value>>
            + Send
            + 'static,
    {
        self.begin_job(kind)?;
        let me = self.clone();
        let fs = self.fs.clone();
        tokio::spawn(async move {
            let r = me
                .vault
                .run(move |v| {
                    Box::pin(async move {
                        let r = f(&mut *v, fs.clone()).await;
                        if r.is_err() {
                            show_what_was_done(v, &fs).await;
                        }
                        r
                    })
                })
                .await;
            match &r {
                Ok(data) => me.end_job(kind, &r, data.clone()),
                Err(_) => me.end_job(kind, &r, serde_json::Value::Null),
            }
            // Also a job that failed may have made a new version.
            if kind != "check" {
                me.fs.vault_changed();
            }
            me.refresh_info().await;
        });
        Ok(())
    }

    /// Pause, continue or stop the running upload.
    fn steer_upload(&self, req: &Request) -> Result<serde_json::Value> {
        let c = &self.progress.control;
        let done = match req {
            Request::UploadPause => c.pause(),
            Request::UploadResume => c.resume(),
            _ => c.stop(),
        };
        if !done {
            return Err(Error::Invalid(if c.is_stopping() {
                "the upload is already stopping".into()
            } else if self.job.lock().unwrap().is_some() {
                "this can no longer be paused or stopped: it is almost done".into()
            } else {
                "no upload is running".into()
            }));
        }
        Ok(serde_json::json!({ "job": self.job_view() }))
    }

    /// Preview Resume Upload. Reads storage; may adopt another Mac's newer catalog (then the
    /// Finder view is refreshed too).
    pub async fn resume_plan(&self) -> Result<serde_json::Value> {
        let fs = self.fs.clone();
        let plan = self
            .vault
            .run(move |v| {
                Box::pin(async move {
                    let before = v.commit_id()?;
                    let plan = v.plan_resume().await?;
                    if v.commit_id()? != before {
                        refresh(v, &fs, true).await?;
                    }
                    Ok(plan)
                })
            })
            .await?;
        self.refresh_info().await;
        Ok(serde_json::json!({
            "token": plan.token,
            "empty": plan.is_empty(),
            "publish_version": plan.publish_version,
            "remote_version": plan.remote_version,
            "removals": plan.removals,
            "removal_bytes": plan.removal_bytes,
            "summary": plan.changes.summary(),
            "diff": plan.changes.render(200),
            "changes": plan.changes,
        }))
    }

    /// Run the resume previewed by `resume_plan` (in the background).
    pub fn resume(self: &Arc<Self>, token: u64) -> Result<serde_json::Value> {
        self.spawn_job("resume", move |v, fs| {
            Box::pin(async move {
                let rep = v.execute_resume(token).await?;
                refresh(v, &fs, false).await?;
                Ok(serde_json::to_value(rep)?)
            })
        })?;
        Ok(serde_json::json!({ "started": true }))
    }

    pub async fn takeover_plan(&self) -> Result<serde_json::Value> {
        let fs = self.fs.clone();
        let plan = self
            .vault
            .run(move |v| {
                Box::pin(async move {
                    let before = v.commit_id()?;
                    let plan = v.plan_takeover().await?;
                    if v.commit_id()? != before {
                        refresh(v, &fs, true).await?;
                    }
                    Ok(plan)
                })
            })
            .await?;
        self.refresh_info().await;
        Ok(serde_json::to_value(plan)?)
    }

    pub fn take_over(
        self: &Arc<Self>,
        token: u64,
        other_mac_stopped: bool,
    ) -> Result<serde_json::Value> {
        self.spawn_job("takeover", move |v, fs| {
            Box::pin(async move {
                let version = v.take_over_writer(token, other_mac_stopped).await?;
                refresh(v, &fs, false).await?;
                Ok(serde_json::json!({ "version": version }))
            })
        })?;
        Ok(serde_json::json!({ "started": true }))
    }

    pub async fn catalog_recovery_plan(&self) -> Result<serde_json::Value> {
        let plan = self
            .vault
            .run(|v| Box::pin(async move { v.plan_catalog_recovery().await }))
            .await?;
        Ok(serde_json::to_value(plan)?)
    }

    pub fn catalog_recovery(self: &Arc<Self>, token: u64) -> Result<serde_json::Value> {
        self.spawn_job("catalog-recovery", move |v, fs| {
            Box::pin(async move {
                let version = v.recover_catalog_from_local(token).await?;
                refresh(v, &fs, false).await?;
                Ok(serde_json::json!({ "version": version }))
            })
        })?;
        Ok(serde_json::json!({ "started": true }))
    }

    fn refuse_if_staged(&self, what: &str) -> Result<()> {
        let s = self.status();
        if s.staged_items > 0 {
            return Err(Error::Invalid(format!(
                "commit or discard the {} change(s) made in Finder before {what}",
                s.staged_items
            )));
        }
        Ok(())
    }

    /// Plan copying files from this Mac straight into the vault (no staging on this Mac).
    pub async fn upload_plan(
        &self,
        paths: Vec<PathBuf>,
        dest: String,
    ) -> Result<serde_json::Value> {
        self.refuse_if_staged("uploading")?;
        // From here on the preview that is on the screen is an old one, whatever comes next.
        self.pending_upload.clear();
        let plan = self
            .vault
            .run(move |v| {
                Box::pin(async move {
                    let mut plan = v.plan_put(&paths, &dest)?;
                    let bytes = plan.upload_bytes();
                    v.note_unknown_room(&mut plan.changes, bytes).await;
                    Ok(plan)
                })
            })
            .await?;
        let mut out = serde_json::json!({
            "empty": plan.changes.is_empty(),
            "summary": plan.changes.summary(),
            "diff": plan.changes.render(200),
            "changes": plan.changes,
        });
        out["token"] = self.pending_upload.show(plan).into();
        Ok(out)
    }

    /// Start the upload previewed by `upload_plan` with this token.
    pub fn upload(self: &Arc<Self>, token: u64) -> Result<serde_json::Value> {
        self.refuse_if_staged("uploading")?;
        self.refuse_if_busy()?;
        let plan = self.pending_upload.approve(token)?;
        self.spawn_job("upload", move |v, fs| {
            Box::pin(async move {
                let r = v.execute_put(plan).await?;
                refresh(v, &fs, false).await?;
                Ok(serde_json::json!({
                    "left_out": r.left_out,
                    "files": r.files,
                    "bytes_in": r.bytes_in,
                    "bytes_stored": r.bytes_stored,
                    "blobs_written": r.blobs_written,
                    "version": r.version,
                }))
            })
        })?;
        Ok(serde_json::json!({ "started": true }))
    }

    pub async fn check_plan(
        &self,
        sample: Option<f64>,
        restart: bool,
    ) -> Result<serde_json::Value> {
        if self.committing.load(Ordering::SeqCst) {
            return Err(self.busy());
        }
        let opts = locktight_core::check::CheckOptions {
            sample,
            max_rate: None,
            restart,
        };
        self.vault
            .run(move |v| {
                Box::pin(async move {
                    let p = v.plan_check(&opts)?;
                    Ok(serde_json::json!({
                        "notice": p.notice(),
                        "resuming": p.resuming,
                        "objects_total": p.objects_total,
                        "objects_remaining": p.objects_remaining,
                        "bytes_remaining": p.bytes_remaining,
                        "est_secs": p.est_secs,
                        "discards": p.discards,
                    }))
                })
            })
            .await
    }

    /// Start (or continue) the Full Check in the background; `check_pause` stops it with its
    /// progress saved.
    pub fn check_start(
        self: &Arc<Self>,
        sample: Option<f64>,
        max_rate: Option<u64>,
        restart: bool,
    ) -> Result<serde_json::Value> {
        let cancel = self.check_cancel.clone();
        cancel.store(false, Ordering::SeqCst);
        let opts = locktight_core::check::CheckOptions {
            sample,
            max_rate,
            restart,
        };
        self.spawn_job("check", move |v, _fs| {
            Box::pin(async move {
                let (finished, report) = match v.check(&opts, cancel).await? {
                    locktight_core::check::CheckOutcome::Finished(r) => (true, r),
                    locktight_core::check::CheckOutcome::Paused(r) => (false, r),
                };
                Ok(serde_json::json!({
                    "finished": finished,
                    "clean": finished && report.is_clean(),
                    "report": report,
                }))
            })
        })?;
        Ok(serde_json::json!({ "started": true }))
    }

    pub fn check_pause(&self) -> Result<serde_json::Value> {
        let running = self
            .job
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|(k, _)| k == "check");
        if !running {
            return Err(Error::Invalid("no check is running".into()));
        }
        self.check_cancel.store(true, Ordering::SeqCst);
        Ok(serde_json::json!({ "pausing": true }))
    }

    fn refuse_if_busy(&self) -> Result<()> {
        if self.committing.load(Ordering::SeqCst) {
            return Err(self.busy());
        }
        Ok(())
    }

    /// Clean Up preview: what `gc` would remove for good, and (with `repack`) what `defrag`
    /// would rewrite after that. The token covers both. The repacking is planned again when it
    /// runs, after the removal, and is left out if it is other work than this.
    pub async fn cleanup_plan(
        &self,
        older_than_days: Option<u64>,
        repack: bool,
    ) -> Result<serde_json::Value> {
        self.refuse_if_busy()?;
        self.refuse_if_staged("cleaning up")?;
        self.vault
            .run(move |v| Box::pin(preview_cleanup(v, older_than_days, repack)))
            .await
    }

    pub fn cleanup(
        self: &Arc<Self>,
        token: u64,
        older_than_days: Option<u64>,
        repack: bool,
    ) -> Result<serde_json::Value> {
        self.refuse_if_staged("cleaning up")?;
        self.spawn_job("cleanup", move |v, fs| {
            Box::pin(async move {
                let done = run_cleanup(v, token, older_than_days, repack).await?;
                refresh(v, &fs, false).await?;
                Ok(done)
            })
        })?;
        Ok(serde_json::json!({ "started": true }))
    }

    /// Deleted files and folders that can still be restored, newest first.
    pub async fn deleted(&self) -> Result<serde_json::Value> {
        self.refuse_if_busy()?;
        self.vault
            .run(|v| {
                Box::pin(async move { Ok(serde_json::json!({ "items": v.deleted_items(1000)? })) })
            })
            .await
    }

    /// Restore a deleted file or folder; Finder shows it again at once.
    pub async fn restore(&self, req: Request) -> Result<serde_json::Value> {
        self.refuse_if_busy()?;
        self.refuse_if_staged("restoring")?;
        let fs = self.fs.clone();
        self.vault
            .run(move |v| {
                Box::pin(async move {
                    let restored = restore_deleted(v, req).await?;
                    refresh(v, &fs, false).await?;
                    Ok(restored)
                })
            })
            .await
    }

    /// Every file in the LockTight folder as Google sees it (name and size), and what each one
    /// is responsible for, worked out here with the vault's keys.
    pub async fn inspect(&self) -> Result<serde_json::Value> {
        self.refuse_if_busy()?;
        self.vault
            .run(|v| {
                Box::pin(async move {
                    let items = v.inspect_entries().await?;
                    Ok(serde_json::json!({ "service": v.backend().describe(), "items": items }))
                })
            })
            .await
    }

    /// Parity settings and how much is protected; with `set`, change them first.
    pub async fn parity(&self, set: Option<String>) -> Result<serde_json::Value> {
        self.refuse_if_busy()?;
        let parsed = set.as_deref().map(parse_parity).transpose()?;
        self.vault
            .run(move |v| {
                Box::pin(async move {
                    if let Some((k, m)) = parsed {
                        v.set_parity(k, m).await?;
                    }
                    let p = v.parity_status()?;
                    Ok(serde_json::json!({
                        "k": p.k,
                        "m": p.m,
                        "stripes": p.stripes,
                        "protected_blobs": p.protected_blobs,
                        "parity_objects": p.parity_objects,
                        "unprotected_sealed": p.unprotected_sealed,
                    }))
                })
            })
            .await
    }

    /// Name the vault. The name is encrypted in the catalog like every file name.
    pub async fn set_name(&self, name: String) -> Result<serde_json::Value> {
        self.refuse_if_busy()?;
        self.vault
            .run(move |v| {
                Box::pin(async move {
                    v.set_name(&name).await?;
                    Ok(serde_json::json!({ "name": v.name()? }))
                })
            })
            .await
    }

    /// Someone shows that they have the vault's recovery words, while the vault is open.
    pub async fn confirm_kit(&self, words: Zeroizing<String>) -> Result<serde_json::Value> {
        self.refuse_if_busy()?;
        let fs = self.fs.clone();
        self.vault
            .run(move |v| {
                Box::pin(async move {
                    let r = confirm_words(v, &words).await;
                    show_newer_vault(v, &fs, true).await;
                    r
                })
            })
            .await
    }

    /// New recovery words, because nobody has the ones of this vault. The answer holds the words:
    /// it goes to the app over the private socket and is kept nowhere.
    pub async fn new_kit(&self) -> Result<serde_json::Value> {
        self.refuse_if_busy()?;
        let fs = self.fs.clone();
        self.vault
            .run(move |v| {
                Box::pin(async move {
                    // This writes to the vault's list of kits.
                    let seed = v.new_recovery_kit(true).await;
                    show_newer_vault(v, &fs, true).await;
                    let words = seed?.to_words();
                    let id = hex::encode(v.vault_id());
                    let kit = locktight_core::kit::kit_text(&words, &id, crate::fs::now().0);
                    Ok(serde_json::json!({
                        "vault_id": id,
                        "words": words.as_str(),
                        "kit_text": kit.as_str(),
                        "version": v.version(),
                        "kit": v.kit_state(),
                    }))
                })
            })
            .await
    }

    /// Change this Mac's passphrase after checking the current one.
    pub async fn passwd(&self, current: String, new: String) -> Result<serde_json::Value> {
        self.vault
            .run(move |v| {
                Box::pin(async move {
                    v.change_passphrase_checked(current.as_bytes(), &new)?;
                    Ok(serde_json::json!({ "changed": true }))
                })
            })
            .await
    }

    /// The storage overview, counting the changes waiting to upload.
    pub async fn storage(&self) -> Result<serde_json::Value> {
        if self.committing.load(Ordering::SeqCst) {
            return Err(self.busy());
        }
        let pending = self.fs.st.lock().unwrap().ov.staged_bytes();
        self.vault
            .run(move |v| {
                Box::pin(async move { Ok(serde_json::to_value(v.storage(pending).await?)?) })
            })
            .await
    }

    pub async fn repair_plan(&self) -> Result<serde_json::Value> {
        if self.committing.load(Ordering::SeqCst) {
            return Err(self.busy());
        }
        self.vault
            .run(move |v| {
                Box::pin(async move {
                    let (p, token) = plan_repair(v).await?;
                    Ok(serde_json::json!({
                        "token": token,
                        "empty": p.is_empty(),
                        "summary": p.changes.summary(),
                        "diff": p.changes.render(200),
                        "download_bytes": p.download_bytes,
                        "upload_bytes": p.upload_bytes,
                        "unrepairable": unrepairable_json(&p.unrepairable),
                    }))
                })
            })
            .await
    }

    pub fn repair(self: &Arc<Self>, token: u64) -> Result<serde_json::Value> {
        self.spawn_job("repair", move |v, fs| {
            Box::pin(async move {
                let (plan, now) = plan_repair(v).await?;
                if now != token {
                    return Err(Error::Stale(
                        "what needs repairing changed since the preview; review it again".into(),
                    ));
                }
                let r = v.execute_repair(plan).await?;
                refresh(v, &fs, false).await?;
                Ok(serde_json::json!({
                    "blobs_rebuilt": r.blobs_rebuilt,
                    "parity_rebuilt": r.parity_rebuilt,
                    "files_verified": r.files_verified,
                    "control_fixed": r.control_fixed,
                    "version": r.version,
                    "failed": unrepairable_json(&r.failed),
                }))
            })
        })?;
        Ok(serde_json::json!({ "started": true }))
    }

    async fn commit_inner(&self, token: Option<u64>, limit: Option<usize>) -> Result<CommitReport> {
        let fs = self.fs.clone();
        let work = self.vault_dir.join("stage").join("commit");
        self.vault
            .run(move |v| Box::pin(commit_staged(v, fs, work, token, limit)))
            .await
    }

    pub fn discard(&self, path: Option<&str>) -> Result<usize> {
        self.fs.discard(path)
    }

    /// Switch the internet speed mode: Finder reads follow at once; uploads, restores and checks
    /// from the next one.
    pub fn set_speed(&self, s: crate::speed::Speed) {
        self.fs.store.set_speed(s);
        self.job_speed.set(s);
    }

    pub async fn pin(&self, path: &str) -> Result<serde_json::Value> {
        self.fs.pin(path).await
    }

    pub async fn unpin(&self, path: &str) -> Result<serde_json::Value> {
        self.fs.unpin(path).await
    }

    fn start_control(self: &Arc<Self>) -> Result<()> {
        let listener = tokio::net::UnixListener::bind(&self.socket)?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.socket, std::fs::Permissions::from_mode(0o600))?;
        }
        let me = self.clone();
        let (my_uid, _) = uid_gid();
        let t = tokio::spawn(async move {
            loop {
                let stream = match listener.accept().await {
                    Ok((s, _)) => s,
                    Err(e) => {
                        tracing::warn!("control socket: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                match stream.peer_cred() {
                    Ok(c) if c.uid() == my_uid => {}
                    Ok(_) => {
                        tracing::warn!("refused a control connection from another user");
                        continue;
                    }
                    // Closed again already: somebody only looked if this is running.
                    Err(e) => {
                        tracing::debug!("a control connection without a user: {e}");
                        continue;
                    }
                }
                let me = me.clone();
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut lines = BufReader::new(r).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let resp = match serde_json::from_str::<Request>(&line) {
                            Ok(req) => me.handle(req).await,
                            Err(e) => Response {
                                ok: false,
                                error: Some(format!("bad request: {e}")),
                                data: serde_json::Value::Null,
                            },
                        };
                        let mut out = serde_json::to_vec(&resp).unwrap_or_default();
                        out.push(b'\n');
                        if w.write_all(&out).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        self.tasks.lock().unwrap().push(t);
        Ok(())
    }

    async fn handle(self: &Arc<Self>, req: Request) -> Response {
        let r: Result<serde_json::Value> = async {
            Ok(match req {
                Request::Status => serde_json::to_value(self.status())?,
                Request::Changes { scheduled } => {
                    let p = self.changes(scheduled).await?;
                    serde_json::json!({
                        "token": p.token,
                        "empty": p.is_empty(),
                        "summary": p.changes.summary(),
                        "diff": p.changes.render(200),
                        "being_saved": p.being_saved(),
                        "waiting": p.waiting,
                        "last_change": p.last_change,
                        "changes": p.changes,
                    })
                }
                Request::Commit {
                    token,
                    background: false,
                    scheduled,
                    max_replaced_or_deleted: max,
                } => {
                    let limit = control::scheduled_limit(scheduled, max);
                    serde_json::to_value(self.commit(token, limit).await?)?
                }
                Request::Commit {
                    token,
                    background: true,
                    scheduled,
                    max_replaced_or_deleted: max,
                } => {
                    let limit = control::scheduled_limit(scheduled, max);
                    let fs = self.fs.clone();
                    let work = self.vault_dir.join("stage").join("commit");
                    self.spawn_job("commit", move |v, _| {
                        Box::pin(async move {
                            Ok(serde_json::to_value(
                                commit_staged(v, fs, work, token, limit).await?,
                            )?)
                        })
                    })?;
                    serde_json::json!({ "started": true })
                }
                Request::UploadPlan { paths, dest } => self.upload_plan(paths, dest).await?,
                Request::Upload { token } => self.upload(token)?,
                Request::UploadPause | Request::UploadResume | Request::UploadStop => {
                    self.steer_upload(&req)?
                }
                Request::CheckPlan { sample, restart } => self.check_plan(sample, restart).await?,
                Request::CheckStart {
                    sample,
                    max_rate,
                    restart,
                } => self.check_start(sample, max_rate, restart)?,
                Request::CheckPause => self.check_pause()?,
                Request::Storage => self.storage().await?,
                Request::CleanupPlan {
                    older_than_days,
                    repack,
                } => self.cleanup_plan(older_than_days, repack).await?,
                Request::Cleanup {
                    token,
                    older_than_days,
                    repack,
                } => self.cleanup(token, older_than_days, repack)?,
                Request::Deleted => self.deleted().await?,
                req @ Request::Restore { .. } => self.restore(req).await?,
                Request::Inspect => self.inspect().await?,
                Request::Parity { set } => self.parity(set).await?,
                Request::Name { set } => self.set_name(set).await?,
                Request::Passwd { current, new } => self.passwd(current, new).await?,
                Request::ConfirmKit { words } => {
                    let r = self.confirm_kit(Zeroizing::new(words)).await;
                    self.refresh_info().await;
                    r?
                }
                Request::NewKit => self.new_kit().await?,
                Request::ResumePlan => self.resume_plan().await?,
                Request::Resume { token } => self.resume(token)?,
                Request::TakeoverPlan => self.takeover_plan().await?,
                Request::TakeOver {
                    token,
                    other_mac_stopped,
                } => self.take_over(token, other_mac_stopped)?,
                Request::CatalogRecoveryPlan => self.catalog_recovery_plan().await?,
                Request::CatalogRecovery { token } => self.catalog_recovery(token)?,
                Request::RepairPlan => self.repair_plan().await?,
                Request::Repair { token } => self.repair(token)?,
                Request::KeepIncomplete { path } => self.keep_incomplete(&path)?,
                Request::ClearNotes => {
                    self.clear_notes()?;
                    serde_json::json!({})
                }
                Request::Discard { path } => {
                    serde_json::json!({ "discarded": self.discard(path.as_deref())? })
                }
                Request::Pin {
                    path,
                    background: true,
                } => self.fs.pin_soon(&path).await?,
                Request::Pin { path, .. } => self.pin(&path).await?,
                Request::Unpin { path } => self.unpin(&path).await?,
                Request::Pins => serde_json::json!({ "pins": self.fs.pins() }),
                Request::Mode { slow, mode } => {
                    use crate::speed::Speed;
                    let s = match (mode.as_deref(), slow) {
                        (Some(m), _) => Speed::parse(m).ok_or_else(|| {
                            Error::Invalid(format!("unknown mode {m}: use slow, normal or fast"))
                        })?,
                        (None, Some(true)) => Speed::Slow,
                        (None, _) => Speed::Normal,
                    };
                    self.set_speed(s);
                    serde_json::json!({ "mode": s.as_str() })
                }
                Request::ZipFolders { on } => {
                    self.fs.zip_folders.store(on, Ordering::Relaxed);
                    self.fs.st.lock().unwrap().bump_epoch();
                    serde_json::json!({ "zip_folders": on })
                }
                Request::Cache {
                    ssd_cap,
                    ram_cap,
                    clear,
                } => {
                    let store = &self.fs.store;
                    if let Some(c) = ssd_cap {
                        store.pages.set_cap(c);
                    }
                    if let Some(c) = ram_cap {
                        store.ram.set_cap(c);
                    }
                    let pc = store.pages.clone();
                    let freed = tokio::task::spawn_blocking(move || {
                        if clear {
                            pc.clear_unpinned()
                        } else {
                            pc.evict(None)
                        }
                    })
                    .await
                    .map_err(|e| Error::Backend(e.to_string()))?;
                    if clear {
                        store.ram.clear();
                    }
                    serde_json::json!({ "pages_freed": freed, "status": self.status() })
                }
                Request::Sync => self.sync().await?,
                Request::Sharing { ask } => self.sharing.request(ask).await?,
                Request::Unmount { now } => {
                    if now {
                        // Ending the process is what takes the keys out of memory. Edits that are
                        // not settled by then are on this Mac and wait for the person.
                        std::thread::spawn(|| {
                            std::thread::sleep(control::LOCK_AT_ONCE);
                            // SAFETY: ends the process at once; nothing runs after it.
                            unsafe { libc::_exit(LOCKED_AT_ONCE_EXIT) }
                        });
                        self.end_upload();
                    } else if self.job_view().is_some() {
                        return Err(Error::Invalid(format!(
                            "{} is running; wait for it (or pause the check) before locking",
                            self.what_runs()
                        )));
                    }
                    self.sharing.locked().await;
                    if let Err(e) = self.unmount(now).await {
                        // The vault is still open.
                        self.sharing.unlocked().await;
                        return Err(e);
                    }
                    self.shutdown.notify_waiters();
                    serde_json::json!({ "unmounted": true, "pid": std::process::id() })
                }
            })
        }
        .await;
        match r {
            Ok(data) => Response {
                ok: true,
                error: None,
                data,
            },
            Err(e) => Response {
                ok: false,
                error: Some(e.to_string()),
                data: serde_json::Value::Null,
            },
        }
    }
}

/// Everything a mount serves, without the NFS server: catalog copy, staging overlay, caches.
/// Stages a new file at the top of the vault as if Finder had written it (and, with `closed`, as
/// if the app that wrote it had closed it), without mounting. For
/// the CLI's hidden test command; the vault must not be mounted at the same time.
pub async fn stage_file_for_test(
    vault: &mut Vault,
    opts: &MountOptions,
    name: &str,
    data: &[u8],
    closed: bool,
) -> Result<()> {
    let fs = build_fs(vault, opts).await?;
    let fail = |what: &str, e: nfsserve::nfs::nfsstat3| Error::Invalid(format!("{what}: {e:?}"));
    let id = fs
        .op_create(
            1,
            &name.as_bytes().to_vec().into(),
            Some(Default::default()),
        )
        .await
        .map_err(|e| fail("create", e))?
        .0;
    for (i, c) in data.chunks(1 << 20).enumerate() {
        fs.op_write(id, (i << 20) as u64, c)
            .await
            .map_err(|e| fail("write", e))?;
    }
    if closed {
        fs.op_commit(id).await.map_err(|e| fail("close", e))?;
        fs.all_closed()?;
    }
    fs.settle_all()
}

pub async fn build_fs(vault: &mut Vault, opts: &MountOptions) -> Result<Arc<MountFs>> {
    let vault_dir = vault.dir().to_path_buf();
    // Opening never writes to storage: an unfinished upload waits for Resume Upload.
    match vault.sync_down(false).await? {
        SyncOutcome::Downloaded(v) => tracing::info!("pulled catalog v{v} from Drive"),
        SyncOutcome::LocalAheadReadOnly(v) => {
            tracing::warn!("catalog v{v} was never published; it waits for Resume Upload")
        }
        _ => {}
    }
    vault.ensure_tail_cache().await?;
    let ctx = vault.read_ctx(None)?;
    let store = Arc::new(Store::new(
        &ctx,
        &vault_dir.join("cache"),
        opts.ssd_cap,
        opts.ram_cap,
    )?);
    store.set_speed(opts.speed);
    let cat = vault.catalog_copy()?;
    let ov = Overlay::open_for(&vault_dir.join("stage"), &crate::stage::in_list(&cat))?;
    let mut st = State::new(cat, ov);
    let published = vault.is_published();
    // On a full disk this can end anywhere, and then it is as if nobody had opened it.
    st.step(|st| {
        st.hold_unproven()?;
        let left = st.leave_gone(published)?;
        st.follow_tags(true)?;
        let twins = st.twins(&st.cat)?.into_iter();
        let (same, other): (Vec<_>, Vec<_>) = twins.partition(|t| t.is_same());
        st.note_differs(&other);
        if !same.is_empty() {
            tracing::info!("{} file(s) had been uploaded already", same.len());
            let done: Vec<commit::Covered> = same.iter().map(|t| t.covered()).collect();
            commit::finish(st, &done, vault.catalog_copy()?, published)?;
        }
        // Nobody is looking yet, so what happened is kept until someone does.
        let mut notes = vault.take_notes();
        notes.extend(st.reconcile(left)?);
        if store.pages.lost_pins() {
            notes.push(
                "This Mac's list of what you keep offline was damaged. If you keep files offline, \
                 open Offline Files and choose them again."
                    .into(),
            );
        }
        for n in notes {
            st.ov.add_note(n)?;
        }
        if published {
            st.ov.clear_attached()?;
        }
        Ok(())
    })?;
    st.forget_file_ids();
    let (uid, gid) = uid_gid();
    let fs = Arc::new(MountFs::new(st, store, uid, gid));
    fs.zip_folders.store(opts.zip_folders, Ordering::Relaxed);
    // Nobody writes yet. What got another number above has it for good from here on.
    fs.settle_all()?;
    fs.keep_copy(true);
    Ok(fs)
}

fn unrepairable_json(u: &[locktight_core::repair::Unrepairable]) -> serde_json::Value {
    serde_json::Value::Array(
        u.iter()
            .map(
                |x| serde_json::json!({ "object": x.object, "reason": x.reason, "files": x.files }),
            )
            .collect(),
    )
}

/// Bring the mount's catalog copy up to date with the vault (after our own or another Mac's
/// commit).
pub async fn refresh(vault: &mut Vault, fs: &MountFs, remote: bool) -> Result<Vec<String>> {
    vault.ensure_tail_cache().await?;
    let ctx = vault.read_ctx(None)?;
    let cat = vault.catalog_copy()?;
    fs.store.add_blobs(&ctx.blobs);
    // The last upload may still have to be noted, if there was no room for that.
    {
        let _still = fs.hold_writes();
        let mut st = fs.st.lock().unwrap();
        if let Some(u) = st.unnoted.take() {
            note_upload(&mut st, u)?;
        }
    }
    // Reading them takes a while, so nothing waits for it. Files whose upload was not published
    // yet may still be the only copies.
    let twins = match vault.is_published() {
        true => fs.st.lock().unwrap().twins(&cat)?,
        false => Vec::new(),
    };
    let (same, other): (Vec<_>, Vec<_>) = tokio::task::spawn_blocking(move || {
        twins
            .into_iter()
            .partition(|t: &crate::fs::Twin| t.is_same())
    })
    .await
    .map_err(|e| Error::Backend(e.to_string()))?;
    let notes = {
        // Items may get other keys here too: not in the middle of a write.
        let _still = fs.hold_writes();
        let mut st = fs.st.lock().unwrap();
        let published = vault.is_published();
        st.step(|st| {
            let left = st.follow_vault(cat, remote, published)?;
            st.note_differs(&other);
            // One that was written to meanwhile is a new version of the vault's file.
            let mut done: Vec<commit::Covered> = same.iter().map(|t| t.covered()).collect();
            for c in &mut done {
                c.key = left.now.get(&c.key).copied().unwrap_or(c.key);
            }
            if !done.is_empty() {
                commit::finish(st, &done, vault.catalog_copy()?, true)?;
            }
            let notes = st.reconcile(left)?;
            if published {
                st.ov.clear_attached()?;
            }
            Ok(notes)
        })?
    };
    fs.store.set_blobs(ctx.blobs.clone());
    fs.drop_all_fds();
    // Files that got another number are marked as not safely saved until this. Without it, they
    // would be held back if the process ended now.
    if let Err(e) = fs.settle_renumbered() {
        tracing::warn!("saving the waiting files after an upload: {e}");
    }
    let live = fs.store.blob_ids();
    let pc = fs.store.pages.clone();
    tokio::task::spawn_blocking(move || pc.retain_blobs(&live))
        .await
        .map_err(|e| Error::Backend(e.to_string()))?;
    Ok(notes)
}

/// Note what an upload did, and show the version that it made. Returns keys whose staged files are
/// gone. Without room for it on this Mac's disk nothing has changed here, and [`refresh`] does it
/// before anything else, also if the vault has a newer version by then.
fn note_upload(st: &mut State, u: Unnoted) -> Result<Vec<u64>> {
    let mut cat = Some(u.cat);
    let done = st.try_step(|st| match cat.take() {
        Some(cat) => commit::finish(st, &u.covered, cat, u.published),
        None => Ok(Vec::new()),
    });
    done.map_err(|(e, undone)| {
        let of = |cat| Unnoted { cat, ..u };
        st.unnoted = cat.or(undone.map(|c| *c)).map(of);
        e
    })
}

/// Do something for which nobody waits long when the connection is lost.
async fn without_patience<R>(
    v: &mut Vault,
    f: impl AsyncFnOnce(&mut Vault) -> Result<R>,
) -> Result<R> {
    let saved = v.settings.retry;
    v.settings.retry = saved.interactive();
    let r = f(v).await;
    v.settings.retry = saved;
    r
}

/// Get what other Macs have uploaded and show it. Says what was found, what the person should
/// know, and whether anything else is shown now.
pub async fn take_in(v: &mut Vault, fs: &MountFs) -> Result<(String, Vec<String>, bool)> {
    // Read-only: an unfinished upload of this Mac's waits for Resume Upload.
    let out = format!("{:?}", v.sync_down(false).await?);
    // Another job may have got the newer list before.
    Ok(match is_shown(v, fs) {
        true => (out, Vec::new(), false),
        false => (out, refresh(v, fs, true).await?, true),
    })
}

/// Shows the vault as it is now, if the folder shows something else.
pub fn follower(fs: &Arc<MountFs>) -> Follower {
    let fs = fs.clone();
    let main = tokio::runtime::Handle::current();
    Arc::new(move |v| {
        let (fs, main) = (fs.clone(), main.clone());
        Box::pin(async move {
            if is_shown(v, &fs) {
                return;
            }
            show_newer_vault(v, &fs, true).await;
            let _main = main.enter();
            fs.vault_changed();
        })
    })
}

/// A job failed after it had already made a new version (Clean Up works in steps): show that
/// one, because the data of the version before may be gone.
async fn show_what_was_done(vault: &mut Vault, fs: &MountFs) {
    show_newer_vault(vault, fs, false).await
}

/// Show the version that the vault has now, if it is another one. `remote`: another Mac may have
/// made it, so what waits here from Finder is compared with it.
async fn show_newer_vault(vault: &mut Vault, fs: &MountFs, remote: bool) {
    if is_shown(vault, fs) {
        return;
    }
    if let Err(e) = refresh(vault, fs, remote).await {
        tracing::warn!("showing the vault as it is now: {e}");
    }
}

fn is_shown(vault: &Vault, fs: &MountFs) -> bool {
    vault.commit_id().ok() == fs.st.lock().unwrap().cat.meta_get("commit_id").ok()
}

/// The first half of showing a new version of the vault: from here on the mount can read its
/// data too. The second half switches to the returned catalog ([`note_upload`]).
pub fn learn_new_data(vault: &mut Vault, fs: &MountFs) -> Result<locktight_core::catalog::Catalog> {
    fs.store.add_blobs(&vault.read_ctx(None)?.blobs);
    vault.catalog_copy()
}

/// What a commit would do right now. Looks for staged files whose contents went missing first.
pub fn preview(fs: &MountFs) -> Result<Prepared> {
    preview_for(fs, false)
}

/// The same for an upload that nobody looks at first (`scheduled`): see [`commit::prepare_for`].
pub fn preview_for(fs: &MountFs, scheduled: bool) -> Result<Prepared> {
    // For a preview that a person looks at, too: it says which files may not be complete.
    fs.note_closed()?;
    let _still = fs.hold_writes();
    let mut st = fs.st.lock().unwrap();
    st.ov.check_contents()?;
    st.hold_conflicts()?;
    commit::prepare_for(&st, scheduled.then(|| fs.quiet()))
}

fn over_limit(prep: &Prepared, max_replaced_or_deleted: Option<usize>) -> Result<()> {
    let n = prep.changes.overwritten.len() + prep.changes.deleted.len();
    match max_replaced_or_deleted {
        Some(limit) if n > limit => Err(Error::Invalid(format!(
            "these changes delete or replace {n} files, more than the {limit} a scheduled \
             upload may change without a review"
        ))),
        _ => Ok(()),
    }
}

fn stale_preview() -> Error {
    Error::Stale("the changes or the vault changed since the preview; review them again".into())
}

/// Commit everything staged in `fs` (also used without a kernel mount, e.g. by tests).
///
/// With a `token`, exactly the previewed changes are committed: the token binds the catalog
/// commit, every staged input and what is at each destination, and it is checked again under
/// this Mac's write gate and the lease immediately before anything is written. A stale preview
/// writes nothing.
///
/// With `max_replaced_or_deleted` this is a scheduled upload: nobody looks at it first, so it
/// deletes or replaces at most that many files, and leaves out what is not surely complete.
///
/// Everything becomes one new version of the vault. Stopping or failing before that changes
/// nothing there.
pub async fn commit_staged(
    vault: &mut Vault,
    fs: Arc<MountFs>,
    work: PathBuf,
    token: Option<u64>,
    max_replaced_or_deleted: Option<usize>,
) -> Result<CommitReport> {
    let progress = vault.progress.clone();
    let control = &progress.control;
    // It may have waited for another job.
    control.checkpoint().await?;
    vault.wait_for_storage().await?;
    // Read-only: bring the mount up to date (never publishes anything).
    match control
        .unless_stopped_offline(vault.sync_down(false))
        .await?
    {
        SyncOutcome::Downloaded(v) => {
            let what = match vault.list_was_mended() {
                true => "this Mac's copy of the file list was damaged and is replaced".into(),
                false => format!("another Mac committed v{v} since the preview"),
            };
            let notes = refresh(vault, &fs, true).await?;
            if token.is_some() {
                return Err(Error::Stale(format!(
                    "{what}{}; review the changes again",
                    if notes.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", notes.join("; "))
                    }
                )));
            }
        }
        SyncOutcome::LocalAheadReadOnly(v) => {
            return Err(vault.unfinished_upload(v));
        }
        _ => {}
    }
    let _ = fs.st.lock().unwrap().ov.flush();
    // Before taking any lock: a stale preview, or one over the scheduled upload's limit,
    // writes nothing at all (both are checked again under the lock).
    let scheduled = max_replaced_or_deleted.is_some();
    let prep = preview_for(&fs, scheduled)?;
    if let Some(t) = token
        && prep.token != t
    {
        return Err(stale_preview());
    }
    over_limit(&prep, max_replaced_or_deleted)?;
    // This Mac's write gate, the lease, a fresh read-only sync and the writer check, held until
    // both steps are done.
    if let Err(e) = control.unless_stopped_offline(vault.hold_write()).await {
        let _ = vault.end_hold().await;
        return Err(e);
    }
    // This shows by itself what it uploaded: until then the same files are still waiting here.
    let follower = vault.follower.take();
    let r = commit_held(vault, &fs, &work, token, max_replaced_or_deleted).await;
    vault.follower = follower;
    let end = vault.end_hold().await;
    let rep = r?;
    end?;
    Ok(rep)
}

async fn commit_held(
    vault: &mut Vault,
    fs: &Arc<MountFs>,
    work: &Path,
    token: Option<u64>,
    max_replaced_or_deleted: Option<usize>,
) -> Result<CommitReport> {
    // The sync under the lease may have pulled another Mac's catalog.
    let mount_commit = fs.st.lock().unwrap().cat.meta_get("commit_id")?;
    if vault.commit_id()? != mount_commit {
        refresh(vault, fs, true).await?;
        if token.is_some() {
            return Err(stale_preview());
        }
    }
    let work = work.to_path_buf();
    // What was never uploaded gets another number now.
    fs.settle_pins();
    let (prep, items) = {
        // No write is half-way while the files are cloned.
        let _still = fs.hold_writes();
        let mut st = fs.st.lock().unwrap();
        st.ov.check_contents()?;
        st.hold_conflicts()?;
        let quiet = max_replaced_or_deleted.map(|_| fs.quiet());
        let prep = commit::prepare_for(&st, quiet)?;
        if let Some(t) = token
            && t != prep.token
        {
            return Err(stale_preview());
        }
        over_limit(&prep, max_replaced_or_deleted)?;
        let items = commit::stage_files(&st, &prep, &work)?;
        (prep, items)
    };
    if prep.is_empty() {
        let _ = std::fs::remove_dir_all(&work);
        return Ok(CommitReport {
            version: vault.version(),
            being_saved: prep.being_saved(),
            waiting: prep.waiting,
            last_change: prep.last_change,
            changes: prep.changes,
            files_uploaded: 0,
            bytes_stored: 0,
            blobs_written: 0,
        });
    }
    let fs = fs.clone();
    let progress = vault.progress.clone();
    let before = vault.commit_id()?;
    let mut noted = false;
    let result = async {
        // Before the renames and deletions too: all of these changes go, or none.
        let size = |p: &Path| std::fs::symlink_metadata(p).map_or(0, |m| m.len());
        vault
            .check_room(items.iter().map(|(p, _)| size(p)).sum())
            .await?;
        let mut report = (0u64, 0u64, 0usize);
        if items.is_empty() {
            progress.control.close().await?;
            vault.apply_catalog_ops(&prep.ops).await?;
        } else {
            let plan =
                vault.plan_changes(prep.ops.clone(), &items, "commit staged Finder changes")?;
            let r = vault.execute_put(plan).await?;
            report = (r.files, r.bytes_stored, r.blobs_written);
        }
        let cat = learn_new_data(vault, &fs)?;
        let gone = {
            // A write under way must not land in a file that is removed here.
            let _still = fs.hold_writes();
            let mut st = fs.st.lock().unwrap();
            noted = true;
            let covered = prep.covered.clone();
            note_upload(&mut st, Unnoted::new(covered, cat, vault.is_published()))?
        };
        for k in gone {
            fs.drop_fd(k);
        }
        Ok::<_, Error>(report)
    }
    .await;
    let _ = std::fs::remove_dir_all(&work);
    // It failed after the vault had got its new version on this Mac, maybe not yet in storage.
    if result.is_err() && !noted && vault.commit_id()? != before {
        let r = (|| -> Result<()> {
            let cat = learn_new_data(vault, &fs)?;
            let _still = fs.hold_writes();
            let mut st = fs.st.lock().unwrap();
            let covered = prep.covered.clone();
            let u = Unnoted::new(covered, cat, vault.is_published());
            note_upload(&mut st, u).map(drop)
        })();
        if let Err(e) = r {
            tracing::warn!("noting what an upload that was cut off had done: {e}");
        }
        fs.drop_all_fds();
    }
    // Whatever happened, show the vault as it now is.
    let refreshed = progress
        .control
        .unless_stopped_offline(refresh(vault, &fs, false))
        .await;
    let (files, stored, blobs) = result?;
    refreshed?;
    Ok(CommitReport {
        version: vault.version(),
        being_saved: prep.being_saved(),
        waiting: prep.waiting,
        last_change: prep.last_change,
        changes: prep.changes,
        files_uploaded: files,
        bytes_stored: stored,
        blobs_written: blobs,
    })
}

/// Blobs with more than this share of unused space, and those without parity, are repacked by
/// Clean Up (as `defrag`).
const DEFRAG_THRESHOLD: f64 = 0.2;

/// `K+M` (M is 1 or 2), or `off`.
fn parse_parity(s: &str) -> Result<(usize, usize)> {
    let s = s.trim().to_lowercase();
    if s == "off" {
        return Ok((40, 0));
    }
    let bad = || Error::Invalid("parity must look like 40+2, or be `off`".into());
    let (k, m) = s.split_once('+').ok_or_else(bad)?;
    let k: usize = k.trim().parse().map_err(|_| bad())?;
    let m: usize = m.trim().parse().map_err(|_| bad())?;
    if !(1..=2).contains(&m) || !(1..=255).contains(&k) {
        return Err(bad());
    }
    Ok((k, m))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A helper that hangs costs its time limit, and nothing more.
    #[tokio::test]
    async fn a_helper_that_hangs_is_given_up() {
        let t = std::time::Instant::now();
        let e = run_within("/bin/sleep", &["60".as_ref()], Duration::from_millis(200)).await;
        assert!(e.unwrap_err().contains("did not end"));
        assert!(t.elapsed() < Duration::from_secs(5));
        assert!(run_within("/usr/bin/true", &[], UNMOUNT_TRY).await.is_ok());
        assert!(
            run_within("/usr/bin/false", &[], UNMOUNT_TRY)
                .await
                .is_err()
        );
        // All tries of a lock fit in the time before the process ends by itself.
        assert!(UNMOUNT_LIMIT <= control::LOCK_AT_ONCE);
    }

    /// Only the volume that was meant is ever unmounted: another id counts as gone already.
    #[tokio::test]
    async fn another_volume_is_left_alone() {
        let until = std::time::Instant::now() + UNMOUNT_TRY;
        let at = Path::new("/System/Volumes/Data");
        unmount_path(at, [0, 0], Unmount::Normal, UNMOUNT_TRY, until)
            .await
            .unwrap();
        assert!(mounted_at(at).unwrap().is_some());
    }

    #[test]
    fn mount_table_lookup() {
        let Mounted { ty, .. } = mounted_at(Path::new("/")).unwrap().expect("/ is mounted");
        assert!(!ty.is_empty());
        let t = tempfile::tempdir().unwrap();
        assert!(mounted_at(t.path()).unwrap().is_none());
    }
}
