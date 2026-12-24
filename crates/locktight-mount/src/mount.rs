//! Running a mount: the NFS server on 127.0.0.1, `mount_nfs`, the control socket, background
//! maintenance, and the vault operations behind commit / sync / pin.

use crate::actor::VaultActor;
use crate::approval::{Preview, token};
use crate::commit::{self, Prepared};
use crate::control::{self, MountInfo, Request, Response};
use crate::data::Store;
use crate::fs::{MountFs, NfsFs, State};
use crate::stage::Overlay;
use locktight_core::consts::APP_NAME;
use locktight_core::maintenance::{DefragPlan, GcPlan};
use locktight_core::preflight::ChangeSet;
use locktight_core::progress::Progress;
use locktight_core::repair::RepairPlan;
use locktight_core::vault::{PutPlan, SyncOutcome, Vault};
use locktight_core::{Error, Result};
use nfsserve::tcp::{NFSTcp, NFSTcpListener};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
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
}

#[derive(Clone, Debug, Serialize)]
pub struct CommitReport {
    pub version: u64,
    pub changes: ChangeSet,
    pub files_uploaded: u64,
    pub bytes_stored: u64,
    pub blobs_written: usize,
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

/// Plan a Clean Up, and the token that approves exactly it.
async fn plan_cleanup(
    v: &mut Vault,
    older_than_days: Option<u64>,
    repack: bool,
) -> Result<(GcPlan, Option<DefragPlan>, u64)> {
    let gc = v
        .plan_gc_with(older_than_days.map(|d| d as i64 * 86_400), false)
        .await?;
    let defrag = match repack {
        true => Some(v.plan_defrag(DEFRAG_THRESHOLD, None)?),
        false => None,
    };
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
    ))?;
    Ok((gc, defrag, token))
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
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    info: Mutex<VaultInfo>,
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

/// What is mounted at `p`, from the kernel's mount table. Reads no file on the mount, so a dead
/// server cannot make it hang.
fn mounted_at(p: &Path) -> Option<Mounted> {
    use std::ffi::CStr;
    let want = resolved(p);
    // SAFETY: getfsstat with a null buffer returns the count; the second call fills at most
    // `n` entries of a buffer sized for them. MNT_NOWAIT never blocks on a filesystem.
    let n = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if n <= 0 {
        return None;
    }
    let mut buf: Vec<libc::statfs> = Vec::with_capacity(n as usize + 8);
    let size = (buf.capacity() * std::mem::size_of::<libc::statfs>()) as libc::c_int;
    let got = unsafe { libc::getfsstat(buf.as_mut_ptr(), size, libc::MNT_NOWAIT) };
    if got <= 0 {
        return None;
    }
    unsafe { buf.set_len(got as usize) };
    // The last one: a mount on top of another hides it.
    buf.iter().rev().find_map(|f| {
        let on = unsafe { CStr::from_ptr(f.f_mntonname.as_ptr()) }.to_string_lossy();
        (Path::new(on.as_ref()) == want).then(|| {
            let ty = unsafe { CStr::from_ptr(f.f_fstypename.as_ptr()) };
            let from = unsafe { CStr::from_ptr(f.f_mntfromname.as_ptr()) };
            Mounted {
                ty: ty.to_string_lossy().into_owned(),
                from: from.to_string_lossy().into_owned(),
                // SAFETY: `fsid_t` is two 32-bit integers, without padding.
                fsid: unsafe { std::mem::transmute::<libc::fsid_t, [i32; 2]>(f.f_fsid) },
            }
        })
    })
}

/// An entry of the mount table: filesystem type, source and id.
struct Mounted {
    ty: String,
    from: String,
    fsid: [i32; 2],
}

/// A LockTight mount: NFS mounted from `LockTight:/…` (the named mount), or from 127.0.0.1
/// with a 64-hex-digit export (the `mount_nfs` fallback and older versions).
fn is_locktight_mount(ty: &str, from: &str) -> bool {
    ty == "nfs"
        && (from
            .strip_prefix(APP_NAME)
            .and_then(|r| r.strip_prefix(":/"))
            .is_some_and(|v| !v.is_empty())
            || from
                .strip_prefix("127.0.0.1:/")
                .is_some_and(|e| e.len() == 64 && e.bytes().all(|b| b.is_ascii_hexdigit())))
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
    /// Normal first, then forced.
    Force,
    /// The server is gone: forced only (a normal unmount would wait out NFS timeouts).
    Dead,
}

/// Unmount `p`: `umount`, then `diskutil` (which works through Disk Arbitration, so it still
/// succeeds when macOS's Network Volumes privacy setting keeps this process from touching the
/// mount).
async fn unmount_path(p: &Path, how: Unmount) -> std::result::Result<(), String> {
    // The unmount(2) system call itself: no helper process, and with MNT_FORCE it does not
    // wait for a dead server.
    {
        use std::os::unix::ffi::OsStrExt;
        let path = resolved(p);
        let flags = if how == Unmount::Normal {
            0
        } else {
            libc::MNT_FORCE
        };
        let r = tokio::task::spawn_blocking(move || {
            let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
            // SAFETY: `c` is a valid NUL-terminated path for the duration of the call.
            let rc = unsafe { libc::unmount(c.as_ptr(), flags) };
            Some(if rc == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            })
        })
        .await;
        match r {
            Ok(Some(Ok(()))) => {
                tracing::debug!("unmounted {} with unmount(2)", p.display());
                return Ok(());
            }
            Ok(Some(Err(e))) => tracing::debug!("unmount(2) of {}: {e}", p.display()),
            _ => {}
        }
    }
    let mut tries: Vec<(&str, Vec<&std::ffi::OsStr>)> = Vec::new();
    if how == Unmount::Dead {
        tries.push((
            "/usr/sbin/diskutil",
            vec!["unmount".as_ref(), "force".as_ref()],
        ));
        tries.push(("/sbin/umount", vec!["-f".as_ref()]));
    } else {
        tries.push(("/sbin/umount", vec![]));
        tries.push(("/usr/sbin/diskutil", vec!["unmount".as_ref()]));
    }
    if how == Unmount::Force {
        tries.push(("/sbin/umount", vec!["-f".as_ref()]));
        tries.push((
            "/usr/sbin/diskutil",
            vec!["unmount".as_ref(), "force".as_ref()],
        ));
    }
    let mut last = String::new();
    for (prog, args) in tries {
        match tokio::process::Command::new(prog)
            .args(args)
            .arg(p)
            .output()
            .await
        {
            Ok(o) if o.status.success() => {
                tracing::debug!("unmounted {} with {prog}", p.display());
                return Ok(());
            }
            Ok(o) => {
                last = String::from_utf8_lossy(&o.stderr).trim().to_string();
                if last.is_empty() {
                    last = String::from_utf8_lossy(&o.stdout).trim().to_string();
                }
            }
            Err(e) => last = e.to_string(),
        }
    }
    Err(last)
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
        if let Some(Mounted { ty, from, .. }) = mounted_at(&mp) {
            if is_locktight_mount(&ty, &from) {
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
                unmount_path(&mp, Unmount::Dead).await.map_err(|e| {
                    Error::Invalid(format!(
                        "a leftover LockTight mount at {} could not be removed ({e}); \
                         run `diskutil unmount force {}`",
                        mp.display(),
                        mp.display()
                    ))
                })?;
            } else {
                return Err(Error::Invalid(format!(
                    "something else ({ty} from {from}) is already mounted at {}",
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
        let progress = vault.progress.clone();
        let info = (
            vault.pending_work()?,
            vault.writer_status()?.this_mac_writes,
            vault.kit_state(),
        );
        let job_speed = Arc::new(crate::speed::SpeedCell::new(opts.speed));
        let m = Arc::new(Mount {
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
        Ok(m)
    }

    fn mount_options(&self) -> String {
        let mut o = format!(
            "vers=3,tcp,port={p},mountport={p},soft,intr,timeo=100,retrans=12,locallocks,\
             rsize=1048576,wsize=1048576,dsize=65536",
            p = self.port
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
        *self.fsid.lock().unwrap() = mounted_at(&self.mountpoint).map(|m| m.fsid);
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

    /// Whether the mount at our folder is the one we made.
    fn still_there(&self) -> bool {
        let ours = *self.fsid.lock().unwrap();
        mounted_at(&self.mountpoint).is_some_and(|m| ours.is_none_or(|id| id == m.fsid))
    }

    /// Unmount (the NFS server keeps running until the kernel lets go).
    pub async fn unmount(&self, force: bool) -> Result<()> {
        if !self.mounted.load(Ordering::SeqCst) {
            return Ok(());
        }
        if let Err(e) = self.fs.settle_all() {
            tracing::warn!("saving staged changes: {e}");
        }
        let mut last = String::new();
        for attempt in 0..2 {
            // Finder's eject button may have unmounted it, and something else may be there now.
            if !self.still_there() {
                self.mounted.store(false, Ordering::SeqCst);
                return Ok(());
            }
            let how = if force && attempt == 1 {
                Unmount::Force
            } else {
                Unmount::Normal
            };
            match unmount_path(&self.mountpoint, how).await {
                Ok(()) => {
                    self.mounted.store(false, Ordering::SeqCst);
                    return Ok(());
                }
                Err(e) => last = e,
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        Err(Error::Backend(format!(
            "could not unmount {} ({last}); close files that are open there and try again",
            self.mountpoint.display()
        )))
    }

    /// Unmount and stop everything.
    pub async fn stop(&self, force: bool) -> Result<()> {
        let r = self.unmount(force).await;
        if r.is_ok() {
            // An upload still running or paused (the app quit) ends properly, so what it sent
            // is removed now and not left for Clean Up.
            if self.progress.control.stop() {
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
            self.place.lock().unwrap().take();
            // What was written while unmounting, too.
            if let Err(e) = self.fs.settle_all() {
                tracing::warn!("saving staged changes: {e}");
            }
        }
        r
    }

    fn start_background(self: &Arc<Self>) {
        let me = self.clone();
        let flush = tokio::spawn(async move {
            let mut last = std::collections::HashMap::new();
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                let fs = me.fs.clone();
                let r = tokio::task::spawn_blocking(move || {
                    let flushed = fs.st.lock().unwrap().ov.flush();
                    let settled = fs.settle_idle(&mut last);
                    (last, flushed.and(settled))
                })
                .await;
                match r {
                    Ok((l, r)) => {
                        last = l;
                        if let Err(e) = r {
                            tracing::warn!("saving staged changes: {e}");
                        }
                    }
                    Err(_) => last = Default::default(),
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
                if since_sync >= AUTO_SYNC && !me.committing.load(Ordering::SeqCst) {
                    since_sync = Duration::ZERO;
                    if let Err(e) = me.sync().await {
                        tracing::warn!("background sync: {e}");
                    }
                }
            }
        });
        self.tasks.lock().unwrap().extend([flush, maint]);
    }

    pub fn status(&self) -> Status {
        let disk = self.fs.disk_room();
        let st = self.fs.st.lock().unwrap();
        let mut staged = 0;
        let mut local = 0;
        for r in st.ov.rows() {
            if !r.deleted && st.local_only(r.key) {
                local += st.described_by(r).is_none() as usize;
            } else if r.is_base() || !r.deleted {
                staged += 1;
            }
        }
        staged += st
            .tag_changes()
            .iter()
            .filter(|c| st.ov.get(c.key).is_none())
            .count();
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
            staged_items: staged,
            staged_bytes: st.ov.staged_bytes(),
            incomplete_items: st.ov.incomplete().len(),
            notes: st.ov.notes().to_vec(),
            local_only_items: local,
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
        }
    }

    /// Re-read what the status shows about pending work and write access.
    async fn refresh_info(&self) {
        let r = self
            .vault
            .run(|v| {
                Box::pin(async move {
                    let writes = v.writer_status()?.this_mac_writes;
                    Ok((v.pending_work()?, writes, v.kit_state()))
                })
            })
            .await;
        if let Ok(i) = r {
            *self.info.lock().unwrap() = i;
        }
    }

    /// Pull changes other Macs committed.
    pub async fn sync(&self) -> Result<serde_json::Value> {
        if self.committing.load(Ordering::SeqCst) {
            return Err(Error::Invalid(
                "a commit is running; try again when it is done".into(),
            ));
        }
        let fs = self.fs.clone();
        let (out, notes) = self
            .vault
            .run(move |v| {
                Box::pin(async move {
                    // A sync runs every 10 minutes anyway, so it does not wait for a lost
                    // connection: it would hold up the jobs queued behind it.
                    let saved = v.settings.retry;
                    v.settings.retry = saved.interactive();
                    let r = async {
                        // Read-only: an unfinished upload of this Mac's waits for Resume Upload.
                        let out = v.sync_down(false).await?;
                        let notes = match out {
                            SyncOutcome::Downloaded(_) => refresh(v, &fs, true).await?,
                            _ => Vec::new(),
                        };
                        Ok((format!("{out:?}"), notes))
                    }
                    .await;
                    v.settings.retry = saved;
                    r
                })
            })
            .await?;
        if out.starts_with("Downloaded") {
            self.repin_background();
        }
        self.refresh_info().await;
        Ok(serde_json::json!({ "outcome": out, "notes": notes }))
    }

    /// The Pre-Flight Diff of everything staged.
    pub async fn changes(&self) -> Result<Prepared> {
        preview(&self.fs)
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
            self.repin_background();
        }
        self.refresh_info().await;
        r
    }

    // ---- vault jobs: one at a time, shown in `Status` with live progress -------------------

    fn begin_job(&self, kind: &str) -> Result<()> {
        if self.committing.swap(true, Ordering::SeqCst) {
            let running = self
                .job
                .lock()
                .unwrap()
                .as_ref()
                .map(|(k, _)| k.clone())
                .unwrap_or_else(|| "another job".into());
            return Err(Error::Invalid(format!(
                "a {running} is running; try again when it is done"
            )));
        }
        self.progress.reset();
        self.progress.set_phase(kind);
        if matches!(kind, "upload" | "commit") {
            self.progress.control.open();
        }
        *self.job.lock().unwrap() = Some((kind.to_string(), crate::fs::now().0));
        let moves = matches!(kind, "cleanup" | "repair");
        self.fs.moving_data.store(moves, Ordering::SeqCst);
        Ok(())
    }

    fn end_job<T>(&self, kind: &str, r: &Result<T>, data: serde_json::Value) {
        let stopped = self.progress.control.is_stopping() && matches!(r, Err(Error::Cancelled));
        self.progress.control.end();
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
        self.fs.moving_data.store(false, Ordering::SeqCst);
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
            if r.is_ok() && kind != "check" {
                me.repin_background();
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
            .run(move |v| Box::pin(async move { v.plan_put(&paths, &dest) }))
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
            return Err(Error::Invalid(
                "a job is running; try again when it is done".into(),
            ));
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
            return Err(Error::Invalid(
                "a job is running; try again when it is done".into(),
            ));
        }
        Ok(())
    }

    /// Clean Up preview: what `gc` would remove for good, and (with `repack`) what `defrag`
    /// would rewrite. The token covers both lists; the repacking is planned again when it
    /// runs, after the removal.
    pub async fn cleanup_plan(
        &self,
        older_than_days: Option<u64>,
        repack: bool,
    ) -> Result<serde_json::Value> {
        self.refuse_if_busy()?;
        self.refuse_if_staged("cleaning up")?;
        self.vault
            .run(move |v| {
                Box::pin(async move {
                    let (gc, defrag, token) = plan_cleanup(v, older_than_days, repack).await?;
                    let repack_json = defrag.as_ref().map(|d| {
                        serde_json::json!({
                            "blobs": d.sources.len(),
                            "bytes": d.bytes,
                            "freed": d.freed.len(),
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
                        "parity_download_bytes": gc.parity.download_bytes,
                        "repack": repack_json,
                    }))
                })
            })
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
                let (gc, _, now) = plan_cleanup(v, older_than_days, repack).await?;
                if now != token {
                    return Err(Error::Stale(
                        "what Clean Up would remove changed since the preview; review it again"
                            .into(),
                    ));
                }
                let g = if gc.changes.is_empty() {
                    Default::default()
                } else {
                    v.execute_gc(gc).await?
                };
                let mut d = locktight_core::maintenance::DefragReport::default();
                if repack {
                    let plan = v.plan_defrag(DEFRAG_THRESHOLD, None)?;
                    if !plan.changes.is_empty() {
                        d = v.execute_defrag(plan).await?;
                    }
                }
                refresh(v, &fs, false).await?;
                Ok(serde_json::json!({
                    "purged": g.purged_nodes,
                    "blobs_deleted": g.blobs_deleted + g.orphans_deleted + d.blobs_freed,
                    "strays_trashed": g.strays_trashed,
                    "blobs_written": d.blobs_written,
                    "bytes_moved": d.bytes_moved,
                    "files_verified": d.files_verified,
                }))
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
    pub async fn restore(&self, path: String) -> Result<serde_json::Value> {
        self.refuse_if_busy()?;
        self.refuse_if_staged("restoring")?;
        let fs = self.fs.clone();
        self.vault
            .run(move |v| {
                Box::pin(async move {
                    let restored = v.undelete(&path).await?;
                    refresh(v, &fs, false).await?;
                    Ok(serde_json::json!({ "restored": restored }))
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
        self.vault
            .run(move |v| {
                Box::pin(async move {
                    v.confirm_recovery_kit(&words).await?;
                    Ok(serde_json::json!({ "confirmed": true }))
                })
            })
            .await
    }

    /// New recovery words, because nobody has the ones of this vault. The answer holds the words:
    /// it goes to the app over the private socket and is kept nowhere.
    pub async fn new_kit(&self) -> Result<serde_json::Value> {
        self.refuse_if_busy()?;
        self.vault
            .run(move |v| {
                Box::pin(async move {
                    let words = v.new_recovery_kit(true).await?.to_words();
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
            return Err(Error::Invalid(
                "a job is running; try again when it is done".into(),
            ));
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
            return Err(Error::Invalid(
                "a job is running; try again when it is done".into(),
            ));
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

    fn repin_background(&self) {
        self.fs.repin_background();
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
                    _ => {
                        tracing::warn!("refused a control connection from another user");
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
                Request::Changes => {
                    let p = self.changes().await?;
                    serde_json::json!({
                        "token": p.token,
                        "empty": p.is_empty(),
                        "summary": p.changes.summary(),
                        "diff": p.changes.render(200),
                        "changes": p.changes,
                    })
                }
                Request::Commit {
                    token,
                    background: false,
                    max_replaced_or_deleted,
                } => serde_json::to_value(self.commit(token, max_replaced_or_deleted).await?)?,
                Request::Commit {
                    token,
                    background: true,
                    max_replaced_or_deleted,
                } => {
                    let fs = self.fs.clone();
                    let work = self.vault_dir.join("stage").join("commit");
                    self.spawn_job("commit", move |v, _| {
                        Box::pin(async move {
                            Ok(serde_json::to_value(
                                commit_staged(v, fs, work, token, max_replaced_or_deleted).await?,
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
                Request::Restore { path } => self.restore(path).await?,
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
                Request::Pin { path } => self.pin(&path).await?,
                Request::Unpin { path } => self.unpin(&path).await?,
                Request::Pins => serde_json::json!({ "pins": self.fs.store.pages.pins() }),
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
                Request::Unmount { now } => {
                    if now {
                        // Ending the process is what takes the keys out of memory. Edits that are
                        // not settled by then are on this Mac and wait for the person.
                        std::thread::spawn(|| {
                            std::thread::sleep(control::LOCK_AT_ONCE);
                            // SAFETY: ends the process at once; nothing runs after it.
                            unsafe { libc::_exit(LOCKED_AT_ONCE_EXIT) }
                        });
                    } else if let Some(j) = self.job_view() {
                        return Err(Error::Invalid(format!(
                            "a {} is running; wait for it (or pause the check) before locking",
                            j.kind
                        )));
                    }
                    self.unmount(now).await?;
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
/// Stages a new file at the top of the vault as if Finder had written it, without mounting. For
/// the CLI's hidden test command; the vault must not be mounted at the same time.
pub async fn stage_file_for_test(
    vault: &mut Vault,
    opts: &MountOptions,
    name: &str,
    data: &[u8],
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
    let ov = Overlay::open(&vault_dir.join("stage"))?;
    let mut st = State::new(vault.catalog_copy()?, ov);
    st.hold_unproven()?;
    st.follow_tags(true)?;
    // Nobody is looking yet, so what happened is kept until someone does.
    for n in st.reconcile()? {
        st.ov.add_note(n)?;
    }
    let (uid, gid) = uid_gid();
    let fs = Arc::new(MountFs::new(st, store, uid, gid));
    fs.zip_folders.store(opts.zip_folders, Ordering::Relaxed);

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
async fn refresh(vault: &mut Vault, fs: &MountFs, remote: bool) -> Result<Vec<String>> {
    vault.ensure_tail_cache().await?;
    let ctx = vault.read_ctx(None)?;
    let cat = vault.catalog_copy()?;
    fs.store.add_blobs(&ctx.blobs);
    let notes = {
        // Items may get other keys here too: not in the middle of a write.
        let _still = fs.hold_writes();
        let mut st = fs.st.lock().unwrap();
        st.follow_vault(cat, remote)?;
        st.reconcile()?
    };
    fs.store.set_blobs(ctx.blobs.clone());
    fs.drop_all_fds();
    let live = fs.store.blob_ids();
    let pc = fs.store.pages.clone();
    tokio::task::spawn_blocking(move || pc.retain_blobs(&live))
        .await
        .map_err(|e| Error::Backend(e.to_string()))?;
    Ok(notes)
}

/// A job failed after it had already made a new version (Clean Up works in steps): show that
/// one, because the data of the version before may be gone.
async fn show_what_was_done(vault: &mut Vault, fs: &MountFs) {
    let shown = fs.st.lock().unwrap().cat.meta_get("commit_id").ok();
    if vault.commit_id().ok() == shown {
        return;
    }
    if let Err(e) = refresh(vault, fs, false).await {
        tracing::warn!("showing the vault as it is now: {e}");
    }
}

/// The first half of showing a new version of the vault: from here on the mount can read its
/// data too. The second half switches to the returned catalog ([`commit::finish`]).
pub fn learn_new_data(vault: &mut Vault, fs: &MountFs) -> Result<locktight_core::catalog::Catalog> {
    fs.store.add_blobs(&vault.read_ctx(None)?.blobs);
    vault.catalog_copy()
}

/// What a commit would do right now. Looks for staged files whose contents went missing first.
pub fn preview(fs: &MountFs) -> Result<Prepared> {
    let _still = fs.hold_writes();
    let mut st = fs.st.lock().unwrap();
    st.ov.check_contents()?;
    commit::prepare(&st)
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
            let notes = refresh(vault, &fs, true).await?;
            if token.is_some() {
                return Err(Error::Stale(format!(
                    "another Mac committed v{v} since the preview{}; review the changes again",
                    if notes.is_empty() {
                        String::new()
                    } else {
                        format!(" ({})", notes.join("; "))
                    }
                )));
            }
        }
        SyncOutcome::LocalAheadReadOnly(v) => {
            return Err(Error::PendingUpload(format!(
                "catalog v{v} on this Mac was never published. Review it with Resume Upload first"
            )));
        }
        _ => {}
    }
    let _ = fs.st.lock().unwrap().ov.flush();
    // Before taking any lock: a stale preview, or one over the scheduled upload's limit,
    // writes nothing at all (both are checked again under the lock).
    let prep = preview(&fs)?;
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
    let r = commit_held(vault, &fs, &work, token, max_replaced_or_deleted).await;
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
    let (prep, items) = {
        // No write is half-way while the files are cloned.
        let _still = fs.hold_writes();
        let mut st = fs.st.lock().unwrap();
        st.ov.check_contents()?;
        let prep = commit::prepare(&st)?;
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
            changes: prep.changes,
            files_uploaded: 0,
            bytes_stored: 0,
            blobs_written: 0,
        });
    }
    let fs = fs.clone();
    let progress = vault.progress.clone();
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
            commit::finish(&mut st, &prep.covered, cat)?
        };
        for k in gone {
            fs.drop_fd(k);
        }
        Ok::<_, Error>(report)
    }
    .await;
    let _ = std::fs::remove_dir_all(&work);
    // Whatever happened, show the vault as it now is.
    let refreshed = progress
        .control
        .unless_stopped_offline(refresh(vault, &fs, false))
        .await;
    let (files, stored, blobs) = result?;
    refreshed?;
    Ok(CommitReport {
        version: vault.version(),
        changes: prep.changes,
        files_uploaded: files,
        bytes_stored: stored,
        blobs_written: blobs,
    })
}

/// Blobs with more than this share of unused space are repacked by Clean Up (as `defrag`).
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

    #[test]
    fn recognizes_only_our_mounts() {
        let hex = "ab".repeat(32);
        assert!(is_locktight_mount("nfs", &format!("127.0.0.1:/{hex}")));
        assert!(!is_locktight_mount("smbfs", &format!("127.0.0.1:/{hex}")));
        assert!(!is_locktight_mount("nfs", "server.lan:/export"));
        assert!(!is_locktight_mount("nfs", "127.0.0.1:/short"));
        assert!(is_locktight_mount("nfs", "LockTight:/LockTight"));
        assert!(!is_locktight_mount("smbfs", "LockTight:/LockTight"));
        assert!(!is_locktight_mount("nfs", "LockTight:/"));
        assert!(!is_locktight_mount("nfs", "OtherApp:/LockTight"));
    }

    #[test]
    fn mount_table_lookup() {
        let Mounted { ty, .. } = mounted_at(Path::new("/")).expect("/ is mounted");
        assert!(!ty.is_empty());
        let t = tempfile::tempdir().unwrap();
        assert!(mounted_at(t.path()).is_none());
    }
}
