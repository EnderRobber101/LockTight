//! `locktight backup …`: encrypted backups of folders on this Mac (plan §12, Phase 5).

use crate::{
    Cli, ask_secret, can_ask, confirm, fmt_bytes, interactive, make_backend, parse_size, secret,
    settings, with_progress,
};
use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Subcommand};
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend};
use locktight_core::backup::coverage::OldBackup;
use locktight_core::backup::key::{BackupKey, local_date};
use locktight_core::backup::restore::{RestoreOptions, Source, VersionSel};
use locktight_core::backup::{
    self, Backup, BackupParams, DEFAULT_EXCLUDES, InitOptions, RunOptions, RunReport, StatusReport,
    target,
};
use locktight_core::crypto::KdfParams;
use locktight_core::error::Error;
use locktight_core::home::Home;
use locktight_core::progress::Progress;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Args)]
pub struct BackupArgs {
    /// Which backup on this Mac (default: the only one, or "main")
    #[arg(long, global = true)]
    set: Option<String>,
    #[command(subcommand)]
    cmd: BackupCmd,
}

#[derive(Subcommand)]
enum BackupCmd {
    /// Set up a backup of folders on this Mac and save its key file (to ~/Downloads)
    Init {
        /// A folder to back up (repeat for more)
        #[arg(long = "folder", required = true)]
        folders: Vec<PathBuf>,
        /// Where backups go: drive (default) or local:/Volumes/Disk/Folder
        #[arg(long, default_value = "drive")]
        target: String,
        /// Folder to save the key file in (default: ~/Downloads)
        #[arg(long = "key-folder", alias = "key-file")]
        key_folder: Option<PathBuf>,
        /// Use an existing key file (a second target with the same key); no new key is made
        #[arg(long)]
        use_key: Option<PathBuf>,
        /// Also skip these names (one path component; `*` matches anything)
        #[arg(long = "exclude")]
        excludes: Vec<String>,
        /// Don't skip caches, node_modules, .DS_Store and the like
        #[arg(long)]
        no_default_excludes: bool,
        /// Protect the key file with a passphrase too (asked for, or LOCKTIGHT_KEY_PASSPHRASE)
        #[arg(long)]
        with_passphrase: bool,
        /// Save the key even if that folder is synced to iCloud, Google Drive or Dropbox
        #[arg(long)]
        allow_synced: bool,
        #[arg(long, hide = true)]
        blob_size: Option<String>,
        #[arg(long, hide = true)]
        piece_size: Option<String>,
        #[arg(long, hide = true)]
        zstd_level: Option<i32>,
    },
    /// Check a key file (on its USB drive) against this Mac's backup. Backups start after this
    VerifyKey {
        /// The key file ("-" to type the 24 words or the characters)
        file: PathBuf,
        /// Move the copy still in Downloads to the Trash once the USB copy checks out
        #[arg(long)]
        trash_downloads_copy: bool,
    },
    /// Back up now: upload what changed, spot-check 5% of the backup, keep two versions
    Run {
        /// Read every file and compare its contents with the last backup. Slower. Without it, a
        /// file whose size, dates and identity on the disk are the same is taken as unchanged
        #[arg(long)]
        compare_contents: bool,
    },
    /// List the backups set up on this Mac
    List,
    /// Show the backup's versions, schedule and key status
    Status,
    /// Change what is backed up and when
    Config {
        #[arg(long)]
        add_folder: Vec<PathBuf>,
        #[arg(long)]
        remove_folder: Vec<PathBuf>,
        #[arg(long)]
        add_exclude: Vec<String>,
        #[arg(long)]
        remove_exclude: Vec<String>,
        /// weekly (Sunday 03:00) or daily (03:00)
        #[arg(long)]
        schedule: Option<String>,
    },
    /// Say where this backup's files are now (its folder was moved, or its place is not certain)
    SetTarget {
        /// The folder that has the backup's LockTight folder in it, or drive
        target: String,
        /// Begin a new backup there instead, with the same key and folders. The place must not
        /// have files of this backup. What is in the old place stays there
        #[arg(long)]
        start_again: bool,
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Keep a version beyond the usual two (it is not replaced until you unpin it)
    Pin { version: u64 },
    /// Stop keeping the pinned version
    Unpin,
    /// List the versions on the target (needs the key file)
    Versions {
        #[command(flatten)]
        key: KeyArgs,
    },
    /// Restore files from a backup (needs the key file; works on a new Mac)
    Restore {
        #[command(flatten)]
        key: KeyArgs,
        /// latest (the newest version in the list), previous, or a version number. To replace files
        /// (--overwrite), a number is needed if this Mac cannot tell that it is the last backup
        #[arg(long, default_value = "latest")]
        version: String,
        /// Folder to restore into
        #[arg(long)]
        to: PathBuf,
        /// Replace files that already exist there
        #[arg(long)]
        overwrite: bool,
        /// Restore the rest if some of the paths are not in that version, and say which are missing
        #[arg(long)]
        partial: bool,
        /// Only these paths (as `locktight backup restore` lists them, e.g. Documents/Taxes)
        paths: Vec<String>,
    },
    /// Make a new backup key (if the key file is lost and this Mac still works)
    NewKey {
        #[arg(long = "key-folder", alias = "key-file")]
        key_folder: Option<PathBuf>,
        #[arg(long)]
        with_passphrase: bool,
        #[arg(long)]
        allow_synced: bool,
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Move the backup made with an earlier key to the trash, with whatever only it has
    DeleteOld {
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Move this backup's files on its target to the trash (Google Drive keeps them 30 days; on a
    /// disk it is the folder LockTight/Trash, until you delete it) and stop backing up. Vaults, other backups and your own files are not touched
    Delete {
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Remove this Mac's record of the backup (nothing on Drive is touched)
    Forget {
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Args)]
struct KeyArgs {
    /// The key file ("-" to type the 24 words or the characters)
    #[arg(long)]
    key_file: PathBuf,
    /// Where the backup is: drive (default) or local:/Volumes/Disk/Folder
    #[arg(long)]
    target: Option<String>,
}

fn read_key(path: &Path) -> Result<BackupKey> {
    let text = if path == Path::new("-") {
        match secret("BACKUP_KEY") {
            Some(t) => t,
            None => {
                if !interactive() {
                    bail!("type the key with --stdin-secrets (BACKUP_KEY=…) or give the key file");
                }
                eprint!("Type the 24 words or the key characters: ");
                let mut s = Zeroizing::new(String::new());
                std::io::stdin().read_line(&mut s)?;
                s
            }
        }
    } else {
        Zeroizing::new(
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?,
        )
    };
    match BackupKey::parse(&text, None) {
        Err(e @ locktight_core::error::Error::KeyPassphraseNeeded) => {
            let pass = match secret("KEY_PASSPHRASE") {
                Some(p) => p,
                // The app learns from the exit code that it has to ask for it.
                None if !can_ask() => return Err(e.into()),
                None => ask_secret("Key file passphrase: ")?,
            };
            Ok(BackupKey::parse(&text, Some(pass.as_bytes()))?)
        }
        r => Ok(r?),
    }
}

fn key_passphrase(with: bool) -> Result<Option<(Vec<u8>, KdfParams)>> {
    if !with {
        return Ok(None);
    }
    // Test builds only: a fast key derivation for scripted tests.
    let kdf =
        if cfg!(feature = "test-tools") && std::env::var("LOCKTIGHT_INSECURE_FAST_KDF").is_ok() {
            KdfParams::INSECURE_FAST
        } else {
            KdfParams::INTERACTIVE
        };
    let rule = |p: &str| -> Result<()> {
        if let Some(m) = locktight_core::passphrase::problem(p) {
            bail!(
                "the key file passphrase doesn't meet the rule: {m} It needs {}.",
                locktight_core::passphrase::RULE
            );
        }
        Ok(())
    };
    if let Some(p) = secret("KEY_PASSPHRASE") {
        rule(&p)?;
        return Ok(Some((p.as_bytes().to_vec(), kdf)));
    }
    eprintln!("The passphrase needs {}.", locktight_core::passphrase::RULE);
    let a = ask_secret("Passphrase for the key file: ")?;
    rule(&a)?;
    let b = ask_secret("Repeat it: ")?;
    if a != b {
        bail!("the passphrases did not match");
    }
    Ok(Some((a.as_bytes().to_vec(), kdf)))
}

fn params(cli: &Cli) -> BackupParams {
    BackupParams {
        upload_concurrency: cli.perf.upload_concurrency.clamp(1, 4),
        ..Default::default()
    }
}

/// The storage of a backup. A folder on this Mac is made only when a backup is set up in it.
fn storage(cli: &Cli, home: &Home, spec: &BackendSpec) -> Result<DynBackend> {
    match spec {
        BackendSpec::Local { path } => {
            let b: DynBackend = Arc::new(LocalBackend::new(path));
            #[cfg(feature = "test-tools")]
            let b = crate::test_tools::recorded(b);
            Ok(b)
        }
        BackendSpec::Drive => make_backend(home, spec, &settings(&cli.perf)),
    }
}

/// Open a backup of this Mac, where it is on record or in the place `at`.
fn open_at(
    cli: &Cli,
    home: &Home,
    set: &Option<String>,
    at: Option<&BackendSpec>,
) -> Result<Backup> {
    let set = match set {
        Some(s) => s.clone(),
        None => backup::default_set(home)?,
    };
    let state = backup::load_state(home, &set)?;
    let backend = storage(cli, home, at.unwrap_or(&state.target))?;
    Ok(Backup::open(home, &set, backend, params(cli))?)
}

fn open(cli: &Cli, home: &Home, set: &Option<String>) -> Result<Backup> {
    open_at(cli, home, set, None)
}

/// A place for `set-target`: `drive`, `local:<folder>` or just the folder.
fn parse_place(s: &str) -> Result<BackendSpec> {
    match BackendSpec::parse(s) {
        Err(_) if !s.is_empty() => Ok(BackendSpec::Local { path: s.into() }),
        r => Ok(r?),
    }
}

/// A backup opened with its key, and with what this Mac's own record says about it.
async fn source(cli: &Cli, home: &Home, set: &Option<String>, key: &KeyArgs) -> Result<Source> {
    let k = read_key(&key.key_file)?;
    let spec = restore_place(home, set, &key.target)?;
    let mut src = Source::open(storage(cli, home, &spec)?, &k).await?;
    src.last_made = backup::last_made(home, src.backup_id(), &spec);
    Ok(src)
}

fn restore_place(home: &Home, set: &Option<String>, t: &Option<String>) -> Result<BackendSpec> {
    Ok(match t {
        Some(t) => target::resolve_existing(&BackendSpec::parse(t)?)?,
        None => {
            // This Mac's backup target if there is one, else Google Drive.
            let set = set.clone().or_else(|| backup::default_set(home).ok());
            let saved = set
                .and_then(|s| backup::load_state(home, &s).ok())
                .map(|s| s.target)
                .unwrap_or(BackendSpec::Drive);
            if target::is_relative(&saved) {
                bail!(
                    "this Mac's backup is on record at '{}', which means another folder each time \
                     LockTight is started from elsewhere. Name the folder with --target",
                    saved.display()
                );
            }
            saved
        }
    })
}

/// Progress as JSON lines on stdout (for the Mac app), or the usual ticker on stderr.
async fn with_events<T>(
    json: bool,
    p: Arc<Progress>,
    f: impl std::future::Future<Output = T>,
) -> T {
    if !json {
        return with_progress(p, f).await;
    }
    let stop = Arc::new(AtomicBool::new(false));
    let t = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(500));
                println!(
                    "{}",
                    serde_json::json!({
                        "event": "progress",
                        "phase": p.phase(),
                        "bytes_read": Progress::get(&p.bytes_read),
                        "total_bytes": Progress::get(&p.total_bytes),
                        "bytes_uploaded": Progress::get(&p.bytes_uploaded),
                        "bytes_downloaded": Progress::get(&p.bytes_downloaded),
                        "files_done": Progress::get(&p.files_done),
                        "total_files": Progress::get(&p.total_files),
                        "can_pause": p.control.is_open(),
                        "pausing": p.control.pause_requested(),
                        "paused": p.control.is_paused(),
                        "stopping": p.control.is_stopping(),
                        "offline_since": locktight_core::backend::offline_since(),
                        "needs_sign_in": locktight_core::backend::signed_out_since().is_some(),
                    })
                );
            }
        })
    };
    let r = f.await;
    stop.store(true, Ordering::Relaxed);
    let _ = t.join();
    r
}

/// Commands for a running backup, one per line on stdin: `pause`, `resume` and `stop`. The app
/// sends them. If the input ends during a pause, nobody is left to end it, so the backup stops.
fn listen_for_commands(p: Arc<Progress>) {
    std::thread::spawn(move || {
        for line in std::io::stdin().lines() {
            let Ok(line) = line else { return };
            match line.trim() {
                "pause" => p.control.pause(),
                "resume" => p.control.resume(),
                "stop" => p.control.stop(),
                _ => false,
            };
        }
        if p.control.pause_requested() {
            p.control.stop();
        }
    });
}

fn move_to_trash(p: &Path) -> Result<PathBuf> {
    let home = std::env::var("HOME").map_err(|_| anyhow!("HOME is not set"))?;
    let trash = Path::new(&home).join(".Trash");
    std::fs::create_dir_all(&trash)?;
    let name = p.file_name().ok_or_else(|| anyhow!("no file name"))?;
    let mut dest = trash.join(name);
    let mut n = 2;
    while dest.exists() {
        dest = trash.join(format!("{} {n}", name.to_string_lossy()));
        n += 1;
    }
    std::fs::rename(p, &dest).with_context(|| format!("moving {} to the Trash", p.display()))?;
    Ok(dest)
}

fn print_run(r: &RunReport) {
    println!(
        "Backup version {} done: {} files ({} changed or new, {} unchanged{}{}), {} read, {} stored in {} new blob(s).",
        r.version,
        r.files_total,
        r.files_uploaded,
        r.files_unchanged,
        if r.files_deduplicated > 0 {
            format!(", {} moved or copied", r.files_deduplicated)
        } else {
            String::new()
        },
        if r.files_repacked > 0 {
            format!(
                ", {} unchanged but stored again to empty a mostly unused blob",
                r.files_repacked
            )
        } else {
            String::new()
        },
        fmt_bytes(r.bytes_read),
        fmt_bytes(r.bytes_stored),
        r.blobs_written
    );
    if r.files_compared > 0 {
        println!(
            "Compared the contents of {} file(s) ({}) with the last backup.",
            r.files_compared,
            fmt_bytes(r.bytes_compared)
        );
    }
    if r.files_not_compared > 0 {
        println!(
            "{} file(s) are only in iCloud: kept by their size and date, not downloaded to compare them.",
            r.files_not_compared
        );
    }
    if r.damaged_blobs.is_empty() {
        println!(
            "Spot check: {} blob(s) downloaded and compared, no damage.",
            r.blobs_checked
        );
    } else {
        println!(
            "Spot check: {} damaged or missing blob(s) found; {} file(s) written again from this Mac.",
            r.damaged_blobs.len(),
            r.files_rewritten_after_damage
        );
        for u in &r.unfixable {
            println!("  could not fix (not on this Mac any more): {u}");
        }
    }
    println!(
        "Versions kept: {}{}.",
        r.versions_kept
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join(", "),
        if r.versions_removed > 0 {
            format!(
                " ({} older removed, {} blob(s) freed)",
                r.versions_removed, r.blobs_deleted
            )
        } else {
            String::new()
        }
    );
    if r.files_carried > 0 {
        println!(
            "{} file(s) could not be read now, and their last copy was kept.",
            r.files_carried
        );
    }
    for w in &r.warnings {
        eprintln!("note: {w}");
    }
    if r.old_files_trashed > 0 && r.old_backups.is_empty() {
        println!(
            "The new backup has everything, so the backup made with the earlier key was moved to \
             the trash ({} file(s)).",
            r.old_files_trashed
        );
    }
    print_old(&r.old_backups);
}

fn print_old(old: &[OldBackup]) {
    for o in old {
        println!(
            "STILL KEPT: the backup made with an earlier key{}: {}.",
            (o.backup_id.as_ref())
                .map(|id| format!(" (Backup ID {id})"))
                .unwrap_or_default(),
            o.why
        );
        // Files that were deleted here do not keep it, so they are not a reason.
        let holding = (o.only_there.unwrap_or(0).saturating_sub(o.deleted)) as usize;
        let shown = holding.min(o.examples.len());
        for e in &o.examples[..shown] {
            println!("  {e}");
        }
        if shown > 0 && holding > shown {
            println!("  and {} more", holding - shown);
        }
    }
    if !old.is_empty() {
        println!(
            "Its key file still restores it, so keep that. It goes to the trash by itself once the \
             new backup has everything. To give it up now: `locktight backup delete-old`."
        );
    }
}

fn print_warnings(w: &[String]) {
    for w in w {
        println!("Warning: {w}.");
    }
}

fn print_status(s: &StatusReport) {
    println!(
        "Backup '{}' (Backup ID {}) → {}",
        s.set, s.backup_id, s.target
    );
    if s.delete_pending {
        println!(
            "DELETE NOT FINISHED: run `locktight backup delete` again. The backup does not run until then."
        );
    }
    match s.target_problem {
        Some("relative") => println!(
            "PLACE NOT CERTAIN: it is on record as a relative path. Say which folder it is with `locktight backup set-target <folder>`."
        ),
        Some("missing") => println!(
            "NOT THERE: connect the disk or server that has the backup, or say where it is now with `locktight backup set-target <folder>`."
        ),
        Some(_) => println!(
            "NOT THERE: that place holds none of this backup's files. Say where they are with `locktight backup set-target <folder>`."
        ),
        None => {}
    }
    println!("Folders:");
    for f in &s.folders {
        println!("  {f}");
    }
    println!("Skipped names: {}", s.excludes.join(", "));
    println!(
        "Schedule: {} (run by the Mac app; `locktight backup run` backs up now)",
        s.schedule
    );
    match &s.last_run {
        Some(r) => println!(
            "Last run: {} — {}{}",
            local_date(r.started_at),
            if r.ok { "ok" } else { "FAILED" },
            if r.message.is_empty() {
                String::new()
            } else {
                format!(" ({})", r.message)
            }
        ),
        None => println!("Last run: never"),
    }
    if s.versions.is_empty() {
        println!("Versions: none yet");
    } else {
        println!("Versions:");
        for v in &s.versions {
            println!(
                "  {:>4}  {}  {} files, {}{}",
                v.version,
                local_date(v.created_at),
                v.files,
                fmt_bytes(v.bytes),
                if v.pinned { "  (pinned)" } else { "" }
            );
        }
        println!("Stored: {} blob(s), {}", s.blobs, fmt_bytes(s.stored_bytes));
    }
    if !s.unread.is_empty() {
        println!("Could not be read at the last backup:");
        for u in &s.unread {
            println!(
                "  {} ({}): {}",
                u.place,
                u.why,
                match u.copy_from {
                    Some(t) => format!("its copy from {} is kept", local_date(t)),
                    None => "NOT in the newest backup".into(),
                }
            );
        }
    }
    if let Some(t) = s.unknown_until {
        println!(
            "NOT MADE BY THIS MAC: version(s) {}. This Mac was restored from an earlier state, or \
             another Mac uses this backup too. They may have newer files than this Mac, and stay \
             until {}.",
            (s.unknown_versions.iter())
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(", "),
            local_date(t)
        );
    }
    print_old(&s.old_backups);
    if s.needs_key_check {
        println!(
            "Key file: NOT CHECKED YET. Move it to a USB drive, then run `locktight backup verify-key <file>`. Backups wait until then."
        );
        if let Some(p) = &s.key_saved_path {
            println!("  It was saved to {p}");
        }
    } else if let Some(t) = s.key_verified_at {
        println!("Key file: checked {}", local_date(t));
        if s.key_check_due {
            println!("  It's been a year: check the key file again (USB drives can fade).");
        }
    }
    if let Some(p) = &s.key_copy_in_downloads {
        println!("Reminder: a copy of the key file is still at {p}. Move it off this Mac.");
    }
}

pub async fn run(cli: &Cli, home: &Home, args: &BackupArgs) -> Result<()> {
    let json = cli.json;
    match &args.cmd {
        BackupCmd::Init {
            folders,
            target,
            key_folder,
            use_key,
            excludes,
            no_default_excludes,
            with_passphrase,
            allow_synced,
            blob_size,
            piece_size,
            zstd_level,
        } => {
            let set = args.set.clone().unwrap_or_else(|| "main".into());
            let spec = target::resolve(&BackendSpec::parse(target)?)?;
            let backend = storage(cli, home, &spec)?;
            let mut ex: Vec<String> = if *no_default_excludes {
                vec![]
            } else {
                DEFAULT_EXCLUDES.iter().map(|s| s.to_string()).collect()
            };
            ex.extend(excludes.iter().cloned());
            let mut p = params(cli);
            if let Some(b) = blob_size {
                p.blob_size = parse_size(b)?;
            }
            if let Some(s) = piece_size {
                p.piece_size = parse_size(s)? as usize;
                p.upload_chunk = p
                    .upload_chunk
                    .min(256 * 1024 * (p.blob_size as usize / (256 * 1024)).max(1));
            }
            if p.blob_size < p.upload_chunk as u64 {
                p.upload_chunk = 256 * 1024;
            }
            if let Some(z) = zstd_level {
                p.zstd_level = (*z).clamp(1, 22);
            }
            let existing = use_key.as_deref().map(read_key).transpose()?;
            let (_, rep) = Backup::init(
                home,
                &set,
                spec,
                backend,
                InitOptions {
                    folders: folders.clone(),
                    excludes: Some(ex),
                    existing_key: existing,
                    key_dir: key_folder.clone(),
                    passphrase: key_passphrase(*with_passphrase)?,
                    allow_synced: *allow_synced,
                    params: p,
                },
            )
            .await?;
            if json {
                println!("{}", serde_json::to_string(&rep)?);
            } else {
                println!(
                    "Backup set up (Backup ID {}) → {}",
                    rep.backup_id, rep.target
                );
                print_warnings(&rep.warnings);
                match &rep.key_file {
                    Some(k) => {
                        println!("Your backup key was saved to:\n  {k}\n");
                        println!("Next:");
                        println!(
                            "  1. Move that file to a USB drive. A second copy (another USB drive or a printout) is a good idea."
                        );
                        println!(
                            "  2. Check it from there:  locktight backup verify-key \"/Volumes/<USB>/{}\"",
                            Path::new(k).file_name().unwrap().to_string_lossy()
                        );
                        println!(
                            "Backups start after step 2. Without the key file nobody, including you, can open them."
                        );
                    }
                    None => println!(
                        "It uses your existing key file, which was just checked. Back up with `locktight backup run`."
                    ),
                }
            }
        }
        BackupCmd::VerifyKey {
            file,
            trash_downloads_copy,
        } => {
            let mut b = open(cli, home, &args.set)?;
            let key = read_key(file)?;
            let path = (file != Path::new("-")).then_some(file.as_path());
            let rep = b.verify_key(&key, path)?;
            let mut trashed = None;
            if *trash_downloads_copy && let Some(c) = &rep.key_copy_in_downloads {
                trashed = Some(move_to_trash(Path::new(c))?);
            }
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "backup_id": rep.backup_id,
                        "verified_at": rep.verified_at,
                        "key_copy_in_downloads": if trashed.is_some() { None } else { rep.key_copy_in_downloads.clone() },
                        "trashed": trashed,
                        "warnings": rep.warnings,
                    })
                );
            } else {
                println!(
                    "Key file checked: it matches this Mac's backup ({}). Backups can run.",
                    rep.backup_id
                );
                print_warnings(&rep.warnings);
                if let Some(t) = trashed {
                    println!(
                        "Moved the copy in Downloads to the Trash ({}).",
                        t.display()
                    );
                } else if let Some(c) = rep.key_copy_in_downloads {
                    println!(
                        "A copy is still at {c}. Once the USB copy is safe, move that one off this Mac (or rerun with --trash-downloads-copy)."
                    );
                }
            }
        }
        BackupCmd::List => {
            let mut sets = backup::list_sets(home)?;
            sets.sort();
            if json {
                println!("{}", serde_json::json!({ "sets": sets }));
            } else if sets.is_empty() {
                println!("No backup is set up on this Mac (`locktight backup init` sets one up).");
            } else {
                for s in sets {
                    println!("{s}");
                }
            }
        }
        BackupCmd::Run { compare_contents } => {
            let mut b = open(cli, home, &args.set)?;
            let p = b.progress.clone();
            p.control.open();
            if json {
                listen_for_commands(p.clone());
            }
            let opts = RunOptions {
                compare_contents: *compare_contents,
            };
            let r = with_events(json, p.clone(), b.run_with(opts)).await;
            p.control.end();
            if json && matches!(r, Err(Error::Cancelled)) {
                println!("{}", serde_json::json!({ "event": "stopped" }));
                return Ok(());
            }
            let r = r?;
            if json {
                println!("{}", serde_json::to_string(&r)?);
            } else {
                print_run(&r);
            }
        }
        BackupCmd::Status => {
            let b = open(cli, home, &args.set)?;
            let s = b.status()?;
            if json {
                println!("{}", serde_json::to_string(&s)?);
            } else {
                print_status(&s);
            }
        }
        BackupCmd::Config {
            add_folder,
            remove_folder,
            add_exclude,
            remove_exclude,
            schedule,
        } => {
            let mut b = open(cli, home, &args.set)?;
            if !add_folder.is_empty() || !remove_folder.is_empty() {
                let remove: Vec<PathBuf> = remove_folder
                    .iter()
                    .map(|p| std::fs::canonicalize(p).unwrap_or(p.clone()))
                    .collect();
                let mut f: Vec<PathBuf> = b
                    .state
                    .folders
                    .iter()
                    .filter(|x| !remove.contains(x))
                    .cloned()
                    .collect();
                f.extend(add_folder.iter().cloned());
                b.set_folders(f)?;
            }
            if !add_exclude.is_empty() || !remove_exclude.is_empty() {
                let mut e: Vec<String> = b
                    .state
                    .excludes
                    .iter()
                    .filter(|x| !remove_exclude.contains(x))
                    .cloned()
                    .collect();
                for x in add_exclude {
                    if !e.contains(x) {
                        e.push(x.clone());
                    }
                }
                b.set_excludes(e)?;
            }
            if let Some(s) = schedule {
                b.set_schedule(s)?;
            }
            let s = b.status()?;
            if json {
                println!("{}", serde_json::to_string(&s)?);
            } else {
                print_status(&s);
            }
        }
        BackupCmd::SetTarget {
            target: place,
            start_again,
            yes,
        } => {
            let spec = parse_place(place)?;
            let spec = if *start_again {
                target::resolve(&spec)?
            } else {
                target::resolve_existing(&spec)?
            };
            let mut b = open_at(cli, home, &args.set, Some(&spec))?;
            if *start_again && !*yes {
                if !interactive() {
                    bail!("pass --yes to begin a new backup in an empty place");
                }
                if !confirm(&format!(
                    "Begin a new backup in {}? The next run uploads everything again. What is in \
                     the old place stays there, but this Mac does not use it any more.",
                    spec.display()
                ))? {
                    return Ok(());
                }
            }
            let rep = if *start_again {
                b.start_again(&spec).await?
            } else {
                b.set_target(&spec).await?
            };
            let list = |v: &[u64]| v.iter().map(u64::to_string).collect::<Vec<_>>().join(", ");
            if json {
                println!("{}", serde_json::to_string(&rep)?);
            } else if rep.started_again {
                println!(
                    "Backup '{}' begins again in {}, with the same key. The next run uploads \
                     everything.",
                    rep.set, rep.target
                );
            } else {
                println!("Backup '{}' is now kept in {}.", rep.set, rep.target);
                if !rep.versions.is_empty() {
                    println!("Versions there: {}.", list(&rep.versions));
                }
                if !rep.versions_missing.is_empty() {
                    println!(
                        "Not there: version {}. The next run uploads again what is missing.",
                        list(&rep.versions_missing)
                    );
                }
            }
        }
        BackupCmd::Pin { version } => {
            let mut b = open(cli, home, &args.set)?;
            b.pin(Some(*version))?;
            if !json {
                println!("Version {version} is kept until you unpin it.");
            } else {
                println!("{}", serde_json::json!({ "pinned": version }));
            }
        }
        BackupCmd::Unpin => {
            let mut b = open(cli, home, &args.set)?;
            b.pin(None)?;
            if json {
                println!("{}", serde_json::json!({ "pinned": null }));
            } else {
                println!("No version is pinned; the next run keeps the usual two.");
            }
        }
        BackupCmd::Versions { key } => {
            let src = source(cli, home, &args.set, key).await?;
            let vs = src.versions().await;
            let loose = src.loose_data().await.unwrap_or(None);
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "backup_id": src.backup_id(),
                        "versions": vs,
                        "missing_newest": src.newest_is_missing(),
                        "last_made": src.last_made,
                        "loose_data": loose,
                    })
                );
            } else {
                println!("Backup ID {}", src.backup_id());
                for v in &vs {
                    match &v.problem {
                        None => println!(
                            "  {:>4}  {}  {} files, {}  ({})",
                            v.version,
                            v.created_at.map(local_date).unwrap_or_default(),
                            v.files,
                            fmt_bytes(v.bytes),
                            v.roots.join(", ")
                        ),
                        Some(p) => println!("  {:>4}  can't be used: {p}", v.version),
                    }
                }
                if let Some(m) = src.newest_is_missing() {
                    println!(
                        "NOT IN THE LIST: version {m}, the last backup that this Mac made there."
                    );
                } else if let Some(n) = loose.filter(|n| *n > 0) {
                    println!(
                        "note: {n} data file(s) belong to none of these versions. That is normal \
                         while a backup runs or after one that was cut off. If you expect a newer \
                         version, its list of files may be missing."
                    );
                }
            }
        }
        BackupCmd::Restore {
            key,
            version,
            to,
            overwrite,
            partial,
            paths,
        } => {
            let sel = VersionSel::parse(version)?;
            if !json {
                crate::note_link(to);
            }
            let src = source(cli, home, &args.set, key).await?;
            let mut sel = sel;
            if *overwrite && !json {
                // What replaces the files is shown first, and "latest" is only a name for it.
                let c = src.choose(sel).await?;
                println!(
                    "Version {}, made {}, replaces files in {}.",
                    c.version,
                    local_date(c.created_at),
                    to.display()
                );
                if !c.certain && interactive() {
                    println!(
                        "It is the newest version in the list, but nothing on this Mac proves that \
                         it is the last backup."
                    );
                    if let Some(d) = src.doubt().await {
                        println!("Note: {d}.");
                    }
                    if !confirm("Replace files with this version?")? {
                        return Ok(());
                    }
                    sel = VersionSel::Number(c.version);
                }
            }
            let p = src.progress.clone();
            let opts = RestoreOptions {
                paths: paths.clone(),
                overwrite: *overwrite,
                partial: *partial,
            };
            let rep = with_events(json, p.clone(), src.restore_with(sel, to, &opts)).await;
            let done = p.files_done.load(std::sync::atomic::Ordering::Relaxed);
            let rep = match rep {
                Err(e) if done > 0 => {
                    let kept = if *overwrite {
                        ""
                    } else {
                        ": files that are there already are kept"
                    };
                    return Err(anyhow::Error::from(e).context(format!(
                        "the restore stopped after {done} files, which stay in {}. Restore again \
                         to go on with the rest{kept}",
                        to.display()
                    )));
                }
                r => r?,
            };
            if json {
                println!("{}", serde_json::to_string(&rep)?);
            } else {
                println!(
                    "Restored version {} (made {}): {} file(s), {} into {}. Every file's SHA-512 was checked.",
                    rep.version,
                    local_date(rep.created_at),
                    rep.files_restored,
                    fmt_bytes(rep.bytes_restored),
                    to.display()
                );
                if !rep.skipped_existing.is_empty() {
                    println!(
                        "Kept {} file(s) that already existed there (--overwrite replaces them).",
                        rep.skipped_existing.len()
                    );
                }
                for m in &rep.missing {
                    println!("  not in this version: {m}");
                }
                crate::print_renamed(&rep.renamed);
                for pr in &rep.problems {
                    println!("  problem: {pr}");
                }
            }
            if !rep.problems.is_empty() {
                bail!("{} item(s) could not be restored", rep.problems.len());
            }
        }
        BackupCmd::NewKey {
            key_folder,
            with_passphrase,
            allow_synced,
            yes,
        } => {
            let mut b = open(cli, home, &args.set)?;
            if !*yes {
                if !interactive() {
                    bail!("making a new key retires the old one: pass --yes");
                }
                if !confirm(
                    "Make a new backup key? The next run uploads everything again. The backup made with the old key \
                     goes to the trash once the new one has every file of it that is still on this \
                     Mac, so connect all disks that are backed up.",
                )? {
                    return Ok(());
                }
            }
            let rep = b
                .new_key(
                    key_folder.clone(),
                    key_passphrase(*with_passphrase)?,
                    *allow_synced,
                )
                .await?;
            if json {
                println!("{}", serde_json::to_string(&rep)?);
            } else {
                print_warnings(&rep.warnings);
                println!(
                    "New key saved to {} (Backup ID {}).",
                    rep.key_file.unwrap_or_default(),
                    rep.backup_id
                );
                println!(
                    "Move it to a USB drive and check it with `locktight backup verify-key`. The next run then uploads everything under the new key. Keep the old key file until `locktight backup status` no longer lists the old backup."
                );
            }
        }
        BackupCmd::DeleteOld { yes } => {
            let mut b = open(cli, home, &args.set)?;
            let old = b.old_backups_now()?;
            if old.is_empty() {
                bail!("no backup made with an earlier key is kept");
            }
            let about = b.about_trash();
            if !json {
                for o in &old {
                    let dates: Vec<String> = (o.versions.iter())
                        .map(|(v, t)| format!("{v} ({})", local_date(*t)))
                        .collect();
                    println!(
                        "Backup ID {}, version {}",
                        o.backup_id.as_deref().unwrap_or("not known"),
                        if dates.is_empty() {
                            "not known".into()
                        } else {
                            dates.join(", ")
                        }
                    );
                    match o.only_there {
                        Some(0) => println!("  The new backup has every file of it."),
                        Some(n) => println!(
                            "  Files that are ONLY in this backup: {n}{}",
                            match o.deleted {
                                0 => String::new(),
                                d => format!(" ({d} of them deleted on this Mac)"),
                            }
                        ),
                        None => println!("  This Mac has no list of its files."),
                    }
                    for e in &o.examples {
                        println!("    {e}");
                    }
                    if let Some(v) = o.pinned {
                        println!("  You pinned its version {v}.");
                    }
                }
            }
            if !*yes {
                if !interactive() {
                    bail!("pass --yes to move the old backup to the trash");
                }
                if !confirm(&format!(
                    "Move it to the trash? {about} After that nobody can get these files back \
                     from it."
                ))? {
                    return Ok(());
                }
            }
            let p = b.progress.clone();
            let r = with_events(json, p, b.delete_old_backups()).await?;
            if json {
                println!("{}", serde_json::json!({ "files": r.old_files_trashed }));
            } else {
                println!(
                    "Moved {} file(s) of the old backup to the trash. {about}",
                    r.old_files_trashed
                );
            }
        }
        BackupCmd::Delete { yes } => {
            let b = open(cli, home, &args.set)?;
            let about = b.about_trash();
            let set = b
                .dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if !*yes {
                if !interactive() {
                    bail!("pass --yes to delete the backup");
                }
                if !confirm(&format!(
                    "Move every file of backup '{set}' to the trash and stop backing up? {about} \
                     After that the key file can't restore it."
                ))? {
                    return Ok(());
                }
            }
            let p = b.progress.clone();
            let r = with_events(json, p, b.delete_remote(home)).await?;
            if json {
                println!("{}", serde_json::to_string(&r)?);
            } else {
                println!(
                    "Moved {} file(s) ({}) of backup '{set}' to the trash. This Mac no longer backs it up. {about}",
                    r.files,
                    locktight_core::preflight::fmt_bytes(r.bytes)
                );
                for g in r.generations.iter().filter(|g| !g.current && g.files > 0) {
                    println!(
                        "  {} of them were made with an earlier key{}.",
                        g.files,
                        (g.backup_id.as_ref())
                            .map(|id| format!(" (Backup ID {id})"))
                            .unwrap_or_default()
                    );
                }
                for n in &r.notes {
                    println!("  note: {n}");
                }
            }
        }
        BackupCmd::Forget { yes } => {
            let set = match &args.set {
                Some(s) => s.clone(),
                None => backup::default_set(home)?,
            };
            if !*yes {
                if !interactive() {
                    bail!("pass --yes to forget the backup on this Mac");
                }
                if !confirm(&format!(
                    "Forget backup '{set}' on this Mac? Its files on Drive stay; the key file can still restore them."
                ))? {
                    return Ok(());
                }
            }
            Backup::forget(home, &set)?;
            if json {
                println!("{}", serde_json::json!({ "forgotten": set }));
            } else {
                println!("This Mac no longer backs up '{set}'. Nothing on Drive was removed.");
            }
        }
    }
    Ok(())
}
