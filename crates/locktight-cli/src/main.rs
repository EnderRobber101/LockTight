//! `locktight` — command-line client for the LockTight core engine.
//!
//! Every mutating command prints a Pre-Flight Diff and asks for confirmation before anything is
//! written (`--yes` skips the prompt for scripting; the diff is always printed).

/// Like the standard ones, except that nobody has to be there to read it. The standard ones end
/// the program when the other end is closed (`locktight ls | head`). If the app is ended by force,
/// that would be before its vault process has closed the volume, and every program that then looks
/// into the folder would hang.
macro_rules! print {
    ($($t:tt)*) => {{ let _ = ::std::io::Write::write_fmt(&mut ::std::io::stdout(), format_args!($($t)*)); }};
}
macro_rules! println {
    () => { print!("\n") };
    ($($t:tt)*) => { print!("{}\n", format_args!($($t)*)) };
}
macro_rules! eprint {
    ($($t:tt)*) => {{ let _ = ::std::io::Write::write_fmt(&mut ::std::io::stderr(), format_args!($($t)*)); }};
}
macro_rules! eprintln {
    () => { eprint!("\n") };
    ($($t:tt)*) => { eprint!("{}\n", format_args!($($t)*)) };
}

mod backup_cmd;
mod forget_cmd;
mod problems;
#[cfg(feature = "test-tools")]
mod test_tools;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use locktight_core::backend::drive::{
    DRIVE_SCOPE, DriveBackend, DriveEndpoints, OAuthClient, TokenProvider, TokenStore, http_client,
    login_interactive,
};
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{Backend, BackendSpec, DynBackend};
use locktight_core::catalog::{Catalog, NodeType};
use locktight_core::check::{CheckOptions, CheckOutcome, CheckReport};
use locktight_core::consts::{APP_NAME, PRODUCTION_BLOB_SIZE};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::{Home, write_atomic};
use locktight_core::kit::EarlierWords;
use locktight_core::preflight::{ChangeSet, fmt_bytes};
use locktight_core::progress::Progress;
use locktight_core::vault::{Settings, SyncOutcome, Vault, new_vault_id};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

/// Large blocks go back to macOS when they are freed, so an idle vault stays small.
#[global_allocator]
static ALLOCATOR: locktight_core::memory::ReturnLarge = locktight_core::memory::ReturnLarge;

#[derive(Parser)]
#[command(
    name = "locktight",
    version,
    about = "Post-quantum encrypted, zero-metadata vault on Google Drive"
)]
struct Cli {
    /// Application data folder (default: ~/Library/Application Support/LockTight or $LOCKTIGHT_HOME)
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    /// Vault id (or unique prefix); defaults to the default vault
    #[arg(long, global = true)]
    vault: Option<String>,
    /// Machine-readable JSON output (init, recover, vaults, drive status, quick-unlock)
    #[arg(long, global = true)]
    json: bool,
    /// Read secrets from stdin before running: lines of NAME=value (PASSPHRASE,
    /// NEW_PASSPHRASE, RECOVERY_WORDS, QUICK_KEY), ended by an empty line. Used by the Mac app,
    /// so secrets never appear in files, arguments or the environment.
    #[arg(long, global = true, hide = true)]
    stdin_secrets: bool,
    #[command(flatten)]
    perf: PerfArgs,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args, Clone)]
struct PerfArgs {
    /// Blob uploads at once (the app's speed modes use 1, 2 or 8; 8 fills a 1 Gbps line)
    #[arg(long, global = true, default_value_t = 4)]
    upload_concurrency: usize,
    /// Downloads at once (the app's speed modes use 2, 4 or 16; 16 fills a 1 Gbps line)
    #[arg(long, global = true, default_value_t = 8)]
    download_concurrency: usize,
    /// zstd level for compressible files (3 = fast, 6 = medium, 12 = high)
    #[arg(long, global = true, default_value_t = 6)]
    zstd_level: i32,
    /// Take over the vault lease even if another Mac appears to hold it
    #[arg(long, global = true)]
    force_unlock: bool,
}

#[derive(Subcommand)]
enum UploadCmd {
    /// Stop sending until `resume` (the vault stays unlocked)
    Pause,
    /// Continue a paused upload
    Resume,
    /// Stop the upload; nothing unfinished is kept in the vault
    Stop,
}

/// Say where files really go when the chosen folder is reached through a link.
pub(crate) fn note_link(dest: &Path) {
    if let Some(real) = locktight_core::safe_write::behind_link(dest) {
        eprintln!(
            "Note: {} is reached through a link. The files go to {}",
            dest.display(),
            real.display()
        );
    }
}

/// Items whose names this disk sees as the same as another's.
pub(crate) fn print_renamed(renamed: &[locktight_core::preflight::Rename]) {
    if !renamed.is_empty() {
        println!(
            "Restored {} item(s) under another name, because this disk sees two names as one:",
            renamed.len()
        );
        for r in renamed {
            println!("  {} as {}", r.from, r.to);
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new vault (prints the 24-word recovery kit once)
    Init {
        /// `drive` or `local:/path/to/folder` (a folder standing in for Google Drive)
        #[arg(long, default_value = "drive")]
        backend: String,
        /// Blob size (production is 256MiB; smaller sizes are for testing only)
        #[arg(long, default_value = "256MiB", hide = true)]
        blob_size: String,
        /// Argon2id memory in MiB for the passphrase key file
        #[arg(long, default_value_t = 1024)]
        kdf_memory_mib: u32,
        /// Parity: K+M (data blobs per group + parity blobs, M = 1 or 2), or `off`
        #[arg(long, default_value = "40+2")]
        parity: String,
        /// Also save the recovery kit as a text file (never replaces a file; move it to a USB
        /// drive or print it and delete it)
        #[arg(long, value_name = "FILE")]
        save_kit: Option<PathBuf>,
        /// Allow --save-kit inside a cloud-synced folder (iCloud Drive, Google Drive, Dropbox…)
        #[arg(long)]
        allow_synced: bool,
        /// A name for the vault (encrypted on Drive, shown on your Macs)
        #[arg(long)]
        name: Option<String>,
    },
    /// The vault's recovery kit. The vault takes no files until someone has shown on this Mac that
    /// they have its 24 words
    Kit {
        #[command(subcommand)]
        cmd: KitCmd,
    },
    /// Set up this Mac from the 24-word recovery kit
    Recover {
        #[arg(long, default_value = "drive")]
        backend: String,
        #[arg(long, default_value_t = 1024)]
        kdf_memory_mib: u32,
        /// Read the 24 words from a recovery kit text file instead of typing them
        #[arg(long, value_name = "FILE")]
        kit_file: Option<PathBuf>,
    },
    /// Google Drive account setup (Bring-Your-Own OAuth client)
    Drive {
        #[command(subcommand)]
        cmd: DriveCmd,
    },
    /// Encrypted backups of folders on this Mac, with their own key file
    Backup(backup_cmd::BackupArgs),
    /// List vaults registered on this Mac
    Vaults,
    /// Vault statistics: files, blobs, packing efficiency
    Status,
    /// Storage overview: room left on Google Drive, the vault's size, wasted space, the last
    /// Full Check, and a warning when Drive is filling up
    Storage,
    /// Show exactly what Google sees in the LockTight folder (names and sizes only), and what
    /// each file is, decoded on this Mac with the vault's keys
    Inspect,
    /// Move all of this vault's files to the trash (Google Drive keeps them 30 days; on a disk it
    /// is the folder LockTight/Trash, until you delete it) and remove the vault from this Mac. Other vaults and your own files are not touched.
    ///
    /// Changes made in Finder that were never uploaded do not go to the trash. If there are any,
    /// they are listed, nothing is deleted, and the exit status is 7. The same goes for files that
    /// storage has lost while this Mac still has all of their contents.
    Destroy {
        /// Skip the confirmation prompt (never the question about what is only on this Mac)
        #[arg(short = 'y', long)]
        yes: bool,
        /// First copy what is only on this Mac to this new or empty folder
        #[arg(long, value_name = "FOLDER")]
        save_unsent_to: Option<PathBuf>,
        /// Delete what is only on this Mac, too
        #[arg(long)]
        discard_unsent: bool,
        /// With `--yes`: go on if storage lost the vault's file list. If only this Mac has it, nobody
        /// can bring the files back from the trash afterwards
        #[arg(long)]
        without_list: bool,
    },
    /// Remove a vault from this Mac whose storage is gone for good: its disk was lost, its Google
    /// account does not exist any more, or another Mac deleted the vault. Changes nothing in
    /// storage, and refuses while the vault's files are there (`destroy` is for that).
    ///
    /// Changes made in Finder that were never uploaded, and files that this Mac still has all of
    /// the contents of, would be gone with it. If there are any, they are listed, nothing is
    /// removed, and the exit status is 7.
    Forget {
        /// Skip the confirmation prompt (never the question about what is only on this Mac)
        #[arg(short = 'y', long)]
        yes: bool,
        /// First copy what is only on this Mac to this new or empty folder
        #[arg(long, value_name = "FOLDER")]
        save_to: Option<PathBuf>,
        /// Remove what is only on this Mac, too
        #[arg(long)]
        discard: bool,
        /// Go on without the passphrase. Changes made in Finder can be copied without it; files of
        /// the vault cannot, because they are encrypted
        #[arg(long)]
        no_passphrase: bool,
        /// With `--yes`: go on although this Mac is signed out of Google, and nobody can look
        /// whether the vault's files are still there
        #[arg(long)]
        signed_out: bool,
    },
    /// Test tool (only in builds with `--features test-tools`): damage one object that this test
    /// run created, for live repair tests (see test_tools.rs). Actions: list (name, size, id),
    /// mine (the same, only this run's objects), account (the signed-in Google account's
    /// permission id), flip, randfill, truncate, remove (to the trash), copy (NAME gets OTHER's
    /// bytes), swap, drop-folder (trash the empty test folder).
    #[cfg(feature = "test-tools")]
    #[command(hide = true)]
    TestDamage {
        /// drive or local:/path
        #[arg(long, default_value = "drive")]
        backend: String,
        action: String,
        name: Option<String>,
        other: Option<String>,
        /// Byte to flip one bit of (flip)
        #[arg(long, default_value_t = 300_000)]
        offset: u64,
    },
    /// Stage a new file of SIZE random bytes at the top of the vault, as if Finder had written
    /// it, without mounting (tests the app's automatic upload). The vault must not be mounted.
    #[cfg(feature = "test-tools")]
    #[command(hide = true)]
    TestStage {
        name: String,
        #[arg(long, default_value = "64KiB")]
        size: String,
        /// As if the app that writes the file never closed it
        #[arg(long)]
        unclosed: bool,
    },
    /// List a folder
    Ls {
        #[arg(default_value = "/")]
        path: String,
        #[arg(short, long)]
        long: bool,
        /// Include soft-deleted entries
        #[arg(long)]
        deleted: bool,
    },
    /// Copy local files/folders into the vault (streams straight to Drive; no local staging)
    Put {
        #[arg(required = true)]
        sources: Vec<PathBuf>,
        /// Destination folder in the vault
        #[arg(long, default_value = "/")]
        to: String,
        #[command(flatten)]
        confirm: ConfirmArgs,
    },
    /// Copy a file or folder out of the vault (verifies SHA-512 of every file)
    Get {
        path: String,
        dest: PathBuf,
        /// Overwrite existing local files
        #[arg(long)]
        force: bool,
    },
    /// Soft-delete files or folders (reversible with `undelete` until `gc`)
    Rm {
        #[arg(required = true)]
        paths: Vec<String>,
        #[arg(short, long)]
        recursive: bool,
        #[command(flatten)]
        confirm: ConfirmArgs,
    },
    /// Restore the most recently deleted item at PATH
    Undelete {
        path: String,
        #[command(flatten)]
        confirm: ConfirmArgs,
    },
    /// Create a folder
    Mkdir {
        path: String,
        #[command(flatten)]
        confirm: ConfirmArgs,
    },
    /// Move or rename within the vault (catalog only, no data rewritten)
    Mv {
        src: String,
        dst: String,
        #[command(flatten)]
        confirm: ConfirmArgs,
    },
    /// Purge soft-deleted files and delete empty or orphaned blobs from Drive
    Gc {
        /// Only purge items deleted longer ago than this (e.g. 30d, 12h); default: all
        #[arg(long)]
        older_than: Option<String>,
        /// Never download to update parity: empty blobs that are still in a parity group with
        /// live blobs stay on Drive until the whole group is empty or the next defrag
        #[arg(long)]
        keep_dead_blobs: bool,
        #[command(flatten)]
        confirm: ConfirmArgs,
    },
    /// Repack fragmented blobs (Locality-First Best-Fit) and free Drive space
    Defrag {
        /// Rewrite sealed blobs whose reclaimable share exceeds this fraction
        #[arg(long, default_value_t = 0.2)]
        threshold: f64,
        /// Also make this folder contiguous
        #[arg(long)]
        path: Option<String>,
        #[command(flatten)]
        confirm: ConfirmArgs,
    },
    /// Integrity audit (quick: inventory + catalog; --full: download and SHA-512 every file)
    Verify {
        #[arg(long)]
        full: bool,
    },
    /// Full Check: download and check every blob, file and parity object. Resumable: Ctrl-C
    /// pauses, and running it again continues where it stopped. Changes nothing.
    Check {
        /// Check only a random share of objects, e.g. 5% (a low-data spot check)
        #[arg(long)]
        sample: Option<String>,
        /// Download at most this fast, e.g. 5MiB (per second)
        #[arg(long)]
        max_rate: Option<String>,
        /// Discard saved progress and start over
        #[arg(long)]
        restart: bool,
        /// Ask a check running in another window to pause
        #[arg(long)]
        pause: bool,
        /// Skip the data-use confirmation
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Rebuild missing or damaged blobs and parity from the rest of their group (uses what the
    /// storage listing and the last `check` found). Damaged copies go to the trash.
    Repair {
        #[command(flatten)]
        confirm: ConfirmArgs,
        /// The current catalog on storage is missing or damaged: put this Mac's last verified
        /// copy back (shows its version and date and checks storage first)
        #[arg(long)]
        catalog_from_mac: bool,
        /// With --catalog-from-mac --yes: only if the preview that gave this token still holds
        #[arg(long, requires = "catalog_from_mac")]
        token: Option<u64>,
    },
    /// Finish an upload or clean-up that an interruption left (shows what will be published
    /// or removed first). Opening and syncing never do this on their own.
    Resume {
        #[command(flatten)]
        confirm: ConfirmArgs,
    },
    /// Which Mac may change this vault (one at a time); make this Mac the writer
    Writer {
        #[command(subcommand)]
        cmd: WriterCmd,
    },
    /// Show or change the vault's name (encrypted on Drive, shown on your Macs)
    Name {
        /// The new name, or "" to remove it
        set: Option<String>,
    },
    /// Show or change parity (Reed–Solomon groups that can rebuild lost blobs)
    Parity {
        /// New setting: K+M (e.g. 40+2, 40+1) or `off`. Applies to blobs written from now on.
        set: Option<String>,
    },
    /// Touch ID support for the Mac app: a second key that opens this Mac's key file
    QuickUnlock {
        #[command(subcommand)]
        cmd: QuickCmd,
    },
    /// Change the local passphrase on this Mac
    Passwd {
        #[arg(long, default_value_t = 1024)]
        kdf_memory_mib: u32,
    },
    /// Show the vault in Finder (default ~/LockTight); runs until Ctrl-C or `locktight unmount`
    Mount {
        /// Folder to mount at (created if missing; must be empty)
        #[arg(long)]
        at: Option<PathBuf>,
        /// Internet speed mode: `slow` (no read-ahead, 2 downloads and 1 upload at a time, cached
        /// data kept until the cache is full), `normal` (4 downloads, 2 uploads, read-ahead up
        /// to 64 MiB) or `fast` (16 downloads, 8 uploads, read-ahead up to 256 MiB, for 1 Gbps)
        #[arg(long, default_value = "normal")]
        mode: String,
        /// Same as `--mode slow`
        #[arg(long)]
        slow: bool,
        /// SSD cache size (encrypted pages of blob data)
        #[arg(long, default_value = "10GiB")]
        ssd_cache: String,
        /// RAM cache size
        #[arg(long, default_value = "1GiB")]
        ram_cache: String,
        /// Don't show `.zip` files as browsable `NAME.zip.contents` folders
        #[arg(long)]
        no_zip_folders: bool,
        /// Hide the volume from Finder's sidebar
        #[arg(long, hide = true)]
        nobrowse: bool,
        /// Run for the Mac app: print JSON events on stdout, and unmount (lock) when stdin is
        /// closed, e.g. because the app quit or crashed
        #[arg(long, hide = true)]
        app: bool,
    },
    /// Unmount the running mount
    Unmount {
        /// At once: stop a running upload, check or repair, and close files that are open there
        #[arg(long)]
        now: bool,
    },
    /// Show changes made in Finder that are not uploaded yet (the Pre-Flight Diff)
    Changes {
        /// Show what an automatic upload would do now. It leaves out files that are still being
        /// saved, or that would become empty
        #[arg(long)]
        automatic: bool,
        #[arg(long, default_value_t = 40)]
        diff_lines: usize,
    },
    /// Upload the changes made in Finder (shows the Pre-Flight Diff first)
    Commit {
        #[command(flatten)]
        confirm: ConfirmArgs,
    },
    /// Pause, continue or stop the upload a mounted vault is running
    Upload {
        #[command(subcommand)]
        cmd: UploadCmd,
    },
    /// Keep a Finder edit that is held back as it is on this Mac, so it can be uploaded (`changes`
    /// lists them; to go back to the vault's version, use `discard`)
    KeepIncomplete { path: String },
    /// Throw away changes made in Finder that are not uploaded yet
    Discard {
        /// Only this item (and everything below it); default: everything
        path: Option<String>,
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Keep a file or folder on this Mac for offline use (downloads it now)
    Pin { path: String },
    /// Stop keeping a file or folder on this Mac
    Unpin { path: String },
    /// List what is kept on this Mac for offline use
    Pins,
    /// Switch the running mount's internet speed mode: `slow`, `normal` or `fast`
    Mode { mode: String },
    /// Show the mount's caches, or change their sizes
    Cache {
        /// New SSD cache size (e.g. 20GiB)
        #[arg(long)]
        ssd: Option<String>,
        /// New RAM cache size (e.g. 2GiB)
        #[arg(long)]
        ram: Option<String>,
        /// Empty the caches (pinned files stay)
        #[arg(long)]
        clear: bool,
    },
    /// Pull changes other Macs made (the mount also does this every 10 minutes)
    Sync,
}

#[derive(Subcommand)]
enum WriterCmd {
    /// Show whether this Mac may change the vault
    Status,
    /// Make this Mac the vault's writer. Stop LockTight on the other Mac first: it becomes
    /// read-only the next time it syncs.
    TakeOver {
        /// Confirm that LockTight has stopped on the Mac that wrote until now
        #[arg(long)]
        other_mac_stopped: bool,
        #[arg(short = 'y', long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum QuickCmd {
    /// Add a quick-unlock key (needs the passphrase) and print it once, in hex. The Mac app
    /// keeps it sealed by the Secure Enclave behind Touch ID.
    Enable,
    /// Remove the quick-unlock key from this Mac's key file
    Disable,
    /// Show whether a quick-unlock key is set up
    Status,
}

#[derive(Subcommand)]
enum DriveCmd {
    /// Sign in with your own Google Cloud OAuth client (Desktop app type)
    Login {
        /// Path to the client_secret_*.json downloaded from Google Cloud Console
        #[arg(long)]
        client_secret: Option<PathBuf>,
        /// Print the sign-in URL instead of opening the browser
        #[arg(long)]
        no_browser: bool,
        /// Refuse any Google account other than the one this Mac uses for LockTight
        #[arg(long)]
        same_account: bool,
    },
    /// Show whether Drive credentials are configured
    Status {
        /// Also ask Google whether the sign-in still works (with --json)
        #[arg(long)]
        verify: bool,
    },
    /// How much room is left in the Google account (Drive, Gmail and Photos share it)
    Space,
    /// List folders that an earlier LockTight version left inside My Drive/LockTight
    OldFolders {
        /// Move them to the Drive trash (you can restore them there for 30 days)
        #[arg(long)]
        trash: bool,
    },
}

#[derive(Subcommand)]
enum KitCmd {
    /// Show that you have the 24 words
    Confirm {
        /// Read them from the recovery kit text file instead of typing them
        #[arg(long, value_name = "FILE")]
        kit_file: Option<PathBuf>,
    },
    /// New words, when the setup was cut off before the kit was confirmed. The earlier words go on
    /// working until the new ones are confirmed. Then LockTight removes the settings files that the
    /// earlier words open, and says if it cannot tell whether that was all of them
    New {
        /// Also when this Mac has no record that the vault was never finished: somebody may have
        /// its earlier words, and these are to stop working
        #[arg(long)]
        replace: bool,
        /// Also save the recovery kit as a text file (never replaces a file)
        #[arg(long, value_name = "FILE")]
        save_kit: Option<PathBuf>,
        /// Allow --save-kit inside a cloud-synced folder
        #[arg(long)]
        allow_synced: bool,
    },
}

#[derive(Args, Clone)]
struct ConfirmArgs {
    /// Skip the confirmation prompt (the Pre-Flight Diff is still printed)
    #[arg(short = 'y', long)]
    yes: bool,
    /// Show the Pre-Flight Diff and exit without changing anything
    #[arg(long)]
    dry_run: bool,
    /// Maximum lines per diff section
    #[arg(long, default_value_t = 40)]
    diff_lines: usize,
}

fn main() {
    let given = Cli::command().get_matches();
    let cli = Cli::from_arg_matches(&given).unwrap_or_else(|e| e.exit());
    problems::watch(cli.home.clone().unwrap_or_else(Home::default_location));
    NO_QUESTIONS.store(cli.stdin_secrets, Ordering::Relaxed);
    if cli.stdin_secrets
        && let Err(e) = read_stdin_secrets()
    {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    // Commands for a vault that is on this Mac.
    let on_a_vault = !matches!(
        cli.cmd,
        Cmd::Init { .. } | Cmd::Recover { .. } | Cmd::Drive { .. } | Cmd::Backup(_)
    );
    let r = rt.block_on(run(cli));
    // Whatever a background thread still waits for must not keep this process, and the keys in
    // it, alive.
    rt.shutdown_timeout(Duration::from_secs(2));
    if let Err(e) = r {
        if let Some(kind) = problems::kind(&e) {
            let command = given.subcommand_name().unwrap_or_default();
            tracing::warn!(kind = %format!("{command}: {kind}"), "a command failed");
        }
        eprintln!("error: {e:#}");
        let known = e.downcast_ref::<locktight_core::error::Error>();
        if known.is_some_and(|e| e.is_catalog_conflict()) {
            eprintln!(
                "Two items would have got the same place in the vault. Nothing was recorded, and \
                 the catalog is not damaged. Look at the vault with `locktight ls` and try again \
                 with other names."
            );
        }
        if known.is_some_and(|e| e.is_catalog_damage()) {
            eprintln!(
                "This Mac's copy of the catalog looks damaged. Your files on Drive are not \
                 affected. Lock the vault and unlock it again: LockTight then mends the copy."
            );
        }
        if matches!(known, Some(locktight_core::error::Error::BadPassphrase))
            && std::io::stderr().is_terminal()
        {
            eprintln!(
                "If you forgot it, `locktight recover` sets a new one with your 24 recovery words. \
                 Everything else on this Mac stays as it is."
            );
        }
        if matches!(
            e.downcast_ref::<locktight_core::error::Error>(),
            Some(locktight_core::error::Error::SignedOut)
        ) {
            if std::io::stderr().is_terminal() {
                eprintln!("Run `locktight drive login`.");
            }
            std::process::exit(SIGNED_OUT_EXIT);
        }
        if matches!(
            e.downcast_ref::<locktight_core::error::Error>(),
            Some(locktight_core::error::Error::Rollback(_))
        ) {
            std::process::exit(FILE_LIST_LOST_EXIT);
        }
        use locktight_core::error::Error::{StorageGone, VaultGone};
        let gone = match known {
            Some(StorageGone(_)) => Some(STORAGE_GONE_EXIT),
            Some(VaultGone(_)) => Some(VAULT_GONE_EXIT),
            _ => None,
        };
        if let Some(exit) = gone.filter(|_| on_a_vault) {
            if std::io::stderr().is_terminal() {
                eprintln!(
                    "If the vault's files are gone for good, `locktight forget` removes it from \
                     this Mac. It first shows what only this Mac still has."
                );
            }
            std::process::exit(exit);
        }
        if matches!(
            e.downcast_ref::<locktight_core::error::Error>(),
            Some(locktight_core::error::Error::KitPending)
        ) {
            std::process::exit(KIT_PENDING_EXIT);
        }
        if e.is::<forget_cmd::CannotLook>() {
            std::process::exit(SIGNED_OUT_EXIT);
        }
        if e.is::<forget_cmd::OnlyHere>() {
            std::process::exit(ONLY_HERE_EXIT);
        }
        if e.is::<forget_cmd::NoList>() {
            std::process::exit(FILE_LIST_LOST_EXIT);
        }
        if e.is::<forget_cmd::NeedsPassphrase>() {
            std::process::exit(PASSPHRASE_EXIT);
        }
        if matches!(
            e.downcast_ref::<locktight_core::error::Error>(),
            Some(locktight_core::error::Error::KeyPassphraseNeeded)
        ) {
            std::process::exit(PASSPHRASE_EXIT);
        }
        std::process::exit(1);
    }
}

/// The exit code when Google refused this Mac's sign-in. The app then offers to sign in.
const SIGNED_OUT_EXIT: i32 = 3;
/// The exit code when storage lost the vault's newest file list, or went back to an older one.
/// The app then offers Restore File List.
const FILE_LIST_LOST_EXIT: i32 = 4;
/// The exit code when the vault takes no files yet because its recovery kit was never confirmed.
const KIT_PENDING_EXIT: i32 = 5;
/// Delete Vault or Remove from This Mac found something that is only on this Mac.
const ONLY_HERE_EXIT: i32 = 7;
/// A passphrase is needed and none was given: a backup key file has one of its own, or Remove from
/// This Mac has to open the vault. The app then asks for it.
const PASSPHRASE_EXIT: i32 = 8;
/// The folder with the vault's files is not there, for example because its disk is not connected.
/// The app then offers Remove from This Mac, as it does after the next one.
const STORAGE_GONE_EXIT: i32 = 9;
/// Storage is there and has no file of the vault any more.
const VAULT_GONE_EXIT: i32 = 10;

fn settings(p: &PerfArgs) -> Settings {
    Settings {
        upload_concurrency: p.upload_concurrency.clamp(1, 16),
        download_concurrency: p.download_concurrency.clamp(1, 32),
        zstd_level: p.zstd_level.clamp(1, 19),
        force_unlock: p.force_unlock,
        #[cfg(feature = "test-tools")]
        lease_settle: test_tools::lease_settle(),
        ..Default::default()
    }
}

fn parse_size(s: &str) -> Result<u64> {
    let s = s.trim();
    let (num, mult) = if let Some(n) = s.strip_suffix("GiB") {
        (n, 1u64 << 30)
    } else if let Some(n) = s.strip_suffix("MiB") {
        (n, 1u64 << 20)
    } else if let Some(n) = s.strip_suffix("KiB") {
        (n, 1u64 << 10)
    } else {
        (s, 1)
    };
    Ok(num.trim().parse::<u64>().context("bad size")? * mult)
}

/// `K+M` or `off` -> (k, m).
fn parse_parity(s: &str) -> Result<(usize, usize)> {
    let s = s.trim().to_lowercase();
    if s == "off" || s == "none" || s == "0" {
        return Ok((40, 0));
    }
    let (k, m) = s
        .split_once('+')
        .ok_or_else(|| anyhow!("parity must look like 40+2 or `off`"))?;
    let k: usize = k.trim().parse().context("bad parity group size")?;
    let m: usize = m.trim().parse().context("bad parity count")?;
    if !(1..=2).contains(&m) {
        bail!("parity count must be 1 or 2");
    }
    if !(1..=255).contains(&k) {
        bail!("parity group size must be 1-255");
    }
    Ok((k, m))
}

fn parse_fraction(s: &str) -> Result<f64> {
    let s = s.trim();
    let f = if let Some(p) = s.strip_suffix('%') {
        p.trim().parse::<f64>().context("bad percentage")? / 100.0
    } else {
        s.parse::<f64>().context("bad fraction")?
    };
    if !(f > 0.0 && f <= 1.0) {
        bail!("sample must be between 0 and 100%");
    }
    Ok(f)
}

fn describe_parity(k: usize, m: usize) -> String {
    if m == 0 {
        "off".into()
    } else {
        format!(
            "{k}+{m} (any {m} lost blob{} per group of {} rebuildable; {:.1}% extra space when groups are full)",
            if m == 1 { "" } else { "s" },
            k + m,
            m as f64 * 100.0 / k as f64
        )
    }
}

fn parse_duration(s: &str) -> Result<i64> {
    let s = s.trim();
    let (n, mult) = match s.chars().last() {
        Some('d') => (&s[..s.len() - 1], 86400),
        Some('h') => (&s[..s.len() - 1], 3600),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('s') => (&s[..s.len() - 1], 1),
        _ => (s, 86400),
    };
    Ok(n.parse::<i64>()
        .context("bad duration (use e.g. 30d, 12h)")?
        * mult)
}

fn kdf(mib: u32) -> KdfParams {
    KdfParams {
        m_cost_kib: mib.max(64).saturating_mul(1024),
        ..KdfParams::INTERACTIVE
    }
}

/// Secrets from `--stdin-secrets`. They wipe themselves from memory when they are dropped.
static STDIN_SECRETS: std::sync::Mutex<Vec<(String, Zeroizing<String>)>> =
    std::sync::Mutex::new(Vec::new());

/// The longest `NAME=value` line. The buffer never grows, so it leaves no copies behind.
const MAX_SECRET_LINE: usize = 16 * 1024;

/// Read `NAME=value` lines from stdin up to an empty line (or the end of input).
fn read_stdin_secrets() -> Result<()> {
    use std::io::Read;
    use std::os::fd::FromRawFd;
    // Straight from the descriptor, byte by byte: the standard library's buffer would keep a
    // copy of the passphrase for as long as the program runs.
    // SAFETY: descriptor 0 stays open; ManuallyDrop keeps this File from closing it.
    let mut stdin = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(0) });
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_SECRET_LINE));
    loop {
        line.zeroize(); // also empties it
        let mut b = Zeroizing::new([0u8; 1]);
        loop {
            match stdin.read_exact(&mut b[..]) {
                Ok(()) if b[0] == b'\n' => break,
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(e.into()),
            }
            if line.len() == MAX_SECRET_LINE {
                bail!("--stdin-secrets: a line is too long");
            }
            line.push(b[0]);
        }
        let text = std::str::from_utf8(&line)
            .map_err(|_| anyhow!("--stdin-secrets: expected text"))?
            .trim_end_matches('\r');
        if text.is_empty() {
            return Ok(());
        }
        let (k, v) = text
            .split_once('=')
            .ok_or_else(|| anyhow!("--stdin-secrets: expected NAME=value lines"))?;
        STDIN_SECRETS
            .lock()
            .unwrap()
            .push((k.to_string(), Zeroizing::new(v.to_string())));
    }
}

/// Wipe the secrets from memory. For commands that keep running after they used them.
fn forget_secrets() {
    STDIN_SECRETS.lock().unwrap().clear();
}

/// A secret from `--stdin-secrets`, else `$LOCKTIGHT_<NAME>`.
fn secret(name: &str) -> Option<Zeroizing<String>> {
    let given = STDIN_SECRETS.lock().unwrap();
    if let Some((_, v)) = given.iter().rev().find(|(k, _)| k == name) {
        return Some(v.clone());
    }
    std::env::var(format!("LOCKTIGHT_{name}"))
        .ok()
        .map(Zeroizing::new)
}

/// Another program started this command and gives it the secrets (`--stdin-secrets`). It may do
/// that from a terminal, but nobody looks there for a question.
static NO_QUESTIONS: AtomicBool = AtomicBool::new(false);

/// Whether a secret can be asked for: that happens on the terminal itself, whatever stdin is.
fn can_ask() -> bool {
    !NO_QUESTIONS.load(Ordering::Relaxed) && std::fs::File::open("/dev/tty").is_ok()
}

fn ask_secret(prompt: &str) -> Result<Zeroizing<String>> {
    if !can_ask() {
        let what = prompt.trim_end_matches([':', ' ']);
        bail!("\"{what}\" was not given, and nobody is there to ask");
    }
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}

fn passphrase(prompt: &str) -> Result<Zeroizing<String>> {
    match secret("PASSPHRASE") {
        Some(p) => Ok(p),
        None => ask_secret(prompt),
    }
}

/// New passphrase: `$LOCKTIGHT_NEW_PASSPHRASE`, else (for init/recover only) `$LOCKTIGHT_PASSPHRASE`, else prompt twice.
/// Every source must meet the passphrase rule (`locktight_core::passphrase`).
fn new_passphrase(allow_unlock_env: bool) -> Result<Zeroizing<String>> {
    let given = match secret("NEW_PASSPHRASE") {
        Some(p) => Some(p),
        None if allow_unlock_env => secret("PASSPHRASE"),
        None => None,
    };
    if let Some(p) = given {
        if let Some(m) = locktight_core::passphrase::problem(&p) {
            bail!(
                "the new passphrase doesn't meet the rule: {m} It needs {}.",
                locktight_core::passphrase::RULE
            );
        }
        return Ok(p);
    }
    eprintln!("The passphrase needs {}.", locktight_core::passphrase::RULE);
    loop {
        let a = ask_secret("New passphrase: ")?;
        if let Some(m) = locktight_core::passphrase::problem(&a) {
            eprintln!("{m}");
            continue;
        }
        let b = ask_secret("Repeat passphrase: ")?;
        if a != b {
            eprintln!("Passphrases did not match.");
            continue;
        }
        return Ok(a);
    }
}

/// Whether a question can be asked: the keyboard is attached and the prompt (printed on
/// stderr) is visible. A prompt written into a redirected stream would look like a hang.
fn interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

fn confirm(question: &str) -> Result<bool> {
    eprint!("{question} [y/N] ");
    std::io::stderr().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(matches!(s.trim().to_lowercase().as_str(), "y" | "yes"))
}

/// Print the diff; return whether to proceed.
fn review(changes: &ChangeSet, c: &ConfirmArgs) -> Result<bool> {
    println!("{}", changes.render(c.diff_lines));
    if changes.is_empty() {
        println!("Nothing to do.");
        return Ok(false);
    }
    if c.dry_run {
        println!("(dry run: nothing changed)");
        return Ok(false);
    }
    if c.yes {
        return Ok(true);
    }
    if !interactive() {
        bail!("refusing to proceed without confirmation (pass --yes in scripts)");
    }
    confirm("Apply these changes?")
}

/// Google's own endpoints. Test builds (`--features test-tools`) may point them at a test
/// server on this Mac; release builds ignore those variables, and the core refuses any
/// credential destination but Google's HTTPS addresses either way.
fn drive_endpoints() -> DriveEndpoints {
    #[allow(unused_mut)]
    let mut e = DriveEndpoints::default();
    #[cfg(feature = "test-tools")]
    {
        if let Ok(v) = std::env::var("LOCKTIGHT_DRIVE_API_BASE") {
            e.api_base = v;
            e.allow_loopback = true;
        }
        if let Ok(v) = std::env::var("LOCKTIGHT_DRIVE_TOKEN_URL") {
            e.token_url = v;
            e.allow_loopback = true;
        }
    }
    e
}

/// The refresh token lives in the login Keychain. Test builds may keep it in a file instead.
fn token_store() -> TokenStore {
    #[cfg(feature = "test-tools")]
    if let Some(p) = std::env::var_os("LOCKTIGHT_TOKEN_FILE").filter(|p| !p.is_empty()) {
        return TokenStore::File(PathBuf::from(p));
    }
    TokenStore::Keychain
}

fn load_oauth_client(home: &Home) -> Result<OAuthClient> {
    let p = home.drive_dir().join("oauth_client.json");
    let b = std::fs::read(&p).with_context(|| {
        format!("Google Drive is not set up. Run `locktight drive login --client-secret <file>` first (looked for {})", p.display())
    })?;
    serde_json_from(&b)
}

fn serde_json_from(b: &[u8]) -> Result<OAuthClient> {
    // OAuthClient is serde-serializable; keep the CLI free of a direct serde_json dependency.
    let s = String::from_utf8_lossy(b);
    let id = extract(&s, "client_id")
        .ok_or_else(|| anyhow!("oauth_client.json is missing client_id"))?;
    let secret = extract(&s, "client_secret")
        .ok_or_else(|| anyhow!("oauth_client.json is missing client_secret"))?;
    Ok(OAuthClient {
        client_id: id,
        client_secret: secret,
    })
}

fn extract(s: &str, key: &str) -> Option<String> {
    let k = format!("\"{key}\"");
    let i = s.find(&k)? + k.len();
    let rest = &s[i..];
    let q1 = rest.find('"')? + 1;
    let q2 = rest[q1..].find('"')? + q1;
    Some(rest[q1..q2].to_string())
}

/// Where the Drive backend caches the LockTight folder id (one folder per Google account).
fn drive_layout_cache(home: &Home) -> std::path::PathBuf {
    home.drive_dir().join("folder.json")
}

fn make_backend(home: &Home, spec: &BackendSpec, s: &Settings) -> Result<DynBackend> {
    let b: DynBackend = match spec {
        BackendSpec::Local { path } => Arc::new(LocalBackend::new(path)),
        BackendSpec::Drive => Arc::new(drive_backend(home, s)?),
    };
    #[cfg(feature = "test-tools")]
    let b = test_tools::recorded(b);
    Ok(b)
}

fn drive_backend(home: &Home, s: &Settings) -> Result<DriveBackend> {
    #[cfg(feature = "test-tools")]
    test_tools::check_sign_in_source()?;
    let client = load_oauth_client(home)?;
    let refresh = token_store()
        .load(&client.client_id)?
        .ok_or(locktight_core::error::Error::SignedOut)?;
    drive_with(home, s, client, refresh)
}

/// The Drive of the account that `refresh` signs in to. A newer sign-in saved later is picked up
/// if Google stops accepting this one.
fn drive_with(
    home: &Home,
    s: &Settings,
    client: OAuthClient,
    refresh: String,
) -> Result<DriveBackend> {
    #[cfg(feature = "test-tools")]
    test_tools::check_sign_in_source()?;
    let http = http_client()?;
    let tokens = TokenProvider::new(http.clone(), drive_endpoints(), client, refresh);
    let tokens = Arc::new(tokens.with_store(token_store()));
    let d = DriveBackend::new(
        http,
        tokens,
        drive_endpoints(),
        Some(drive_layout_cache(home)),
        s.retry,
    );
    #[cfg(feature = "test-tools")]
    let d = match test_tools::drive_folder()? {
        Some(f) => d.with_folder(&f),
        None => d,
    };
    Ok(d)
}

/// The key that Touch ID guards, if the app gave it.
fn quick_key() -> Result<Option<locktight_core::crypto::SecretKey32>> {
    let Some(k) = secret("QUICK_KEY") else {
        return Ok(None);
    };
    let mut b = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(k.trim(), &mut b[..])
        .map_err(|_| anyhow!("the quick-unlock key must be 64 hex digits"))?;
    Ok(Some(locktight_core::crypto::SecretKey32::from_bytes(&b)))
}

/// The storage of a vault that is on this Mac. If its folder is not there, nobody has to know the
/// passphrase to hear that.
fn storage_of(home: &Home, spec: &BackendSpec, s: &Settings) -> Result<DynBackend> {
    if let BackendSpec::Local { path } = spec {
        LocalBackend::new(path).is_here()?;
    }
    make_backend(home, spec, s)
}

async fn open_vault(cli: &Cli, home: &Home) -> Result<Vault> {
    let (id, entry) = home.select_vault(cli.vault.as_deref())?;
    let s = settings(&cli.perf);
    let backend = storage_of(home, &entry.backend, &s)?;
    let mut v = match quick_key()? {
        Some(key) => Vault::unlock_quick(home, id, backend, &key, s).await?,
        None => {
            let pw = passphrase(&format!("{APP_NAME} passphrase: "))?;
            Vault::unlock(home, id, backend, pw.as_bytes(), s).await?
        }
    };
    // The app shows them itself.
    if !matches!(cli.cmd, Cmd::Mount { .. }) {
        print_notes(&mut v);
    }
    Ok(v)
}

/// What LockTight found and mended in its own files.
fn print_notes(v: &mut Vault) {
    for n in v.take_notes() {
        eprintln!("Note: {n}");
    }
}

/// Open the vault only to put its lost catalog back.
fn open_for_catalog_recovery(
    cli: &Cli,
    home: &Home,
) -> Result<locktight_core::writer::CatalogRecovery> {
    let (id, entry) = home.select_vault(cli.vault.as_deref())?;
    let s = settings(&cli.perf);
    let backend = storage_of(home, &entry.backend, &s)?;
    let key = forget_cmd::Key::get()?;
    Ok(locktight_core::writer::CatalogRecovery::open(
        home,
        id,
        backend,
        key.unlock(),
        s,
    )?)
}

/// Open the vault only to delete it, also if storage lost its newest file list. Then the second
/// says so.
async fn open_to_delete(
    cli: &Cli,
    home: &Home,
) -> Result<(Vault, Option<locktight_core::error::Error>)> {
    let (id, entry) = home.select_vault(cli.vault.as_deref())?;
    let s = settings(&cli.perf);
    let backend = storage_of(home, &entry.backend, &s)?;
    let key = forget_cmd::Key::get()?;
    let (mut v, no_list) = Vault::open_to_delete(home, id, backend, key.unlock(), s).await?;
    print_notes(&mut v);
    Ok((v, no_list))
}

/// What `mount` ends with if LockTight itself failed. The changes made in the folder are on the
/// disk, and the next `mount` has them.
const BROKEN: &str = "LockTight had an internal error, so it closed the vault. Changes that were \
                      not uploaded are kept on this Mac. Open the vault again to go on";

/// The mount as run by the Mac app: JSON events on stdout, and lock (unmount and exit) when
/// the app closes stdin, asks over the control socket, or the process gets Ctrl-C/SIGTERM.
async fn run_for_app(m: Arc<locktight_mount::mount::Mount>) -> Result<()> {
    let event = |v: serde_json::Value| {
        println!("{v}");
        let _ = std::io::stdout().flush();
    };
    event(serde_json::json!({
        "event": "mounted",
        "mountpoint": m.mountpoint,
        "socket": m.socket,
        "pid": std::process::id(),
    }));
    let closed = Arc::new(tokio::sync::Notify::new());
    {
        let closed = closed.clone();
        std::thread::spawn(move || {
            let mut sink = Vec::new();
            let _ = std::io::Read::read_to_end(&mut std::io::stdin(), &mut sink);
            closed.notify_one();
        });
    }
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let why = tokio::select! {
        _ = tokio::signal::ctrl_c() => "signal",
        _ = term.recv() => "signal",
        _ = closed.notified() => "app closed",
        _ = m.shutdown.notified() => "requested",
        _ = m.broken() => {
            m.abandon().await;
            bail!(BROKEN);
        }
    };
    // Unmount: politely first, then forced (the app is gone or asked to lock).
    m.end_upload();
    let mut forced = false;
    loop {
        match m.stop(forced).await {
            Ok(None) => break,
            // The process ends all the same: the keys go with it.
            Ok(Some(why)) => {
                event(serde_json::json!({
                    "event": "volume_left",
                    "mountpoint": m.mountpoint,
                    "error": why,
                }));
                return Ok(());
            }
            Err(e) => {
                event(serde_json::json!({ "event": "unmount_retry", "error": e.to_string() }));
                tokio::time::sleep(Duration::from_secs(2)).await;
                forced = true;
            }
        }
    }
    let s = m.status();
    event(serde_json::json!({
        "event": "unmounted",
        "reason": why,
        "staged_items": s.staged_items,
    }));
    Ok(())
}

/// Width of the terminal on stderr, in columns (80 if unknown).
fn terminal_width() -> usize {
    // SAFETY: TIOCGWINSZ only writes into the provided winsize struct.
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        if libc::ioctl(libc::STDERR_FILENO, libc::TIOCGWINSZ, &mut ws) == 0 && ws.ws_col > 0 {
            ws.ws_col as usize
        } else {
            80
        }
    }
}

/// Prints transfer progress to stderr once per second while `f` runs.
async fn with_progress<T>(progress: Arc<Progress>, f: impl std::future::Future<Output = T>) -> T {
    let stop = Arc::new(AtomicBool::new(false));
    let tty = std::io::stderr().is_terminal();
    let t = {
        let stop = stop.clone();
        let p = progress.clone();
        std::thread::spawn(move || {
            let start = Instant::now();
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(250));
                if !tty || start.elapsed() < Duration::from_secs(1) {
                    continue;
                }
                let secs = start.elapsed().as_secs_f64().max(0.001);
                let up = Progress::get(&p.bytes_uploaded);
                let down = Progress::get(&p.bytes_downloaded);
                let read = Progress::get(&p.bytes_read);
                let total = Progress::get(&p.total_bytes);
                let files = Progress::get(&p.files_done);
                let tf = Progress::get(&p.total_files);
                let pct = if total > 0 {
                    format!(
                        " {:.0}%",
                        read.max(down).min(total) as f64 * 100.0 / total as f64
                    )
                } else {
                    String::new()
                };
                let mut line = format!("{}:{pct} files {files}/{tf}", p.phase());
                if read > 0 {
                    line += &format!(" | read {}", fmt_bytes(read));
                }
                // Show only the directions that are moving data, so the line fits.
                if up > 0 || down == 0 {
                    line += &format!(
                        " | up {} ({}/s)",
                        fmt_bytes(up),
                        fmt_bytes((up as f64 / secs) as u64)
                    );
                }
                if down > 0 {
                    line += &format!(
                        " | down {} ({}/s)",
                        fmt_bytes(down),
                        fmt_bytes((down as f64 / secs) as u64)
                    );
                }
                // A line wider than the window wraps, and clearing the line then only clears
                // its last row: keep it to one row.
                let line: String = line
                    .chars()
                    .take(terminal_width().saturating_sub(1))
                    .collect();
                eprint!("\r\x1b[2K{line}");
                let _ = std::io::stderr().flush();
            }
            if tty && start.elapsed() >= Duration::from_secs(1) {
                eprint!("\r\x1b[2K");
            }
        })
    };
    let r = f.await;
    stop.store(true, Ordering::Relaxed);
    let _ = t.join();
    r
}

fn fmt_time(ts: i64) -> String {
    locktight_core::home::local_time(ts)[..16].to_string()
}

/// Whether a recovery kit file can go there, before anything is created.
fn check_kit_place(p: &Path, allow_synced: bool) -> Result<()> {
    if p.exists() {
        bail!("{} already exists; choose another name", p.display());
    }
    let dir = match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    if !dir.is_dir() {
        bail!("the folder {} does not exist", dir.display());
    }
    if !allow_synced && let Some(service) = locktight_core::backup::key::synced_location(&dir) {
        bail!(
            "{} syncs to {service}: the recovery kit would go online. Choose another folder, or pass --allow-synced.",
            dir.display()
        );
    }
    Ok(())
}

/// The 24 words: from a kit file, from the app, or typed.
fn recovery_words(kit_file: Option<&Path>) -> Result<Zeroizing<String>> {
    if let Some(p) = kit_file {
        let text = Zeroizing::new(
            std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?,
        );
        return Ok(locktight_core::kit::words_from_text(&text)?);
    }
    match secret("RECOVERY_WORDS") {
        Some(w) => Ok(w),
        None => ask_secret("Enter the 24 recovery words (separated by spaces): "),
    }
}

/// What a confirmation says about recovery words from before.
fn about_earlier_words(e: EarlierWords) -> Option<&'static str> {
    match e {
        EarlierWords::None => None,
        EarlierWords::Stopped => Some("Earlier recovery words no longer open this vault."),
        EarlierWords::Unconfirmed => Some(
            "If this vault had other recovery words before, LockTight cannot confirm that they \
             stopped working. Keep any copy of them as safe as the new ones.",
        ),
    }
}

/// Give the person the recovery kit of a new vault, and make sure that they have it. The vault
/// takes files only once that is shown: by the saved file, read back, or by typing three words.
/// The Mac app and scripts do it with `kit confirm`.
async fn hand_over_kit(
    cli: &Cli,
    v: &mut Vault,
    words: &str,
    save_kit: Option<&Path>,
) -> Result<()> {
    let id = v.vault_id();
    let kit = locktight_core::kit::kit_text(
        words,
        &locktight_core_hex(&id),
        locktight_core::catalog::now_unix(),
    );
    let mut earlier = None;
    if let Some(p) = save_kit {
        if let Err(e) = locktight_core::kit::write_private_file(p, &kit) {
            // Nobody has seen the words, and they are not kept anywhere.
            bail!(
                "the recovery kit could not be saved ({e}). The vault takes no files until it has \
                 one. Make a new one with `locktight kit new --save-kit FILE`"
            );
        }
        let e = v.confirm_recovery_kit(&recovery_words(Some(p))?).await?;
        earlier = Some(e);
        eprintln!(
            "Recovery kit saved to {}. Move it to a USB drive, or print it and delete it.",
            p.display()
        );
        if let Some(t) = about_earlier_words(e) {
            eprintln!("{t}");
        }
    }
    if cli.json {
        // For the Mac app, which shows, prints and saves the kit; the words are written only to
        // this pipe, never to a file unless --save-kit asked for one.
        println!(
            "{}",
            serde_json::json!({
                "vault_id": locktight_core_hex(&id),
                "words": words,
                "kit_text": kit.to_string(),
                "version": v.version(),
                "kit": v.kit_state(),
                "earlier_words": earlier,
            })
        );
        return Ok(());
    }
    print_recovery_kit(words, &id);
    if !v.kit_pending() {
        return Ok(());
    }
    if !interactive() {
        println!("The vault takes files once you run `locktight kit confirm` with these words.");
        return Ok(());
    }
    let list: Vec<&str> = words.split(' ').collect();
    eprintln!("Write the words down. Then type three of them, to be sure you have them.");
    for i in locktight_core::kit::positions_to_ask() {
        loop {
            eprint!("Word {}: ", i + 1);
            let mut s = Zeroizing::new(String::new());
            if std::io::stdin().read_line(&mut s)? == 0 {
                bail!("not confirmed. Run `locktight kit confirm`, or `locktight kit new`");
            }
            if s.trim().eq_ignore_ascii_case(list[i]) {
                break;
            }
            eprintln!(
                "That is not word {}. Look at your copy and try again.",
                i + 1
            );
        }
    }
    if let Some(t) = about_earlier_words(v.confirm_recovery_kit(words).await?) {
        println!("{t}");
    }
    Ok(())
}

fn print_recovery_kit(words: &str, vault_id: &[u8; 16]) {
    let w: Vec<&str> = words.split(' ').collect();
    println!();
    println!("════════════════════ {APP_NAME} RECOVERY KIT ════════════════════");
    println!("Vault id: {}", locktight_core_hex(vault_id));
    println!("Write these 24 words on paper and keep them somewhere safe.");
    println!("They are the ONLY way to open this vault on a new or replacement Mac.");
    println!("Anyone holding them (plus access to your Google Drive) can read your files.");
    println!();
    for row in 0..8 {
        let mut line = String::new();
        for col in 0..3 {
            let i = row + col * 8;
            line.push_str(&format!("  {:>2}. {:<12}", i + 1, w[i]));
        }
        println!("{line}");
    }
    println!("══════════════════════════════════════════════════════════════════");
    println!();
}

fn print_storage(r: &serde_json::Value) {
    let n = |v: &serde_json::Value| v.as_u64().unwrap_or(0);
    let b = |v: &serde_json::Value| fmt_bytes(n(v));
    let space = &r["space"];
    if space.is_object() {
        let service = space["service"].as_str().unwrap_or("Storage");
        match (space["free"].as_u64(), space["total"].as_u64()) {
            (Some(free), Some(total)) => println!(
                "{:<15}{} free of {} ({} used by everything{})",
                service,
                fmt_bytes(free),
                fmt_bytes(total),
                b(&space["used"]),
                match space["trash"].as_u64() {
                    Some(t) if t > 0 && service == "Google Drive" =>
                        format!(", {} of it in the trash", fmt_bytes(t)),
                    Some(t) if t > 0 =>
                        format!(", {} of it in the folder LockTight/Trash", fmt_bytes(t)),
                    _ => String::new(),
                }
            ),
            _ => println!(
                "{:<15}no storage limit ({} used)",
                service,
                b(&space["used"])
            ),
        }
    } else if let Some(e) = r["space_error"].as_str() {
        println!("Room left      unknown: {e}");
    }
    println!(
        "Vault size     {} on storage: {} in blobs, {} parity, {} catalog and settings",
        b(&r["vault_bytes"]),
        b(&r["blob_bytes"]),
        b(&r["parity_bytes"]),
        b(&r["other_bytes"])
    );
    println!(
        "Files          {} ({})",
        n(&r["files"]),
        b(&r["file_bytes"])
    );
    println!(
        "Wasted space   {} (`locktight gc` and `locktight defrag` free it)",
        b(&r["wasted_bytes"])
    );
    if n(&r["deleted_files"]) > 0 {
        println!(
            "Deleted files  {} ({}), kept until `locktight gc`",
            n(&r["deleted_files"]),
            b(&r["deleted_bytes"])
        );
    }
    if n(&r["pending_upload_bytes"]) > 0 {
        println!("Not uploaded   {}", b(&r["pending_upload_bytes"]));
    }
    let lc = &r["last_check"];
    if lc.is_object() {
        let when = locktight_core::backup::key::local_date(lc["at"].as_i64().unwrap_or(0));
        let what = match (lc["finished"].as_bool(), lc["clean"].as_bool()) {
            (Some(false), _) => "paused part way",
            (_, Some(true)) => "everything checked was intact",
            _ => "problems found: `locktight repair` shows what it can rebuild",
        };
        let sample = if lc["sample"].is_number() {
            " (quick check)"
        } else {
            ""
        };
        println!("Last check     {when}{sample}: {what}");
    } else {
        println!("Last check     never on this Mac: `locktight check`");
    }
    if let Some(w) = r["warning"]["message"].as_str() {
        println!();
        println!("⚠ {w}");
    }
}

fn print_check_report(r: &CheckReport) {
    println!("Objects checked:    {}", r.objects_checked);
    println!("Downloaded:         {}", fmt_bytes(r.bytes_downloaded));
    println!("Files verified:     {}", r.files_verified);
    if r.files_unverified > 0 {
        println!(
            "Files not verified: {} ({})",
            r.files_unverified,
            if r.sample.is_some() {
                "outside the sample, or the vault changed meanwhile"
            } else {
                "the vault changed meanwhile, or the check was cut off: the next one includes them"
            }
        );
    }
    println!("Parity groups OK:   {}", r.stripes_compared);
    println!("Damaged blobs:      {}", r.damaged_blobs.len());
    for d in r.damaged_blobs.iter().take(20) {
        let what = if d.missing {
            "missing".to_string()
        } else if d.bad_header {
            "damaged header".to_string()
        } else {
            format!("{} damaged 64 KiB frame(s)", d.bad_frames.len())
        };
        println!("  {}: {what}", d.name());
    }
    for p in &r.control_problems {
        println!("Problem:            {p}");
    }
    println!("Damaged parity:     {}", r.damaged_parity.len());
    for d in r.damaged_parity.iter().take(20) {
        let what = if d.missing {
            "missing"
        } else if d.bad_hash {
            "changed since upload"
        } else {
            "does not match its group"
        };
        println!(
            "  parity {} of group {}: {what}",
            if d.idx == 0 { "P" } else { "Q" },
            d.stripe_id
        );
    }
    if !r.files_affected.is_empty() {
        println!("Files with damaged bytes: {}", r.files_affected.len());
        for f in r.files_affected.iter().take(50) {
            println!("  {f}");
        }
    }
    if !r.files_bad.is_empty() {
        println!("Files failing SHA-512: {}", r.files_bad.len());
        for f in r.files_bad.iter().take(50) {
            println!("  {f}");
        }
    }
    for n in &r.notes {
        println!("Note: {n}");
    }
}

fn locktight_core_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The running mount of the selected vault, if any.
fn mounted(cli: &Cli, home: &Home) -> Option<locktight_mount::control::MountInfo> {
    let (id, _) = home.select_vault(cli.vault.as_deref()).ok()?;
    locktight_mount::control::running(&home.vault_dir(&id))
}

/// Send a request to the running mount (error if it is not running).
async fn mount_request(
    cli: &Cli,
    home: &Home,
    req: locktight_mount::control::Request,
) -> Result<serde_json::Value> {
    let info = mounted(cli, home)
        .ok_or_else(|| anyhow!("the vault is not mounted (run `locktight mount` first)"))?;
    Ok(locktight_mount::control::request(&info.socket, &req).await?)
}

fn default_mountpoint() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(APP_NAME)
}

async fn run(cli: Cli) -> Result<()> {
    let home = Home::new(cli.home.clone().unwrap_or_else(Home::default_location))?;
    // Temp files of exports and restores are listed here while they exist; ones a crash left
    // behind (plaintext) are removed now.
    let journal = home.root.join("restore-temps");
    locktight_core::safe_write::set_journal_dir(journal.clone());
    let removed = locktight_core::safe_write::clean_abandoned(&journal);
    if removed > 0 {
        eprintln!("note: removed {removed} temp file(s) an interrupted restore left behind");
    }
    let mutating = matches!(
        &cli.cmd,
        Cmd::Put { .. }
            | Cmd::Rm { .. }
            | Cmd::Undelete { .. }
            | Cmd::Mkdir { .. }
            | Cmd::Mv { .. }
            | Cmd::Gc { .. }
            | Cmd::Defrag { .. }
            | Cmd::Repair { .. }
            | Cmd::Resume { .. }
            | Cmd::Writer {
                cmd: WriterCmd::TakeOver { .. }
            }
            | Cmd::Destroy { .. }
            | Cmd::Forget { .. }
            | Cmd::Parity { set: Some(_) }
            | Cmd::Name { set: Some(_) }
    );
    if mutating && let Some(info) = mounted(&cli, &home) {
        bail!(
            "the vault is mounted at {}. Make changes there and run `locktight commit`, or run \
             `locktight unmount` first",
            info.mountpoint.display()
        );
    }
    let same_files = matches!(
        &cli.cmd,
        Cmd::Put { .. } | Cmd::Rm { .. } | Cmd::Undelete { .. } | Cmd::Mv { .. }
    );
    if same_files && let Ok((id, _)) = home.select_vault(cli.vault.as_deref()) {
        let n = locktight_mount::pending::count(&home.vault_dir(&id));
        if n > 0 {
            eprintln!(
                "note: {n} change(s) made in Finder still wait on this Mac. If this command changes \
                 the same files, those changes are held back until you decide which version stays. A \
                 folder that you deleted in Finder stays if this command puts something into it."
            );
        }
    }
    match &cli.cmd {
        Cmd::Init {
            backend,
            blob_size,
            kdf_memory_mib,
            parity,
            save_kit,
            allow_synced,
            name,
        } => {
            let (pk, pm) = parse_parity(parity)?;
            let name = locktight_core::vault_name::clean(name.as_deref().unwrap_or_default())?;
            // Check where the kit file goes before creating anything.
            if let Some(p) = save_kit {
                check_kit_place(p, *allow_synced)?;
            }
            let spec = BackendSpec::parse(backend)?;
            let size = parse_size(blob_size)?;
            if size != PRODUCTION_BLOB_SIZE {
                eprintln!(
                    "warning: non-production blob size {}; use only for testing",
                    fmt_bytes(size)
                );
            }
            let geometry = Geometry::new(size)?;
            let id = new_vault_id();
            let s = settings(&cli.perf);
            let b = make_backend(&home, &spec, &s)?;
            if cli.json {
                eprintln!("Creating a new {APP_NAME} vault in {}", b.describe());
            } else {
                println!("Creating a new {APP_NAME} vault in {}", b.describe());
            }
            let pw = new_passphrase(true)?;
            eprintln!("Deriving key (Argon2id, {} MiB)…", kdf_memory_mib);
            let (mut v, seed) = Vault::create(
                &home,
                spec,
                b,
                id,
                pw.as_bytes(),
                geometry,
                kdf(*kdf_memory_mib),
                s,
            )
            .await?;
            if (pk, pm) != (40, 2) {
                v.set_parity(pk, pm).await?;
            }
            // The vault exists by now, so its recovery words must be shown whatever happens here.
            if !name.is_empty()
                && let Err(e) = v.set_name(&name).await
            {
                eprintln!("note: the vault was created without its name ({e}). Name it later.");
            }
            hand_over_kit(&cli, &mut v, &seed.to_words(), save_kit.as_deref()).await?;
            if !cli.json {
                println!(
                    "Vault {} created (catalog v{}).",
                    locktight_core_hex(&v.vault_id()),
                    v.version()
                );
            }
        }
        Cmd::Kit { cmd } => match cmd {
            KitCmd::Confirm { kit_file } => {
                let words = recovery_words(kit_file.as_deref())?;
                let earlier = if mounted(&cli, &home).is_some() {
                    // The open vault has to know it, so it does it.
                    let words = words.to_string();
                    let req = locktight_mount::control::Request::ConfirmKit { words };
                    let r = mount_request(&cli, &home, req).await?;
                    // A mount of an older version does not say it.
                    serde_json::from_value(r["earlier_words"].clone())
                        .unwrap_or(EarlierWords::Unconfirmed)
                } else {
                    let mut v = open_vault(&cli, &home).await?;
                    v.confirm_recovery_kit(&words).await?
                };
                if cli.json {
                    println!(
                        "{}",
                        serde_json::json!({ "confirmed": true, "earlier_words": earlier })
                    );
                } else {
                    println!("The recovery kit opens this vault. The vault is ready for files.");
                    if let Some(t) = about_earlier_words(earlier) {
                        println!("{t}");
                    }
                }
            }
            KitCmd::New {
                replace,
                save_kit,
                allow_synced,
            } => {
                if let Some(p) = save_kit {
                    check_kit_place(p, *allow_synced)?;
                }
                if let Some(info) = mounted(&cli, &home) {
                    bail!(
                        "the vault is open at {}. Make a new recovery kit in the app, or run \
                         `locktight unmount` first",
                        info.mountpoint.display()
                    );
                }
                let mut v = open_vault(&cli, &home).await?;
                let seed = v.new_recovery_kit(*replace).await?;
                hand_over_kit(&cli, &mut v, &seed.to_words(), save_kit.as_deref()).await?;
            }
        },
        Cmd::Recover {
            backend,
            kdf_memory_mib,
            kit_file,
        } => {
            let spec = BackendSpec::parse(backend)?;
            let s = settings(&cli.perf);
            // The recovery words identify the vault; no vault id is needed.
            let b = make_backend(&home, &spec, &s)?;
            let words = recovery_words(kit_file.as_deref())?;
            let pw = new_passphrase(true)?;
            let mut v = Vault::recover(
                &home,
                spec,
                b,
                &words,
                pw.as_bytes(),
                kdf(*kdf_memory_mib),
                s,
            )
            .await?;
            print_notes(&mut v);
            let (id, version) = (locktight_core_hex(&v.vault_id()), v.version());
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "vault_id": id,
                        "version": version,
                        "was_here": v.was_here(),
                    })
                );
            } else if v.was_here() {
                println!(
                    "Vault {id} was on this Mac already (catalog v{version}). It has the new \
                     passphrase now. Everything else on this Mac stays as it was."
                );
            } else {
                println!("Recovered vault {id} at catalog v{version}.");
            }
        }
        Cmd::Backup(args) => backup_cmd::run(&cli, &home, args).await?,
        Cmd::Drive { cmd } => match cmd {
            DriveCmd::Login {
                client_secret,
                no_browser,
                same_account,
            } => {
                let client = match client_secret {
                    Some(p) => {
                        let b =
                            std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
                        let c = OAuthClient::from_google_json(&b)?;
                        let json = format!(
                            "{{\n  \"client_id\": \"{}\",\n  \"client_secret\": \"{}\"\n}}\n",
                            c.client_id, c.client_secret
                        );
                        write_atomic(&home.drive_dir().join("oauth_client.json"), json.as_bytes())?;
                        c
                    }
                    None => load_oauth_client(&home)?,
                };
                let http = http_client()?;
                println!("Requesting scope: {DRIVE_SCOPE}");
                let no_browser = *no_browser;
                let refresh = login_interactive(&http, &drive_endpoints(), &client, |url| {
                    println!("Sign in to Google in your browser:\n{url}\n");
                    if !no_browser {
                        let _ = std::process::Command::new("open").arg(url).status();
                    }
                })
                .await?;
                let d = drive_with(&home, &settings(&cli.perf), client.clone(), refresh.clone())?;
                let known = drive_layout_cache(&home);
                if *same_account && d.is_known_account(&known).await? == Some(false) {
                    bail!(
                        "this is not the Google account that this Mac uses for {APP_NAME}. Nothing \
                         was changed. Sign in with the account you used before"
                    );
                }
                token_store().save(&client.client_id, &refresh)?;
                let account = d.remember_account(&known).await;
                println!(
                    "Google Drive connected. The refresh token is stored in the macOS Keychain."
                );
                // The app asks for this itself, with `status --verify`.
                if !cli.json
                    && let Err(e @ locktight_core::error::Error::ApiOff) = account
                {
                    println!("One step is left: {e}.");
                }
            }
            DriveCmd::Status { verify } if cli.json => {
                let (configured, saved) = match load_oauth_client(&home) {
                    Ok(c) => (true, token_store().load(&c.client_id)),
                    Err(_) => (false, Ok(None)),
                };
                // Saved, but macOS did not hand it over: the person is not signed out.
                let kept = saved.as_ref().err().map(|e| e.to_string());
                let mut signed_in = matches!(saved, Ok(Some(_)));
                let mut api_off = false;
                if *verify && signed_in {
                    // Anything but a clear refusal (no connection, say) leaves it as it was.
                    let r = drive_backend(&home, &settings(&cli.perf))?
                        .remember_account(&drive_layout_cache(&home))
                        .await;
                    signed_in = !matches!(r, Err(locktight_core::error::Error::SignedOut));
                    api_off = matches!(r, Err(locktight_core::error::Error::ApiOff));
                }
                let mut r = serde_json::json!({
                    "configured": configured, "signed_in": signed_in, "api_off": api_off
                });
                if let Some(why) = kept {
                    r["kept"] = why.into();
                }
                println!("{r}");
            }
            DriveCmd::Status { .. } => match load_oauth_client(&home) {
                Ok(c) => {
                    let signed_in = token_store().load(&c.client_id)?.is_some();
                    println!("OAuth client: {}", c.client_id);
                    println!(
                        "Signed in:    {}",
                        if signed_in {
                            "yes"
                        } else {
                            "no (run `locktight drive login`)"
                        }
                    );
                }
                Err(e) => println!("{e:#}"),
            },
            DriveCmd::Space => {
                let d = drive_backend(&home, &settings(&cli.perf))?;
                let s = d
                    .space()
                    .await?
                    .context("Google Drive did not report a storage quota")?;
                if cli.json {
                    println!("{}", serde_json::to_value(&s)?);
                } else {
                    match (s.free, s.total) {
                        (Some(free), Some(total)) => println!(
                            "{} free of {} ({} used by Drive, Gmail and Photos{})",
                            fmt_bytes(free),
                            fmt_bytes(total),
                            fmt_bytes(s.used),
                            match s.trash {
                                Some(t) if t > 0 =>
                                    format!("; {} of it in the Drive trash", fmt_bytes(t)),
                                _ => String::new(),
                            }
                        ),
                        _ => println!("No storage limit ({} used)", fmt_bytes(s.used)),
                    }
                }
            }
            DriveCmd::OldFolders { trash } => {
                let d = drive_backend(&home, &settings(&cli.perf))?;
                let found = d.leftover_folders().await?;
                if found.is_empty() {
                    println!("No folders from an earlier version in My Drive/{APP_NAME}.");
                }
                for f in &found {
                    let what = format!("{} ({} files, {})", f.name, f.files, fmt_bytes(f.bytes));
                    if *trash {
                        d.trash(&f.id).await?;
                        println!("Moved to the Drive trash: {what}");
                    } else {
                        println!("{what}");
                    }
                }
                if !found.is_empty() {
                    if *trash {
                        println!(
                            "You can restore them from the trash at drive.google.com for 30 days."
                        );
                    } else {
                        println!(
                            "Run `locktight drive old-folders --trash` to move them to the Drive trash."
                        );
                    }
                }
            }
        },
        Cmd::QuickUnlock { cmd } => {
            let (id, _) = home.select_vault(cli.vault.as_deref())?;
            match cmd {
                QuickCmd::Enable => {
                    let pw = passphrase(&format!("{APP_NAME} passphrase: "))?;
                    let k = Vault::enable_quick_unlock(&home, id, pw.as_bytes())?;
                    let hexkey = hex::encode(k.expose());
                    if cli.json {
                        println!("{}", serde_json::json!({ "quick_key": hexkey }));
                    } else {
                        println!("{hexkey}");
                    }
                }
                QuickCmd::Disable => {
                    let had = Vault::disable_quick_unlock(&home, id)?;
                    if cli.json {
                        println!("{}", serde_json::json!({ "removed": had }));
                    } else if had {
                        println!("Quick unlock removed; the passphrase is needed to unlock.");
                    } else {
                        println!("Quick unlock was not set up.");
                    }
                }
                QuickCmd::Status => {
                    let on = Vault::quick_unlock_enabled(&home, id)?;
                    if cli.json {
                        println!("{}", serde_json::json!({ "enabled": on }));
                    } else {
                        println!("Quick unlock: {}", if on { "on" } else { "off" });
                    }
                }
            }
        }
        Cmd::Vaults => {
            let c = home.load_config()?;
            if cli.json {
                let list: Vec<serde_json::Value> = c
                    .vaults
                    .iter()
                    .map(|(id, e)| {
                        let vid: Option<[u8; 16]> =
                            hex::decode(id).ok().and_then(|b| b.try_into().ok());
                        let dir = vid.map(|v| home.vault_dir(&v));
                        serde_json::json!({
                            "id": id,
                            "name": dir.as_deref().and_then(locktight_core::vault_name::local),
                            "kit": dir.as_deref().map(Vault::kit_state_in),
                            "backend": e.backend.display().to_string(),
                            "created_at": e.created_at,
                            "default": c.default_vault.as_deref() == Some(id.as_str()),
                            "dir": dir,
                            "quick_unlock": vid
                                .map(|v| Vault::quick_unlock_enabled(&home, v).unwrap_or(false))
                                .unwrap_or(false),
                            "mounted": dir.as_deref().and_then(locktight_mount::control::running),
                        })
                    })
                    .collect();
                println!("{}", serde_json::json!({ "vaults": list }));
                return Ok(());
            }
            if c.vaults.is_empty() {
                println!("No vaults on this Mac. Run `locktight init` or `locktight recover`.");
            }
            for (id, e) in &c.vaults {
                let d = if c.default_vault.as_deref() == Some(id) {
                    "*"
                } else {
                    " "
                };
                let name = hex::decode(id)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .and_then(|v: [u8; 16]| locktight_core::vault_name::local(&home.vault_dir(&v)));
                println!(
                    "{d} {id}  {}{}  created {}",
                    name.map(|n| format!("{n}  ")).unwrap_or_default(),
                    e.backend.display(),
                    fmt_time(e.created_at)
                );
            }
        }
        #[cfg(feature = "test-tools")]
        Cmd::TestDamage {
            backend,
            action,
            name,
            other,
            offset,
        } => {
            let spec = BackendSpec::parse(backend)?;
            let set = settings(&cli.perf);
            let drive = match spec {
                BackendSpec::Drive => Some(drive_backend(&home, &set)?),
                _ => None,
            };
            match (action.as_str(), &drive) {
                ("account", Some(d)) => println!("{}", test_tools::account(d).await?),
                ("drop-folder", Some(d)) => test_tools::drop_folder(d).await?,
                _ => {
                    let b = make_backend(&home, &spec, &set)?;
                    let (name, other) = (name.as_deref(), other.as_deref());
                    test_tools::damage(drive.as_ref(), b, action, name, other, *offset).await?;
                }
            }
        }
        #[cfg(feature = "test-tools")]
        Cmd::TestStage {
            name,
            size,
            unclosed,
        } => {
            let mut v = open_vault(&cli, &home).await?;
            let mut data = vec![0u8; parse_size(size)? as usize];
            locktight_core::crypto::fill_random(&mut data);
            let opts = locktight_mount::mount::MountOptions {
                mountpoint: default_mountpoint(),
                ssd_cap: 64 << 20,
                ram_cap: 16 << 20,
                speed: locktight_mount::speed::Speed::Normal,
                zip_folders: false,
                nobrowse: true,
            };
            locktight_mount::mount::stage_file_for_test(&mut v, &opts, name, &data, !unclosed)
                .await?;
            println!("staged /{name} ({} bytes)", data.len());
        }
        Cmd::Destroy {
            yes,
            save_unsent_to,
            discard_unsent,
            without_list,
        } => {
            use locktight_mount::{leave, pending};
            let (id, _) = home.select_vault(cli.vault.as_deref())?;
            let dir = home.vault_dir(&id);
            // From here on nothing can be changed in Finder.
            let _held = pending::hold(&dir)?;
            let (mut v, no_list) = open_to_delete(&cli, &home).await?;
            let no_list = no_list.map(|_| forget_cmd::NoList(v.backend().describe()));
            if let Some(why) = no_list.clone().filter(|_| !*without_list && *yes) {
                return Err(why.into());
            }
            let ours = v.destroy_plan().await?;
            // Before anything is touched: what would be gone for good, and not in the trash?
            let mut only = forget_cmd::Only {
                unsent: pending::inventory(&dir, v.catalog())?,
                unfinished: v.pending_work()?.publish_version.is_some(),
                ..Default::default()
            };
            // After a deletion that was cut off, those blobs are in the trash.
            let lost = forget_cmd::lost_blobs(&v, &ours)?;
            if !lost.is_empty() && !v.deletion_began() {
                let known = locktight_core::gone::Known::read(&dir)?;
                only.here = leave::find(&dir, &known, Some(&lost))?;
            }
            if let Some(to) = save_unsent_to
                && !(only.unsent.is_empty() && only.here.is_empty())
            {
                only.save(to, Some(&mut v), &dir, cli.json).await?;
            }
            if !*discard_unsent && only.is_open() {
                return forget_cmd::stop_destroy(&only, cli.json);
            }
            let bytes: u64 = ours.iter().map(|o| o.size).sum();
            println!(
                "Vault {} has {} files ({}) in {}.",
                locktight_core_hex(&v.vault_id()),
                ours.len(),
                fmt_bytes(bytes),
                v.backend().describe()
            );
            println!("They will be moved to the trash and the vault removed from this Mac.");
            println!("Files of other vaults and your own files are not touched.");
            let trash = v.backend().about_trash();
            match no_list {
                None => println!(
                    "{trash} Until then you can restore the files and run `locktight recover` with \
                     the recovery kit."
                ),
                Some(why) => println!("{trash}\nNote that {why}."),
            }
            if *yes || confirm("Move this vault to the trash?")? {
                let r = v.destroy(&home, &ours).await?;
                println!(
                    "Moved {} files ({}) to the trash. The vault is no longer on this Mac.",
                    r.files,
                    fmt_bytes(r.bytes)
                );
            } else {
                println!("Nothing changed.");
            }
        }
        Cmd::Forget {
            yes,
            save_to,
            discard,
            no_passphrase,
            signed_out,
        } => {
            let how = forget_cmd::Forget {
                yes: *yes,
                save_to: save_to.as_deref(),
                discard: *discard,
                no_passphrase: *no_passphrase,
                signed_out: *signed_out,
            };
            forget_cmd::forget(&cli, &home, how).await?;
        }
        Cmd::Storage => {
            // A mounted vault answers over its control socket (counting the changes waiting to
            // upload); otherwise the vault is opened here.
            let r: serde_json::Value = if mounted(&cli, &home).is_some() {
                mount_request(&cli, &home, locktight_mount::control::Request::Storage).await?
            } else {
                let v = open_vault(&cli, &home).await?;
                serde_json::to_value(v.storage(0).await?)?
            };
            if cli.json {
                println!("{r}");
                return Ok(());
            }
            print_storage(&r);
        }
        Cmd::Inspect => {
            let v = open_vault(&cli, &home).await?;
            let items = v.inspect_remote().await?;
            println!(
                "{} ({} files). Google sees only the first two columns.",
                v.backend().describe(),
                items.len()
            );
            println!(
                "{:<36}  {:>12}  WHAT IT IS (decoded locally)",
                "NAME ON DRIVE", "SIZE"
            );
            for (o, what) in &items {
                println!(
                    "{:<36}  {:>12}  {}",
                    o.name,
                    fmt_bytes(o.size),
                    what.as_deref().unwrap_or("not this vault's")
                );
            }
        }
        Cmd::Status => {
            // A mounted vault answers over its control socket: no passphrase needed.
            if mounted(&cli, &home).is_some() {
                let r =
                    mount_request(&cli, &home, locktight_mount::control::Request::Status).await?;
                let b = |v: &serde_json::Value| fmt_bytes(v.as_u64().unwrap_or(0));
                println!("Mounted at     {}", r["mountpoint"].as_str().unwrap_or("?"));
                println!(
                    "Mode           {} ({} downloads, {} uploads at a time)",
                    r["mode"].as_str().unwrap_or("?"),
                    r["downloads_at_once"].as_u64().unwrap_or(0),
                    r["uploads_at_once"].as_u64().unwrap_or(0)
                );
                println!("Catalog        v{}", r["vault_version"]);
                println!(
                    "Not uploaded   {} item(s), {}{}",
                    r["staged_items"],
                    b(&r["staged_bytes"]),
                    if r["committing"].as_bool() == Some(true) {
                        " (commit in progress)"
                    } else {
                        " — review with `locktight changes`, upload with `locktight commit`"
                    }
                );
                println!(
                    "SSD cache      {} of {} ({} pinned)",
                    b(&r["ssd"]["bytes"]),
                    b(&r["ssd"]["cap"]),
                    b(&r["ssd"]["pinned_bytes"])
                );
                println!(
                    "RAM cache      {} of {}",
                    b(&r["ram"]["bytes"]),
                    b(&r["ram"]["cap"])
                );
                println!(
                    "Downloaded     {} this session",
                    b(&r["transfer"]["bytes_downloaded"])
                );
                return Ok(());
            }
            let v = open_vault(&cli, &home).await?;
            let s = v.status()?;
            let pct = |a: u64, b: u64| {
                if b == 0 {
                    0.0
                } else {
                    a as f64 * 100.0 / b as f64
                }
            };
            let blobs = s.blobs_sealed + s.tail_used.map(|_| 1).unwrap_or(0);
            println!("Vault          {}", s.vault_id);
            println!("Backend        {}", s.backend);
            println!(
                "Catalog        v{} (uploaded v{})",
                s.version, s.uploaded_version
            );
            println!("Files          {} ({})", s.files, fmt_bytes(s.file_bytes));
            println!(
                "Soft-deleted   {} ({}) — reclaim with `gc`",
                s.deleted_files,
                fmt_bytes(s.deleted_bytes)
            );
            println!(
                "Blobs          {} × {} = {} on Drive",
                blobs,
                fmt_bytes(s.blob_size),
                fmt_bytes(s.drive_bytes)
            );
            if let Some(t) = s.tail_used {
                println!(
                    "Active tail    {} used ({:.1}%)",
                    fmt_bytes(t),
                    pct(t, s.capacity)
                );
            }
            println!(
                "Stored live    {} ({:.1}% of blob capacity)",
                fmt_bytes(s.live_bytes),
                pct(s.live_bytes, blobs * s.capacity)
            );
            println!("Reclaimable    {} (defrag/gc)", fmt_bytes(s.garbage_bytes));
            let ps = v.parity_status()?;
            println!("Parity         {}", describe_parity(ps.k, ps.m));
            if ps.stripes > 0 || ps.unprotected_sealed > 0 {
                println!(
                    "               {} group(s), {} blob(s) protected, {} parity blob(s){}",
                    ps.stripes,
                    ps.protected_blobs,
                    ps.parity_objects,
                    if ps.unprotected_sealed > 0 {
                        format!(", {} not yet protected", ps.unprotected_sealed)
                    } else {
                        String::new()
                    }
                );
            }
            if s.blobs_pending_gc > 0 {
                println!("Pending delete {} blob(s)", s.blobs_pending_gc);
            }
        }
        Cmd::Ls {
            path,
            long,
            deleted,
        } => {
            let v = open_vault(&cli, &home).await?;
            for n in v.list(path, *deleted)? {
                let kind = match n.node_type {
                    NodeType::Dir => "d",
                    NodeType::File => "-",
                    NodeType::Symlink => "l",
                };
                let mut name = n.name.clone();
                if n.node_type == NodeType::Dir {
                    name.push('/');
                }
                if let Some(t) = &n.symlink_target {
                    name.push_str(&format!(" -> {t}"));
                }
                let del = n
                    .deleted_at
                    .map(|t| format!("  (deleted {})", fmt_time(t)))
                    .unwrap_or_default();
                if *long {
                    println!(
                        "{kind} {:>12}  {}  {name}{del}",
                        fmt_bytes(n.size_bytes),
                        fmt_time(n.mtime)
                    );
                } else {
                    println!("{name}{del}");
                }
            }
        }
        Cmd::Put {
            sources,
            to,
            confirm: c,
        } => {
            let mut v = open_vault(&cli, &home).await?;
            let mut plan = v.plan_put(sources, to)?;
            let bytes = plan.upload_bytes();
            v.note_unknown_room(&mut plan.changes, bytes).await;
            if review(&plan.changes, c)? {
                let p = v.progress.clone();
                let t = Instant::now();
                let r = with_progress(p, v.execute_put(plan)).await?;
                let secs = t.elapsed().as_secs_f64();
                println!(
                    "Uploaded {} files: {} read, {} stored after compression, {} blob(s), {:.1}s ({}/s). Catalog v{}.",
                    r.files,
                    fmt_bytes(r.bytes_in),
                    fmt_bytes(r.bytes_stored),
                    r.blobs_written,
                    secs,
                    fmt_bytes((r.bytes_in as f64 / secs.max(0.001)) as u64),
                    r.version
                );
                if !r.left_out.is_empty() {
                    println!("Left out {} item(s):", r.left_out.len());
                    for l in &r.left_out {
                        println!("  {}: {}", l.path, l.reason);
                    }
                }
                print_notes(&mut v);
            }
        }
        Cmd::Get { path, dest, force } => {
            note_link(dest);
            let mut v = open_vault(&cli, &home).await?;
            let p = v.progress.clone();
            let t = Instant::now();
            let r = with_progress(p, v.get(path, dest, *force)).await?;
            let secs = t.elapsed().as_secs_f64();
            println!(
                "Downloaded and verified {} files ({}) in {:.1}s ({}/s).",
                r.files,
                fmt_bytes(r.bytes),
                secs,
                fmt_bytes((r.bytes as f64 / secs.max(0.001)) as u64)
            );
            print_renamed(&r.renamed);
            if !r.failed.is_empty() {
                eprintln!("Not restored, because what storage has of them is damaged:");
                for (path, why) in &r.failed {
                    eprintln!("  {path}: {why}");
                }
                bail!(
                    "{} file(s) could not be restored. Run a full check (`locktight check`), then \
                     `locktight repair`, and restore them again",
                    r.failed.len()
                );
            }
        }
        Cmd::Rm {
            paths,
            recursive,
            confirm: c,
        } => {
            let mut v = open_vault(&cli, &home).await?;
            let plan = v.plan_rm(paths, *recursive)?;
            if review(&plan.changes, c)? {
                let ver = v.execute_rm(plan).await?;
                println!("Deleted (recoverable with `undelete` until `gc`). Catalog v{ver}.");
                print_notes(&mut v);
            }
        }
        Cmd::Undelete { path, confirm: c } => {
            let mut v = open_vault(&cli, &home).await?;
            let plan = v.plan_undelete(path)?;
            if review(&plan.changes, c)? {
                println!("Restored {}", v.execute_edit(plan).await?);
                print_notes(&mut v);
            }
        }
        Cmd::Mkdir { path, confirm: c } => {
            let mut v = open_vault(&cli, &home).await?;
            let plan = v.plan_mkdir(path)?;
            if review(&plan.changes, c)? {
                println!("Created {}/", v.execute_edit(plan).await?);
                print_notes(&mut v);
            }
        }
        Cmd::Mv {
            src,
            dst,
            confirm: c,
        } => {
            let mut v = open_vault(&cli, &home).await?;
            let plan = v.plan_mv(src, dst)?;
            if review(&plan.changes, c)? {
                println!("Moved {src} -> {}", v.execute_edit(plan).await?);
                print_notes(&mut v);
            }
        }
        Cmd::Gc {
            older_than,
            keep_dead_blobs,
            confirm: c,
        } => {
            let mut v = open_vault(&cli, &home).await?;
            let secs = older_than.as_deref().map(parse_duration).transpose()?;
            let plan = v.plan_gc_with(secs, *keep_dead_blobs).await?;
            if review(&plan.changes, c)? {
                let r = v.execute_gc(plan).await?;
                println!(
                    "GC done: {} entries purged, {} blob(s) and {} orphan(s) deleted from Drive, {} stray file(s) moved to its trash. Catalog v{}.",
                    r.purged_nodes, r.blobs_deleted, r.orphans_deleted, r.strays_trashed, r.version
                );
                print_notes(&mut v);
            }
        }
        Cmd::Defrag {
            threshold,
            path,
            confirm: c,
        } => {
            let mut v = open_vault(&cli, &home).await?;
            let plan = v.plan_defrag(*threshold, path.as_deref())?;
            if review(&plan.changes, c)? {
                let p = v.progress.clone();
                let r = with_progress(p, v.execute_defrag(plan)).await?;
                println!(
                    "Defrag done: {} moved into {} new blob(s), {} file(s) SHA-512 verified, {} old blob(s) deleted. Catalog v{}.",
                    fmt_bytes(r.bytes_moved),
                    r.blobs_written,
                    r.files_verified,
                    r.blobs_freed,
                    r.version
                );
                print_notes(&mut v);
            }
        }
        Cmd::Verify { full } => {
            let mut v = open_vault(&cli, &home).await?;
            let p = v.progress.clone();
            let r = with_progress(p, v.verify(*full)).await?;
            println!("Blobs checked:      {}", r.blobs_checked);
            println!("Missing blobs:      {}", r.missing_blobs.len());
            println!("Wrong-size blobs:   {}", r.wrong_size_blobs.len());
            println!(
                "Orphan blobs:       {} (removable with `gc`)",
                r.orphan_blobs.len()
            );
            println!("Catalog errors:     {}", r.catalog_errors.len());
            for e in r.catalog_errors.iter().take(20) {
                println!("  {e}");
            }
            println!(
                "Missing parity:     {} (rebuild with `repair`)",
                r.missing_parity.len()
            );
            for e in r.missing_parity.iter().take(20) {
                println!("  {e}");
            }
            println!("Parity errors:      {}", r.parity_errors.len());
            for e in r.parity_errors.iter().take(20) {
                println!("  {e}");
            }
            if r.unprotected_sealed > 0 {
                println!(
                    "Not yet protected:  {} blob(s) (`defrag` writes them again with parity)",
                    r.unprotected_sealed
                );
            }
            for p in &r.control_problems {
                println!("Problem:            {p}");
            }
            if *full {
                println!("Files verified:     {}", r.files_verified);
                println!("Corrupt files:      {}", r.files_corrupt.len());
                for f in r.files_corrupt.iter().take(50) {
                    println!("  {f}");
                }
            }
            if !r.is_clean() {
                if !r.files_corrupt.is_empty() {
                    println!(
                        "Run `locktight check` to find exactly which blobs are damaged, then \
                         `locktight repair` to rebuild them from parity."
                    );
                } else if !r.missing_blobs.is_empty()
                    || !r.missing_parity.is_empty()
                    || !r.control_problems.is_empty()
                {
                    println!("Run `locktight repair` to rebuild what parity covers.");
                }
                bail!("verification found problems");
            }
            println!("OK");
        }
        Cmd::Check {
            sample,
            max_rate,
            restart,
            pause,
            yes,
        } => {
            let mut v = open_vault(&cli, &home).await?;
            if *pause {
                v.request_check_pause()?;
                println!(
                    "Asked the running check to pause. Run `locktight check` to continue later."
                );
                return Ok(());
            }
            let opts = CheckOptions {
                sample: sample.as_deref().map(parse_fraction).transpose()?,
                max_rate: max_rate.as_deref().map(parse_size).transpose()?,
                restart: *restart,
            };
            let plan = v.plan_check(&opts)?;
            if plan.objects_remaining == 0 && !plan.resuming {
                println!("The vault is empty: nothing to check.");
                return Ok(());
            }
            if plan.resuming {
                println!(
                    "Continuing a paused check: {} of {} objects left.",
                    plan.objects_remaining, plan.objects_total
                );
            }
            println!("{}", plan.notice());
            if let Some(r) = opts.max_rate {
                println!("Download speed limited to {}/s.", fmt_bytes(r));
            }
            if !yes {
                if !interactive() {
                    bail!("refusing to start a check without confirmation (pass --yes in scripts)");
                }
                if !confirm("Start the check?")? {
                    return Ok(());
                }
            }
            println!("Press Ctrl-C to pause; run `locktight check` again to continue.");
            let cancel = Arc::new(AtomicBool::new(false));
            {
                let cancel = cancel.clone();
                tokio::spawn(async move {
                    if tokio::signal::ctrl_c().await.is_ok() {
                        eprintln!("\nPausing after the current slice…");
                        cancel.store(true, Ordering::Relaxed);
                    }
                });
            }
            let p = v.progress.clone();
            let out = with_progress(p, v.check(&opts, cancel)).await?;
            let (report, finished) = match out {
                CheckOutcome::Finished(r) => (r, true),
                CheckOutcome::Paused(r) => (r, false),
            };
            print_check_report(&report);
            if !finished {
                println!(
                    "Paused. Run `locktight check` to continue; nothing already checked is downloaded again."
                );
                return Ok(());
            }
            if !report.is_clean() {
                println!("Run `locktight repair` to see what parity can rebuild.");
                bail!("the check found problems");
            }
            println!("OK");
        }
        Cmd::Repair {
            confirm: c,
            catalog_from_mac: true,
            token,
        } => {
            // An ordinary unlock refuses in exactly this situation.
            let mut v = open_for_catalog_recovery(&cli, &home)?;
            let plan = v.plan().await?;
            if cli.json {
                let v2 = match (c.yes, token) {
                    (false, _) => None,
                    (true, Some(t)) => Some(v.publish(*t).await?),
                    (true, None) => bail!("--yes with --json needs the preview's --token"),
                };
                let mut out = serde_json::to_value(&plan)?;
                out["published"] = serde_json::to_value(v2)?;
                println!("{out}");
                return Ok(());
            }
            println!(
                "This Mac's copy   v{}{}, {}",
                plan.local_version,
                match plan.local_created {
                    Some(t) => format!(", made {}", fmt_time(t)),
                    None => String::new(),
                },
                if plan.signed_copy {
                    "the signed file as it was published"
                } else {
                    "to be signed again"
                }
            );
            println!(
                "On storage       {}{}",
                if plan.remote_versions.is_empty() {
                    "no catalog copies".to_string()
                } else {
                    plan.remote_versions
                        .iter()
                        .map(|v| format!("v{v}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                },
                if plan.remote_copy_damaged {
                    " (the copy for this version is damaged)"
                } else {
                    ""
                }
            );
            println!(
                "Missing files    {} blob(s), {} parity",
                plan.missing_blobs, plan.missing_parity
            );
            for f in plan.affected_files.iter().take(c.diff_lines) {
                println!("  needs a missing blob: {f}");
            }
            if plan.affected_files.len() > c.diff_lines {
                println!("  … and {} more", plan.affected_files.len() - c.diff_lines);
            }
            if !plan.allowed {
                bail!("{}", plan.reason);
            }
            println!("{}", plan.reason);
            if c.dry_run {
                println!("(dry run: nothing changed)");
                return Ok(());
            }
            if !c.yes {
                if !interactive() {
                    bail!("refusing to proceed without confirmation (pass --yes in scripts)");
                }
                if !confirm(&format!(
                    "Put this Mac's catalog v{} back?",
                    plan.local_version
                ))? {
                    return Ok(());
                }
            }
            let v2 = v.publish(token.unwrap_or(plan.token)).await?;
            println!("Catalog v{v2} is back, from this Mac.");
            if plan.missing_blobs + plan.missing_parity > 0 {
                println!("Run `locktight repair` to rebuild what is missing.");
            }
        }
        Cmd::Resume { confirm: c } => {
            let mut v = open_vault(&cli, &home).await?;
            let plan = v.plan_resume().await?;
            if plan.is_empty() {
                println!("Nothing to resume: every upload and clean-up has finished.");
                return Ok(());
            }
            match plan.publish_version {
                Some(p) => println!(
                    "Publish catalog v{p} (storage has v{}). It makes these changes:",
                    plan.remote_version
                ),
                None => println!("No catalog to publish."),
            }
            if plan.removals > 0 {
                println!(
                    "Move {} object(s) no longer used ({}) to the trash.",
                    plan.removals,
                    fmt_bytes(plan.removal_bytes)
                );
            }
            println!("{}", plan.changes.render(c.diff_lines));
            if c.dry_run {
                println!("(dry run: nothing changed)");
                return Ok(());
            }
            if !c.yes {
                if !interactive() {
                    bail!("refusing to proceed without confirmation (pass --yes in scripts)");
                }
                if !confirm("Resume?")? {
                    return Ok(());
                }
            }
            let rep = v.execute_resume(plan.token).await?;
            match rep.published {
                Some(p) => println!("Published catalog v{p}; removed {} object(s).", rep.removed),
                None => println!("Removed {} object(s).", rep.removed),
            }
            print_notes(&mut v);
        }
        Cmd::Writer {
            cmd: WriterCmd::Status,
        } => {
            let v = open_vault(&cli, &home).await?;
            let st = v.writer_status()?;
            let pending = v.pending_work()?;
            println!(
                "This Mac        {}",
                if st.this_mac_writes {
                    "is the writer (it can change the vault)"
                } else {
                    "can only read (another Mac is the writer)"
                }
            );
            if !st.writer_recorded {
                println!("Writer          none recorded yet (the first Mac to write claims it)");
            }
            if !pending.is_empty() {
                println!(
                    "Pending         {}{}{}; run `locktight resume` or `locktight repair`",
                    pending
                        .publish_version
                        .map(|v| format!("catalog v{v} not published "))
                        .unwrap_or_default(),
                    if pending.cleanup_objects > 0 {
                        format!("{} object(s) to remove ", pending.cleanup_objects)
                    } else {
                        String::new()
                    },
                    if pending.repair_interrupted {
                        "an interrupted repair"
                    } else {
                        ""
                    }
                );
            }
        }
        Cmd::Writer {
            cmd:
                WriterCmd::TakeOver {
                    other_mac_stopped,
                    yes,
                },
        } => {
            let mut v = open_vault(&cli, &home).await?;
            let plan = v.plan_takeover().await?;
            if plan.this_mac_writes {
                println!("This Mac is already the writer.");
                return Ok(());
            }
            if let Some(t) = plan.other_busy_until {
                bail!(
                    "another Mac is working on the vault right now (until about {}). Stop \
                     LockTight there, wait for that time, then try again",
                    fmt_time(t)
                );
            }
            if !other_mac_stopped {
                bail!(
                    "stop LockTight on the Mac that writes now, then run this again with \
                     --other-mac-stopped. That Mac becomes read-only the next time it syncs"
                );
            }
            if !yes {
                if !interactive() {
                    bail!("refusing to proceed without confirmation (pass --yes in scripts)");
                }
                if !confirm("Make this Mac the only one that can change the vault?")? {
                    return Ok(());
                }
            }
            let ver = v.take_over_writer(plan.token, true).await?;
            println!("This Mac is now the writer (catalog v{ver}).");
            print_notes(&mut v);
        }
        Cmd::Repair {
            confirm: c,
            catalog_from_mac: false,
            token: _,
        } => {
            let mut v = open_vault(&cli, &home).await?;
            let plan = v.plan_repair().await?;
            if plan.is_empty() && plan.unrepairable.is_empty() {
                println!(
                    "Nothing to repair: no missing objects, and the last check (if any) found no \
                     damage.\nIf `verify --full` reported damaged files, run `locktight check` \
                     first: it finds exactly which blobs to rebuild."
                );
                return Ok(());
            }
            for u in &plan.unrepairable {
                println!("Cannot repair {}: {}", u.object, u.reason);
                for f in u.files.iter().take(50) {
                    println!("  affected: {f}");
                }
            }
            if plan.is_empty() {
                bail!("nothing here can be rebuilt");
            }
            if review(&plan.changes, c)? {
                let p = v.progress.clone();
                let r = with_progress(p, v.execute_repair(plan)).await?;
                println!(
                    "Repair done: {} blob(s) and {} parity object(s) rebuilt, {} file(s) SHA-512 verified{}. Catalog v{}.",
                    r.blobs_rebuilt,
                    r.parity_rebuilt,
                    r.files_verified,
                    if r.control_fixed > 0 {
                        format!(", {} settings/catalog file(s) re-uploaded", r.control_fixed)
                    } else {
                        String::new()
                    },
                    r.version
                );
                for u in &r.failed {
                    println!("Not repaired: {}: {}", u.object, u.reason);
                }
                if !r.failed.is_empty() {
                    bail!("some damage could not be repaired");
                }
            }
        }
        Cmd::Name { set } => {
            let mut v = open_vault(&cli, &home).await?;
            if let Some(s) = set {
                v.set_name(s).await?;
            }
            match v.name()? {
                Some(n) => println!("{n}"),
                None => println!("This vault has no name."),
            }
        }
        Cmd::Parity { set } => {
            let mut v = open_vault(&cli, &home).await?;
            if let Some(s) = set {
                let (k, m) = parse_parity(s)?;
                v.set_parity(k, m).await?;
                println!("Parity set to {}.", describe_parity(k, m));
                println!("Blobs written from now on are protected; `defrag` covers older ones.");
            } else {
                let ps = v.parity_status()?;
                println!("Parity         {}", describe_parity(ps.k, ps.m));
                println!("Groups         {}", ps.stripes);
                println!("Protected      {} blob(s)", ps.protected_blobs);
                println!("Parity blobs   {}", ps.parity_objects);
                println!("Unprotected    {} sealed blob(s)", ps.unprotected_sealed);
                if let Some(r) = v.last_check_report() {
                    println!(
                        "Last check     {} ({} object(s), {} file(s) verified, {})",
                        if r.complete { "finished" } else { "paused" },
                        r.objects_checked,
                        r.files_verified,
                        if r.is_clean() {
                            "no damage"
                        } else {
                            "damage found"
                        }
                    );
                }
            }
        }
        Cmd::Passwd { kdf_memory_mib } => {
            let v = open_vault(&cli, &home).await?;
            let pw = new_passphrase(false)?;
            v.change_passphrase(pw.as_bytes(), kdf(*kdf_memory_mib))?;
            println!("Passphrase changed on this Mac.");
        }
        Cmd::Mount {
            at,
            mode,
            slow,
            ssd_cache,
            ram_cache,
            no_zip_folders,
            nobrowse,
            app,
        } => {
            use locktight_mount::mount::{Mount, MountOptions};
            if let Some(i) = mounted(&cli, &home) {
                bail!(
                    "already mounted at {} (pid {})",
                    i.mountpoint.display(),
                    i.pid
                );
            }
            let v = open_vault(&cli, &home).await?;
            // Its setup comes first. A vault with no record of its kit can be read meanwhile.
            if v.kit_state() == locktight_core::kit::KitState::Unfinished {
                return Err(locktight_core::Error::KitPending.into());
            }
            // This command runs for hours. It needs the vault's keys, not the passphrase.
            forget_secrets();
            let opts = MountOptions {
                mountpoint: at.clone().unwrap_or_else(default_mountpoint),
                ssd_cap: parse_size(ssd_cache)?,
                ram_cap: parse_size(ram_cache)?,
                speed: if *slow {
                    locktight_mount::speed::Speed::Slow
                } else {
                    locktight_mount::speed::Speed::parse(mode)
                        .context("--mode must be slow, normal or fast")?
                },
                zip_folders: !*no_zip_folders,
                nobrowse: *nobrowse,
            };
            let m = Mount::start(v, opts).await?;
            #[cfg(feature = "test-tools")]
            if let Some(d) = test_tools::quiet() {
                m.fs.pretend_quiet_after(d);
            }
            #[cfg(feature = "test-tools")]
            if let Some(d) = test_tools::unmount_takes() {
                m.pretend_slow_unmount(d);
            }
            let s = m.status();
            if *app {
                return run_for_app(m).await;
            }
            println!("Mounted at {} ({} mode).", m.mountpoint.display(), s.mode);
            if s.staged_items > 0 {
                println!(
                    "{} change(s) from earlier are still staged; `locktight changes` lists them.",
                    s.staged_items
                );
            }
            println!(
                "Changes you make there stay on this Mac until you run `locktight commit`.\n\
                 Press Ctrl-C or run `locktight unmount` to stop."
            );
            let mut forced = false;
            loop {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = m.shutdown.notified() => {}
                    _ = m.broken() => {
                        m.abandon().await;
                        bail!(BROKEN);
                    }
                }
                match m.stop(forced).await {
                    Ok(None) => break,
                    Ok(Some(why)) => {
                        eprintln!("{why}");
                        eprintln!(
                            "The vault is closed, but macOS still lists its empty volume. The next \
                             `locktight mount` removes it, or run `diskutil unmount force {}`.",
                            m.mountpoint.display()
                        );
                        break;
                    }
                    Err(e) => {
                        eprintln!("{e:#}");
                        eprintln!("Press Ctrl-C again to force the unmount.");
                        forced = true;
                        // The vault stays open until then.
                        m.sharing.unlocked().await;
                    }
                }
            }
            let s = m.status();
            println!("Unmounted.");
            if s.staged_items > 0 {
                println!(
                    "{} staged change(s) are kept on this Mac; mount again and run \
                     `locktight commit` to upload them.",
                    s.staged_items
                );
            }
        }
        Cmd::Unmount { now } => {
            let info = mounted(&cli, &home).ok_or_else(|| anyhow!("the vault is not mounted"))?;
            locktight_mount::control::request(
                &info.socket,
                &locktight_mount::control::Request::Unmount { now: *now },
            )
            .await?;
            println!("Unmounted {}.", info.mountpoint.display());
        }
        Cmd::Changes {
            diff_lines,
            automatic,
        } => {
            let r = mount_request(
                &cli,
                &home,
                locktight_mount::control::Request::Changes {
                    scheduled: *automatic,
                },
            )
            .await?;
            let changes: ChangeSet = serde_json::from_value(r["changes"].clone())?;
            println!("{}", changes.render(*diff_lines));
            let waiting: Vec<locktight_core::preflight::LeftOut> =
                serde_json::from_value(r["waiting"].clone())?;
            if !waiting.is_empty() {
                println!("\nAn automatic upload leaves these out for now:");
                for w in &waiting {
                    println!("  {} ({})", w.path, w.reason);
                }
            }
            let s = mount_request(&cli, &home, locktight_mount::control::Request::Status).await?;
            let notes: Vec<String> = serde_json::from_value(s["notes"].clone())?;
            if !notes.is_empty() {
                println!("\nPlease note:");
                for n in &notes {
                    println!("  {n}");
                }
                mount_request(&cli, &home, locktight_mount::control::Request::ClearNotes).await?;
            }
        }
        Cmd::Commit { confirm: c } => {
            use locktight_mount::control::Request;
            let r = mount_request(&cli, &home, Request::Changes { scheduled: false }).await?;
            let changes: ChangeSet = serde_json::from_value(r["changes"].clone())?;
            if r["empty"].as_bool() == Some(true) {
                println!("{}", changes.render(c.diff_lines));
                println!("Nothing to commit.");
                return Ok(());
            }
            if !review(&changes, c)? {
                return Ok(());
            }
            let token = r["token"].as_u64();
            let r = mount_request(
                &cli,
                &home,
                Request::Commit {
                    token,
                    background: false,
                    scheduled: false,
                    max_replaced_or_deleted: None,
                },
            )
            .await?;
            println!(
                "Committed v{}: {} file(s) uploaded ({} stored, {} blob(s) written).",
                r["version"],
                r["files_uploaded"],
                fmt_bytes(r["bytes_stored"].as_u64().unwrap_or(0)),
                r["blobs_written"]
            );
        }
        Cmd::Upload { cmd } => {
            use locktight_mount::control::Request;
            let (req, done) = match cmd {
                UploadCmd::Pause => (Request::UploadPause, "Pausing the upload."),
                UploadCmd::Resume => (Request::UploadResume, "The upload continues."),
                UploadCmd::Stop => (Request::UploadStop, "Stopping the upload."),
            };
            mount_request(&cli, &home, req).await?;
            println!("{done}");
        }
        Cmd::KeepIncomplete { path } => {
            use locktight_mount::control::Request;
            let r =
                mount_request(&cli, &home, Request::KeepIncomplete { path: path.clone() }).await?;
            println!(
                "Kept {path} as it is on this Mac ({}). `locktight commit` uploads it.",
                fmt_bytes(r["bytes"].as_u64().unwrap_or(0))
            );
        }
        Cmd::Discard { path, yes } => {
            use locktight_mount::control::Request;
            let what = path.clone().unwrap_or_else(|| "all staged changes".into());
            if !*yes {
                if !interactive() {
                    bail!("refusing to discard without confirmation (pass --yes in scripts)");
                }
                if !confirm(&format!(
                    "Throw away {what}? Staged files that were never uploaded are lost."
                ))? {
                    return Ok(());
                }
            }
            let r = mount_request(&cli, &home, Request::Discard { path: path.clone() }).await?;
            println!("Discarded {} staged item(s).", r["discarded"]);
        }
        Cmd::Pin { path } => {
            let r = mount_request(
                &cli,
                &home,
                locktight_mount::control::Request::Pin {
                    path: path.clone(),
                    background: false,
                },
            )
            .await?;
            println!(
                "Pinned {}: {} file(s), {} downloaded now.",
                r["path"].as_str().unwrap_or(path),
                r["files"],
                fmt_bytes(r["downloaded"].as_u64().unwrap_or(0))
            );
        }
        Cmd::Unpin { path } => {
            mount_request(
                &cli,
                &home,
                locktight_mount::control::Request::Unpin { path: path.clone() },
            )
            .await?;
            println!("Unpinned {path}; its cached data can now be evicted.");
        }
        Cmd::Pins => {
            let r = mount_request(&cli, &home, locktight_mount::control::Request::Pins).await?;
            let pins = r["pins"].as_array().cloned().unwrap_or_default();
            if pins.is_empty() {
                println!("Nothing is pinned.");
            }
            for p in pins {
                println!("{}", p.as_str().unwrap_or_default());
            }
        }
        Cmd::Mode { mode } => {
            use locktight_mount::speed::Speed;
            let s = Speed::parse(mode).context("mode must be slow, normal or fast")?;
            mount_request(
                &cli,
                &home,
                locktight_mount::control::Request::Mode {
                    slow: None,
                    mode: Some(s.as_str().into()),
                },
            )
            .await?;
            println!(
                "{} mode: {} downloads and {} uploads at a time.",
                s.label(),
                s.downloads(),
                s.uploads()
            );
        }
        Cmd::Cache { ssd, ram, clear } => {
            let r = mount_request(
                &cli,
                &home,
                locktight_mount::control::Request::Cache {
                    ssd_cap: ssd.as_deref().map(parse_size).transpose()?,
                    ram_cap: ram.as_deref().map(parse_size).transpose()?,
                    clear: *clear,
                },
            )
            .await?;
            let s = &r["status"];
            let b = |v: &serde_json::Value| fmt_bytes(v.as_u64().unwrap_or(0));
            println!(
                "SSD cache  {} of {} ({} pinned)",
                b(&s["ssd"]["bytes"]),
                b(&s["ssd"]["cap"]),
                b(&s["ssd"]["pinned_bytes"])
            );
            println!(
                "RAM cache  {} of {}",
                b(&s["ram"]["bytes"]),
                b(&s["ram"]["cap"])
            );
            println!(
                "Downloaded this session  {}",
                b(&s["transfer"]["bytes_downloaded"])
            );
        }
        Cmd::Sync => {
            if mounted(&cli, &home).is_some() {
                let r = mount_request(&cli, &home, locktight_mount::control::Request::Sync).await?;
                println!("{}", r["outcome"].as_str().unwrap_or_default());
                for n in r["notes"].as_array().cloned().unwrap_or_default() {
                    println!("note: {}", n.as_str().unwrap_or_default());
                }
            } else {
                let mut v = open_vault(&cli, &home).await?;
                // Read-only: an unfinished upload waits for `locktight resume`.
                match v.sync_down(false).await? {
                    SyncOutcome::LocalAheadReadOnly(n) => println!("{}", v.unfinished_upload(n)),
                    o => println!("{o:?}"),
                }
                print_notes(&mut v);
            }
        }
    }
    Ok(())
}
