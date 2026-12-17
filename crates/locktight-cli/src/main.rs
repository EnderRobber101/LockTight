//! `locktight` — command-line client for the LockTight core engine.
//!
//! Every mutating command prints a Pre-Flight Diff and asks for confirmation before anything is
//! written (`--yes` skips the prompt for scripting; the diff is always printed).

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Parser, Subcommand};
use locktight_core::backend::drive::{
    DRIVE_SCOPE, DriveBackend, DriveEndpoints, OAuthClient, TokenProvider, TokenStore, http_client, login_interactive,
};
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend};
use locktight_core::catalog::NodeType;
use locktight_core::consts::{APP_NAME, PRODUCTION_BLOB_SIZE};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::{Home, write_atomic};
use locktight_core::preflight::{ChangeSet, fmt_bytes};
use locktight_core::progress::Progress;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(name = "locktight", version, about = "Post-quantum encrypted, zero-metadata vault on Google Drive")]
struct Cli {
    /// Application data folder (default: ~/Library/Application Support/LockTight or $LOCKTIGHT_HOME)
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    /// Vault id (or unique prefix); defaults to the default vault
    #[arg(long, global = true)]
    vault: Option<String>,
    #[command(flatten)]
    perf: PerfArgs,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args, Clone)]
struct PerfArgs {
    /// Concurrent blob uploads (2-4 recommended for 1 Gbps)
    #[arg(long, global = true, default_value_t = 3)]
    upload_concurrency: usize,
    /// Concurrent HTTP Range downloads (6-8 recommended for 1 Gbps)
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
    },
    /// Set up this Mac from the 24-word recovery kit
    Recover {
        #[arg(long, default_value = "drive")]
        backend: String,
        /// Vault id (needed only if the account holds several vaults)
        #[arg(long)]
        vault_id: Option<String>,
        #[arg(long, default_value_t = 1024)]
        kdf_memory_mib: u32,
    },
    /// Google Drive account setup (Bring-Your-Own OAuth client)
    Drive {
        #[command(subcommand)]
        cmd: DriveCmd,
    },
    /// List vaults registered on this Mac
    Vaults,
    /// Vault statistics: files, blobs, packing efficiency
    Status,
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
    Undelete { path: String },
    /// Create a folder
    Mkdir { path: String },
    /// Move or rename within the vault (catalog only, no data rewritten)
    Mv { src: String, dst: String },
    /// Purge soft-deleted files and delete empty or orphaned blobs from Drive
    Gc {
        /// Only purge items deleted longer ago than this (e.g. 30d, 12h); default: all
        #[arg(long)]
        older_than: Option<String>,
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
    /// Change the local passphrase on this Mac
    Passwd {
        #[arg(long, default_value_t = 1024)]
        kdf_memory_mib: u32,
    },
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
    },
    /// Show whether Drive credentials are configured
    Status,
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
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_env("LOCKTIGHT_LOG"))
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime");
    if let Err(e) = rt.block_on(run(cli)) {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn settings(p: &PerfArgs) -> Settings {
    Settings {
        upload_concurrency: p.upload_concurrency.clamp(1, 16),
        download_concurrency: p.download_concurrency.clamp(1, 32),
        zstd_level: p.zstd_level.clamp(1, 19),
        force_unlock: p.force_unlock,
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

fn parse_duration(s: &str) -> Result<i64> {
    let s = s.trim();
    let (n, mult) = match s.chars().last() {
        Some('d') => (&s[..s.len() - 1], 86400),
        Some('h') => (&s[..s.len() - 1], 3600),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('s') => (&s[..s.len() - 1], 1),
        _ => (s, 86400),
    };
    Ok(n.parse::<i64>().context("bad duration (use e.g. 30d, 12h)")? * mult)
}

fn kdf(mib: u32) -> KdfParams {
    KdfParams { m_cost_kib: mib.max(64) * 1024, ..KdfParams::INTERACTIVE }
}

fn passphrase(prompt: &str) -> Result<Vec<u8>> {
    if let Ok(p) = std::env::var("LOCKTIGHT_PASSPHRASE") {
        return Ok(p.into_bytes());
    }
    Ok(rpassword::prompt_password(prompt)?.into_bytes())
}

/// New passphrase: `$LOCKTIGHT_NEW_PASSPHRASE`, else (for init/recover only) `$LOCKTIGHT_PASSPHRASE`, else prompt twice.
fn new_passphrase(allow_unlock_env: bool) -> Result<Vec<u8>> {
    if let Ok(p) = std::env::var("LOCKTIGHT_NEW_PASSPHRASE") {
        return Ok(p.into_bytes());
    }
    if allow_unlock_env && let Ok(p) = std::env::var("LOCKTIGHT_PASSPHRASE") {
        return Ok(p.into_bytes());
    }
    loop {
        let a = rpassword::prompt_password("New passphrase: ")?;
        if a.chars().count() < 10 {
            eprintln!("Use at least 10 characters.");
            continue;
        }
        let b = rpassword::prompt_password("Repeat passphrase: ")?;
        if a != b {
            eprintln!("Passphrases did not match.");
            continue;
        }
        return Ok(a.into_bytes());
    }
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
    if !std::io::stdin().is_terminal() {
        bail!("refusing to proceed without confirmation (pass --yes in scripts)");
    }
    confirm("Apply these changes?")
}

fn drive_endpoints() -> DriveEndpoints {
    let mut e = DriveEndpoints::default();
    if let Ok(v) = std::env::var("LOCKTIGHT_DRIVE_API_BASE") {
        e.api_base = v;
    }
    if let Ok(v) = std::env::var("LOCKTIGHT_DRIVE_TOKEN_URL") {
        e.token_url = v;
    }
    e
}

fn token_store() -> TokenStore {
    match std::env::var("LOCKTIGHT_TOKEN_FILE") {
        Ok(p) => TokenStore::File(PathBuf::from(p)),
        Err(_) => TokenStore::Keychain,
    }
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
    let id = extract(&s, "client_id").ok_or_else(|| anyhow!("oauth_client.json is missing client_id"))?;
    let secret = extract(&s, "client_secret").ok_or_else(|| anyhow!("oauth_client.json is missing client_secret"))?;
    Ok(OAuthClient { client_id: id, client_secret: secret })
}

fn extract(s: &str, key: &str) -> Option<String> {
    let k = format!("\"{key}\"");
    let i = s.find(&k)? + k.len();
    let rest = &s[i..];
    let q1 = rest.find('"')? + 1;
    let q2 = rest[q1..].find('"')? + q1;
    Some(rest[q1..q2].to_string())
}

fn make_backend(home: &Home, spec: &BackendSpec, vault_id: &[u8; 16], s: &Settings) -> Result<DynBackend> {
    Ok(match spec {
        BackendSpec::Local { path } => Arc::new(LocalBackend::new(path, vault_id)),
        BackendSpec::Drive => {
            let client = load_oauth_client(home)?;
            let refresh = token_store()
                .load(&client.client_id)?
                .ok_or_else(|| anyhow!("no Google Drive sign-in found; run `locktight drive login`"))?;
            let http = http_client()?;
            let tokens = Arc::new(TokenProvider::new(http.clone(), drive_endpoints(), client, refresh));
            let cache = home.vault_dir(vault_id).join("drive_layout.json");
            Arc::new(DriveBackend::new(http, tokens, drive_endpoints(), vault_id, Some(cache), s.retry))
        }
    })
}

async fn open_vault(cli: &Cli, home: &Home) -> Result<Vault> {
    let (id, entry) = home.select_vault(cli.vault.as_deref())?;
    let s = settings(&cli.perf);
    let backend = make_backend(home, &entry.backend, &id, &s)?;
    let pw = passphrase(&format!("{APP_NAME} passphrase: "))?;
    let v = Vault::unlock(home, id, backend, &pw, s).await?;
    Ok(v)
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
                let pct = if total > 0 { format!(" {:.0}%", read.max(down).min(total) as f64 * 100.0 / total as f64) } else { String::new() };
                eprint!(
                    "\r\x1b[2K{}:{pct} files {files}/{tf} | read {} | up {} ({}/s) | down {} ({}/s)",
                    p.phase(),
                    fmt_bytes(read),
                    fmt_bytes(up),
                    fmt_bytes((up as f64 / secs) as u64),
                    fmt_bytes(down),
                    fmt_bytes((down as f64 / secs) as u64)
                );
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
    // SAFETY: localtime_r writes into the provided struct only.
    unsafe {
        let t: libc::time_t = ts as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() {
            return ts.to_string();
        }
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min
        )
    }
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

fn locktight_core_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

async fn run(cli: Cli) -> Result<()> {
    let home = Home::new(cli.home.clone().unwrap_or_else(Home::default_location))?;
    match &cli.cmd {
        Cmd::Init { backend, blob_size, kdf_memory_mib } => {
            let spec = BackendSpec::parse(backend)?;
            let size = parse_size(blob_size)?;
            if size != PRODUCTION_BLOB_SIZE {
                eprintln!("warning: non-production blob size {}; use only for testing", fmt_bytes(size));
            }
            let geometry = Geometry::new(size)?;
            let id = new_vault_id();
            let s = settings(&cli.perf);
            let b = make_backend(&home, &spec, &id, &s)?;
            println!("Creating a new {APP_NAME} vault on {}", b.describe());
            let pw = new_passphrase(true)?;
            eprintln!("Deriving key (Argon2id, {} MiB)…", kdf_memory_mib);
            let (v, seed) = Vault::create(&home, spec, b, id, &pw, geometry, kdf(*kdf_memory_mib), s).await?;
            print_recovery_kit(&seed.to_words(), &v.vault_id());
            if std::io::stdin().is_terminal() {
                eprint!("Press Enter once the recovery kit is written down… ");
                let mut s = String::new();
                std::io::stdin().read_line(&mut s)?;
            }
            println!("Vault {} created (catalog v{}).", locktight_core_hex(&v.vault_id()), v.version());
        }
        Cmd::Recover { backend, vault_id, kdf_memory_mib } => {
            let spec = BackendSpec::parse(backend)?;
            let s = settings(&cli.perf);
            let id: [u8; 16] = match vault_id {
                Some(h) => decode_id(h)?,
                None => {
                    let ids = match &spec {
                        BackendSpec::Local { path } => LocalBackend::list_vaults(path)?,
                        BackendSpec::Drive => {
                            let client = load_oauth_client(&home)?;
                            let refresh = token_store().load(&client.client_id)?.ok_or_else(|| anyhow!("run `locktight drive login` first"))?;
                            let http = http_client()?;
                            let tokens = Arc::new(TokenProvider::new(http.clone(), drive_endpoints(), client, refresh));
                            DriveBackend::new(http, tokens, drive_endpoints(), &[0; 16], None, s.retry).list_vaults().await?
                        }
                    };
                    match ids.len() {
                        0 => bail!("no {APP_NAME} vaults found on {}", spec.display()),
                        1 => ids[0],
                        _ => {
                            for i in &ids {
                                eprintln!("  {}", locktight_core_hex(i));
                            }
                            bail!("several vaults found; pass --vault-id");
                        }
                    }
                }
            };
            let b = make_backend(&home, &spec, &id, &s)?;
            let words = if let Ok(w) = std::env::var("LOCKTIGHT_RECOVERY_WORDS") {
                w
            } else {
                rpassword::prompt_password("Enter the 24 recovery words (separated by spaces): ")?
            };
            let pw = new_passphrase(true)?;
            let v = Vault::recover(&home, spec, b, id, &words, &pw, kdf(*kdf_memory_mib), s).await?;
            println!("Recovered vault {} at catalog v{}.", locktight_core_hex(&v.vault_id()), v.version());
        }
        Cmd::Drive { cmd } => match cmd {
            DriveCmd::Login { client_secret, no_browser } => {
                let client = match client_secret {
                    Some(p) => {
                        let b = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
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
                token_store().save(&client.client_id, &refresh)?;
                println!("Google Drive connected. The refresh token is stored in the macOS Keychain.");
            }
            DriveCmd::Status => match load_oauth_client(&home) {
                Ok(c) => {
                    let signed_in = token_store().load(&c.client_id)?.is_some();
                    println!("OAuth client: {}", c.client_id);
                    println!("Signed in:    {}", if signed_in { "yes" } else { "no (run `locktight drive login`)" });
                }
                Err(e) => println!("{e:#}"),
            },
        },
        Cmd::Vaults => {
            let c = home.load_config()?;
            if c.vaults.is_empty() {
                println!("No vaults on this Mac. Run `locktight init` or `locktight recover`.");
            }
            for (id, e) in &c.vaults {
                let d = if c.default_vault.as_deref() == Some(id) { "*" } else { " " };
                println!("{d} {id}  {}  created {}", e.backend.display(), fmt_time(e.created_at));
            }
        }
        Cmd::Status => {
            let v = open_vault(&cli, &home).await?;
            let s = v.status()?;
            let pct = |a: u64, b: u64| if b == 0 { 0.0 } else { a as f64 * 100.0 / b as f64 };
            let blobs = s.blobs_sealed + s.tail_used.map(|_| 1).unwrap_or(0);
            println!("Vault          {}", s.vault_id);
            println!("Backend        {}", s.backend);
            println!("Catalog        v{} (uploaded v{})", s.version, s.uploaded_version);
            println!("Files          {} ({})", s.files, fmt_bytes(s.file_bytes));
            println!("Soft-deleted   {} ({}) — reclaim with `gc`", s.deleted_files, fmt_bytes(s.deleted_bytes));
            println!("Blobs          {} × {} = {} on Drive", blobs, fmt_bytes(s.blob_size), fmt_bytes(s.drive_bytes));
            if let Some(t) = s.tail_used {
                println!("Active tail    {} used ({:.1}%)", fmt_bytes(t), pct(t, s.capacity));
            }
            println!("Stored live    {} ({:.1}% of blob capacity)", fmt_bytes(s.live_bytes), pct(s.live_bytes, blobs * s.capacity));
            println!("Reclaimable    {} (defrag/gc)", fmt_bytes(s.garbage_bytes));
            if s.blobs_pending_gc > 0 {
                println!("Pending delete {} blob(s)", s.blobs_pending_gc);
            }
        }
        Cmd::Ls { path, long, deleted } => {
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
                let del = n.deleted_at.map(|t| format!("  (deleted {})", fmt_time(t))).unwrap_or_default();
                if *long {
                    println!("{kind} {:>12}  {}  {name}{del}", fmt_bytes(n.size_bytes), fmt_time(n.mtime));
                } else {
                    println!("{name}{del}");
                }
            }
        }
        Cmd::Put { sources, to, confirm: c } => {
            let mut v = open_vault(&cli, &home).await?;
            let plan = v.plan_put(sources, to)?;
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
            }
        }
        Cmd::Get { path, dest, force } => {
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
        }
        Cmd::Rm { paths, recursive, confirm: c } => {
            let mut v = open_vault(&cli, &home).await?;
            let plan = v.plan_rm(paths, *recursive)?;
            if review(&plan.changes, c)? {
                let ver = v.execute_rm(plan).await?;
                println!("Deleted (recoverable with `undelete` until `gc`). Catalog v{ver}.");
            }
        }
        Cmd::Undelete { path } => {
            let mut v = open_vault(&cli, &home).await?;
            let p = v.undelete(path).await?;
            println!("Restored {p}");
        }
        Cmd::Mkdir { path } => {
            let mut v = open_vault(&cli, &home).await?;
            v.mkdir(path).await?;
            println!("Created {path}/");
        }
        Cmd::Mv { src, dst } => {
            let mut v = open_vault(&cli, &home).await?;
            let p = v.mv(src, dst).await?;
            println!("Moved {src} -> {p}");
        }
        Cmd::Gc { older_than, confirm: c } => {
            let mut v = open_vault(&cli, &home).await?;
            let secs = older_than.as_deref().map(parse_duration).transpose()?;
            let plan = v.plan_gc(secs).await?;
            if review(&plan.changes, c)? {
                let r = v.execute_gc(plan).await?;
                println!(
                    "GC done: {} entries purged, {} blob(s) and {} orphan(s) deleted from Drive. Catalog v{}.",
                    r.purged_nodes, r.blobs_deleted, r.orphans_deleted, r.version
                );
            }
        }
        Cmd::Defrag { threshold, path, confirm: c } => {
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
            }
        }
        Cmd::Verify { full } => {
            let mut v = open_vault(&cli, &home).await?;
            let p = v.progress.clone();
            let r = with_progress(p, v.verify(*full)).await?;
            println!("Blobs checked:      {}", r.blobs_checked);
            println!("Missing blobs:      {}", r.missing_blobs.len());
            println!("Wrong-size blobs:   {}", r.wrong_size_blobs.len());
            println!("Orphan blobs:       {} (removable with `gc`)", r.orphan_blobs.len());
            println!("Catalog errors:     {}", r.catalog_errors.len());
            for e in r.catalog_errors.iter().take(20) {
                println!("  {e}");
            }
            if *full {
                println!("Files verified:     {}", r.files_verified);
                println!("Corrupt files:      {}", r.files_corrupt.len());
                for f in r.files_corrupt.iter().take(50) {
                    println!("  {f}");
                }
            }
            if !r.is_clean() {
                bail!("verification found problems");
            }
            println!("OK");
        }
        Cmd::Passwd { kdf_memory_mib } => {
            let v = open_vault(&cli, &home).await?;
            let pw = new_passphrase(false)?;
            v.change_passphrase(&pw, kdf(*kdf_memory_mib))?;
            println!("Passphrase changed on this Mac.");
        }
    }
    Ok(())
}

fn decode_id(h: &str) -> Result<[u8; 16]> {
    let h = h.trim();
    if h.len() != 32 {
        bail!("vault id must be 32 hex characters");
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).context("vault id must be hex")?;
    }
    Ok(out)
}
