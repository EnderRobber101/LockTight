//! Tools for LockTight's own tests. Only in builds with `--features test-tools`, never in the
//! app (`scripts/build-app.sh` checks that).
//!
//! The live tests damage files on a real Google Drive on purpose. What they may touch is decided
//! here, by facts from the run itself, never by comparing folder listings:
//!
//! - **The run's own files only.** Every build of this kind that is given
//!   `LOCKTIGHT_TEST_MANIFEST` writes the id of each file it creates to that file, at the moment
//!   Google returns it. `test-damage` reads and writes only files in it.
//! - **A folder of its own.** `LOCKTIGHT_DRIVE_FOLDER` ("LockTight Test …") replaces the
//!   "LockTight" folder, so an ordinary vault is never in the same folder.
//! - **The right account.** `LOCKTIGHT_TEST_ACCOUNT` is the permission id of the test account.
//!   Google is asked for it again before every damage. No answer means no damage.
//!
//! `LOCKTIGHT_TEST_FAIL_INSIDE` names a file: while it is there, asking how much room storage has
//! is a programming error (a panic).
//!
//! `LOCKTIGHT_TEST_SETTLE_MS` is how long a change waits, after it took the vault's lease, to see
//! whether another Mac took it at the same moment. Every change waits for that, so a test with
//! very many of them sets it.
//!
//! `LOCKTIGHT_TEST_QUIET_MS` is how long a file must not have changed before an upload that nobody
//! looks at takes it (30 seconds in the app).
//!
//! `LOCKTIGHT_TEST_UNMOUNT_MS` is how long macOS seems to need before it lets go of the volume, as
//! when another network volume on the same Mac hangs.
//!
//! `LOCKTIGHT_TEST_LIST_MS` is how long storage needs for each file list, the last step of an
//! upload.

use anyhow::{Context, Result, anyhow, bail, ensure};
use locktight_core::backend::drive::DriveBackend;
use locktight_core::backend::{Backend, BlobUpload, DynBackend, ObjectInfo, ObjectKind};
use locktight_core::vault::Settings;
use std::collections::HashSet;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

type CoreResult<T> = locktight_core::Result<T>;

/// What every test folder's name starts with.
pub const FOLDER_PREFIX: &str = "LockTight Test ";

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// The folder on Google Drive that this run uses instead of "LockTight".
pub fn drive_folder() -> Result<Option<String>> {
    let Some(f) = var("LOCKTIGHT_DRIVE_FOLDER") else {
        return Ok(None);
    };
    ensure!(
        f.starts_with(FOLDER_PREFIX) && f.len() > FOLDER_PREFIX.len(),
        "a test folder's name starts with \"{FOLDER_PREFIX}\""
    );
    Ok(Some(f))
}

/// This Mac's real sign-in never goes to a stand-in for Google.
pub fn check_sign_in_source() -> Result<()> {
    let stand_in = ["LOCKTIGHT_DRIVE_API_BASE", "LOCKTIGHT_DRIVE_TOKEN_URL"]
        .iter()
        .any(|v| var(v).is_some());
    ensure!(
        !stand_in || var("LOCKTIGHT_TOKEN_FILE").is_some(),
        "with a stand-in for Google, set LOCKTIGHT_TOKEN_FILE too"
    );
    Ok(())
}

pub fn lease_settle() -> Duration {
    millis("LOCKTIGHT_TEST_SETTLE_MS").unwrap_or(Settings::default().lease_settle)
}

pub fn quiet() -> Option<Duration> {
    millis("LOCKTIGHT_TEST_QUIET_MS")
}

fn millis(name: &str) -> Option<Duration> {
    var(name)
        .and_then(|v| v.parse().ok())
        .map(Duration::from_millis)
}

pub fn unmount_takes() -> Option<Duration> {
    millis("LOCKTIGHT_TEST_UNMOUNT_MS")
}

fn manifest() -> Option<PathBuf> {
    var("LOCKTIGHT_TEST_MANIFEST").map(PathBuf::from)
}

/// `b`, noting every file it creates if this run keeps a manifest.
pub fn recorded(b: DynBackend) -> DynBackend {
    let fail = var("LOCKTIGHT_TEST_FAIL_INSIDE").map(PathBuf::from);
    let manifest = manifest();
    let list_takes = millis("LOCKTIGHT_TEST_LIST_MS");
    if fail.is_none() && manifest.is_none() && list_takes.is_none() {
        return b;
    }
    Arc::new(Recorded {
        inner: b,
        manifest,
        fail,
        list_takes,
    })
}

struct Recorded {
    inner: DynBackend,
    manifest: Option<PathBuf>,
    fail: Option<PathBuf>,
    list_takes: Option<Duration>,
}

impl Recorded {
    async fn as_slow_as_asked(&self, k: ObjectKind) {
        if let (ObjectKind::Catalog, Some(d)) = (k, self.list_takes) {
            tokio::time::sleep(d).await;
        }
    }
}

fn note(manifest: &Option<PathBuf>, id: &str) -> CoreResult<()> {
    let Some(manifest) = manifest else {
        return Ok(());
    };
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(manifest)?;
    f.write_all(format!("{id}\n").as_bytes())?;
    Ok(())
}

#[async_trait::async_trait]
impl Backend for Recorded {
    fn describe(&self) -> String {
        self.inner.describe()
    }
    async fn prepare(&self) -> CoreResult<()> {
        self.inner.prepare().await
    }
    fn lists_lag(&self) -> bool {
        self.inner.lists_lag()
    }

    fn local_folder(&self) -> Option<PathBuf> {
        self.inner.local_folder()
    }

    fn look_for(&self, name: &str) {
        self.inner.look_for(name)
    }
    async fn put_named(&self, k: ObjectKind, name: &str, data: bytes::Bytes) -> CoreResult<String> {
        // Writing over a file that was there before does not make it this run's.
        self.as_slow_as_asked(k).await;
        let before = self.inner.list().await?;
        let id = self.inner.put_named(k, name, data).await?;
        if !before.iter().any(|o| o.id == id) {
            note(&self.manifest, &id)?;
        }
        Ok(id)
    }
    async fn get_named(&self, k: ObjectKind, name: &str) -> CoreResult<Option<bytes::Bytes>> {
        self.inner.get_named(k, name).await
    }
    async fn create_named(
        &self,
        k: ObjectKind,
        name: &str,
        data: bytes::Bytes,
    ) -> CoreResult<String> {
        self.as_slow_as_asked(k).await;
        let id = self.inner.create_named(k, name, data).await?;
        note(&self.manifest, &id)?;
        Ok(id)
    }
    async fn get_copies(
        &self,
        k: ObjectKind,
        name: &str,
    ) -> CoreResult<Vec<(String, bytes::Bytes)>> {
        self.inner.get_copies(k, name).await
    }
    async fn list(&self) -> CoreResult<Vec<ObjectInfo>> {
        self.inner.list().await
    }
    async fn begin_blob(&self, id: &[u8; 16], total: u64) -> CoreResult<Box<dyn BlobUpload>> {
        Ok(Box::new(RecordedUpload {
            inner: self.inner.begin_blob(id, total).await?,
            manifest: self.manifest.clone(),
        }))
    }
    async fn read_range(&self, id: &str, offset: u64, len: u64) -> CoreResult<bytes::Bytes> {
        self.inner.read_range(id, offset, len).await
    }
    async fn delete(&self, id: &str) -> CoreResult<()> {
        self.inner.delete(id).await
    }
    async fn trash(&self, id: &str) -> CoreResult<()> {
        self.inner.trash(id).await
    }
    fn about_trash(&self) -> String {
        self.inner.about_trash()
    }
    async fn space(&self) -> CoreResult<Option<locktight_core::storage::Space>> {
        // The vault itself asks for this before an upload, not one of its helper tasks.
        if self.fail.as_ref().is_some_and(|f| f.exists()) {
            panic!("the test asked for this");
        }
        self.inner.space().await
    }
}

struct RecordedUpload {
    inner: Box<dyn BlobUpload>,
    manifest: Option<PathBuf>,
}

#[async_trait::async_trait]
impl BlobUpload for RecordedUpload {
    async fn put_chunk(&mut self, chunk: &locktight_core::format::UploadChunk) -> CoreResult<()> {
        self.inner.put_chunk(chunk).await
    }
    async fn finish(&mut self) -> CoreResult<String> {
        let id = self.inner.finish().await?;
        note(&self.manifest, &id)?;
        Ok(id)
    }
    async fn abort(&mut self) {
        self.inner.abort().await
    }
}

/// The signed-in Google account's permission id (not its address). No answer is an error.
pub async fn account(d: &DriveBackend) -> Result<String> {
    d.account_id()
        .await?
        .filter(|a| !a.is_empty())
        .ok_or_else(|| anyhow!("Google did not say which account this is"))
}

/// Before anything on Google Drive is damaged: this is a test run, on the test account.
async fn check_test_account(d: &DriveBackend) -> Result<()> {
    ensure!(
        var("LOCKTIGHT_TOKEN_FILE").is_some(),
        "refusing: this would use this Mac's own Google sign-in"
    );
    ensure!(
        drive_folder()?.is_some(),
        "refusing: LOCKTIGHT_DRIVE_FOLDER is not set, so this is not a test folder"
    );
    let want = var("LOCKTIGHT_TEST_ACCOUNT")
        .ok_or_else(|| anyhow!("refusing: LOCKTIGHT_TEST_ACCOUNT is not set"))?;
    ensure!(
        account(d).await? == want,
        "refusing: this is not the test account"
    );
    Ok(())
}

fn created_by_this_run() -> Result<HashSet<String>> {
    let p = manifest().ok_or_else(|| {
        anyhow!(
            "refusing: LOCKTIGHT_TEST_MANIFEST is not set, so nothing is known to be this run's"
        )
    })?;
    Ok(std::fs::read_to_string(&p)
        .with_context(|| format!("reading {}", p.display()))?
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect())
}

/// Move the run's folder to the trash, if nothing is left in it.
pub async fn drop_folder(d: &DriveBackend) -> Result<()> {
    check_test_account(d).await?;
    let left = d.list().await?;
    ensure!(left.is_empty(), "{} file(s) are still in it", left.len());
    d.trash(&d.folder_id().await?).await?;
    println!("done: the test folder is in the trash");
    Ok(())
}

pub async fn damage(
    drive: Option<&DriveBackend>,
    b: DynBackend,
    action: &str,
    name: Option<&str>,
    other: Option<&str>,
    offset: u64,
) -> Result<()> {
    if matches!(action, "list" | "mine") {
        let mine = (action == "mine").then(created_by_this_run).transpose()?;
        for o in b.list().await? {
            if mine.as_ref().is_none_or(|m| m.contains(&o.id)) {
                println!("{} {} {}", o.name, o.size, o.id);
            }
        }
        return Ok(());
    }
    if let Some(d) = drive {
        check_test_account(d).await?;
    }
    let allowed = created_by_this_run()?;
    // The listing is data from storage: it only finds objects by their exact name.
    let listing = b.list().await?;
    let find = |n: Option<&str>| -> Result<ObjectInfo> {
        let n = n.ok_or_else(|| anyhow!("{action} needs an object name"))?;
        let mut hits = listing.iter().filter(|o| o.name == n);
        let o = hits
            .next()
            .cloned()
            .ok_or_else(|| anyhow!("no object named {n}"))?;
        ensure!(
            hits.next().is_none(),
            "more than one object is named {n}; refusing"
        );
        ensure!(
            allowed.contains(&o.id),
            "{n} was not created by this test run; refusing to touch it"
        );
        Ok(o)
    };
    let a = find(name)?;
    let read = |o: ObjectInfo| {
        let b = b.clone();
        async move { b.read_range(&o.id, 0, o.size).await.map(|d| d.to_vec()) }
    };
    let write = |n: String, d: Vec<u8>| {
        let b = b.clone();
        async move { b.put_named(ObjectKind::Blob, &n, d.into()).await }
    };
    match action {
        "flip" => {
            let mut d = read(a.clone()).await?;
            let i = usize::try_from(offset)?;
            ensure!(
                i < d.len(),
                "offset {offset} is past the end ({} bytes)",
                d.len()
            );
            d[i] ^= 1;
            write(a.name, d).await?;
        }
        "randfill" => {
            let mut d = vec![0u8; usize::try_from(a.size)?];
            locktight_core::crypto::fill_random(&mut d);
            write(a.name, d).await?;
        }
        "truncate" => {
            let mut d = read(a.clone()).await?;
            d.truncate(d.len() / 2);
            write(a.name, d).await?;
        }
        "remove" => b.trash(&a.id).await?,
        "copy" => {
            let d = read(find(other)?).await?;
            write(a.name, d).await?;
        }
        "swap" => {
            let o = find(other)?;
            let (da, db) = (read(a.clone()).await?, read(o.clone()).await?);
            write(a.name, db).await?;
            write(o.name, da).await?;
        }
        _ => bail!("unknown action {action}"),
    }
    println!("done: {action} {}", name.unwrap_or_default());
    Ok(())
}
