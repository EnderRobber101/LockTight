//! Local application state: `~/Library/Application Support/LockTight/`.
//!
//! ```text
//! config.json                  registered vaults + default
//! install_id                   random id used as the lease holder name (no hostname leaks)
//! vaults/<vault_id>.removed/   a vault that is being removed from this Mac
//! vaults/<vault_id>/
//!     place.json               this vault's entry of config.json, for when that is lost
//!     keyfile.json             MK wrapped with Argon2id(passphrase)        (never uploaded)
//!     vault.json               cached copy of the Drive vault config
//!     catalog.db               plaintext SQLite catalog (trusted Mac, FileVault)
//!     snapshot.last            the file list as it was last signed and published
//!     snapshot.next            the same for a version whose upload is not finished
//!     tail.bin                 plaintext of the Active Tail blob
//!     state.json               uploaded version, rollback high-water mark, tail checksum
//! drive/oauth_client.json      BYO OAuth client id/secret (refresh token lives in Keychain)
//! drive/folder.json            which Google account and Drive folder hold the vaults
//! ```

use crate::backend::BackendSpec;
use crate::consts::APP_NAME;
use crate::error::{Error, Result};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Home {
    pub root: PathBuf,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HomeConfig {
    pub default_vault: Option<String>,
    #[serde(default)]
    pub vaults: BTreeMap<String, VaultEntry>,
    /// The same as in the file `install_id`. A Mac that loses its id is a stranger to its own
    /// vaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    install_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEntry {
    pub backend: BackendSpec,
    pub created_at: i64,
}

impl Home {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        std::fs::create_dir_all(&root)?;
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        keep_out_of_time_machine(&root);
        let home = Home { root };
        home.finish_removals();
        Ok(home)
    }

    /// `$LOCKTIGHT_HOME`, else `~/Library/Application Support/LockTight`.
    pub fn default_location() -> PathBuf {
        if let Ok(p) = std::env::var("LOCKTIGHT_HOME") {
            return PathBuf::from(p);
        }
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        Path::new(&home)
            .join("Library/Application Support")
            .join(APP_NAME)
    }

    pub fn vault_dir(&self, vault_id: &[u8; 16]) -> PathBuf {
        self.root.join("vaults").join(hex::encode(vault_id))
    }

    pub fn drive_dir(&self) -> PathBuf {
        self.root.join("drive")
    }

    /// The vaults on this Mac. If the list is lost or damaged, it is put together again from the
    /// vaults' own folders.
    pub fn load_config(&self) -> Result<HomeConfig> {
        let known = self.read_config()?;
        if let Some(c) = &known
            && c.vaults.iter().all(|(id, e)| self.has_place(id, e))
        {
            return Ok(known.unwrap_or_default());
        }
        let _one = self.lock_config();
        let c = match self.read_config()? {
            Some(c) => c,
            None => {
                let c = self.config_from_folders();
                if !c.vaults.is_empty() {
                    tracing::warn!("the list of vaults on this Mac was lost; found them again");
                    self.save_config(&c)?;
                }
                c
            }
        };
        self.save_places(&c)?;
        Ok(c)
    }

    fn change_config(&self, change: impl FnOnce(&mut HomeConfig)) -> Result<()> {
        let found = self.load_config()?;
        let _one = self.lock_config();
        let mut c = self.read_config()?.unwrap_or(found);
        change(&mut c);
        self.save_config(&c)?;
        self.save_places(&c)
    }

    /// Each vault's folder says where the vault is, too.
    fn save_places(&self, c: &HomeConfig) -> Result<()> {
        for (id, e) in &c.vaults {
            if !self.has_place(id, e) && self.root.join("vaults").join(id).is_dir() {
                save(&self.place(id), e)?;
            }
        }
        Ok(())
    }

    /// `None`: there is none, or it is damaged.
    fn read_config(&self) -> Result<Option<HomeConfig>> {
        match std::fs::read(self.root.join("config.json")) {
            Ok(b) => Ok(from_checked_json(&b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn place(&self, id: &str) -> PathBuf {
        self.root.join("vaults").join(id).join(PLACE)
    }

    fn has_place(&self, id: &str, e: &VaultEntry) -> bool {
        load(&self.place(id)).is_ok_and(|p: VaultEntry| p == *e)
    }

    fn config_from_folders(&self) -> HomeConfig {
        let mut c = HomeConfig::default();
        for f in std::fs::read_dir(self.root.join("vaults"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let id = f.file_name().to_string_lossy().into_owned();
            if let (Ok(e), Ok(16)) = (load(&self.place(&id)), hex::decode(&id).map(|b| b.len())) {
                c.vaults.insert(id, e);
            }
        }
        c.default_vault = c.vaults.keys().next().cloned();
        c
    }

    fn save_config(&self, c: &HomeConfig) -> Result<()> {
        save(&self.root.join("config.json"), c)
    }

    /// Changes to `config.json` and `install_id`, one process at a time.
    fn lock_config(&self) -> Option<File> {
        my_turn(&self.root.join("config.lock"))
    }

    pub fn register_vault(
        &self,
        vault_id: &[u8; 16],
        backend: BackendSpec,
        created_at: i64,
    ) -> Result<()> {
        let entry = VaultEntry {
            backend,
            created_at,
        };
        let id = hex::encode(vault_id);
        let install_id = self.install_id()?;
        self.change_config(|c| {
            c.install_id = Some(install_id);
            c.vaults.insert(id.clone(), entry);
            c.default_vault.get_or_insert(id);
        })
    }

    /// Removes a vault from this Mac: its entry in `config.json` and its local state folder.
    /// If it was the default, another vault (if any) becomes the default.
    ///
    /// The folder has readable file names and Finder changes in it. So it gets another name
    /// first, and whatever ends this early, the next start of LockTight does the rest.
    pub fn forget_vault(&self, vault_id: &[u8; 16]) -> Result<()> {
        let id = hex::encode(vault_id);
        let (dir, gone) = (self.vault_dir(vault_id), self.removed(&id));
        remove_folder(&gone)?;
        match std::fs::rename(&dir, &gone) {
            Ok(()) => keep_names(&self.root.join("vaults")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        self.finish_removal(&id)
    }

    fn removed(&self, id: &str) -> PathBuf {
        self.root.join("vaults").join(format!("{id}{REMOVED}"))
    }

    fn finish_removal(&self, id: &str) -> Result<()> {
        let dir = self.root.join("vaults").join(id);
        // Unless it was set up again since.
        if !dir.join(crate::vault::KEY_FILE).exists() {
            self.change_config(|c| {
                c.vaults.remove(id);
                if c.default_vault.as_deref() == Some(id) {
                    c.default_vault = c.vaults.keys().next().cloned();
                }
            })?;
            // A command that was still running may have saved something there.
            remove_folder(&dir)?;
        }
        remove_folder(&self.removed(id))
    }

    /// Finish what [`Home::forget_vault`] had begun when it was cut off.
    fn finish_removals(&self) {
        let all = std::fs::read_dir(self.root.join("vaults"));
        for f in all.into_iter().flatten().flatten() {
            let name = f.file_name();
            // Only what was named after a vault: without a name this would be the folder of all.
            let id = name.to_str().and_then(|n| n.strip_suffix(REMOVED));
            if let Some(id) = id.filter(|id| hex::decode(id).is_ok_and(|b| b.len() == 16))
                && let Err(e) = self.finish_removal(id)
            {
                tracing::warn!("removing a vault from this Mac: {e}");
            }
        }
    }

    /// Resolve a vault selector (full id, unique prefix, or the default).
    pub fn select_vault(&self, selector: Option<&str>) -> Result<([u8; 16], VaultEntry)> {
        let c = self.load_config()?;
        let id = match selector {
            Some(s) => {
                let matches: Vec<&String> = c.vaults.keys().filter(|k| k.starts_with(s)).collect();
                match matches.len() {
                    1 => matches[0].clone(),
                    0 => return Err(Error::NotFound(format!("no vault matching '{s}'"))),
                    _ => return Err(Error::Invalid(format!("'{s}' matches several vaults"))),
                }
            }
            None => c.default_vault.clone().ok_or_else(|| {
                Error::NotFound(
                    "no vault configured; run `locktight init` or `locktight recover`".into(),
                )
            })?,
        };
        let entry = c
            .vaults
            .get(&id)
            .cloned()
            .ok_or_else(|| Error::NotFound(format!("vault {id}")))?;
        let bytes: [u8; 16] = hex::decode(&id)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| Error::Invalid(id.clone()))?;
        Ok((bytes, entry))
    }

    /// This installation's random id. It says which Mac writes to a vault.
    pub fn install_id(&self) -> Result<String> {
        let ids = || -> Result<(Option<String>, Option<String>)> {
            let file = match std::fs::read(self.root.join("install_id")) {
                Ok(b) => String::from_utf8(b).ok().map(|s| s.trim().to_string()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(e.into()),
            };
            let usable = |s: &String| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic());
            Ok((
                file.filter(usable),
                self.read_config()?.and_then(|c| c.install_id),
            ))
        };
        // The list has a checksum, so what it says counts.
        if let (Some(file), Some(listed)) = ids()?
            && file == listed
        {
            return Ok(file);
        }
        let _one = self.lock_config();
        let (file, listed) = ids()?;
        let id = match listed.clone().or(file.clone()) {
            Some(id) => id,
            None => hex::encode(crate::crypto::random_array::<12>()),
        };
        if file.as_ref() != Some(&id) {
            write_atomic(&self.root.join("install_id"), id.as_bytes())?;
        }
        if listed.is_none()
            && let Some(mut c) = self.read_config()?
        {
            c.install_id = Some(id.clone());
            self.save_config(&c)?;
        }
        Ok(id)
    }
}

/// A vault's entry of `config.json`, in the vault's own folder.
const PLACE: &str = "place.json";

/// At the end of the name of a vault's folder: the person had it removed.
const REMOVED: &str = ".removed";

/// Remove a folder with everything in it. Another process can be doing the same.
fn remove_folder(dir: &Path) -> Result<()> {
    loop {
        match std::fs::remove_dir_all(dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && dir.exists() => {}
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => return Ok(()),
        }
    }
}

/// What starts the last line of a file with a checksum.
const SUM: &[u8] = b",\n  \"sum\": \"";

fn sum_line(body: &[u8]) -> Vec<u8> {
    let sum = hex::encode(&crate::crypto::sha512(body)[..16]);
    [SUM, sum.as_bytes(), b"\"\n}"].concat()
}

/// A struct as JSON, with a checksum over the text: a digit that changed on the disk is still a
/// number. Other versions of LockTight see a field that they do not know.
pub(crate) fn to_checked_json<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    let mut b = serde_json::to_vec_pretty(v)?;
    let line = sum_line(&b);
    debug_assert!(b.ends_with(b"\n}"));
    b.truncate(b.len() - 2);
    b.extend(line);
    Ok(b)
}

/// What [`to_checked_json`] wrote, or `None` if it is damaged. Older versions of LockTight wrote no
/// checksum. Then it has to do that the contents can be read.
pub(crate) fn from_checked_json<T: DeserializeOwned>(b: &[u8]) -> Option<T> {
    let Some(at) = b.windows(SUM.len()).rposition(|w| w == SUM) else {
        return serde_json::from_slice(b).ok();
    };
    let body = [&b[..at], b"\n}"].concat();
    if b[at..] != sum_line(&body) {
        return None;
    }
    serde_json::from_slice(&body).ok()
}

/// Write one of LockTight's small files on this Mac.
pub fn save<T: Serialize>(path: &Path, v: &T) -> Result<()> {
    write_atomic(path, &to_checked_json(v)?)
}

/// Read one. `Err` says why that is not possible.
pub fn load<T: DeserializeOwned>(path: &Path) -> std::result::Result<T, String> {
    match std::fs::read(path) {
        Ok(b) => from_checked_json(&b).ok_or("it is damaged".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err("it is missing".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// Tell Time Machine to skip a file or folder, as `tmutil addexclusion` does. The LockTight
/// folder holds file names and Finder changes that are not uploaded yet, all readable, and a
/// Time Machine disk may not be encrypted. Everything in it can be made again from Drive with
/// the recovery kit, except changes that were never uploaded.
pub fn keep_out_of_time_machine(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        // The property list for the string "com.apple.backupd".
        const VALUE: &[u8] = b"bplist00_\x10\x11com.apple.backupd\x08\
            \0\0\0\0\0\0\x01\x01\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x1c";
        const NAME: &std::ffi::CStr = c"com.apple.metadata:com_apple_backup_excludeItem";
        let Ok(p) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return;
        };
        // SAFETY: NUL-terminated strings and a valid buffer. Best effort: a disk without
        // extended attributes is not one Time Machine copies.
        unsafe {
            libc::setxattr(
                p.as_ptr(),
                NAME.as_ptr(),
                VALUE.as_ptr().cast(),
                VALUE.len(),
                0,
                0,
            );
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = path;
}

/// Give `path` new contents in one step: whoever reads it sees the old ones or the new ones, also
/// after a power cut and when several processes write it at once.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    write_and_open(path, data).map(drop)
}

/// [`write_atomic`], and the new file, open to be read. It stays readable when another program
/// replaces or removes it.
pub(crate) fn write_and_open(path: &Path, data: &[u8]) -> Result<File> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension(format!(
        "{}tmp",
        path.extension()
            .map(|e| format!("{}.", e.to_string_lossy()))
            .unwrap_or_default()
    ));
    let mut f = own_temp(&tmp)?;
    std::io::Write::write_all(&mut f, data)?;
    f.sync_all()?;
    // Nobody else takes it away while it has this name.
    let open = File::open(&tmp)?;
    std::fs::rename(&tmp, path)?;
    if let Some(d) = path.parent() {
        keep_names(d);
    }
    Ok(open)
}

/// The empty file `tmp`, for this writer alone. Another one is waited for.
pub(crate) fn own_temp(tmp: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    loop {
        let f = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(tmp)?;
        wait_for_lock(&f);
        // While this one waited, the other may have put this very file in its place.
        let mine = f.metadata()?;
        if std::fs::metadata(tmp).is_ok_and(|t| (t.dev(), t.ino()) == (mine.dev(), mine.ino())) {
            f.set_len(0)?;
            return Ok(f);
        }
    }
}

/// `mine` was read as `base` and then changed, and `now` is what other processes have made of the
/// file since. Field by field: what was changed in `mine`, and else what is there now.
pub(crate) fn merged<T: Serialize + DeserializeOwned>(base: &T, mine: &T, now: &T) -> Result<T> {
    let fields = |v: &T| -> Result<serde_json::Map<String, serde_json::Value>> {
        Ok(serde_json::from_value(serde_json::to_value(v)?)?)
    };
    let (base, mine, mut now) = (fields(base)?, fields(mine)?, fields(now)?);
    for k in base.keys().filter(|k| !mine.contains_key(*k)) {
        now.remove(k); // empty now, so not written
    }
    now.extend(mine.into_iter().filter(|(k, v)| base.get(k) != Some(v)));
    Ok(serde_json::from_value(now.into())?)
}

/// For a small file that several processes change: read, change and write it while this is held.
pub(crate) fn my_turn(lock: &Path) -> Option<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(lock)
        .ok()?;
    wait_for_lock(&f);
    Some(f)
}

/// Wait until no other process holds `f`. Not every disk can tell, and a process that was stopped
/// in the middle is not waited for longer than this.
fn wait_for_lock(f: &File) {
    use std::os::fd::AsRawFd;
    for _ in 0..500 {
        // SAFETY: flock on a file descriptor that is open.
        let r = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if r == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EWOULDBLOCK) {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// `YYYY-MM-DD HH:MM:SS` in local time.
pub fn local_time(ts: i64) -> String {
    // SAFETY: localtime_r only writes into the provided tm struct.
    let tm = unsafe {
        let t = ts as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        tm
    };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

/// Files that were just made, renamed or replaced in `dir` keep their names through a power cut.
/// Not every disk can be asked for that (a network folder cannot), and then there is no more to do.
pub fn keep_names(dir: &Path) {
    if let Err(e) = std::fs::File::open(dir).and_then(|d| d.sync_all()) {
        tracing::debug!("cannot flush the names in {}: {e}", dir.display());
    }
}

#[cfg(test)]
mod merge_tests {
    use super::*;

    #[derive(Debug, Clone, Default, PartialEq, Serialize, serde::Deserialize)]
    struct S {
        n: u64,
        name: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        list: Vec<u8>,
    }

    fn s(n: u64, name: &str, list: &[u8]) -> S {
        let name = (!name.is_empty()).then(|| name.into());
        let list = list.to_vec();
        S { n, name, list }
    }

    #[test]
    fn each_process_changes_only_its_own_fields() {
        let base = s(1, "a", &[7]);
        let m = |mine: S, now: S| merged(&base, &mine, &now).unwrap();
        assert_eq!(m(base.clone(), s(2, "b", &[8])), s(2, "b", &[8]));
        assert_eq!(m(s(3, "a", &[7]), s(1, "b", &[])), s(3, "b", &[]));
        assert_eq!(m(s(1, "", &[]), s(5, "a", &[7])), s(5, "", &[]));
        assert_eq!(m(s(3, "a", &[7]), s(5, "a", &[7])), s(3, "a", &[7]));
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn time_machine_skips_the_locktight_folder() {
        let d = tempfile::tempdir().unwrap();
        let excluded = |p: &Path| {
            let o = std::process::Command::new("/usr/bin/tmutil")
                .arg("isexcluded")
                .arg(p)
                .output()
                .unwrap();
            String::from_utf8_lossy(&o.stdout).contains("[Excluded]")
        };
        let plain = d.path().join("plain");
        std::fs::create_dir(&plain).unwrap();
        // Temporary folders are excluded as a whole on some systems; then this says nothing.
        if excluded(&plain) {
            return;
        }
        let home = Home::new(d.path().join("home")).unwrap();
        assert!(excluded(&home.root));
    }
}
