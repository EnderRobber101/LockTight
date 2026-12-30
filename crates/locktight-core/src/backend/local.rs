//! A folder that mimics the Google Drive layout. Used as the mock Drive for development and tests,
//! and usable for real with an external disk, a NAS mount or a folder synced by Google Drive for
//! desktop. Everything lives directly in `<base>/LockTight/`; nothing else under `<base>` is
//! touched, and only regular, non-hidden files in that one folder are listed.

use super::*;
use crate::consts::APP_NAME;
use crate::format::blob_name;
use crate::home::keep_names;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

/// Only `prepare` makes the LockTight folder; everything else fails if it is gone. A disk that is
/// unplugged, or a folder that is moved, must not get a new folder in its place: it would hold
/// half of what belongs together and pass for it.
pub struct LocalBackend {
    root: PathBuf,
    swept: std::sync::Once,
}

impl LocalBackend {
    /// `base` is the folder standing in for "My Drive".
    pub fn new(base: &Path) -> Self {
        LocalBackend {
            root: base.join(APP_NAME),
            swept: std::sync::Once::new(),
        }
    }

    /// Whether the LockTight folder is there.
    pub fn is_here(&self) -> Result<()> {
        match std::fs::metadata(&self.root) {
            Ok(m) if m.is_dir() => Ok(()),
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Err(Error::StorageGone(format!(
                "the folder {} is not there. If it is on a disk or a server, connect that and try \
                 again",
                self.root.display()
            ))),
        }
    }

    /// The error for a file that cannot be used.
    fn why(&self, e: std::io::Error) -> Error {
        if e.kind() != std::io::ErrorKind::NotFound {
            return write_error(&self.root, e);
        }
        match self.is_here() {
            Ok(()) => Error::NotFound(e.to_string()),
            Err(gone) => gone,
        }
    }

    /// Give `tmp` the first free name for one more object called `name`. Two at once each get
    /// their own: neither replaces the other.
    fn publish_new(&self, tmp: &Path, name: &str) -> Result<String> {
        loop {
            let id = Self::free_id(&self.root, name);
            match rename_new(tmp, &self.root.join(&id)) {
                Ok(()) => return Ok(id),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(self.why(e)),
            }
        }
    }

    /// Where a file called `name` is written before it gets that name. Two at once each have
    /// their own.
    fn tmp_for(&self, name: &str) -> PathBuf {
        let mark = hex::encode(crate::crypto::random_array::<4>());
        self.root.join(format!(".{name}.{mark}.tmp"))
    }

    /// Remove what writes left behind that were cut off by a power cut or a force quit. These
    /// files are hidden and as large as a blob, so nobody would see what takes the space. One
    /// that somebody still writes to is younger than a week.
    fn sweep(&self) {
        const OLD: std::time::Duration = std::time::Duration::from_secs(7 * 24 * 3600);
        show_trash(&self.root);
        let Ok(dir) = std::fs::read_dir(&self.root) else {
            return;
        };
        for e in dir.flatten() {
            let old = |m: std::fs::Metadata| {
                let age = m.modified().ok().and_then(|t| t.elapsed().ok());
                m.is_file() && age.is_some_and(|a| a > OLD)
            };
            if is_unfinished(&e.file_name().to_string_lossy()) && e.metadata().is_ok_and(old) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }

    /// Object ids are plain file names inside the LockTight folder.
    fn abs(&self, id: &str) -> Result<PathBuf> {
        if id.is_empty() || id.contains('/') || id.contains("..") || id.starts_with('.') {
            return Err(Error::Invalid(format!("bad object id {id}")));
        }
        Ok(self.root.join(id))
    }

    /// The oldest file that stands for an object called `name`.
    fn existing(&self, name: &str) -> Result<Option<String>> {
        if self.abs(name)?.exists() {
            return Ok(Some(name.to_string()));
        }
        Ok(self
            .files()?
            .into_iter()
            .find(|o| o.name == name)
            .map(|o| o.id))
    }

    /// A file name for one more object called `name`.
    fn free_id(dir: &Path, name: &str) -> String {
        let mut id = name.to_string();
        let mut n = 2;
        // A link to nowhere takes a name too.
        while dir.join(&id).symlink_metadata().is_ok() {
            id = format!("{name}~{n}");
            n += 1;
        }
        id
    }

    fn files(&self) -> Result<Vec<ObjectInfo>> {
        let mut out = Vec::new();
        self.is_here()?;
        for e in std::fs::read_dir(&self.root).map_err(|e| self.why(e))? {
            let e = e?;
            let id = e.file_name().to_string_lossy().to_string();
            if id.starts_with('.') {
                continue;
            }
            let m = match e.metadata() {
                Ok(m) => m,
                // It was removed since the folder was read.
                Err(e) => match self.why(e) {
                    Error::NotFound(_) => continue,
                    e => return Err(e),
                },
            };
            if m.is_file() {
                out.push(ObjectInfo {
                    name: name_of(&id).to_string(),
                    id,
                    size: m.len(),
                    sha256: None,
                });
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }
}

/// The trash of a disk is a folder that people see in Finder: nobody else ever empties it.
const TRASH: &str = "Trash";

/// Earlier versions had a hidden one, so nobody saw what took the space.
fn show_trash(root: &Path) {
    let (hidden, dir) = (root.join(".trash"), root.join(TRASH));
    if rename_new(&hidden, &dir).is_ok() {
        return;
    }
    // Both are there if another Mac still uses an earlier version.
    for e in std::fs::read_dir(&hidden).into_iter().flatten().flatten() {
        let _ = move_into(&dir, &e.path(), &e.file_name().to_string_lossy());
    }
    let _ = std::fs::remove_dir(&hidden);
}

/// Move the file `from`, called `name`, to the folder's trash.
fn to_trash(root: &Path, from: &Path, name: &str) -> std::io::Result<()> {
    show_trash(root);
    let dir = root.join(TRASH);
    match std::fs::create_dir(&dir) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    move_into(&dir, from, name)
}

/// Move the file `from` into `dir` as `name`, or as `name~2` and so on if that is taken.
fn move_into(dir: &Path, from: &Path, name: &str) -> std::io::Result<()> {
    loop {
        match rename_new(from, &dir.join(LocalBackend::free_id(dir, name))) {
            // Taken since `free_id` looked.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            r => return r,
        }
    }
}

/// A folder on a disk cannot hold two files with one name, as Drive can. `name~2` is the second
/// one called `name`.
fn name_of(id: &str) -> &str {
    match id.rsplit_once('~') {
        Some((name, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => id,
    }
}

/// The name of a file that is still being written: `.NAME.partial` or `.NAME.xxxxxxxx.tmp`.
fn is_unfinished(file: &str) -> bool {
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    let Some(rest) = file.strip_prefix('.') else {
        return false;
    };
    let name = match rest.strip_suffix(".tmp").and_then(|r| r.rsplit_once('.')) {
        Some((name, mark)) if mark.len() == 8 && hex(mark) => name,
        _ => rest.strip_suffix(".partial").unwrap_or_default(),
    };
    let parts: Vec<&str> = name.split('-').collect();
    parts.iter().map(|p| p.len()).eq([8, 4, 4, 4, 12]) && parts.iter().all(|p| hex(p))
}

/// The storage being full is not this Mac's disk being full.
fn write_error(root: &Path, e: std::io::Error) -> Error {
    match crate::error::is_full(&e) {
        true => Error::NoRoom(format!(
            "The disk with the folder {} is full. Make room on it, or use Clean Up, and upload \
             again",
            root.display()
        )),
        false => e.into(),
    }
}

/// Write a whole file that a power cut cannot leave half written, or empty under its final name.
fn write_whole(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut f = std::fs::File::create(path)?;
    std::io::Write::write_all(&mut f, data)?;
    f.sync_all()
}

/// Rename without ever replacing a file, where the disk can do that.
fn rename_new(from: &Path, to: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStrExt;
        let c = |p: &Path| std::ffi::CString::new(p.as_os_str().as_bytes());
        let (a, b) = (c(from)?, c(to)?);
        // SAFETY: renamex_np(2) with two valid C strings; RENAME_EXCL fails with EEXIST.
        if unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_EXCL) } == 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if !matches!(e.raw_os_error(), Some(libc::ENOTSUP | libc::EINVAL)) {
            return Err(e);
        }
    }
    std::fs::rename(from, to)
}

#[async_trait]
impl Backend for LocalBackend {
    fn describe(&self) -> String {
        format!("local folder {}", self.root.display())
    }

    fn local_folder(&self) -> Option<PathBuf> {
        Some(self.root.clone())
    }

    async fn prepare(&self) -> Result<()> {
        std::fs::create_dir_all(&self.root).map_err(|e| self.why(e))
    }

    async fn put_named(&self, _kind: ObjectKind, name: &str, data: Bytes) -> Result<String> {
        let id = self.existing(name)?.unwrap_or_else(|| name.to_string());
        self.is_here()?;
        let tmp = self.tmp_for(name);
        let done =
            write_whole(&tmp, &data).and_then(|()| std::fs::rename(&tmp, self.root.join(&id)));
        if let Err(e) = done {
            let _ = std::fs::remove_file(&tmp);
            return Err(self.why(e));
        }
        keep_names(&self.root);
        Ok(id)
    }

    async fn create_named(&self, _kind: ObjectKind, name: &str, data: Bytes) -> Result<String> {
        self.abs(name)?;
        self.is_here()?;
        let tmp = self.tmp_for(name);
        let id = write_whole(&tmp, &data)
            .map_err(|e| self.why(e))
            .and_then(|()| self.publish_new(&tmp, name));
        match id {
            Ok(_) => keep_names(&self.root),
            Err(_) => drop(std::fs::remove_file(&tmp)),
        }
        id
    }

    async fn get_named(&self, _kind: ObjectKind, name: &str) -> Result<Option<Bytes>> {
        let Some(id) = self.existing(name)? else {
            return Ok(None);
        };
        match std::fs::read(self.root.join(id)).map_err(|e| self.why(e)) {
            Ok(b) => Ok(Some(Bytes::from(b))),
            Err(Error::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn list(&self) -> Result<Vec<ObjectInfo>> {
        self.files()
    }

    async fn begin_blob(&self, blob_id: &[u8; 16], total: u64) -> Result<Box<dyn BlobUpload>> {
        self.is_here()?;
        self.swept.call_once(|| self.sweep());
        let name = blob_name(blob_id);
        let final_path = self.root.join(&name);
        let partial = self.root.join(format!(".{name}.partial"));
        let file = std::fs::File::create(&partial).map_err(|e| self.why(e))?;
        Ok(Box::new(LocalUpload {
            root: self.root.clone(),
            file,
            partial,
            final_path,
            name,
            total,
            received: 0,
            done: None,
        }))
    }

    async fn read_range(&self, id: &str, offset: u64, len: u64) -> Result<Bytes> {
        let path = self.abs(id)?;
        let mut buf = vec![0u8; len as usize];
        tokio::task::spawn_blocking(move || {
            let f = std::fs::File::open(&path)?;
            f.read_exact_at(&mut buf, offset)?;
            Ok(buf)
        })
        .await
        .map_err(|e| Error::Backend(e.to_string()))?
        .map(Bytes::from)
        .map_err(|e| self.why(e))
    }

    async fn delete(&self, id: &str) -> Result<()> {
        match std::fs::remove_file(self.abs(id)?).map_err(|e| self.why(e)) {
            Ok(()) | Err(Error::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Moves the file to `LockTight/Trash/` (skipped by `list`).
    async fn trash(&self, id: &str) -> Result<()> {
        let from = self.abs(id)?;
        self.is_here()?;
        match to_trash(&self.root, &from, id).map_err(|e| self.why(e)) {
            Ok(()) | Err(Error::NotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn about_trash(&self) -> String {
        format!(
            "On a disk, the trash is the folder {}. It takes up space until you delete it.",
            self.root.join(TRASH).display()
        )
    }

    /// The free space of the disk that holds the folder.
    async fn space(&self) -> Result<Option<crate::storage::Space>> {
        use std::os::unix::ffi::OsStrExt;
        let mut at = self.root.as_path();
        while !at.exists() {
            match at.parent() {
                Some(p) => at = p,
                None => return Ok(None),
            }
        }
        let c = std::ffi::CString::new(at.as_os_str().as_bytes())
            .map_err(|_| Error::Invalid("path contains a NUL byte".into()))?;
        // SAFETY: statvfs only writes into the struct it is given.
        let st = unsafe {
            let mut st: libc::statvfs = std::mem::zeroed();
            if libc::statvfs(c.as_ptr(), &mut st) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            st
        };
        let frag = st.f_frsize as u64;
        let total = st.f_blocks as u64 * frag;
        let free = st.f_bavail as u64 * frag;
        Ok(Some(crate::storage::Space {
            service: "The disk".into(),
            total: Some(total),
            used: total.saturating_sub(st.f_bfree as u64 * frag),
            free: Some(free),
            trash: std::fs::read_dir(self.root.join(TRASH)).ok().map(|l| {
                let sizes = l.flatten().filter_map(|e| e.metadata().ok());
                sizes.map(|m| m.len()).sum()
            }),
        }))
    }
}

struct LocalUpload {
    root: PathBuf,
    file: std::fs::File,
    partial: PathBuf,
    final_path: PathBuf,
    name: String,
    total: u64,
    received: u64,
    done: Option<String>,
}

impl LocalUpload {
    /// Give the complete file its name.
    fn publish(&self) -> std::io::Result<()> {
        self.file.sync_data()?;
        // A local folder cannot hold two files with one name (Drive can). A complete upload
        // under an existing name (only `repair` does that) keeps the copy it replaces in the
        // folder's trash, as a repair on Drive would.
        if self.final_path.exists() {
            to_trash(&self.root, &self.final_path, &self.name)?;
        }
        std::fs::rename(&self.partial, &self.final_path)
    }
}

#[async_trait]
impl BlobUpload for LocalUpload {
    async fn put_chunk(&mut self, chunk: &UploadChunk) -> Result<()> {
        if chunk.offset > self.received {
            return Err(Error::Backend(format!(
                "upload gap: expected offset {}, got {}",
                self.received, chunk.offset
            )));
        }
        self.file
            .write_all_at(&chunk.data, chunk.offset)
            .map_err(|e| write_error(&self.root, e))?;
        self.received = self.received.max(chunk.offset + chunk.data.len() as u64);
        Ok(())
    }

    async fn finish(&mut self) -> Result<String> {
        if let Some(id) = &self.done {
            return Ok(id.clone());
        }
        if self.received != self.total {
            return Err(Error::Backend(format!(
                "upload incomplete: {} of {} bytes",
                self.received, self.total
            )));
        }
        self.publish().map_err(|e| write_error(&self.root, e))?;
        keep_names(&self.root);
        self.done = Some(self.name.clone());
        Ok(self.name.clone())
    }

    async fn abort(&mut self) {
        if self.done.is_none() {
            let _ = std::fs::remove_file(&self.partial);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Another program replaces files while this one looks at them. A copy that is gone by the time
    /// it is read is not a damaged one.
    #[tokio::test]
    async fn a_copy_that_goes_away_is_not_a_damaged_one() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let tmp = tempfile::tempdir().unwrap();
        let b = LocalBackend::new(tmp.path());
        b.prepare().await.unwrap();
        let root = tmp.path().join(APP_NAME);
        std::fs::write(root.join("a"), b"whole").unwrap();
        let done = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    std::fs::write(root.join(".new"), b"whole").unwrap();
                    std::fs::rename(root.join(".new"), root.join("a~2")).unwrap();
                    std::fs::remove_file(root.join("a~2")).unwrap();
                }
            });
            let looks = s.spawn(|| {
                let rt = tokio::runtime::Runtime::new().unwrap();
                let (mut one, mut two, mut wrong) = (0, 0, 0);
                for _ in 0..20_000 {
                    let l = rt.block_on(b.get_copies(ObjectKind::Catalog, "a")).unwrap();
                    wrong += u32::from(l.iter().any(|(_, d)| &d[..] != b"whole"));
                    match l.len() {
                        1 => one += 1,
                        n => two += n / 2,
                    }
                }
                (one, two, wrong)
            });
            let seen = looks.join();
            done.store(true, Ordering::SeqCst);
            let (one, two, wrong) = seen.unwrap();
            assert!(one > 0 && two > 0, "{one} {two}");
            assert_eq!(wrong, 0, "of {}", one + two);
        });
    }

    /// Nobody empties the trash of a disk, so people have to see it and what it takes.
    #[tokio::test]
    async fn the_trash_is_a_folder_that_people_see() {
        let tmp = tempfile::tempdir().unwrap();
        let b = LocalBackend::new(tmp.path());
        b.prepare().await.unwrap();
        let root = tmp.path().join(APP_NAME);
        let put = async |name: &str, data: &'static [u8]| {
            let data = Bytes::from_static(data);
            b.put_named(ObjectKind::Catalog, name, data).await.unwrap()
        };
        let trashed = || {
            let l = std::fs::read_dir(root.join(TRASH)).unwrap();
            let name = |e: std::io::Result<std::fs::DirEntry>| e.unwrap().file_name();
            let mut l: Vec<_> = l.map(name).collect();
            l.sort();
            l
        };
        assert_eq!(b.space().await.unwrap().unwrap().trash, None);
        // What an earlier version put into its hidden folder is shown too.
        std::fs::create_dir(root.join(".trash")).unwrap();
        std::fs::write(root.join(".trash/old"), b"12345").unwrap();
        let id = put("a", b"123").await;
        b.trash(&id).await.unwrap();
        assert_eq!(trashed(), ["a", "old"]);
        assert!(!root.join(".trash").exists());
        assert_eq!(b.space().await.unwrap().unwrap().trash, Some(8));
        // And again, if another Mac still has that version.
        std::fs::create_dir(root.join(".trash")).unwrap();
        std::fs::write(root.join(".trash/a"), b"1").unwrap();
        let mut up = b.begin_blob(&[7; 16], 1).await.unwrap();
        up.abort().await;
        assert_eq!(trashed(), ["a", "a~2", "old"]);
        assert!(!root.join(".trash").exists());
        // It is not part of what is stored, and can be deleted at any time.
        put("b", b"1").await;
        assert_eq!(b.list().await.unwrap().len(), 1);
        std::fs::remove_dir_all(root.join(TRASH)).unwrap();
        b.trash("b").await.unwrap();
        assert_eq!(trashed(), ["b"]);
        assert!(b.about_trash().contains(root.join(TRASH).to_str().unwrap()));
    }

    /// The write lock is renewed by a timer and by whoever needs it now, and another Mac may read
    /// it at any moment. Nobody sees a half-written file, and no write gets in another one's way.
    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn many_writes_of_one_file_at_once() {
        let tmp = tempfile::tempdir().unwrap();
        let b = std::sync::Arc::new(LocalBackend::new(tmp.path()));
        b.prepare().await.unwrap();
        let mut all = Vec::new();
        for who in 0..4u8 {
            let b = b.clone();
            all.push(tokio::spawn(async move {
                for _ in 0..60 {
                    let data = Bytes::from(vec![who; 5000]);
                    b.put_named(ObjectKind::Lock, "lock", data).await.unwrap();
                    let one = format!("other-{who}");
                    let new = Bytes::from_static(b"x");
                    b.put_named(ObjectKind::Lock, &one, new).await.unwrap();
                    b.delete(&one).await.unwrap();
                }
            }));
        }
        for _ in 0..2 {
            let b = b.clone();
            all.push(tokio::spawn(async move {
                for _ in 0..300 {
                    if let Some(d) = b.get_named(ObjectKind::Lock, "lock").await.unwrap() {
                        assert!(d.len() == 5000 && d.iter().all(|x| *x == d[0]));
                    }
                    assert!(b.list().await.unwrap().len() <= 5);
                }
            }));
        }
        for t in all {
            t.await.unwrap();
        }
        let left = std::fs::read_dir(tmp.path().join(APP_NAME)).unwrap();
        assert_eq!(left.count(), 1);
    }

    /// What a killed upload left behind goes away, and nothing else does.
    #[tokio::test]
    async fn old_unfinished_files_are_removed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join(APP_NAME);
        std::fs::create_dir_all(&root).unwrap();
        let object = blob_name(&[7; 16]);
        let week = std::time::Duration::from_secs(8 * 24 * 3600);
        let file = |name: &str, old: bool| {
            let f = std::fs::File::create(root.join(name)).unwrap();
            if old {
                f.set_modified(std::time::SystemTime::now() - week).unwrap();
            }
        };
        let gone = [
            format!(".{object}.partial"),
            format!(".{object}.0a1b2c3d.tmp"),
        ];
        gone.iter().for_each(|n| file(n, true));
        let other = blob_name(&[8; 16]);
        let kept = [
            object.clone(),
            format!(".{other}.partial.txt"),
            format!("{other}.partial"),
            ".DS_Store".to_string(),
            ".notes.partial".to_string(),
            ".notes.0a1b2c3d.tmp".to_string(),
            format!(".{object}.tmp"),
        ];
        kept.iter().for_each(|n| file(n, true));
        // Somebody may be writing these at this moment.
        let young = [
            format!(".{other}.partial"),
            format!(".{other}.0a1b2c3d.tmp"),
        ];
        young.iter().for_each(|n| file(n, false));
        let b = LocalBackend::new(tmp.path());
        let mut up = b.begin_blob(&[9; 16], 5).await.unwrap();
        up.abort().await;
        let mut left: Vec<String> = std::fs::read_dir(&root)
            .unwrap()
            .map(|f| f.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        let mut want = [&kept[..], &young[..]].concat();
        want.sort();
        assert_eq!(left, want);
    }
}
