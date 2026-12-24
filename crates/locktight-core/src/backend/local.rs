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

pub struct LocalBackend {
    root: PathBuf,
    /// Only `prepare` makes the LockTight folder; everything else fails if it is gone.
    must_exist: bool,
}

impl LocalBackend {
    /// `base` is the folder standing in for "My Drive".
    pub fn new(base: &Path) -> Self {
        LocalBackend {
            root: base.join(APP_NAME),
            must_exist: false,
        }
    }

    /// The same for a backup. A disk that is unplugged, or a folder that is moved, during a run
    /// must not get a new folder in its place: it would hold half a backup and pass for it.
    pub fn for_backup(base: &Path) -> Self {
        LocalBackend {
            must_exist: true,
            ..Self::new(base)
        }
    }

    /// Before something is written into the LockTight folder.
    fn open_root(&self) -> Result<()> {
        if self.must_exist && !self.root.is_dir() {
            return Err(Error::NotFound(format!(
                "{} is no longer there",
                self.root.display()
            )));
        }
        std::fs::create_dir_all(&self.root)?;
        Ok(())
    }

    /// Give `tmp` the first free name for one more object called `name`. Two at once each get
    /// their own: neither replaces the other.
    fn publish_new(&self, tmp: &Path, name: &str) -> Result<String> {
        loop {
            let id = Self::free_id(&self.root, name);
            match rename_new(tmp, &self.root.join(&id)) {
                Ok(()) => return Ok(id),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Where a file called `name` is written before it gets that name. Two at once each have
    /// their own.
    fn tmp_for(&self, name: &str) -> PathBuf {
        let mark = hex::encode(crate::crypto::random_array::<4>());
        self.root.join(format!(".{name}.{mark}.tmp"))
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
        if !self.root.exists() {
            return Ok(out);
        }
        for e in std::fs::read_dir(&self.root)? {
            let e = e?;
            let id = e.file_name().to_string_lossy().to_string();
            if id.starts_with('.') {
                continue;
            }
            let m = match e.metadata() {
                Ok(m) => m,
                // It was removed since the folder was read.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if m.is_file() {
                out.push(ObjectInfo {
                    name: name_of(&id).to_string(),
                    id,
                    size: m.len(),
                });
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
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

fn io_to_backend(e: std::io::Error) -> Error {
    if e.kind() == std::io::ErrorKind::NotFound {
        Error::NotFound(e.to_string())
    } else {
        Error::Io(e)
    }
}

#[async_trait]
impl Backend for LocalBackend {
    fn describe(&self) -> String {
        format!("local folder {}", self.root.display())
    }

    async fn prepare(&self) -> Result<()> {
        std::fs::create_dir_all(&self.root)?;
        Ok(())
    }

    async fn put_named(&self, _kind: ObjectKind, name: &str, data: Bytes) -> Result<String> {
        let id = self.existing(name)?.unwrap_or_else(|| name.to_string());
        self.open_root()?;
        let tmp = self.tmp_for(name);
        let done =
            write_whole(&tmp, &data).and_then(|()| std::fs::rename(&tmp, self.root.join(&id)));
        if let Err(e) = done {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        keep_names(&self.root);
        Ok(id)
    }

    async fn create_named(&self, _kind: ObjectKind, name: &str, data: Bytes) -> Result<String> {
        self.abs(name)?;
        self.open_root()?;
        let tmp = self.tmp_for(name);
        let id = write_whole(&tmp, &data)
            .map_err(Error::from)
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
        match std::fs::read(self.root.join(id)) {
            Ok(b) => Ok(Some(Bytes::from(b))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    async fn list(&self) -> Result<Vec<ObjectInfo>> {
        self.files()
    }

    async fn begin_blob(&self, blob_id: &[u8; 16], total: u64) -> Result<Box<dyn BlobUpload>> {
        self.open_root()?;
        let name = blob_name(blob_id);
        let final_path = self.root.join(&name);
        let partial = self.root.join(format!(".{name}.partial"));
        let file = std::fs::File::create(&partial)?;
        Ok(Box::new(LocalUpload {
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
        tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
            let f = std::fs::File::open(&path).map_err(io_to_backend)?;
            f.read_exact_at(&mut buf, offset)?;
            Ok(buf)
        })
        .await
        .map_err(|e| Error::Backend(e.to_string()))?
        .map(Bytes::from)
    }

    async fn delete(&self, id: &str) -> Result<()> {
        match std::fs::remove_file(self.abs(id)?) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    /// Moves the file to `LockTight/.trash/` (skipped by `list`; empty it yourself).
    async fn trash(&self, id: &str) -> Result<()> {
        let from = self.abs(id)?;
        self.open_root()?;
        let dir = self.root.join(".trash");
        std::fs::create_dir_all(&dir)?;
        match std::fs::rename(&from, dir.join(Self::free_id(&dir, id))) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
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
            trash: None,
        }))
    }
}

struct LocalUpload {
    file: std::fs::File,
    partial: PathBuf,
    final_path: PathBuf,
    name: String,
    total: u64,
    received: u64,
    done: Option<String>,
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
        self.file.write_all_at(&chunk.data, chunk.offset)?;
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
        self.file.sync_data()?;
        // A local folder cannot hold two files with one name (Drive can). A complete upload
        // under an existing name (only `repair` does that) keeps the copy it replaces in the
        // folder's trash, as a repair on Drive would.
        if self.final_path.exists()
            && let Some(root) = self.final_path.parent()
        {
            let trash = root.join(".trash");
            std::fs::create_dir_all(&trash)?;
            let to = LocalBackend::free_id(&trash, &self.name);
            std::fs::rename(&self.final_path, trash.join(to))?;
        }
        std::fs::rename(&self.partial, &self.final_path)?;
        if let Some(root) = self.final_path.parent() {
            keep_names(root);
        }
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

    /// The write lock is renewed by a timer and by whoever needs it now, and another Mac may read
    /// it at any moment. Nobody sees a half-written file, and no write gets in another one's way.
    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn many_writes_of_one_file_at_once() {
        let tmp = tempfile::tempdir().unwrap();
        let b = std::sync::Arc::new(LocalBackend::new(tmp.path()));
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
}
