//! A folder that mimics the Google Drive layout. Used as the mock Drive for development and tests,
//! and usable for real with an external disk, a NAS mount or a folder synced by Google Drive for
//! desktop. Everything lives directly in `<base>/LockTight/`; nothing else under `<base>` is
//! touched, and only regular, non-hidden files in that one folder are listed.

use super::*;
use crate::consts::APP_NAME;
use crate::format::blob_name;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

pub struct LocalBackend {
    root: PathBuf,
}

impl LocalBackend {
    /// `base` is the folder standing in for "My Drive".
    pub fn new(base: &Path) -> Self {
        LocalBackend {
            root: base.join(APP_NAME),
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
        while dir.join(&id).exists() {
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
            if id.starts_with('.') || !e.file_type()?.is_file() {
                continue;
            }
            out.push(ObjectInfo {
                name: name_of(&id).to_string(),
                id,
                size: e.metadata()?.len(),
            });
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
        std::fs::create_dir_all(&self.root)?;
        let tmp = self.root.join(format!(".{name}.tmp"));
        std::fs::write(&tmp, &data)?;
        std::fs::rename(&tmp, self.root.join(&id))?;
        Ok(id)
    }

    async fn create_named(&self, _kind: ObjectKind, name: &str, data: Bytes) -> Result<String> {
        self.abs(name)?;
        std::fs::create_dir_all(&self.root)?;
        let tmp = self.root.join(format!(".{name}.tmp"));
        std::fs::write(&tmp, &data)?;
        let id = Self::free_id(&self.root, name);
        std::fs::rename(&tmp, self.root.join(&id))?;
        Ok(id)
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
        std::fs::create_dir_all(&self.root)?;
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
        self.done = Some(self.name.clone());
        Ok(self.name.clone())
    }

    async fn abort(&mut self) {
        if self.done.is_none() {
            let _ = std::fs::remove_file(&self.partial);
        }
    }
}
