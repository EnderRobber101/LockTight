//! A folder that mimics the Google Drive layout. Used as the mock Drive for development and tests,
//! and usable for real with an external disk or NAS mount.

use super::*;
use crate::consts::APP_NAME;
use crate::format::{blob_name, parse_blob_name, shard_of};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

pub struct LocalBackend {
    root: PathBuf,
}

impl LocalBackend {
    /// `base` is the folder standing in for "My Drive".
    pub fn new(base: &Path, vault_id: &[u8; 16]) -> Self {
        LocalBackend { root: base.join(APP_NAME).join(vault_folder_name(vault_id)) }
    }

    /// Vault ids present under `base`.
    pub fn list_vaults(base: &Path) -> Result<Vec<[u8; 16]>> {
        let dir = base.join(APP_NAME);
        let mut out = Vec::new();
        if !dir.exists() {
            return Ok(out);
        }
        for e in std::fs::read_dir(dir)? {
            let name = e?.file_name().to_string_lossy().to_string();
            if let Some(h) = name.strip_prefix("vault-")
                && let Ok(b) = hex::decode(h)
                && let Ok(id) = <[u8; 16]>::try_from(b.as_slice())
            {
                out.push(id);
            }
        }
        Ok(out)
    }

    fn dir_for(&self, kind: ObjectKind) -> PathBuf {
        match kind {
            ObjectKind::Catalog => self.root.join("catalog"),
            ObjectKind::Blob => self.root.join("blobs"),
            ObjectKind::VaultConfig | ObjectKind::Lock => self.root.clone(),
        }
    }

    fn rel(&self, p: &Path) -> String {
        p.strip_prefix(&self.root).unwrap_or(p).to_string_lossy().to_string()
    }

    fn abs(&self, id: &str) -> Result<PathBuf> {
        if id.contains("..") || id.starts_with('/') {
            return Err(Error::Invalid(format!("bad object id {id}")));
        }
        Ok(self.root.join(id))
    }
}

fn io_to_backend(e: std::io::Error) -> Error {
    if e.kind() == std::io::ErrorKind::NotFound { Error::NotFound(e.to_string()) } else { Error::Io(e) }
}

#[async_trait]
impl Backend for LocalBackend {
    fn describe(&self) -> String {
        format!("local folder {}", self.root.display())
    }

    async fn prepare(&self) -> Result<()> {
        std::fs::create_dir_all(self.root.join("catalog"))?;
        std::fs::create_dir_all(self.root.join("blobs"))?;
        Ok(())
    }

    async fn put_named(&self, kind: ObjectKind, name: &str, data: Bytes) -> Result<String> {
        let dir = self.dir_for(kind);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(name);
        let tmp = dir.join(format!(".{name}.tmp"));
        std::fs::write(&tmp, &data)?;
        std::fs::rename(&tmp, &path)?;
        Ok(self.rel(&path))
    }

    async fn get_named(&self, kind: ObjectKind, name: &str) -> Result<Option<Bytes>> {
        match std::fs::read(self.dir_for(kind).join(name)) {
            Ok(b) => Ok(Some(Bytes::from(b))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    async fn list(&self, kind: ObjectKind) -> Result<Vec<ObjectInfo>> {
        let dir = self.dir_for(kind);
        let mut out = Vec::new();
        if !dir.exists() {
            return Ok(out);
        }
        let mut visit = |d: &Path| -> Result<()> {
            for e in std::fs::read_dir(d)? {
                let e = e?;
                let name = e.file_name().to_string_lossy().to_string();
                if name.starts_with('.') || name.ends_with(".partial") || !e.file_type()?.is_file() {
                    continue;
                }
                let ok = match kind {
                    ObjectKind::Blob => parse_blob_name(&name).is_some(),
                    ObjectKind::Catalog => parse_catalog_name(&name).is_some(),
                    ObjectKind::VaultConfig => name == VAULT_CONFIG_NAME,
                    ObjectKind::Lock => name == LOCK_NAME,
                };
                if ok {
                    out.push(ObjectInfo { name, id: self.rel(&e.path()), size: e.metadata()?.len() });
                }
            }
            Ok(())
        };
        if kind == ObjectKind::Blob {
            for e in std::fs::read_dir(&dir)? {
                let e = e?;
                if e.file_type()?.is_dir() {
                    visit(&e.path())?;
                }
            }
        } else {
            visit(&dir)?;
        }
        Ok(out)
    }

    async fn begin_blob(&self, blob_id: &[u8; 16], total: u64) -> Result<Box<dyn BlobUpload>> {
        let dir = self.root.join("blobs").join(shard_of(blob_id));
        std::fs::create_dir_all(&dir)?;
        let final_path = dir.join(blob_name(blob_id));
        let partial = dir.join(format!("{}.partial", blob_name(blob_id)));
        let file = std::fs::File::create(&partial)?;
        Ok(Box::new(LocalUpload { file, partial, final_path, total, received: 0, rel_root: self.root.clone(), done: None }))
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
}

struct LocalUpload {
    file: std::fs::File,
    partial: PathBuf,
    final_path: PathBuf,
    total: u64,
    received: u64,
    rel_root: PathBuf,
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
            return Err(Error::Backend(format!("upload incomplete: {} of {} bytes", self.received, self.total)));
        }
        self.file.sync_data()?;
        std::fs::rename(&self.partial, &self.final_path)?;
        let id = self.final_path.strip_prefix(&self.rel_root).unwrap().to_string_lossy().to_string();
        self.done = Some(id.clone());
        Ok(id)
    }

    async fn abort(&mut self) {
        if self.done.is_none() {
            let _ = std::fs::remove_file(&self.partial);
        }
    }
}
