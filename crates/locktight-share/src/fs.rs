//! Abstract virtual filesystem trait ([`ShareFs`]) and strict per-share confinement wrapper
//! ([`ScopedFs`]), plus an in-memory test implementation ([`MemoryShareFs`]).

use crate::config::{ShareEntry, ShareMode, validate_root_path};
use crate::{MIN_FREE_DISK_BYTES, Result, ShareError};
use async_trait::async_trait;
use bytes::Bytes;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    File,
    Dir,
    Symlink,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryMeta {
    pub name: String,
    pub kind: EntryKind,
    pub size: u64,
    /// Unix modification time (seconds).
    pub mtime: i64,
    pub etag: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferKind {
    Read,
    Write,
}

/// Minimal async filesystem interface implemented by `VaultFs` in `locktight-mount` (and by
/// [`MemoryShareFs`] in unit/integration tests).
#[async_trait]
pub trait ShareFs: Send + Sync + 'static {
    async fn stat(&self, vault_path: &str) -> Result<Option<EntryMeta>>;
    async fn list(&self, vault_dir: &str) -> Result<Vec<EntryMeta>>;
    async fn read_range(&self, vault_path: &str, offset: u64, len: u64) -> Result<Bytes>;
    /// Atomically publish a fully received temp file into `vault_path` (inside staging).
    async fn write_from_temp(&self, vault_path: &str, temp_file: &Path, len: u64) -> Result<()>;
    async fn mkdir(&self, vault_path: &str) -> Result<()>;
    async fn delete(&self, vault_path: &str) -> Result<()>;
    async fn rename(&self, src_vault_path: &str, dst_vault_path: &str) -> Result<()>;
    async fn copy_file(&self, src_vault_path: &str, dst_vault_path: &str) -> Result<()>;
    /// Free bytes available on the Mac's staging disk (`None` if unknown).
    fn free_disk_bytes(&self) -> Option<u64>;
    /// True only if this Mac is the vault's active writer AND recovery words are confirmed.
    fn vault_writable(&self) -> bool;
    /// Feed active WebDAV transfers into `Activity` so auto-lock waits for active transfers.
    fn note_activity(&self, kind: TransferKind, name: &str);
}

/// Files that macOS Finder/WebDAV writes automatically and that should be accepted as harmless
/// no-ops without cluttering staging.
pub fn is_macos_clutter(name: &str) -> bool {
    name == ".DS_Store"
        || name.starts_with("._")
        || name == ".Spotlight-V100"
        || name == ".Trashes"
        || name == ".fseventsd"
        || name == ".TemporaryItems"
        || name == "Icon\r"
}

/// Normalize a URL-encoded relative path inside a share (`""` or `"sub/file.txt"`).
/// Rejects `..`, NUL bytes, backslashes, and encoded traversal tricks like `%2e%2e` or `%2f`.
pub fn sanitize_rel_path(raw_rel: &str) -> Result<Vec<String>> {
    let mut segments = Vec::new();
    for raw_seg in raw_rel.split('/') {
        if raw_seg.is_empty() {
            continue;
        }
        let decoded = percent_decode_str(raw_seg)
            .decode_utf8()
            .map_err(|_| ShareError::Forbidden("invalid UTF-8 in path".into()))?;
        if decoded.is_empty()
            || decoded == "."
            || decoded == ".."
            || decoded.contains('/')
            || decoded.contains('\\')
            || decoded.contains('\0')
        {
            return Err(ShareError::Forbidden("path traversal is not allowed".into()));
        }
        segments.push(decoded.into_owned());
    }
    Ok(segments)
}

/// Per-share confinement wrapper over [`ShareFs`].
///
/// Guarantees:
/// - Exact-path pinning: every operation verifies `root_path` still exists as a directory.
/// - Strict confinement: no `..`, NUL, encoded traversal, or symlink escape outside `root_path`.
/// - Effective permissions: automatically downgrades Read/Write to Read-Only and disables Drop-box
///   whenever `fs.vault_writable()` is false.
/// - Disk-space protection: refuses writes when free disk space would fall below 5 GiB.
pub struct ScopedFs {
    fs: Arc<dyn ShareFs>,
    root_path: String,
    configured_mode: ShareMode,
}

impl ScopedFs {
    pub fn new(fs: Arc<dyn ShareFs>, share: &ShareEntry) -> Result<Self> {
        let root_path = validate_root_path(&share.root_path)?;
        Ok(ScopedFs {
            fs,
            root_path,
            configured_mode: share.mode,
        })
    }

    pub fn root_path(&self) -> &str {
        &self.root_path
    }

    /// Effective mode considering whether this Mac can currently write to the vault.
    pub fn effective_mode(&self) -> Option<ShareMode> {
        match (self.configured_mode, self.fs.vault_writable()) {
            (ShareMode::ReadOnly, _) => Some(ShareMode::ReadOnly),
            (ShareMode::ReadWrite, true) => Some(ShareMode::ReadWrite),
            (ShareMode::ReadWrite, false) => Some(ShareMode::ReadOnly),
            (ShareMode::DropBox, true) => Some(ShareMode::DropBox),
            (ShareMode::DropBox, false) => None,
        }
    }

    /// Verify the pinned root folder still exists as a real directory (not moved, deleted, or symlinked).
    pub async fn verify_root_exists(&self) -> Result<()> {
        if self.root_path == "/" {
            return Ok(());
        }
        // Also ensure no intermediate ancestor is a symlink.
        let mut cur = String::new();
        for seg in self.root_path.split('/').skip(1) {
            cur.push('/');
            cur.push_str(seg);
            match self.fs.stat(&cur).await? {
                Some(m) if m.kind == EntryKind::Dir => {}
                Some(m) if m.kind == EntryKind::Symlink => {
                    return Err(ShareError::Forbidden(
                        "shared folder path passes through a symlink".into(),
                    ));
                }
                _ => {
                    return Err(ShareError::NotFound(format!(
                        "shared folder '{}' was moved or deleted",
                        self.root_path
                    )));
                }
            }
        }
        Ok(())
    }

    /// Map a share-relative path onto a vault path and reject any symlink ancestor.
    async fn resolve(&self, raw_rel: &str) -> Result<(String, Vec<String>)> {
        self.verify_root_exists().await?;
        let segs = sanitize_rel_path(raw_rel)?;
        let full = if segs.is_empty() {
            self.root_path.clone()
        } else if self.root_path == "/" {
            format!("/{}", segs.join("/"))
        } else {
            format!("{}/{}", self.root_path, segs.join("/"))
        };
        // Refuse traversing through any symlink inside the share.
        if segs.len() > 1 {
            let mut cur = if self.root_path == "/" {
                String::new()
            } else {
                self.root_path.clone()
            };
            for seg in &segs[..segs.len() - 1] {
                cur.push('/');
                cur.push_str(seg);
                if let Some(m) = self.fs.stat(&cur).await?
                    && m.kind == EntryKind::Symlink
                {
                    return Err(ShareError::Forbidden(
                        "symlinks cannot be traversed over Local Sharing".into(),
                    ));
                }
            }
        }
        Ok((full, segs))
    }

    fn check_disk_room(&self, incoming_len: u64) -> Result<()> {
        if let Some(free) = self.fs.free_disk_bytes()
            && free.saturating_sub(incoming_len) < MIN_FREE_DISK_BYTES
        {
            return Err(ShareError::InsufficientStorage(
                "not enough free disk space on this Mac (at least 5 GiB must remain free)".into(),
            ));
        }
        Ok(())
    }

    pub async fn stat(&self, raw_rel: &str) -> Result<Option<EntryMeta>> {
        let mode = self
            .effective_mode()
            .ok_or_else(|| ShareError::Forbidden("share is disabled while vault is read-only".into()))?;
        let (full, segs) = self.resolve(raw_rel).await?;
        if mode == ShareMode::DropBox {
            // Drop-box allows probing only root `/` for WebDAV client handshake, never listing/reading files.
            if segs.is_empty() {
                return self.fs.stat(&full).await;
            }
            return Err(ShareError::Forbidden(
                "Drop-box shares do not allow reading or inspecting files".into(),
            ));
        }
        let meta = self.fs.stat(&full).await?;
        if let Some(ref m) = meta
            && m.kind == EntryKind::Symlink
        {
            return Err(ShareError::Forbidden(
                "symlinks are not accessible over Local Sharing".into(),
            ));
        }
        Ok(meta)
    }

    pub async fn list(&self, raw_rel: &str) -> Result<Vec<EntryMeta>> {
        let mode = self
            .effective_mode()
            .ok_or_else(|| ShareError::Forbidden("share is disabled while vault is read-only".into()))?;
        if mode == ShareMode::DropBox {
            return Err(ShareError::Forbidden(
                "Drop-box shares do not allow directory listing".into(),
            ));
        }
        let (full, _) = self.resolve(raw_rel).await?;
        let entries = self.fs.list(&full).await?;
        // Never expose symlinks or macOS clutter over LAN sharing.
        Ok(entries
            .into_iter()
            .filter(|e| e.kind != EntryKind::Symlink && !is_macos_clutter(&e.name))
            .collect())
    }

    pub async fn read_range(&self, raw_rel: &str, offset: u64, len: u64) -> Result<Bytes> {
        let mode = self
            .effective_mode()
            .ok_or_else(|| ShareError::Forbidden("share is disabled while vault is read-only".into()))?;
        if mode == ShareMode::DropBox {
            return Err(ShareError::Forbidden(
                "Drop-box shares do not allow downloading files".into(),
            ));
        }
        let (full, segs) = self.resolve(raw_rel).await?;
        let meta = self
            .fs
            .stat(&full)
            .await?
            .ok_or_else(|| ShareError::NotFound(raw_rel.into()))?;
        if meta.kind == EntryKind::Symlink {
            return Err(ShareError::Forbidden(
                "symlinks cannot be read over Local Sharing".into(),
            ));
        }
        if meta.kind != EntryKind::File {
            return Err(ShareError::Forbidden("cannot GET a directory".into()));
        }
        if let Some(name) = segs.last() {
            self.fs.note_activity(TransferKind::Read, name);
        }
        self.fs.read_range(&full, offset, len).await
    }

    /// Returns `Ok(true)` if newly created, `Ok(false)` if overwritten (or clutter no-op).
    pub async fn write_from_temp(
        &self,
        raw_rel: &str,
        temp_file: &Path,
        len: u64,
    ) -> Result<bool> {
        let mode = self
            .effective_mode()
            .ok_or_else(|| ShareError::Forbidden("share is disabled while vault is read-only".into()))?;
        if mode == ShareMode::ReadOnly {
            return Err(ShareError::Forbidden("this share is read-only".into()));
        }
        let (full, segs) = self.resolve(raw_rel).await?;
        let name = segs
            .last()
            .ok_or_else(|| ShareError::Forbidden("cannot PUT to share root".into()))?;
        if is_macos_clutter(name) {
            return Ok(true);
        }
        self.check_disk_room(len)?;
        let existing = self.fs.stat(&full).await?;
        if let Some(ref m) = existing {
            if m.kind == EntryKind::Dir {
                return Err(ShareError::Conflict("destination is a directory".into()));
            }
            if m.kind == EntryKind::Symlink {
                return Err(ShareError::Forbidden(
                    "cannot overwrite a symlink over Local Sharing".into(),
                ));
            }
            if mode == ShareMode::DropBox {
                return Err(ShareError::Conflict(
                    "Drop-box shares cannot overwrite existing files".into(),
                ));
            }
        }
        self.fs.note_activity(TransferKind::Write, name);
        self.fs.write_from_temp(&full, temp_file, len).await?;
        Ok(existing.is_none())
    }

    pub async fn mkdir(&self, raw_rel: &str) -> Result<()> {
        let mode = self
            .effective_mode()
            .ok_or_else(|| ShareError::Forbidden("share is disabled while vault is read-only".into()))?;
        if mode == ShareMode::ReadOnly {
            return Err(ShareError::Forbidden("this share is read-only".into()));
        }
        let (full, segs) = self.resolve(raw_rel).await?;
        let name = segs
            .last()
            .ok_or_else(|| ShareError::Conflict("share root already exists".into()))?;
        if is_macos_clutter(name) {
            return Ok(());
        }
        if self.fs.stat(&full).await?.is_some() {
            return Err(ShareError::Conflict("directory already exists".into()));
        }
        self.fs.note_activity(TransferKind::Write, name);
        self.fs.mkdir(&full).await
    }

    pub async fn delete(&self, raw_rel: &str) -> Result<()> {
        let mode = self
            .effective_mode()
            .ok_or_else(|| ShareError::Forbidden("share is disabled while vault is read-only".into()))?;
        if mode != ShareMode::ReadWrite {
            return Err(ShareError::Forbidden(
                "this share does not allow deleting files".into(),
            ));
        }
        let (full, segs) = self.resolve(raw_rel).await?;
        let name = segs
            .last()
            .ok_or_else(|| ShareError::Forbidden("cannot delete share root".into()))?;
        if is_macos_clutter(name) {
            return Ok(());
        }
        if let Some(m) = self.fs.stat(&full).await?
            && m.kind == EntryKind::Symlink
        {
            return Err(ShareError::Forbidden(
                "cannot delete symlinks over Local Sharing".into(),
            ));
        }
        self.fs.note_activity(TransferKind::Write, name);
        self.fs.delete(&full).await
    }

    pub async fn rename(&self, src_rel: &str, dst_rel: &str, overwrite: bool) -> Result<bool> {
        let mode = self
            .effective_mode()
            .ok_or_else(|| ShareError::Forbidden("share is disabled while vault is read-only".into()))?;
        if mode != ShareMode::ReadWrite {
            return Err(ShareError::Forbidden(
                "this share does not allow moving files".into(),
            ));
        }
        let (src_full, src_segs) = self.resolve(src_rel).await?;
        let (dst_full, dst_segs) = self.resolve(dst_rel).await?;
        if src_segs.is_empty() || dst_segs.is_empty() {
            return Err(ShareError::Forbidden("cannot move share root".into()));
        }
        let src_meta = self
            .fs
            .stat(&src_full)
            .await?
            .ok_or_else(|| ShareError::NotFound(src_rel.into()))?;
        if src_meta.kind == EntryKind::Symlink {
            return Err(ShareError::Forbidden(
                "cannot move symlinks over Local Sharing".into(),
            ));
        }
        let existed = self.fs.stat(&dst_full).await?.is_some();
        if existed && !overwrite {
            return Err(ShareError::Conflict("destination already exists".into()));
        }
        if let Some(name) = dst_segs.last() {
            self.fs.note_activity(TransferKind::Write, name);
        }
        self.fs.rename(&src_full, &dst_full).await?;
        Ok(!existed)
    }

    pub async fn copy_file(&self, src_rel: &str, dst_rel: &str, overwrite: bool) -> Result<bool> {
        let mode = self
            .effective_mode()
            .ok_or_else(|| ShareError::Forbidden("share is disabled while vault is read-only".into()))?;
        if mode != ShareMode::ReadWrite {
            return Err(ShareError::Forbidden(
                "this share does not allow copying files".into(),
            ));
        }
        let (src_full, src_segs) = self.resolve(src_rel).await?;
        let (dst_full, dst_segs) = self.resolve(dst_rel).await?;
        if src_segs.is_empty() || dst_segs.is_empty() {
            return Err(ShareError::Forbidden("cannot copy share root".into()));
        }
        let src_meta = self
            .fs
            .stat(&src_full)
            .await?
            .ok_or_else(|| ShareError::NotFound(src_rel.into()))?;
        if src_meta.kind != EntryKind::File {
            return Err(ShareError::Forbidden(
                "only regular files can be copied via COPY".into(),
            ));
        }
        self.check_disk_room(src_meta.size)?;
        let existed = self.fs.stat(&dst_full).await?.is_some();
        if existed && !overwrite {
            return Err(ShareError::Conflict("destination already exists".into()));
        }
        if let Some(name) = dst_segs.last() {
            self.fs.note_activity(TransferKind::Write, name);
        }
        self.fs.copy_file(&src_full, &dst_full).await?;
        Ok(!existed)
    }
}

// ------------------------------------------------------------------------------------------------
// In-memory ShareFs implementation for unit and end-to-end tests
// ------------------------------------------------------------------------------------------------

#[derive(Clone)]
enum MemNode {
    Dir { mtime: i64 },
    File { data: Vec<u8>, mtime: i64 },
    Symlink { target: String, mtime: i64 },
}

struct MemState {
    nodes: BTreeMap<String, MemNode>,
    free_bytes: Option<u64>,
    writable: bool,
    activity_log: Vec<(TransferKind, String)>,
}

/// In-memory [`ShareFs`] implementation for testing `ScopedFs` and the live WebDAV/HTTPS server.
#[derive(Clone)]
pub struct MemoryShareFs {
    state: Arc<Mutex<MemState>>,
}

impl Default for MemoryShareFs {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryShareFs {
    pub fn new() -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert("/".into(), MemNode::Dir { mtime: 1_700_000_000 });
        MemoryShareFs {
            state: Arc::new(Mutex::new(MemState {
                nodes,
                free_bytes: Some(50 * 1024 * 1024 * 1024),
                writable: true,
                activity_log: Vec::new(),
            })),
        }
    }

    pub fn set_writable(&self, w: bool) {
        self.state.lock().unwrap().writable = w;
    }

    pub fn set_free_bytes(&self, bytes: Option<u64>) {
        self.state.lock().unwrap().free_bytes = bytes;
    }

    pub fn add_dir(&self, path: &str) {
        let mut g = self.state.lock().unwrap();
        let mut cur = String::new();
        for seg in path.trim_matches('/').split('/').filter(|s| !s.is_empty()) {
            cur.push('/');
            cur.push_str(seg);
            g.nodes
                .entry(cur.clone())
                .or_insert(MemNode::Dir { mtime: 1_700_000_000 });
        }
    }

    pub fn add_file(&self, path: &str, data: &[u8]) {
        if let Some((parent, _)) = path.rsplit_once('/')
            && !parent.is_empty()
        {
            self.add_dir(parent);
        }
        self.state.lock().unwrap().nodes.insert(
            path.to_string(),
            MemNode::File {
                data: data.to_vec(),
                mtime: 1_700_000_000,
            },
        );
    }

    pub fn add_symlink(&self, path: &str, target: &str) {
        if let Some((parent, _)) = path.rsplit_once('/')
            && !parent.is_empty()
        {
            self.add_dir(parent);
        }
        self.state.lock().unwrap().nodes.insert(
            path.to_string(),
            MemNode::Symlink {
                target: target.to_string(),
                mtime: 1_700_000_000,
            },
        );
    }

    pub fn remove_raw(&self, path: &str) {
        let prefix = format!("{path}/");
        self.state
            .lock()
            .unwrap()
            .nodes
            .retain(|k, _| k != path && !k.starts_with(&prefix));
    }

    pub fn read_raw(&self, path: &str) -> Option<Vec<u8>> {
        match self.state.lock().unwrap().nodes.get(path) {
            Some(MemNode::File { data, .. }) => Some(data.clone()),
            _ => None,
        }
    }

    pub fn activity_events(&self) -> Vec<(TransferKind, String)> {
        self.state.lock().unwrap().activity_log.clone()
    }
}

fn entry_meta(path: &str, node: &MemNode) -> EntryMeta {
    let name = if path == "/" {
        String::new()
    } else {
        path.rsplit('/').next().unwrap_or("").to_string()
    };
    match node {
        MemNode::Dir { mtime } => EntryMeta {
            name,
            kind: EntryKind::Dir,
            size: 0,
            mtime: *mtime,
            etag: format!("\"d-{mtime}\""),
        },
        MemNode::File { data, mtime } => EntryMeta {
            name,
            kind: EntryKind::File,
            size: data.len() as u64,
            mtime: *mtime,
            etag: format!("\"f-{}-{mtime}\"", data.len()),
        },
        MemNode::Symlink { target, mtime } => EntryMeta {
            name,
            kind: EntryKind::Symlink,
            size: target.len() as u64,
            mtime: *mtime,
            etag: format!("\"l-{mtime}\""),
        },
    }
}

fn parent_of(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some(("", _)) => "/",
        Some((p, _)) => p,
        None => "/",
    }
}

#[async_trait]
impl ShareFs for MemoryShareFs {
    async fn stat(&self, vault_path: &str) -> Result<Option<EntryMeta>> {
        let g = self.state.lock().unwrap();
        Ok(g.nodes.get(vault_path).map(|n| entry_meta(vault_path, n)))
    }

    async fn list(&self, vault_dir: &str) -> Result<Vec<EntryMeta>> {
        let g = self.state.lock().unwrap();
        if !matches!(g.nodes.get(vault_dir), Some(MemNode::Dir { .. })) {
            return Err(ShareError::NotFound(vault_dir.into()));
        }
        let mut out = Vec::new();
        for (k, v) in &g.nodes {
            if k != "/" && parent_of(k) == vault_dir {
                out.push(entry_meta(k, v));
            }
        }
        Ok(out)
    }

    async fn read_range(&self, vault_path: &str, offset: u64, len: u64) -> Result<Bytes> {
        let g = self.state.lock().unwrap();
        match g.nodes.get(vault_path) {
            Some(MemNode::File { data, .. }) => {
                let start = (offset as usize).min(data.len());
                let end = start.saturating_add(len as usize).min(data.len());
                Ok(Bytes::copy_from_slice(&data[start..end]))
            }
            _ => Err(ShareError::NotFound(vault_path.into())),
        }
    }

    async fn write_from_temp(&self, vault_path: &str, temp_file: &Path, len: u64) -> Result<()> {
        let data = tokio::fs::read(temp_file).await?;
        if data.len() as u64 != len {
            return Err(ShareError::Invalid("temp file length mismatch".into()));
        }
        let mut g = self.state.lock().unwrap();
        let parent = parent_of(vault_path);
        if !matches!(g.nodes.get(parent), Some(MemNode::Dir { .. })) {
            return Err(ShareError::Conflict(format!(
                "parent directory '{parent}' does not exist"
            )));
        }
        g.nodes.insert(
            vault_path.to_string(),
            MemNode::File {
                data,
                mtime: crate::tracker::unix_now(),
            },
        );
        Ok(())
    }

    async fn mkdir(&self, vault_path: &str) -> Result<()> {
        let mut g = self.state.lock().unwrap();
        let parent = parent_of(vault_path);
        if !matches!(g.nodes.get(parent), Some(MemNode::Dir { .. })) {
            return Err(ShareError::Conflict(format!(
                "parent directory '{parent}' does not exist"
            )));
        }
        g.nodes.insert(
            vault_path.to_string(),
            MemNode::Dir {
                mtime: crate::tracker::unix_now(),
            },
        );
        Ok(())
    }

    async fn delete(&self, vault_path: &str) -> Result<()> {
        let mut g = self.state.lock().unwrap();
        if !g.nodes.contains_key(vault_path) {
            return Err(ShareError::NotFound(vault_path.into()));
        }
        let prefix = format!("{vault_path}/");
        g.nodes.retain(|k, _| k != vault_path && !k.starts_with(&prefix));
        Ok(())
    }

    async fn rename(&self, src: &str, dst: &str) -> Result<()> {
        let mut g = self.state.lock().unwrap();
        let dst_parent = parent_of(dst);
        if !matches!(g.nodes.get(dst_parent), Some(MemNode::Dir { .. })) {
            return Err(ShareError::Conflict("destination parent missing".into()));
        }
        let prefix = format!("{src}/");
        let moved: Vec<(String, MemNode)> = g
            .nodes
            .iter()
            .filter(|(k, _)| k.as_str() == src || k.starts_with(&prefix))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if moved.is_empty() {
            return Err(ShareError::NotFound(src.into()));
        }
        let dst_prefix = format!("{dst}/");
        g.nodes.retain(|k, _| {
            k != src && !k.starts_with(&prefix) && k != dst && !k.starts_with(&dst_prefix)
        });
        for (old_k, v) in moved {
            let new_k = if old_k == src {
                dst.to_string()
            } else {
                format!("{dst}{}", &old_k[src.len()..])
            };
            g.nodes.insert(new_k, v);
        }
        Ok(())
    }

    async fn copy_file(&self, src: &str, dst: &str) -> Result<()> {
        let mut g = self.state.lock().unwrap();
        let dst_parent = parent_of(dst);
        if !matches!(g.nodes.get(dst_parent), Some(MemNode::Dir { .. })) {
            return Err(ShareError::Conflict("destination parent missing".into()));
        }
        let node = g
            .nodes
            .get(src)
            .cloned()
            .ok_or_else(|| ShareError::NotFound(src.into()))?;
        g.nodes.insert(dst.to_string(), node);
        Ok(())
    }

    fn free_disk_bytes(&self) -> Option<u64> {
        self.state.lock().unwrap().free_bytes
    }

    fn vault_writable(&self) -> bool {
        self.state.lock().unwrap().writable
    }

    fn note_activity(&self, kind: TransferKind, name: &str) {
        self.state
            .lock()
            .unwrap()
            .activity_log
            .push((kind, name.to_string()));
    }
}
