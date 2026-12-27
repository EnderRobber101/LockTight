//! What of a vault is only on this Mac when its storage is gone, and how to save it.
//!
//! Before a vault leaves this Mac, the person sees what goes with it for good: the changes from
//! Finder that were never uploaded ([`crate::pending`]), and files of the vault that storage does
//! not have any more while all of their contents are here. Those are files that were kept offline,
//! opened lately or uploaded last. Except for the newest blob they are here as they were in
//! storage, encrypted, so finding them takes no passphrase and saving them does.

use crate::cache::{PAGE_FRAMES, files_in};
use crate::data::PageId;
use crate::pending::{Pending, new_folder};
use async_trait::async_trait;
use bytes::Bytes;
use locktight_core::attrs::Attrs;
use locktight_core::backend::{Backend, BlobUpload, DynBackend, ObjectInfo, ObjectKind};
use locktight_core::catalog::{Catalog, NodeType, ROOT_ID};
use locktight_core::consts::FRAME_PLAINTEXT;
use locktight_core::format::{Geometry, blob_name};
use locktight_core::gone::Known;
use locktight_core::preflight::{Rename, fmt_bytes};
use locktight_core::safe_write::{DestRoot, check_restore_room};
use locktight_core::vault::Vault;
use locktight_core::{Error, Result};
use sha2::{Digest, Sha512};
use std::collections::{HashMap, HashSet};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

/// What [`save`] makes in the chosen folder.
pub const FILES: &str = "Files from the vault";
pub const CHANGES: &str = "Changes that were not uploaded";
pub const EVERYTHING: &str = "Everything that was in the vault.txt";

/// The plaintext bytes of a full page.
const PAGE: u64 = PAGE_FRAMES * FRAME_PLAINTEXT as u64;

/// Files of the vault that are on this Mac with all of their contents.
#[derive(Clone, Debug, Default)]
pub struct Here {
    /// Paths and sizes.
    pub files: Vec<(String, u64)>,
    pub bytes: u64,
    nodes: HashSet<i64>,
}

impl Here {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

/// Find them. With `lost`, only those with contents in one of these blobs.
pub fn find(vault_dir: &Path, known: &Known, lost: Option<&HashSet<[u8; 16]>>) -> Result<Here> {
    let mut here = Here::default();
    let (Some(list), Some(g)) = (&known.list, known.geometry) else {
        return Ok(here);
    };
    let pages = whole_pages(vault_dir, g);
    let has = |blob: &[u8; 16], from: u64, len: u64| {
        let mut all = from / PAGE..=(from + len.max(1) - 1) / PAGE;
        known.tail.as_ref() == Some(blob) || all.all(|p| pages.contains(&(*blob, p)))
    };
    let _one_moment = list.one_moment()?;
    let blobs: HashSet<[u8; 16]> = pages.iter().map(|p| p.0).chain(known.tail).collect();
    let mut seen = HashSet::new();
    for blob in blobs {
        for e in list.extents_in_blob(&blob)? {
            let node = e.node_id;
            if !seen.insert(node) || !has(&blob, e.blob_offset, e.compressed_len) {
                continue;
            }
            let all = list.extents_of(node)?;
            let whole = (all.iter()).all(|e| has(&e.blob_id, e.blob_offset, e.compressed_len));
            let wanted = lost.is_none_or(|l| all.iter().any(|e| l.contains(&e.blob_id)));
            if whole
                && wanted
                && let Some(n) = list.node(node)?
                && n.deleted_at.is_none()
            {
                here.files.push((list.path_of(node)?, n.size_bytes));
                here.bytes += n.size_bytes;
                here.nodes.insert(node);
            }
        }
    }
    here.files.sort();
    Ok(here)
}

/// The cached pages that have the length that they should have.
fn whole_pages(vault_dir: &Path, g: Geometry) -> HashSet<PageId> {
    let dirs = std::fs::read_dir(vault_dir.join("cache/pages"));
    (dirs.into_iter().flatten().flatten())
        .flat_map(|d| files_in(&d.path()))
        .filter(|((_, page), len)| span(g, *page).is_some_and(|(_, n)| n == *len))
        .map(|(id, _)| id)
        .collect()
}

/// Where a page is in the encrypted blob.
fn span(g: Geometry, page: u64) -> Option<(u64, u64)> {
    let first = page.checked_mul(PAGE_FRAMES)?;
    (first < g.frame_count()).then(|| g.ct_span(first, (first + PAGE_FRAMES).min(g.frame_count())))
}

/// The pages in this Mac's cache, as a storage to read from. It has nothing else, and it takes
/// nothing.
pub struct Pages {
    dir: PathBuf,
    geometry: Option<Geometry>,
    /// The blobs by their ids in the real storage.
    blobs: HashMap<String, [u8; 16]>,
}

impl Pages {
    /// Something to open a vault with when its real storage cannot be reached.
    pub fn none() -> DynBackend {
        Arc::new(Pages {
            dir: PathBuf::new(),
            geometry: None,
            blobs: HashMap::new(),
        })
    }

    fn of(v: &Vault) -> Result<DynBackend> {
        let blobs = v.catalog().blobs()?.into_iter();
        Ok(Arc::new(Pages {
            dir: v.dir().join("cache/pages"),
            geometry: Some(v.geometry()),
            blobs: blobs.map(|b| (b.drive_file_id, b.blob_id)).collect(),
        }))
    }
}

fn not_here() -> Error {
    let why = "this part of it is not on this Mac";
    Error::Io(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, why))
}

fn takes_nothing<T>() -> Result<T> {
    Err(Error::Invalid("this Mac's cache is only read here".into()))
}

#[async_trait]
impl Backend for Pages {
    fn describe(&self) -> String {
        "this Mac's cache".into()
    }

    async fn prepare(&self) -> Result<()> {
        takes_nothing()
    }

    async fn put_named(&self, _: ObjectKind, _: &str, _: Bytes) -> Result<String> {
        takes_nothing()
    }

    async fn get_named(&self, _: ObjectKind, _: &str) -> Result<Option<Bytes>> {
        Ok(None)
    }

    async fn create_named(&self, _: ObjectKind, _: &str, _: Bytes) -> Result<String> {
        takes_nothing()
    }

    async fn list(&self) -> Result<Vec<ObjectInfo>> {
        let size = self.geometry.map_or(0, |g| g.blob_size);
        let all = self.blobs.iter().map(|(id, blob)| ObjectInfo {
            name: blob_name(blob),
            id: id.clone(),
            size,
            sha256: None,
        });
        Ok(all.collect())
    }

    async fn begin_blob(&self, _: &[u8; 16], _: u64) -> Result<Box<dyn BlobUpload>> {
        takes_nothing()
    }

    async fn read_range(&self, id: &str, offset: u64, len: u64) -> Result<Bytes> {
        let (Some(blob), Some(g)) = (self.blobs.get(id), self.geometry) else {
            return Err(not_here());
        };
        let name = hex::encode(blob);
        let dir = self.dir.join(&name[..2]);
        let read = move || {
            let mut out = Vec::with_capacity(len as usize);
            let (from, to) = (offset, offset + len);
            // The first page begins after the blob's header.
            let mut page = from.saturating_sub(g.ct_span(0, 1).0) / span(g, 0).map_or(1, |s| s.1);
            while from + (out.len() as u64) < to {
                let at = from + out.len() as u64;
                let (start, n) = span(g, page).filter(|s| s.0 <= at).ok_or_else(not_here)?;
                let data = match std::fs::read(dir.join(format!("{name}-{page}"))) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(not_here()),
                    r => r?,
                };
                if data.len() as u64 != n {
                    return Err(not_here());
                }
                out.extend_from_slice(&data[(at - start) as usize..(to - start).min(n) as usize]);
                page += 1;
            }
            Ok(Bytes::from(out))
        };
        tokio::task::spawn_blocking(read)
            .await
            .map_err(|e| Error::Backend(e.to_string()))?
    }

    async fn delete(&self, _: &str) -> Result<()> {
        takes_nothing()
    }

    async fn trash(&self, _: &str) -> Result<()> {
        takes_nothing()
    }
}

/// What [`save`] did.
#[derive(Clone, Debug, Default)]
pub struct Saved {
    /// Files with changes that were never uploaded.
    pub changes: usize,
    /// Files of the vault.
    pub files: u64,
    /// Files of the vault that could not be saved, and why.
    pub failed: Vec<(String, String)>,
    /// Those that got another name.
    pub renamed: Vec<Rename>,
}

/// Copy the changes and the files to `dest`, which must be new or empty, and check each copy.
///
/// The changes alone are put right there. With files of the vault, each have a folder of their
/// own, and a list says what else was in the vault.
pub async fn save(
    dest: &Path,
    changes: &Pending,
    files: &Here,
    vault: Option<&mut Vault>,
    vault_dir: &Path,
) -> Result<Saved> {
    let (dest, near) = new_folder(dest, vault_dir)?;
    check_restore_room(&near, changes.bytes + files.bytes)?;
    let mut done = Saved::default();
    let Some(v) = vault.filter(|_| !files.is_empty()) else {
        done.changes = changes.save_to(&dest, vault_dir)?;
        return Ok(done);
    };
    if !changes.is_empty() {
        done.changes = changes.save_to(&dest.join(CHANGES), vault_dir)?;
    }
    let to = dest.join(FILES);
    std::fs::create_dir_all(&to)?;
    let wanted = with_folders(v.catalog(), &files.nodes)?;
    // In slices of one page: a longer one would also ask for pages that no file here needs.
    let pages = Pages::of(v)?;
    let real = v.swap_backend(pages);
    let slices = std::mem::replace(&mut v.settings.slice_size, PAGE as usize);
    let r = v
        .get_some("/", &to, false, &|n| wanted.contains(&n.node_id))
        .await;
    v.settings.slice_size = slices;
    v.swap_backend(real);
    let r = r?;
    (done.files, done.failed, done.renamed) = (r.files, r.failed, r.renamed);
    write_everything(&dest, v.catalog(), &wanted, &done.failed)?;
    std::fs::File::open(&dest)?.sync_all()?;
    Ok(done)
}

/// The items to write so that these files are complete: the folders above them, and in those
/// folders the empty files, the links and the folders from which nothing is missing.
fn with_folders(list: &Catalog, files: &HashSet<i64>) -> Result<HashSet<i64>> {
    let tree = list.subtree(ROOT_ID, false)?;
    // For each folder: is something in it here, and is something missing?
    let mut below: HashMap<i64, (bool, bool)> = HashMap::new();
    for (_, n) in tree.iter().rev() {
        let (here, missing) = match n.node_type {
            NodeType::Dir => below.get(&n.node_id).copied().unwrap_or_default(),
            NodeType::File if n.size_bytes > 0 => {
                let here = files.contains(&n.node_id);
                (here, !here)
            }
            _ => (false, false),
        };
        if let Some(p) = n.parent_id {
            let p = below.entry(p).or_default();
            *p = (p.0 || here, p.1 || missing);
        }
    }
    let mut out = HashSet::from([ROOT_ID]);
    for (_, n) in &tree {
        let in_one = n.parent_id.is_some_and(|p| out.contains(&p));
        let take = match n.node_type {
            NodeType::Dir => {
                let (here, missing) = below.get(&n.node_id).copied().unwrap_or_default();
                here || in_one && !missing
            }
            NodeType::File if n.size_bytes > 0 => files.contains(&n.node_id),
            _ => in_one,
        };
        if take {
            out.insert(n.node_id);
        }
    }
    Ok(out)
}

/// The names of everything that the vault had. Nothing else on this Mac says so afterwards.
fn write_everything(
    dest: &Path,
    list: &Catalog,
    saved: &HashSet<i64>,
    failed: &[(String, String)],
) -> Result<()> {
    let mut root = DestRoot::open(dest)?;
    let t = root.create_temp(Path::new(EVERYTHING))?;
    let sum = {
        let mut out = Summed {
            to: BufWriter::new(t.file()),
            sum: Sha512::new(),
        };
        name_all(&mut out, list, saved, failed)?;
        out.flush()?;
        out.sum.finalize()
    };
    t.publish(
        Some(&sum),
        0o600,
        SystemTime::now(),
        &Attrs::default(),
        false,
    )
}

fn name_all(
    out: &mut impl Write,
    list: &Catalog,
    saved: &HashSet<i64>,
    failed: &[(String, String)],
) -> Result<()> {
    writeln!(
        out,
        "Everything that was in this LockTight vault, as far as this Mac knew.\n\
         What has a + was on this Mac, and is in the folder \"{FILES}\".\n"
    )?;
    let failed: HashSet<&str> = failed.iter().map(|(p, _)| p.as_str()).collect();
    for (path, n) in list.subtree(ROOT_ID, false)?.iter().skip(1) {
        let mark = match saved.contains(&n.node_id) && !failed.contains(path.as_str()) {
            true => '+',
            false => ' ',
        };
        match n.node_type {
            NodeType::Dir => writeln!(out, "  {path}/")?,
            NodeType::Symlink => writeln!(out, "{mark} {path}  (link)")?,
            NodeType::File => writeln!(out, "{mark} {path}  ({})", fmt_bytes(n.size_bytes))?,
        }
    }
    Ok(())
}

/// Adds up what goes through it.
struct Summed<W> {
    to: W,
    sum: Sha512,
}

impl<W: Write> Write for Summed<W> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let n = self.to.write(data)?;
        self.sum.update(&data[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.to.flush()
    }
}
