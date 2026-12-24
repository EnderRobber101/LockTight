//! Turning staged changes into vault commits.
//!
//! A commit is one new version of the vault: deletes, renames and moves, new folders, new dates and
//! permissions, and the staged file contents (Pre-Flight Diff, streaming into 256 MiB blobs) are
//! published together. Until that moment nothing is, so a commit that is stopped or fails changes
//! nothing. Staged files are cloned (APFS copy-on-write, instant) before uploading, so Finder can
//! keep writing while the commit runs; rows changed in the meantime stay staged for the next one.
//!
//! An item that is held back (see `stage`) is not uploaded, nor is anything in a held folder, and an
//! item in the vault that it would replace is neither replaced nor deleted.

use crate::fs::{State, View};
use crate::stage::Kind;
use locktight_core::attrs::Attrs;
use locktight_core::catalog::{Catalog, CatalogOp};
use locktight_core::preflight::{ChangeSet, FileChange, LeftOut, Overwrite, Rename};
use locktight_core::{Error, Result};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// (key, version, final vault path or `None` if deleted).
pub type Covered = (u64, u64, Option<String>);

/// What a commit will do, built from the overlay without touching the vault.
#[derive(Clone, Debug)]
pub struct Prepared {
    pub changes: ChangeSet,
    /// The overlay state this preview describes; a commit is refused if it changed since.
    pub token: u64,
    pub ops: Vec<CatalogOp>,
    /// Staged files and symlinks to upload: (key, final vault path).
    pub puts: Vec<(u64, String)>,
    /// Rows that this commit finishes: (key, version, final path or None if deleted).
    pub covered: Vec<Covered>,
    /// Finder tags and other extended attributes of the files to upload.
    pub tags: HashMap<u64, Attrs>,
    pub local_only: usize,
}

impl Prepared {
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty() && self.puts.is_empty()
    }
}

fn split(path: &str) -> (String, String) {
    match path.rfind('/') {
        Some(0) => ("/".into(), path[1..].into()),
        Some(i) => (path[..i].into(), path[i + 1..].into()),
        None => ("/".into(), path.into()),
    }
}

fn depth(path: &str) -> usize {
    path.matches('/').count()
}

fn hex_sha(s: &Option<Vec<u8>>) -> Option<String> {
    s.as_ref().map(hex::encode)
}

/// What the approval of a preview is bound to: the exact catalog commit, every staged input,
/// and the identity of what sits at each destination now. Any change to one of them changes the
/// token, so a commit with an older token is refused before anything is written.
struct Binding(Vec<u8>);

impl Binding {
    fn new(st: &State) -> Result<Binding> {
        let mut b = Binding(Vec::new());
        b.add(b"commit");
        b.add(st.cat.meta_get("commit_id")?.unwrap_or_default().as_bytes());
        Ok(b)
    }

    fn add(&mut self, part: &[u8]) {
        self.0.extend_from_slice(&(part.len() as u64).to_le_bytes());
        self.0.extend_from_slice(part);
    }

    fn row(&mut self, r: &crate::stage::Row) {
        self.add(
            format!(
                "row {} v{} p{} {:?} {:?} {} {:o} {}.{} {:?} s{} d{} l{}",
                r.key,
                r.version,
                r.parent,
                r.name,
                r.kind,
                r.size,
                r.mode,
                r.mtime.0,
                r.mtime.1,
                r.target,
                r.staged,
                r.deleted,
                r.local_only
            )
            .as_bytes(),
        );
    }

    /// What is at `path` in the catalog right now (or that nothing is).
    fn destination(&mut self, path: &str, node: Option<&locktight_core::catalog::NodeRow>) {
        let id = match node {
            Some(n) => format!(
                "{} {:?} {} {} {:?} {:?}",
                n.node_id,
                n.node_type,
                n.size_bytes,
                n.mtime,
                n.sha512.as_ref().map(hex::encode),
                n.deleted_at
            ),
            None => "none".into(),
        };
        self.add(format!("dest {path} = {id}").as_bytes());
    }

    fn token(&self) -> u64 {
        let h = locktight_core::crypto::sha512(&self.0);
        u64::from_le_bytes(h[..8].try_into().unwrap())
    }
}

pub fn prepare(st: &State) -> Result<Prepared> {
    let mut changes = ChangeSet::new("commit staged Finder changes");
    let mut detach = Vec::new();
    let mut deletes = Vec::new();
    let mut placed: Vec<(usize, CatalogOp)> = Vec::new();
    let mut metas = Vec::new();
    let mut puts = Vec::new();
    let mut covered = Vec::new();
    let mut local_only = 0usize;
    let mut meta_changes = 0usize;
    let mut rows: Vec<_> = st.ov.rows().cloned().collect();
    rows.sort_by_key(|r| r.key);
    let mut bind = Binding::new(st)?;
    let moved_or_listed: HashSet<i64> = rows
        .iter()
        .filter(|r| r.is_base())
        .map(|r| r.key as i64)
        .collect();
    // Where held items are. What the vault has there stays.
    let mut held_paths: Vec<String> = Vec::new();
    for (key, why) in st.ov.incomplete() {
        let Some(r) = st.ov.get(*key).filter(|r| !r.deleted) else {
            continue;
        };
        let path = st.path_of(*key).unwrap_or_else(|| format!("/{}", r.name));
        bind.add(b"incomplete");
        bind.row(r);
        changes.incomplete.push(LeftOut {
            path: path.clone(),
            reason: why.clone(),
        });
        held_paths.push(path);
    }
    let covers = |folder: &str, p: &str| {
        p == folder || p.strip_prefix(folder).is_some_and(|x| x.starts_with('/'))
    };
    for r in rows {
        let held = st.ov.incomplete().contains_key(&r.key);
        if !r.deleted && ((held && !r.is_base()) || st.in_held_folder(r.key)) {
            continue;
        }
        let fin = if r.deleted { None } else { st.path_of(r.key) };
        let local = fin.is_some() && st.local_only(r.key);
        if !r.is_base() {
            // Clutter is not part of the commit, and Finder writes it whenever it shows a
            // folder, so it does not make a preview stale either. What a companion file says
            // about its item is bound below.
            if fin.is_none() || local {
                local_only += (local && st.described_by(&r).is_none()) as usize;
                continue;
            }
            bind.row(&r);
            let fin = fin.unwrap();
            match r.kind {
                Kind::Dir => {
                    covered.push((r.key, r.version, Some(fin.clone())));
                    placed.push((
                        depth(&fin),
                        CatalogOp::Mkdir {
                            path: fin.clone(),
                            mtime: r.mtime.0,
                        },
                    ));
                    changes.dirs_created.push(fin.clone());
                }
                Kind::File | Kind::Symlink => {
                    // A new item where the vault already has one (for example a file another
                    // Mac added since this was staged) replaces it: say so.
                    let existing = st.cat.resolve(&fin)?.filter(|n| n.deleted_at.is_none());
                    bind.destination(&fin, existing.as_ref());
                    match existing {
                        Some(n) => changes.overwritten.push(Overwrite {
                            path: fin.clone(),
                            old_size: n.size_bytes,
                            new_size: r.size,
                            old_sha512: hex_sha(&n.sha512),
                            new_sha512: None,
                        }),
                        None => changes.added.push(FileChange {
                            path: fin.clone(),
                            size: r.size,
                            sha512: None,
                        }),
                    }
                    puts.push((r.key, fin.clone()));
                    covered.push((r.key, r.version, Some(fin)));
                }
            }
            continue;
        }
        bind.row(&r);
        let node = st
            .cat
            .node(r.key as i64)?
            .filter(|n| n.deleted_at.is_none())
            .ok_or_else(|| Error::NotFound(format!("staged item {} is gone", r.name)))?;
        let base_path = st.cat.path_of(node.node_id)?;
        bind.destination(&base_path, Some(&node));
        if fin.is_none() && held_paths.iter().any(|p| covers(&base_path, p)) {
            changes.notes.push(format!(
                "{base_path} stays in the vault, because the file that replaces it is held back"
            ));
            continue;
        }
        if fin.is_none() || local {
            deletes.push(CatalogOp::Delete { node: node.node_id });
            for (path, n) in st.cat.subtree(node.node_id, false)? {
                if n.node_type != locktight_core::catalog::NodeType::Dir
                    && (n.node_id == node.node_id || !moved_or_listed.contains(&n.node_id))
                {
                    changes.deleted.push(FileChange {
                        path,
                        size: n.size_bytes,
                        sha512: hex_sha(&n.sha512),
                    });
                }
            }
            if node.node_type == locktight_core::catalog::NodeType::Dir {
                changes
                    .notes
                    .push(format!("folder {base_path} will be removed"));
            }
            covered.push((r.key, r.version, None));
            continue;
        }
        let fin = fin.unwrap();
        let moved = Some(r.parent as i64) != node.parent_id || r.name != node.name;
        if moved {
            let occupant = st.cat.resolve(&fin)?.filter(|n| n.deleted_at.is_none());
            bind.destination(&fin, occupant.as_ref());
            detach.push(CatalogOp::Detach { node: node.node_id });
            let (pp, name) = split(&fin);
            placed.push((
                depth(&fin),
                CatalogOp::Move {
                    node: node.node_id,
                    parent_path: pp,
                    name,
                },
            ));
            changes.renamed.push(Rename {
                from: base_path.clone(),
                to: fin.clone(),
            });
        }
        if held {
            // Its new name or place is published, its contents are not.
        } else if r.staged {
            changes.overwritten.push(Overwrite {
                path: fin.clone(),
                old_size: node.size_bytes,
                new_size: r.size,
                old_sha512: hex_sha(&node.sha512),
                new_sha512: None,
            });
            puts.push((r.key, fin.clone()));
        } else {
            let mode = (r.mode & 0o7777 != node.mode & 0o7777).then_some(r.mode & 0o7777);
            let mtime = (r.mtime.0 != node.mtime).then_some(r.mtime.0);
            if mode.is_some() || mtime.is_some() {
                metas.push(CatalogOp::SetMeta {
                    node: node.node_id,
                    mode,
                    mtime,
                });
                meta_changes += 1;
            }
        }
        if !held {
            covered.push((r.key, r.version, Some(fin)));
        }
    }
    if meta_changes > 0 {
        changes
            .notes
            .push(format!("{meta_changes} items get new dates or permissions"));
    }
    if local_only > 0 {
        changes.notes.push(format!(
            "{local_only} macOS helper files (such as .DS_Store) stay on this Mac only"
        ));
    }
    // Tags go with a file that is uploaded anyway; for everything else the catalog is enough.
    let uploads: HashSet<u64> = puts.iter().map(|(k, _)| *k).collect();
    let mut tags = HashMap::new();
    let mut retag = Vec::new();
    for c in st.tag_changes().iter() {
        let Some(path) = st.path_of(c.key) else {
            continue;
        };
        let new = c.key >= crate::ino::OVERLAY_BASE;
        if (new && st.ov.incomplete().contains_key(&c.key)) || st.in_held_folder(c.key) {
            continue;
        }
        bind.add(b"tags");
        bind.add(path.as_bytes());
        bind.add(&serde_json::to_vec(&c.attrs)?);
        if uploads.contains(&c.key) {
            tags.insert(c.key, c.attrs.clone());
            continue;
        }
        if !new {
            changes.attrs_changed.push(path.clone());
        }
        retag.push(CatalogOp::SetAttrs {
            path,
            attrs: c.attrs.clone(),
        });
    }
    for key in uploads {
        tags.entry(key).or_insert_with(|| st.vault_tags(key));
    }
    placed.sort_by_key(|(d, _)| *d);
    let mut ops = detach;
    ops.extend(deletes);
    ops.extend(placed.into_iter().map(|(_, o)| o));
    ops.extend(metas);
    ops.extend(retag);
    Ok(Prepared {
        changes,
        token: bind.token(),
        ops,
        puts,
        covered,
        tags,
        local_only,
    })
}

/// Clone staged files (and create symlinks) into `work` with the right dates and permissions,
/// returning the put items.
pub fn stage_files(st: &State, p: &Prepared, work: &Path) -> Result<Vec<(PathBuf, String)>> {
    let _ = std::fs::remove_dir_all(work);
    std::fs::create_dir_all(work)?;
    let mut items = Vec::new();
    for (key, path) in &p.puts {
        let Some(View::Row(r)) = st.view(*key) else {
            return Err(Error::NotFound(format!("{path} changed during the commit")));
        };
        let local = work.join(key.to_string());
        match r.kind {
            Kind::Symlink => {
                std::os::unix::fs::symlink(r.target.clone().unwrap_or_default(), &local)?;
            }
            _ => {
                std::fs::copy(st.ov.data_path(*key), &local)?; // clonefile on APFS
                let f = std::fs::File::options().write(true).open(&local)?;
                let len = f.metadata()?.len();
                if len < r.size {
                    // Checked a moment ago, so this should not happen. Never make it up.
                    return Err(Error::Integrity(format!(
                        "{path}: {}",
                        crate::stage::LOST_SHORT
                    )));
                }
                if len > r.size {
                    f.set_len(r.size)?;
                }
                if let Some(a) = p.tags.get(key) {
                    use std::os::fd::AsRawFd;
                    let lost = a.apply(f.as_raw_fd());
                    if lost > 0 {
                        tracing::warn!("{path}: {lost} attributes could not be kept");
                    }
                }
                use std::os::unix::fs::PermissionsExt;
                f.set_permissions(std::fs::Permissions::from_mode(r.mode & 0o7777))?;
                let t = std::time::UNIX_EPOCH
                    + std::time::Duration::new(r.mtime.0.max(0) as u64, r.mtime.1);
                f.set_times(std::fs::FileTimes::new().set_modified(t).set_accessed(t))?;
            }
        }
        items.push((local, path.clone()));
    }
    Ok(items)
}

/// After a successful commit: drop the rows it covered (unless they changed meanwhile, in
/// which case they are re-keyed onto the new catalog node), keep the client's file ids stable,
/// and switch to the new catalog. Returns keys whose staged files are gone.
pub fn finish(st: &mut State, covered: &[Covered], cat: Catalog) -> Result<Vec<u64>> {
    let mut dropped_fds = Vec::new();
    // Resolve each covered item's new node in the new catalog; shallow paths first so folders
    // are re-keyed before their contents.
    let mut resolved = Vec::new();
    for (key, version, fin) in covered {
        let node = match fin {
            Some(f) => cat.resolve(f)?.map(|n| n.node_id),
            None => None,
        };
        let d = fin.as_deref().map(depth).unwrap_or(0);
        resolved.push((d, *key, *version, node));
    }
    resolved.sort_by_key(|r| r.0);
    st.set_catalog(cat, false);
    for (_, key, version, node) in resolved {
        // Tags removed while the commit ran stay removed on the item's new node.
        if let Some(n) = node
            && n as u64 != key
            && st.ov.cleared().contains(&key)
        {
            st.ov.set_cleared(key, false)?;
            st.ov.set_cleared(n as u64, true)?;
            st.note_uid(n as u64)?;
        }
        let ino = st.present(key);
        let cur = st.ov.get(key).cloned();
        match (cur, node) {
            (Some(c), Some(n)) if c.version == version => {
                st.ov.remove(key, false)?;
                st.ov.reparent(key, n as u64)?;
                st.note_uid(n as u64)?;
                st.alias(n, ino);
                dropped_fds.push(key);
            }
            (Some(_), Some(n)) => {
                // Changed while committing: keep the newer state, now based on node `n`.
                if n as u64 != key {
                    st.ov.rekey(key, n as u64)?;
                    dropped_fds.push(key);
                }
                st.note_uid(n as u64)?;
                st.alias(n, ino);
            }
            (Some(c), None) if c.version == version => {
                st.ov.remove(key, false)?;
            }
            (Some(_), None) => {}
            (None, Some(n)) => {
                // Removed on the mount while committing: delete it again next time.
                let mut r = st.row_of(n as u64).ok_or_else(|| {
                    Error::NotFound(format!("node {n} vanished after the commit"))
                })?;
                r.deleted = true;
                st.put(r)?;
            }
            (None, None) => {}
        }
    }
    st.follow_tags(false)?;
    Ok(dropped_fds)
}
