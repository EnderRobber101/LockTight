//! Turning staged changes into vault commits.
//!
//! A commit is one new version of the vault: deletes, renames and moves, new folders, new dates and
//! permissions, and the staged file contents (Pre-Flight Diff, streaming into 256 MiB blobs) are
//! published together. Until that moment nothing is, so a commit that is stopped or fails changes
//! nothing. Staged files are cloned (APFS copy-on-write, instant) before uploading, so Finder can
//! keep writing while the commit runs; rows changed in the meantime stay staged for the next one.
//!
//! An item that is held back (see `stage`) is left out as a whole: its contents, its new name or
//! place, its tags, the deletion of what it replaces, whatever is in it when it is a folder, and
//! whatever needs the place that it would have left. The rest goes up without it.
//!
//! An upload that nobody looks at (a scheduled one) leaves out more: a file that is still being
//! saved, one that an app still has open for writing or that nobody saw closed, and one that would
//! become empty.

use crate::fs::{State, View, differs};
use crate::ino::OVERLAY_BASE;
use crate::stage::{Attached, HELD_CONFLICT, Kind, Row};
use locktight_core::attrs::Attrs;
use locktight_core::catalog::{Catalog, CatalogOp, NodeRow};
use locktight_core::preflight::{ChangeSet, FileChange, LeftOut, MetaChange, Overwrite, Rename};
use locktight_core::spelling::fold;
use locktight_core::{Error, Result};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Something that a commit finishes, as it was when the commit was made.
#[derive(Clone, Debug)]
pub struct Covered {
    pub key: u64,
    pub version: u64,
    /// The last write to its contents, if they go with it.
    pub write_no: Option<u64>,
    /// Where it is in the vault afterwards, if it is not deleted.
    pub path: Option<String>,
}

impl Covered {
    fn new(r: &Row, path: Option<String>) -> Covered {
        Covered {
            key: r.key,
            version: r.version,
            write_no: None,
            path,
        }
    }
}

/// A file that changed this recently may still be being saved.
pub const QUIET: Duration = Duration::from_secs(30);

/// Why a scheduled upload leaves a file out, in words for the person.
pub const WAITS_SAVING: &str = "it is still being saved";
pub const WAITS_UNFINISHED: &str = "LockTight did not see that the app which writes it was done, \
                                    so it may not be complete";
/// After the name of the app.
pub const WAITS_OPEN: &str = "still has it open and may not be done with it";
pub const WAITS_EMPTY: &str = "it would become empty, and only you can say whether that is meant";

/// What the disk says about a staged file. Anything that changes it changes this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp([i64; 7]);

impl Stamp {
    fn of(p: &Path) -> std::io::Result<Stamp> {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::symlink_metadata(p)?;
        Ok(Stamp([
            m.dev() as i64,
            m.ino() as i64,
            m.len() as i64,
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        ]))
    }
}

/// What a commit will do, built from the overlay without touching the vault.
#[derive(Clone, Debug)]
pub struct Prepared {
    pub changes: ChangeSet,
    /// The overlay state this preview describes; a commit is refused if it changed since.
    pub token: u64,
    pub ops: Vec<CatalogOp>,
    /// Staged files and symlinks to upload: (key, final vault path).
    pub puts: Vec<(u64, String)>,
    /// Rows that this commit finishes.
    pub covered: Vec<Covered>,
    /// Finder tags and other extended attributes of the files to upload.
    pub tags: HashMap<u64, Attrs>,
    pub local_only: usize,
    /// What a scheduled upload leaves for later, or for the person to look at.
    pub waiting: Vec<LeftOut>,
    /// The newest change that this knows of ([`crate::fs::Waiting::last_change`]).
    pub last_change: u64,
    /// The files to upload, as they were on the disk when this was made.
    stamps: HashMap<u64, Stamp>,
}

impl Prepared {
    /// How many of `waiting` were being saved just now, so that it makes sense to try again soon.
    pub fn being_saved(&self) -> usize {
        let l = self.waiting.iter();
        l.filter(|w| w.reason == WAITS_SAVING || w.reason.ends_with(WAITS_OPEN))
            .count()
    }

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

    /// The staged bytes of `r`: whoever changes them, the approval is for others.
    fn contents(&mut self, st: &State, r: &Row, stamps: &mut HashMap<u64, Stamp>) -> Result<()> {
        if r.kind == Kind::File {
            let s = Stamp::of(&st.ov.data_path(r.key))?;
            self.add(format!("bytes {:?}", s.0).as_bytes());
            stamps.insert(r.key, s);
        }
        Ok(())
    }

    fn token(&self) -> u64 {
        let h = locktight_core::crypto::sha512(&self.0);
        u64::from_le_bytes(h[..8].try_into().unwrap())
    }
}

/// Staged rows that a commit leaves out, and deletions that it does not carry out.
#[derive(Default)]
struct Out {
    rows: HashSet<u64>,
    kept: HashSet<u64>,
}

/// The rows by where they are in the merged view, or were when they were deleted.
struct Places<'a> {
    st: &'a State,
    rows: &'a [Row],
    /// The item that the vault has where a row goes (looked up once).
    there: HashMap<u64, NodeRow>,
    /// The same for rows in a new folder that becomes one with a deleted one, if that one stays.
    inside: HashMap<u64, NodeRow>,
}

impl<'a> Places<'a> {
    fn new(st: &'a State, rows: &'a [Row]) -> Result<Places<'a>> {
        let mut p = Places {
            st,
            rows,
            there: HashMap::new(),
            inside: HashMap::new(),
        };
        for r in rows.iter().filter(|r| !r.deleted) {
            if let Some(n) = st.vault_item_at(r)? {
                p.there.insert(r.key, n);
            } else if let Some(d) = st.ov.get(r.parent).and_then(|d| p.one_with(d))
                && let Some(n) = st.cat.child_alike(d as i64, &r.name)?
                && n.node_id as u64 != r.key
            {
                p.inside.insert(r.key, n);
            }
        }
        Ok(p)
    }

    /// The file or folder in the vault that `r` takes the place of (not one that was moved away).
    fn replaced(&self, r: &Row) -> Option<&NodeRow> {
        let n = self.there.get(&r.key)?;
        let moved = |x: &Row| !x.deleted;
        (!self.st.ov.get(n.node_id as u64).is_some_and(moved)).then_some(n)
    }

    /// The folder in the vault, deleted here, that has the place of new folder `r`. Not by where
    /// that one was last, because it may have been moved before, and not by the path, because a
    /// folder around it may have been.
    fn one_with(&self, r: &Row) -> Option<u64> {
        if r.is_base() || r.deleted || r.kind != Kind::Dir {
            return None;
        }
        let around = match r.parent < OVERLAY_BASE {
            true => r.parent,
            false => self.one_with(self.st.ov.get(r.parent)?)?,
        };
        let n = self.st.cat.child_alike(around as i64, &r.name).ok()??;
        let key = n.node_id as u64;
        (n.is_dir() && self.st.ov.get(key).is_some_and(|x| x.deleted)).then_some(key)
    }

    /// `rows` and everything that cannot go without them.
    fn close(&self, rows: HashSet<u64>) -> Result<Out> {
        let mut out = Out {
            rows,
            kept: HashSet::new(),
        };
        while !out.rows.is_empty() && self.grow(&mut out)? {}
        Ok(out)
    }

    fn grow(&self, out: &mut Out) -> Result<bool> {
        let before = (out.rows.len(), out.kept.len());
        // Where the items that are left out would be, and the folders that these are in.
        let mut places: HashSet<(u64, String)> = HashSet::new();
        let mut paths: HashSet<String> = HashSet::new();
        for k in &out.rows {
            let mut at = *k;
            while let Some(v) = self.st.view(at)
                && let Some(p) = v.parent()
                && places.insert((p, fold(v.name())))
            {
                at = p;
            }
            let path = fold(&self.st.path_of(*k).unwrap_or_default());
            for (i, _) in path.match_indices('/').skip(1) {
                paths.insert(path[..i].to_string());
            }
            paths.insert(path);
            // It stays where the vault has it, and so do the folders around it there.
            if *k < OVERLAY_BASE {
                let path = fold(&self.st.cat.path_of(*k as i64).unwrap_or_default());
                for (i, _) in path.match_indices('/').skip(1) {
                    paths.insert(path[..i].to_string());
                }
            }
        }
        for r in self.rows.iter().filter(|r| r.deleted && r.is_base()) {
            // What it would replace stays.
            let path = self.st.cat.path_of(r.key as i64).unwrap_or_default();
            if places.contains(&(r.parent, fold(&r.name))) || paths.contains(&fold(&path)) {
                out.kept.insert(r.key);
            }
        }
        for r in self.rows.iter().filter(|r| !r.deleted) {
            if out.rows.contains(&r.key) {
                continue;
            }
            let mut at = r.parent;
            let inside = loop {
                if out.rows.contains(&at) {
                    break true;
                }
                match self.st.view(at).and_then(|v| v.parent()) {
                    Some(p) => at = p,
                    None => break false,
                }
            };
            // Does what is in its place stay there after all?
            let there = self.there.get(&r.key).or_else(|| self.inside.get(&r.key));
            let taken = there.is_some_and(|n| {
                let k = n.node_id as u64;
                // Two folders become one, but not if the one in the vault was moved: then it is
                // still a folder of its own, in another place.
                let both = !r.is_base() && r.kind == Kind::Dir && n.is_dir();
                out.rows.contains(&k) || (!both && out.kept.contains(&k))
            });
            if inside || taken {
                out.rows.insert(r.key);
            }
        }
        Ok(before != (out.rows.len(), out.kept.len()))
    }
}

/// What an upload that a person looks at first would do now.
pub fn prepare(st: &State) -> Result<Prepared> {
    prepare_for(st, None)
}

/// With `quiet`, what an upload does that nobody looks at. Files that changed less than that ago
/// are left out, and so are those that are not complete or would become empty.
pub fn prepare_for(st: &State, quiet: Option<Duration>) -> Result<Prepared> {
    let mut changes = ChangeSet::new("commit staged Finder changes");
    let mut detach = Vec::new();
    let mut deletes = Vec::new();
    let mut placed: Vec<(usize, CatalogOp)> = Vec::new();
    let mut metas = Vec::new();
    let mut puts = Vec::new();
    let mut covered = Vec::new();
    let mut local_only = 0usize;
    let mut rows: Vec<_> = st.ov.rows().cloned().collect();
    rows.sort_by_key(|r| r.key);
    let mut bind = Binding::new(st)?;
    if quiet.is_some() {
        bind.add(b"scheduled");
    }
    let moved_or_listed: HashSet<i64> = rows
        .iter()
        .filter(|r| r.is_base())
        .map(|r| r.key as i64)
        .collect();
    let places = Places::new(st, &rows)?;
    let path_of = |r: &Row| st.path_of(r.key).unwrap_or_else(|| format!("/{}", r.name));
    let mut left: HashSet<u64> = HashSet::new();
    // In the order of the keys, so that the same state gives the same token.
    for r in rows.iter().filter(|r| !r.deleted) {
        let why = match st.ov.incomplete().get(&r.key) {
            Some(why) => why.clone(),
            // Found before an upload, too (`State::hold_conflicts`); this makes sure of it.
            None if places.there.contains_key(&r.key) && st.conflicts_with(r)?.is_some() => {
                HELD_CONFLICT.into()
            }
            None => continue,
        };
        bind.add(b"incomplete");
        bind.row(r);
        changes.incomplete.push(LeftOut {
            path: path_of(r),
            reason: why,
        });
        left.insert(r.key);
    }
    let mut waiting = Vec::new();
    let mut unsure = Vec::new();
    let mut emptied = Vec::new();
    for r in rows.iter().filter(|r| r.staged && !r.deleted) {
        if left.contains(&r.key) || st.in_held_folder(r.key) || st.local_only(r.key) {
            continue;
        }
        let had = match r.is_base() {
            true => st.cat.node(r.key as i64)?.map_or(0, |n| n.size_bytes),
            false => places.replaced(r).map_or(0, |n| n.size_bytes),
        };
        let open_in = (st.ov.unfinished(r.key)).then(|| st.open_in.get(&r.key));
        let why = if st.ov.being_saved(r.key, quiet.unwrap_or_default()) {
            WAITS_SAVING.into()
        } else if let Some(Some(app)) = open_in {
            format!("{app} {WAITS_OPEN}")
        } else if r.size == 0 && had > 0 {
            WAITS_EMPTY.into()
        } else if r.size > 0 && open_in.is_some() {
            WAITS_UNFINISHED.into()
        } else {
            continue;
        };
        if quiet.is_none() {
            if r.size == 0 && had > 0 {
                emptied.push(format!("{} ({had} bytes in the vault now)", path_of(r)));
            } else {
                unsure.push(match open_in {
                    Some(Some(app)) => format!("{} (open in {app})", path_of(r)),
                    _ => path_of(r),
                });
            }
            continue;
        }
        bind.add(format!("waits {}", r.key).as_bytes());
        waiting.push(LeftOut {
            path: path_of(r),
            reason: why,
        });
        left.insert(r.key);
    }
    let some = |l: &[String]| match l.len() {
        n if n > 5 => format!("{} and {} more", l[..5].join(", "), n - 5),
        _ => l.join(", "),
    };
    if !emptied.is_empty() {
        changes
            .notes
            .push(format!("these files become empty: {}", some(&emptied)));
    }
    if !unsure.is_empty() {
        changes.notes.push(format!(
            "these files may still be being saved, so make sure that they are complete: {}",
            some(&unsure)
        ));
    }
    let chosen = left.clone();
    let out = places.close(left)?;
    let mut stamps = HashMap::new();
    let mut with_them = Vec::new();
    for r in &rows {
        if !r.deleted && out.rows.contains(&r.key) {
            if !chosen.contains(&r.key) && !st.in_held_folder(r.key) && !st.local_only(r.key) {
                with_them.push(path_of(r));
            }
            continue;
        }
        let fin = if r.deleted { None } else { st.path_of(r.key) };
        let local = fin.is_some() && st.local_only(r.key);
        if !r.is_base() {
            // Clutter is not part of the commit, and Finder writes it whenever it shows a
            // folder, so it does not make a preview stale either. What a companion file says
            // about its item is bound below.
            let Some(fin) = fin.filter(|_| !local) else {
                local_only += (local && st.described_by(r).is_none()) as usize;
                continue;
            };
            bind.row(r);
            // A new item where the vault already has one (for example a file another Mac added
            // since this was staged) replaces it: say so.
            let existing = places.replaced(r);
            bind.destination(&fin, existing);
            match r.kind {
                Kind::Dir => {
                    if let Some(n) = existing.filter(|n| !n.is_dir()) {
                        give_way(st, n, &moved_or_listed, &mut deletes, &mut changes)?;
                    }
                    covered.push(Covered::new(r, Some(fin.clone())));
                    placed.push((
                        depth(&fin),
                        CatalogOp::Mkdir {
                            path: fin.clone(),
                            mode: r.mode & 0o7777,
                            mtime: r.mtime.0,
                        },
                    ));
                    changes.dirs_created.push(fin);
                }
                Kind::File | Kind::Symlink => {
                    match existing {
                        Some(n) if n.is_dir() => {
                            give_way(st, n, &moved_or_listed, &mut deletes, &mut changes)?;
                            changes.added.push(FileChange {
                                path: fin.clone(),
                                size: r.size,
                                sha512: None,
                            });
                        }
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
                    bind.contents(st, r, &mut stamps)?;
                    puts.push((r.key, fin.clone()));
                    covered.push(Covered {
                        write_no: Some(st.ov.write_no(r.key)),
                        ..Covered::new(r, Some(fin))
                    });
                }
            }
            continue;
        }
        bind.row(r);
        let node = st.cat.node(r.key as i64)?;
        if r.deleted && node.as_ref().is_some_and(|n| n.deleted_at.is_some()) {
            // Already done, by an upload that is not finished.
            continue;
        }
        let node = node
            .filter(|n| n.deleted_at.is_none())
            .ok_or_else(|| Error::NotFound(format!("staged item {} is gone", r.name)))?;
        let base_path = st.cat.path_of(node.node_id)?;
        bind.destination(&base_path, Some(&node));
        if out.kept.contains(&r.key) {
            // The new folder in its place becomes one with it, so it is not deleted any more. With
            // its row left, it would hide what is held in there.
            let one = |x: &Row| !out.rows.contains(&x.key) && places.one_with(x) == Some(r.key);
            if node.is_dir() && rows.iter().any(one) {
                covered.push(Covered::new(r, None));
                continue;
            }
            changes.notes.push(format!(
                "{base_path} stays in the vault, because what replaces it is not uploaded yet"
            ));
            continue;
        }
        if local && !st.place_is_taken(&node) {
            // Some programs put the old version there for a moment while they save, and take it
            // back if that fails.
            changes.notes.push(format!(
                "{base_path} stays in the vault. On this Mac it is in a place for macOS helper \
                 files, which are not uploaded"
            ));
            continue;
        }
        let Some(fin) = fin.filter(|_| !local) else {
            give_way(st, &node, &moved_or_listed, &mut deletes, &mut changes)?;
            covered.push(Covered::new(r, None));
            continue;
        };
        let new = differs(r, &node);
        if new.moved {
            let occupant = places.replaced(r);
            bind.destination(&fin, occupant);
            if let Some(n) = occupant.filter(|n| st.ov.get(n.node_id as u64).is_none()) {
                // The person chose that.
                give_way(st, n, &moved_or_listed, &mut deletes, &mut changes)?;
            }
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
        if r.staged {
            changes.overwritten.push(Overwrite {
                path: fin.clone(),
                old_size: node.size_bytes,
                new_size: r.size,
                old_sha512: hex_sha(&node.sha512),
                new_sha512: None,
            });
            bind.contents(st, r, &mut stamps)?;
            puts.push((r.key, fin.clone()));
        } else {
            let (mode, mtime) = (new.mode, new.mtime);
            if mode.is_some() || mtime.is_some() {
                metas.push(CatalogOp::SetMeta {
                    node: node.node_id,
                    mode,
                    mtime,
                });
                changes.meta_changed.push(MetaChange {
                    path: fin.clone(),
                    folder: node.is_dir(),
                    old_mode: node.mode & 0o7777,
                    new_mode: r.mode & 0o7777,
                    old_mtime: node.mtime,
                    new_mtime: r.mtime.0,
                });
            }
        }
        covered.push(Covered {
            write_no: r.staged.then(|| st.ov.write_no(r.key)),
            ..Covered::new(r, Some(fin))
        });
    }
    if !with_them.is_empty() {
        changes.notes.push(format!(
            "these changes wait too, because they need the place of something that is left out: {}",
            some(&with_them)
        ));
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
        let mut at = Some(c.key);
        while let Some(k) = at.filter(|k| !out.rows.contains(k)) {
            at = st.view(k).and_then(|v| v.parent());
        }
        if at.is_some() {
            continue; // it, or a folder that it is in, is left out
        }
        bind.add(b"tags");
        bind.add(path.as_bytes());
        bind.add(&serde_json::to_vec(&c.attrs)?);
        if uploads.contains(&c.key) {
            tags.insert(c.key, c.attrs.clone());
            continue;
        }
        if c.key < OVERLAY_BASE {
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
    // Everything that goes with a folder, by name: the approval is for that and nothing else.
    for f in &changes.deleted {
        bind.add(format!("gone {} {} {:?}", f.path, f.size, f.sha512).as_bytes());
    }
    for d in &changes.dirs_deleted {
        bind.add(format!("gone {d}/").as_bytes());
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
        waiting,
        last_change: st.waiting().last_change,
        stamps,
    })
}

/// Vault item `n` is deleted (and can be restored until the next Clean Up).
fn give_way(
    st: &State,
    n: &NodeRow,
    moved_or_listed: &HashSet<i64>,
    deletes: &mut Vec<CatalogOp>,
    changes: &mut ChangeSet,
) -> Result<()> {
    deletes.push(CatalogOp::Delete { node: n.node_id });
    // Folders come before what is in them.
    let mut elsewhere = HashSet::new();
    for (path, x) in st.cat.subtree(n.node_id, false)? {
        let with_folder = x.parent_id.is_some_and(|p| elsewhere.contains(&p));
        if x.node_id != n.node_id && (with_folder || moved_or_listed.contains(&x.node_id)) {
            let row = st.ov.get(x.node_id as u64);
            // It was moved away or is deleted by itself, and everything in it with it.
            if with_folder || row.is_some_and(|r| r.deleted || Some(r.parent as i64) != x.parent_id)
            {
                elsewhere.insert(x.node_id);
            }
            continue;
        }
        if x.is_dir() {
            changes.dirs_deleted.push(path);
        } else {
            changes.deleted.push(FileChange {
                path,
                size: x.size_bytes,
                sha512: hex_sha(&x.sha512),
            });
        }
    }
    Ok(())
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
                let from = st.ov.data_path(*key);
                std::fs::copy(&from, &local)?; // clonefile on APFS
                // The copy is what goes up. It has the bytes that were looked at, or none.
                if p.stamps.get(key) != Some(&Stamp::of(&from)?) {
                    return Err(Error::Stale(format!(
                        "{path} changed on this Mac just now; review the changes again"
                    )));
                }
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
///
/// If storage does not have that catalog yet (`published` is false), all rows with contents or a
/// place stay, and stand for the items that they became: see [`crate::stage::Attached`].
///
/// Call it once for a commit: a row that is not there any more counts as deleted meanwhile.
pub fn finish(
    st: &mut State,
    covered: &[Covered],
    cat: Catalog,
    published: bool,
) -> Result<Vec<u64>> {
    let mut dropped_fds = Vec::new();
    // Resolve each covered item's new node in the new catalog; shallow paths first so folders
    // are re-keyed before their contents.
    let mut resolved = Vec::new();
    for c in covered {
        let node = match &c.path {
            Some(f) => cat.resolve(f)?.map(|n| n.node_id),
            None => None,
        };
        let d = c.path.as_deref().map(depth).unwrap_or(0);
        resolved.push((d, c, node));
    }
    resolved.sort_by_key(|r| r.0);
    st.set_catalog(cat, false)?;
    for (_, c, node) in resolved {
        let Covered { key, version, .. } = *c;
        let contents_sent = published && c.write_no == Some(st.ov.write_no(key));
        if let (true, Some(no), Some(n)) = (contents_sent, c.write_no, node) {
            st.is_uploaded(key, no, n)?;
        }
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
        if !published
            && let Some(n) = node
            && cur.is_some()
            && st.ov.attached(key).is_none()
        {
            let uid = match key < OVERLAY_BASE {
                true => st.ov.base_uid(key),
                false => None,
            };
            debug_assert!(n as u64 != key || uid.is_some());
            st.ov.set_attached(
                key,
                Attached {
                    was: key,
                    uid,
                    version,
                },
            )?;
        }
        match (cur, node) {
            (Some(c), Some(n)) if c.version == version && published => {
                st.ov.remove(key, false)?;
                st.ov.reparent(key, n as u64)?;
                st.note_uid(n as u64)?;
                st.alias(n as u64, ino)?;
                dropped_fds.push(key);
            }
            (Some(c), Some(n)) if contents_sent && c.staged && !c.deleted => {
                // Only its name, place or date changed meanwhile. The vault has the contents.
                st.ov.remove(key, false)?;
                st.put(Row {
                    key: n as u64,
                    staged: false,
                    ..c
                })?;
                st.alias(n as u64, ino)?;
                dropped_fds.push(key);
            }
            (Some(_), Some(n)) => {
                // Changed while committing: keep the newer state, now based on node `n`.
                if n as u64 != key {
                    st.ov.rekey(key, n as u64)?;
                    dropped_fds.push(key);
                }
                st.note_uid(n as u64)?;
                st.alias(n as u64, ino)?;
            }
            (Some(c), None) if c.version == version => {
                let deleted =
                    c.deleted && (st.cat.node(key as i64)?).is_none_or(|n| n.deleted_at.is_some());
                if deleted && !published {
                    // Noted until storage has that version: see `State::reconcile`.
                } else if c.staged && !c.deleted {
                    // It was moved to where only macOS's helper files are, with an edit that is
                    // nowhere else. The vault has given up its item, so this is one of its own.
                    let own = st.ov.new_key()?;
                    st.ov.rekey(key, own)?;
                    dropped_fds.push(key);
                } else {
                    st.ov.remove(key, false)?;
                }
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
