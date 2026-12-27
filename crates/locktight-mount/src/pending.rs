//! What waits on this Mac and is in no version of the vault: the changes made in Finder that were
//! never uploaded.
//!
//! Deleting a vault moves its files on Drive to the trash, from where they can come back. Its
//! folder on this Mac is removed for good, and these changes with it. So Delete Vault first lists
//! them, and goes on only when the person has them somewhere else or gives them up.
//!
//! This reads the staging area as it is. It opens it read-only and repairs nothing, so it also
//! lists what a mount would hold back or could not use (see `stage`), and whoever cancels finds
//! every byte unchanged. When something cannot be read, that is an error: "I do not know" must not
//! pass for "nothing is waiting".

use crate::ino::OVERLAY_BASE;
use crate::stage::{COPY, LIST};
use locktight_core::attrs::Attrs;
use locktight_core::catalog::{Catalog, NodeType};
use locktight_core::consts::is_macos_clutter;
use locktight_core::safe_write::{DestRoot, check_restore_room};
use locktight_core::spelling::same;
use locktight_core::{Error, Result};
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;
use sha2::{Digest, Sha512};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

/// The folder for contents that nothing names any more.
const UNNAMED: &str = "Files without a name";
/// What [`Pending::save_to`] writes next to the files.
pub const LIST_NAME: &str = "Changes that were not uploaded.txt";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum What {
    New,
    Edited,
    NewFolder,
    NewLink,
    Deleted,
    Moved,
    /// Tags, dates or permissions.
    Details,
    /// Contents on the disk that no entry belongs to.
    Unnamed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Item {
    pub path: String,
    pub what: What,
    /// Of the contents that are only on this Mac.
    pub size: u64,
    /// Where the vault has it, if it was moved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Why it was held back, or what is wrong with it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip)]
    copy: Option<Source>,
}

/// How to write an item to a folder.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Source {
    data: Option<PathBuf>,
    target: Option<String>,
    mode: u32,
    mtime: (i64, u32),
    tags: Attrs,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Pending {
    pub items: Vec<Item>,
    pub bytes: u64,
}

struct Row {
    key: u64,
    parent: u64,
    name: String,
    kind: i64,
    size: u64,
    mode: u32,
    mtime: (i64, u32),
    target: Option<String>,
    staged: bool,
    deleted: bool,
}

const FILE: i64 = 1;
const DIR: i64 = 2;
const LINK: i64 = 3;

/// Keeps every mount of a vault away from its folder while this exists.
pub struct Held {
    _lock: std::fs::File,
}

/// Take the vault in `vault_dir`, so that nothing can change in its staging area. Fails while it
/// is mounted.
pub fn hold(vault_dir: &Path) -> Result<Held> {
    let _lock = crate::place::lock_vault(vault_dir)?;
    Ok(Held { _lock })
}

/// Everything that waits in the staging area of the vault in `vault_dir`. Call [`hold`] first.
pub fn inventory(vault_dir: &Path, cat: &Catalog) -> Result<Pending> {
    let unsure = |e: Error| {
        Error::Invalid(format!(
            "LockTight could not check whether changes from Finder wait on this Mac ({e}). Unlock \
             the vault and lock it again, then try once more"
        ))
    };
    read(&vault_dir.join("stage"), cat).map_err(unsure)
}

/// [`inventory`] for a vault that will not be unlocked again. That would mend a damaged list, so
/// this does it.
pub fn inventory_at_last(vault_dir: &Path, cat: &Catalog) -> Result<Pending> {
    let stage = vault_dir.join("stage");
    let first = read(&stage, cat);
    if first.is_ok() || crate::stage::damage_at(&stage)?.is_none() {
        return first;
    }
    drop(crate::stage::Overlay::open_for(
        &stage,
        &crate::stage::in_list(cat),
    )?);
    read(&stage, cat)
}

/// How many entries wait, without the vault's own list of files. For a hint, not for a decision.
pub fn count(vault_dir: &Path) -> usize {
    let stage = vault_dir.join("stage");
    let l = rows(&stage.join(LIST)).or_else(|_| rows(&stage.join(COPY)));
    let l = l.unwrap_or_default().rows;
    l.iter().filter(|r| !is_macos_clutter(&r.name)).count()
}

fn read(stage: &Path, cat: &Catalog) -> Result<Pending> {
    let db = stage.join(LIST);
    // The next unlock mends it.
    if let Some(why) = crate::stage::damage_at(stage)? {
        return Err(Error::Invalid(format!("the list is damaged: {why}")));
    }
    let files = data_files(&stage.join("data"))?;
    let rows = match std::fs::symlink_metadata(&db) {
        Ok(_) => rows(&db)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Staged::default(),
        Err(e) => return Err(e.into()),
    };
    Reader {
        stage,
        cat,
        tags: cat.all_attrs()?,
        by_key: rows.rows.iter().map(|r| (r.key, r)).collect(),
        rows: &rows,
        files,
    }
    .run()
}

#[derive(Default)]
struct Staged {
    rows: Vec<Row>,
    why: HashMap<u64, String>,
    cleared: Vec<u64>,
    /// Contents that were to be deleted.
    given_up: HashSet<u64>,
}

fn rows(db: &Path) -> Result<Staged> {
    let db = Connection::open_with_flags(
        db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    db.busy_timeout(Duration::from_secs(5))?;
    // Older versions had fewer tables. A list without `rows` is not one of ours.
    let has = |t: &str| -> Result<bool> {
        Ok(db.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [t],
            |r| r.get::<_, i64>(0),
        )? > 0)
    };
    let mut out = Staged::default();
    let mut st = db.prepare(
        "SELECT key, parent, name, kind, size, mode, mtime_s, mtime_ns, target, staged, deleted
         FROM rows ORDER BY key",
    )?;
    let l = st.query_map([], |r| {
        Ok(Row {
            key: r.get::<_, i64>(0)? as u64,
            parent: r.get::<_, i64>(1)? as u64,
            name: r.get(2)?,
            kind: r.get(3)?,
            size: r.get::<_, i64>(4)? as u64,
            mode: r.get::<_, i64>(5)? as u32,
            mtime: (r.get(6)?, r.get::<_, i64>(7)? as u32),
            target: r.get(8)?,
            staged: r.get::<_, i64>(9)? != 0,
            deleted: r.get::<_, i64>(10)? != 0,
        })
    })?;
    for r in l {
        out.rows.push(r?);
    }
    if has("incomplete")? {
        let mut st = db.prepare("SELECT key, why FROM incomplete")?;
        for r in st.query_map([], |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)))? {
            let (k, why) = r?;
            out.why.insert(k, why);
        }
    }
    if has("cleared")? {
        let mut st = db.prepare("SELECT key FROM cleared ORDER BY key")?;
        for r in st.query_map([], |r| r.get::<_, i64>(0))? {
            out.cleared.push(r? as u64);
        }
    }
    if has("given_up")? {
        let mut st = db.prepare("SELECT key FROM given_up")?;
        for r in st.query_map([], |r| r.get::<_, i64>(0))? {
            out.given_up.insert(r? as u64);
        }
    }
    Ok(out)
}

/// The contents in the staging area by their key, with their real sizes.
fn data_files(dir: &Path) -> Result<HashMap<String, u64>> {
    let l = match std::fs::read_dir(dir) {
        Ok(l) => l,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(e) => return Err(e.into()),
    };
    let mut out = HashMap::new();
    for e in l {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        // Finder's own, and a download that was on its way when the program ended: its contents
        // are in the vault.
        if name == ".DS_Store" || name.ends_with(".part") {
            continue;
        }
        out.insert(name, e.metadata()?.len());
    }
    Ok(out)
}

struct Reader<'a> {
    stage: &'a Path,
    cat: &'a Catalog,
    tags: HashMap<i64, Attrs>,
    rows: &'a Staged,
    by_key: HashMap<u64, &'a Row>,
    files: HashMap<String, u64>,
}

impl Reader<'_> {
    /// Where an item is in Finder: the staged names of what is above it, or else the vault's.
    fn path(&self, r: &Row) -> Result<String> {
        let mut parts = vec![r.name.clone()];
        let mut at = r.parent;
        let mut seen = HashSet::new();
        loop {
            if !seen.insert(at) {
                return Err(Error::Invalid("folders that are inside each other".into()));
            }
            if let Some(p) = self
                .by_key
                .get(&at)
                .filter(|p| !p.deleted || at >= OVERLAY_BASE)
            {
                parts.push(p.name.clone());
                at = p.parent;
                continue;
            }
            // A folder that is gone from the vault: the item is still listed.
            let top = match at < OVERLAY_BASE {
                true => self.cat.path_of(at as i64).unwrap_or_default(),
                false => String::new(),
            };
            parts.reverse();
            return Ok(format!("{}/{}", top.trim_end_matches('/'), parts.join("/")));
        }
    }

    /// The key of `name` in folder `dir`, as Finder shows it.
    fn lookup(&self, dir: u64, name: &str) -> Result<Option<u64>> {
        let row = |fits: &dyn Fn(&str) -> bool| {
            let mut l = self.rows.rows.iter();
            l.find(|r| !r.deleted && r.parent == dir && fits(&r.name))
                .map(|r| r.key)
        };
        if let Some(k) = row(&|n| n == name) {
            return Ok(Some(k));
        }
        let vault = match dir < OVERLAY_BASE {
            true => self.cat.alike(dir as i64, name)?,
            false => Vec::new(),
        };
        let mut vault = vault
            .iter()
            .filter(|n| !self.by_key.contains_key(&(n.node_id as u64)));
        let there = vault.next();
        Ok(match there.filter(|n| n.name == name) {
            Some(n) => Some(n.node_id as u64),
            None => row(&|n| same(n, name)).or(there.map(|n| n.node_id as u64)),
        })
    }

    /// The tags that Finder shows for an item, where they are not the vault's.
    fn new_tags(&self) -> Result<HashMap<u64, Attrs>> {
        let mut now: HashMap<u64, Attrs> = HashMap::new();
        for k in &self.rows.cleared {
            now.insert(*k, Attrs::default());
        }
        for r in self
            .rows
            .rows
            .iter()
            .filter(|r| !r.deleted && r.kind == FILE)
        {
            let Some(of) = r.name.strip_prefix("._").filter(|n| !n.is_empty()) else {
                continue;
            };
            if let Some(x) = self.lookup(r.parent, of)?
                && let Ok(d) = std::fs::read(self.data(r.key))
                && let Some(a) = Attrs::from_apple_double(&d)
            {
                now.insert(x, a);
            }
        }
        now.retain(|k, a| {
            let had = (*k < OVERLAY_BASE).then(|| self.tags.get(&(*k as i64)));
            *a != had.flatten().cloned().unwrap_or_default()
        });
        Ok(now)
    }

    fn data(&self, key: u64) -> PathBuf {
        self.stage.join("data").join(key.to_string())
    }

    fn run(mut self) -> Result<Pending> {
        let mut tags = self.new_tags()?;
        let mut items = Vec::new();
        for r in &self.rows.rows {
            let size = self.files.remove(&r.key.to_string());
            let path = self.path(r)?;
            if path.split('/').any(is_macos_clutter) {
                continue;
            }
            let base = match r.key < OVERLAY_BASE {
                true => self.cat.node(r.key as i64)?,
                false => None,
            };
            let mut item = Item {
                path,
                what: What::New,
                size: 0,
                from: None,
                note: self.rows.why.get(&r.key).cloned(),
                copy: None,
            };
            if r.deleted {
                // One that the vault does not have any more is not a change.
                if let Some(n) = base.filter(|n| n.deleted_at.is_none()) {
                    item.path = self.cat.path_of(n.node_id)?;
                    item.what = What::Deleted;
                    items.push(item);
                }
                continue;
            }
            let tagged = tags.remove(&r.key);
            let mut source = Source {
                data: None,
                target: None,
                mode: r.mode,
                mtime: r.mtime,
                tags: tagged.clone().unwrap_or_else(|| {
                    let had = base.as_ref().and_then(|n| self.tags.get(&n.node_id));
                    had.cloned().unwrap_or_default()
                }),
            };
            if let Some(n) = &base
                && (n.parent_id != Some(r.parent as i64) || n.name != r.name)
            {
                item.from = Some(self.cat.path_of(n.node_id)?);
            }
            if r.kind == FILE && (r.staged || r.key >= OVERLAY_BASE) {
                item.what = match base {
                    Some(_) => What::Edited,
                    None => What::New,
                };
                match size {
                    Some(s) => {
                        item.size = s;
                        source.data = Some(self.data(r.key));
                        if s != r.size && item.note.is_none() {
                            item.note = Some(format!("{s} of its {} bytes are here", r.size));
                        }
                    }
                    None => item.note = Some("its contents are missing on this Mac".into()),
                }
                item.copy = size.is_some().then_some(source);
            } else if r.key >= OVERLAY_BASE || base.is_none() {
                item.what = if r.kind == LINK {
                    What::NewLink
                } else if r.kind == DIR {
                    What::NewFolder
                } else {
                    What::Moved
                };
                source.target = r.target.clone();
                item.copy = (r.kind == DIR || source.target.is_some()).then_some(source);
            } else {
                let n = base.as_ref().expect("checked");
                let details =
                    tagged.is_some() || r.mtime.0 != n.mtime || r.mode & 0o7777 != n.mode & 0o7777;
                item.what = match &item.from {
                    Some(_) => What::Moved,
                    // Finder looked at it and changed nothing.
                    None if !details && item.note.is_none() => continue,
                    None => What::Details,
                };
            }
            items.push(item);
        }
        // Tags of items that have no entry of their own.
        for k in tags.into_keys().filter(|k| *k < OVERLAY_BASE) {
            if let Some(n) = self.cat.node(k as i64)?.filter(|n| n.deleted_at.is_none())
                && n.node_type != NodeType::Symlink
            {
                items.push(Item {
                    path: self.cat.path_of(n.node_id)?,
                    what: What::Details,
                    size: 0,
                    from: None,
                    note: None,
                    copy: None,
                });
            }
        }
        let given_up = |name: &str| name.parse().is_ok_and(|k| self.rows.given_up.contains(&k));
        let left = std::mem::take(&mut self.files).into_iter();
        for (name, size) in left.filter(|(name, _)| !given_up(name)) {
            items.push(Item {
                path: format!("/{UNNAMED}/{name}"),
                what: What::Unnamed,
                size,
                from: None,
                note: Some("nothing says where it belongs".into()),
                copy: Some(Source {
                    data: Some(self.stage.join("data").join(name)),
                    target: None,
                    mode: 0o600,
                    mtime: (0, 0),
                    tags: Attrs::default(),
                }),
            });
        }
        // Most apps save by putting a new file in the place of the old one: that is one edit.
        let new: HashSet<String> = items
            .iter()
            .filter(|i| i.what == What::New)
            .map(|i| i.path.clone())
            .collect();
        let gone = |i: &Item| i.what == What::Deleted && new.contains(&i.path);
        let replaced: HashSet<String> = items
            .iter()
            .filter(|i| gone(i))
            .map(|i| i.path.clone())
            .collect();
        items.retain(|i| !gone(i));
        for i in items.iter_mut().filter(|i| i.what == What::New) {
            if replaced.contains(&i.path) {
                i.what = What::Edited;
            }
        }
        items.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(Pending {
            bytes: items.iter().map(|i| i.size).sum(),
            items,
        })
    }
}

impl Item {
    /// One line for the person.
    pub fn describe(&self) -> String {
        let bytes = |n: u64| match n {
            0 => "empty".to_string(),
            n => locktight_core::preflight::fmt_bytes(n),
        };
        let what = match self.what {
            What::New => format!("new file, {}", bytes(self.size)),
            What::Edited => format!("edited, {}", bytes(self.size)),
            What::NewFolder => "new folder".into(),
            What::NewLink => "new link".into(),
            What::Deleted => "deleted in Finder, still in the vault".into(),
            What::Moved => "moved or renamed".into(),
            What::Details => "new tags, date or permissions".into(),
            What::Unnamed => format!("contents without a name, {}", bytes(self.size)),
        };
        let from = self
            .from
            .as_ref()
            .map(|f| format!("; the vault has it as {f}"));
        let note = self.note.as_ref().map(|n| format!("; {n}"));
        format!(
            "{} ({what}{}{})",
            self.path,
            from.unwrap_or_default(),
            note.unwrap_or_default()
        )
    }
}

impl Pending {
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Copy every file, folder and link to `dest`, which must be new or empty, and check each
    /// copy. Changes that have no contents are written to a list there. Returns how many files.
    pub fn save_to(&self, dest: &Path, vault_dir: &Path) -> Result<usize> {
        let (dest, near) = new_folder(dest, vault_dir)?;
        check_restore_room(&near, self.bytes)?;
        let mut root = DestRoot::open(&dest)?;
        let mut files = 0;
        for i in &self.items {
            let Some(c) = &i.copy else {
                continue;
            };
            let rel = PathBuf::from(i.path.trim_start_matches('/'));
            if rel.as_os_str().is_empty()
                || !rel.components().all(|c| matches!(c, Component::Normal(_)))
            {
                return Err(Error::Invalid(format!("{} is not a usable name", i.path)));
            }
            if let Some(data) = &c.data {
                files += 1;
                copy_checked(&mut root, &rel, data, c)?;
            } else if let Some(t) = &c.target {
                root.symlink(&rel, OsStr::new(t), false)?;
            } else {
                root.mkdirs(&rel)?;
            }
        }
        let mut text = String::from(
            "These changes were made in Finder and never uploaded to the LockTight vault.\n\
             The files and folders among them are next to this list.\n\n",
        );
        for i in &self.items {
            text.push_str(&i.describe());
            text.push('\n');
        }
        let list = Path::new(LIST_NAME);
        let t = root.create_temp(list)?;
        t.file().write_all(text.as_bytes())?;
        let sha = Sha512::digest(text.as_bytes());
        t.publish(
            Some(&sha),
            0o600,
            SystemTime::now(),
            &Attrs::default(),
            false,
        )?;
        std::fs::File::open(&dest)?.sync_all()?;
        Ok(files)
    }
}

/// The full path of `dest`, and the last part of it that is there already. An error if it is not
/// a new or an empty folder outside the vault's own.
pub(crate) fn new_folder(dest: &Path, vault_dir: &Path) -> Result<(PathBuf, PathBuf)> {
    let dest = std::path::absolute(dest)?;
    if std::fs::symlink_metadata(&dest).is_ok() && std::fs::read_dir(&dest)?.next().is_some() {
        return Err(Error::Invalid(format!(
            "{} is not empty; choose a new or an empty folder",
            dest.display()
        )));
    }
    let mut near = dest.as_path();
    while !near.exists()
        && let Some(p) = near.parent()
    {
        near = p;
    }
    if near.canonicalize()?.starts_with(vault_dir.canonicalize()?) {
        return Err(Error::Invalid(format!(
            "{} is inside the vault's own folder, which is deleted with it",
            dest.display()
        )));
    }
    let near = near.to_path_buf();
    Ok((dest, near))
}

/// Copy `data` to `rel` and read the copy back: it must be what was read here.
fn copy_checked(root: &mut DestRoot, rel: &Path, data: &Path, c: &Source) -> Result<()> {
    let mut from = std::fs::File::open(data)?;
    let t = root.create_temp(rel)?;
    let mut h = Sha512::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = from.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        t.file().write_all(&buf[..n])?;
    }
    let (s, ns) = c.mtime;
    let mtime = u64::try_from(s)
        .ok()
        .filter(|s| *s > 0)
        .and_then(|s| SystemTime::UNIX_EPOCH.checked_add(Duration::new(s, ns.min(999_999_999))))
        .unwrap_or_else(SystemTime::now);
    // The person must be able to open it, whatever the staged permissions were.
    t.publish(Some(&h.finalize()), c.mode | 0o600, mtime, &c.tags, false)
}
