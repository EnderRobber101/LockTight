//! Random use of the Finder folder.
//!
//! Files and folders are created, saved, partly overwritten, cut, moved, replaced and deleted at
//! random, and uploaded now and then. Uploads are cut off at a random point, run while files are
//! still being changed, and are forgotten by this Mac (the power fails right after them). The
//! vault's process is ended at any moment, and another Mac changes the vault now and then, also when
//! this one has a version of it that was not finished. After every step the folder must show exactly what a
//! simple model says, byte for byte, and after every complete upload the vault must hold the same.
//! The number of the last change, which automatic uploads go by, has to go up with every change that
//! an upload would take, and must not with what macOS does for itself.
//!
//! Reproduce a failure with:
//!   CHAOS_SEED=<seed> CHAOS_OPS=<n> cargo test -p locktight-mount --test chaos_mount mount_seed_1 -- --nocapture
//! and with `full_mac_1` for one in which another program fills this Mac's disk now and then.

use locktight_core::backend::faulty::FaultyBackend;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::catalog::{NodeType, ROOT_ID};
use locktight_core::crypto::KdfParams;
use locktight_core::error::Error;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::lease::Lease;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::fs::{MountFs, Waiting};
use locktight_mount::mount::{
    CommitReport, MountOptions, build_fs, commit_staged, preview, refresh,
};
use locktight_mount::stage::Row;
use nfsserve::nfs::{filename3, ftype3, nfsstat3, sattr3, set_size3};
use rand::rngs::StdRng;
use rand::{Rng, RngExt, SeedableRng};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[path = "../../locktight-core/tests/one_key/mod.rs"]
mod one_key;
#[path = "../../locktight-core/tests/small_disk/mod.rs"]
mod small_disk;
use small_disk::SmallDisk;

#[derive(Clone, PartialEq, Eq)]
enum Node {
    Dir,
    File(Vec<u8>),
    Link(String),
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Node::Dir => write!(f, "folder"),
            Node::Link(t) => write!(f, "link to {t}"),
            Node::File(d) => write!(
                f,
                "file of {} bytes ({})",
                d.len(),
                hex::encode(&locktight_core::crypto::sha256(d)[..4])
            ),
        }
    }
}

/// What the folder should show. Paths begin with `/`; the top folder itself is not listed.
type Model = BTreeMap<String, Node>;

const NAMES: [&str; 9] = [
    "a.txt",
    "b.txt",
    "c.pdf",
    "d",
    "e",
    "f",
    "Grüße.txt",
    ".DS_Store",
    "g h",
];
const PW: &[u8] = b"chaos passphrase";
const PLENTY: u64 = 20 << 30;

fn n(s: &str) -> filename3 {
    s.as_bytes().to_vec().into()
}

fn split(path: &str) -> (&str, &str) {
    let i = path.rfind('/').unwrap();
    (&path[..i], &path[i + 1..])
}

fn under(path: &str, dir: &str) -> bool {
    path.len() > dir.len() && path.starts_with(dir) && path.as_bytes()[dir.len()] == b'/'
}

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        slice_size: 128 * 1024,
        ..Default::default()
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let to = to.join(e.file_name());
        match e.file_type().unwrap().is_dir() {
            true => copy_dir(&e.path(), &to),
            false => drop(std::fs::copy(e.path(), to).unwrap()),
        }
    }
}

async fn ino(fs: &MountFs, path: &str) -> Result<u64, nfsstat3> {
    let mut i = 1;
    for p in path.split('/').filter(|x| !x.is_empty()) {
        i = fs.op_lookup(i, &n(p)).await?;
    }
    Ok(i)
}

/// An upload that ended without room on this Mac's disk is noted as soon as there is some.
async fn note_last_upload(v: &mut Vault, fs: &MountFs) -> Result<(), Error> {
    if fs.st.lock().unwrap().unnoted.is_some() {
        refresh(v, fs, false).await?;
    }
    Ok(())
}

/// macOS asks again when it is told to wait.
macro_rules! asking {
    ($e:expr) => {{
        let mut tries = 0;
        loop {
            match $e.await {
                Err(nfsstat3::NFS3ERR_JUKEBOX) if tries < 200 => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                r => break r,
            }
        }
    }};
}

/// Everything the folder shows, read in pages of random size.
async fn view(fs: &MountFs, page: usize) -> Result<Model, String> {
    let mut out = Model::new();
    let mut todo = vec![(1u64, String::new())];
    while let Some((dir, at)) = todo.pop() {
        let mut after = 0;
        loop {
            let l = fs.op_readdir(dir, after, page).await.unwrap();
            for e in &l.entries {
                after = e.fileid;
                let path = format!("{at}/{}", std::str::from_utf8(&e.name.0).unwrap());
                let node = match e.attr.ftype {
                    ftype3::NF3DIR => {
                        todo.push((e.fileid, path.clone()));
                        Node::Dir
                    }
                    ftype3::NF3LNK => {
                        let t = fs.op_readlink(e.fileid).await.unwrap();
                        Node::Link(String::from_utf8(t.0).unwrap())
                    }
                    _ => {
                        let r = fs.op_read(e.fileid, 0, 4 << 20).await;
                        let data = r.map_err(|x| format!("read {path}: {x:?}"))?.0;
                        if data.len() as u64 != e.attr.size {
                            return Err(format!(
                                "{path} has {} bytes, and its size is {}",
                                data.len(),
                                e.attr.size
                            ));
                        }
                        Node::File(data)
                    }
                };
                if out.insert(path.clone(), node).is_some() {
                    return Err(format!("{path} is there twice"));
                }
            }
            if l.end {
                break;
            }
        }
    }
    Ok(out)
}

/// Everything the vault holds.
async fn stored(v: &mut Vault) -> Model {
    let cat = v.catalog_copy().unwrap();
    let mut out = Model::new();
    let mut todo = vec![(ROOT_ID, String::new())];
    while let Some((id, at)) = todo.pop() {
        for c in cat.children(id, false).unwrap() {
            let path = format!("{at}/{}", c.name);
            let node = match c.node_type {
                NodeType::Dir => {
                    todo.push((c.node_id, path.clone()));
                    Node::Dir
                }
                NodeType::Symlink => Node::Link(c.symlink_target.unwrap()),
                NodeType::File => Node::File(v.read_to_memory(&path).await.unwrap()),
            };
            out.insert(path, node);
        }
    }
    out
}

fn difference(got: &Model, want: &Model) -> Option<String> {
    let mut l = Vec::new();
    for (p, w) in want {
        match got.get(p) {
            None => l.push(format!("{p} is missing, should be {w:?}")),
            Some(g) if g != w => l.push(format!("{p} is {g:?}, should be {w:?}")),
            _ => {}
        }
    }
    for (p, g) in got {
        if !want.contains_key(p) {
            l.push(format!("{p} should not be there ({g:?})"));
        }
    }
    (!l.is_empty()).then(|| l.join("\n  "))
}

/// macOS helper files stay on the Mac.
fn uploaded(m: &Model) -> Model {
    m.iter()
        .filter(|(p, _)| split(p).1 != ".DS_Store")
        .map(|(p, x)| (p.clone(), x.clone()))
        .collect()
}

/// The person at the Mac.
struct Hand {
    rng: StdRng,
    model: Model,
    /// Files with changes that no program has asked to be put on the disk yet (`COMMIT`), also
    /// with one that was refused for lack of room.
    loose: BTreeSet<String>,
    log: Vec<String>,
    /// This Mac's disk is nearly full, so anything can be refused for that.
    tight: bool,
    refused: u32,
}

impl Hand {
    fn bytes(&mut self) -> Vec<u8> {
        let len = match self.rng.random_range(0..10) {
            0 => 0,
            1..6 => self.rng.random_range(1..3000),
            6..9 => self.rng.random_range(3000..90_000),
            _ => self.rng.random_range(90_000..400_000),
        };
        let mut d = vec![0; len];
        self.rng.fill_bytes(&mut d);
        d
    }

    fn pick(&mut self, what: impl Fn(&Node) -> bool) -> Option<String> {
        let l: Vec<&String> = self
            .model
            .iter()
            .filter(|(_, x)| what(x))
            .map(|(p, _)| p)
            .collect();
        (!l.is_empty()).then(|| l[self.rng.random_range(0..l.len())].clone())
    }

    /// A place in a folder that is there, taken or not.
    fn place(&mut self) -> String {
        let dir = match self.rng.random_bool(0.35) {
            true => String::new(),
            false => self.pick(|x| *x == Node::Dir).unwrap_or_default(),
        };
        let name = NAMES[self.rng.random_range(0..NAMES.len())];
        // Folders in folders in folders are enough.
        let dir = match dir.matches('/').count() > 4 {
            true => String::new(),
            false => dir,
        };
        format!("{dir}/{name}")
    }

    fn children(&self, dir: &str) -> usize {
        self.model.keys().filter(|p| under(p, dir)).count()
    }

    /// One change, checked against what a Mac's own disk would answer.
    async fn act(&mut self, fs: &MountFs) {
        let which = self.rng.random_range(0..100);
        match which {
            0..28 => self.save(fs).await,
            28..40 => self.write_part(fs).await,
            40..48 => self.resize(fs).await,
            48..58 => self.mkdir(fs).await,
            58..62 => self.link(fs).await,
            62..76 => self.remove(fs).await,
            _ => self.rename(fs).await,
        }
    }

    /// Says if it was done.
    fn answered(&mut self, what: String, ok: bool, r: Result<(), nfsstat3>) -> bool {
        if self.no_room(&r) {
            self.log.push(format!("{what} (no room)"));
            return false;
        }
        self.log
            .push(format!("{what}{}", if ok { "" } else { " (refused)" }));
        if r.is_ok() != ok {
            panic!(
                "{what}: should be {}, got {r:?}\n{}",
                if ok { "done" } else { "refused" },
                self.said()
            );
        }
        ok
    }

    fn no_room<T>(&mut self, r: &Result<T, nfsstat3>) -> bool {
        let full = self.tight && matches!(r, Err(nfsstat3::NFS3ERR_NOSPC));
        self.refused += full as u32;
        full
    }

    /// A write was refused because the disk is full. A part of it may have been done: every byte
    /// has to be the one from before or the new one.
    async fn half_done(&mut self, fs: &MountFs, id: u64, path: &str, before: &[u8], new: &[u8]) {
        let (now, end) = asking!(fs.op_read(id, 0, 4 << 20)).unwrap();
        let at = |d: &[u8], i: usize| d.get(i).copied().unwrap_or(0);
        let wrong = (0..now.len()).find(|&i| now[i] != at(before, i) && now[i] != at(new, i));
        let lens = before.len().min(new.len())..=before.len().max(new.len());
        if !end || wrong.is_some() || !lens.contains(&now.len()) {
            panic!(
                "{path} is wrong after a write that had no room: {} bytes, {} before, {} asked for, \
                 the first wrong one at {wrong:?}\n{}",
                now.len(),
                before.len(),
                new.len(),
                self.said()
            );
        }
        self.log
            .push(format!("   no room, and {path} has {} bytes", now.len()));
        self.model.insert(path.to_string(), Node::File(now));
        self.loose.insert(path.to_string());
    }

    fn said(&self) -> String {
        let all = std::env::var_os("CHAOS_LOG").is_some();
        let from = self
            .log
            .len()
            .saturating_sub(if all { usize::MAX } else { 60 });
        self.log[from..].join("\n")
    }

    async fn save(&mut self, fs: &MountFs) {
        let path = self.place();
        let (dir, name) = split(&path);
        let data = self.bytes();
        let d = self.find(fs, dir).await;
        let empty = sattr3 {
            size: set_size3::size(0),
            ..Default::default()
        };
        let ok = matches!(self.model.get(&path), None | Some(Node::File(_)));
        let r = asking!(fs.op_create(d, &n(name), Some(empty)));
        let what = format!("save {path} ({} bytes)", data.len());
        let id = r.as_ref().map(|x| x.0).unwrap_or(0);
        if !self.answered(what, ok, r.map(|_| ())) {
            if ok && self.model.contains_key(&path) {
                self.loose.insert(path);
            }
            return;
        }
        // In pieces, in any order.
        let piece = self.rng.random_range(1000..200_000);
        let mut at: Vec<usize> = (0..data.len()).step_by(piece).collect();
        if self.rng.random_bool(0.3) {
            at.reverse();
        }
        for i in at {
            let to = (i + piece).min(data.len());
            let r = asking!(fs.op_write(id, i as u64, &data[i..to]));
            if self.no_room(&r) {
                return self.half_done(fs, id, &path, &[], &data).await;
            }
            r.unwrap();
        }
        self.model.insert(path.clone(), Node::File(data));
        self.written(fs, id, path, 0.8).await;
    }

    async fn write_part(&mut self, fs: &MountFs) {
        let Some(path) = self.pick(|x| matches!(x, Node::File(_))) else {
            return;
        };
        let mut data = self.bytes();
        data.truncate(50_000);
        if data.is_empty() {
            return;
        }
        let Some(Node::File(old)) = self.model.get_mut(&path) else {
            unreachable!()
        };
        let before = old.clone();
        // Sometimes past the end: the gap is filled with zeros.
        let at = self.rng.random_range(0..=old.len() + 2000);
        if old.len() < at + data.len() {
            old.resize(at + data.len(), 0);
        }
        old[at..at + data.len()].copy_from_slice(&data);
        let id = self.find(fs, &path).await;
        let r = asking!(fs.op_write(id, at as u64, &data));
        let what = format!("write {} bytes at {at} of {path}", data.len());
        if !self.answered(what, true, r.map(|_| ())) {
            let Some(Node::File(new)) = self.model.get(&path).cloned() else {
                unreachable!()
            };
            return self.half_done(fs, id, &path, &before, &new).await;
        }
        self.written(fs, id, path, 0.5).await;
    }

    /// The number of an item that is there.
    async fn find(&self, fs: &MountFs, path: &str) -> u64 {
        match ino(fs, path).await {
            Ok(i) => i,
            Err(e) => {
                let again = ino(fs, path).await;
                panic!(
                    "{path} is not found: {e:?}, and then {again:?}\n{}",
                    self.log.join("\n")
                )
            }
        }
    }

    /// Most programs close a file after they wrote to it.
    async fn written(&mut self, fs: &MountFs, id: u64, path: String, closes: f64) {
        let mut closed = self.rng.random_bool(closes);
        if closed {
            let r = asking!(fs.op_commit(id));
            closed = !self.no_room(&r);
            if closed {
                r.unwrap();
            }
        }
        if closed {
            self.loose.remove(&path);
        } else {
            self.log.push(format!("   {path} is still open"));
            self.loose.insert(path);
        }
    }

    async fn resize(&mut self, fs: &MountFs) {
        let Some(path) = self.pick(|x| matches!(x, Node::File(_))) else {
            return;
        };
        let Some(Node::File(old)) = self.model.get_mut(&path) else {
            unreachable!()
        };
        let to = match self.rng.random_range(0..3) {
            0 => 0,
            1 => self.rng.random_range(0..=old.len()),
            _ => old.len() + self.rng.random_range(0..5000),
        };
        let before = old.clone();
        old.resize(to, 0);
        let id = self.find(fs, &path).await;
        let size = sattr3 {
            size: set_size3::size(to as u64),
            ..Default::default()
        };
        let r = asking!(fs.op_setattr(id, size));
        if !self.answered(format!("make {path} {to} bytes long"), true, r.map(|_| ())) {
            self.model.insert(path.clone(), Node::File(before));
            self.loose.insert(path);
            return;
        }
        self.written(fs, id, path, 0.5).await;
    }

    async fn mkdir(&mut self, fs: &MountFs) {
        let path = self.place();
        let (dir, name) = split(&path);
        let d = self.find(fs, dir).await;
        // Nobody has a folder with that name.
        if name == ".DS_Store" {
            return;
        }
        let ok = !self.model.contains_key(&path);
        let r = asking!(fs.op_mkdir(d, &n(name)));
        if self.answered(format!("mkdir {path}"), ok, r.map(|_| ())) {
            self.model.insert(path, Node::Dir);
        }
    }

    async fn link(&mut self, fs: &MountFs) {
        let path = self.place();
        let (dir, name) = split(&path);
        if name == ".DS_Store" {
            return;
        }
        let d = self.find(fs, dir).await;
        let to = format!("to/{}", self.rng.random_range(0..1000));
        let ok = !self.model.contains_key(&path);
        let r = asking!(fs.op_symlink(d, &n(name), &to.as_bytes().to_vec().into()));
        if self.answered(format!("link {path}"), ok, r.map(|_| ())) {
            self.model.insert(path, Node::Link(to));
        }
    }

    async fn remove(&mut self, fs: &MountFs) {
        let Some(path) = self.pick(|_| true) else {
            return;
        };
        // Now and then with all that is in it, the way Finder does it: from the inside out.
        if self.rng.random_bool(0.3) {
            let inside: Vec<String> = self
                .model
                .keys()
                .filter(|p| under(p, &path))
                .rev()
                .cloned()
                .collect();
            for p in inside {
                if !self.remove_one(fs, p).await {
                    return;
                }
            }
        }
        self.remove_one(fs, path).await;
    }

    async fn remove_one(&mut self, fs: &MountFs, path: String) -> bool {
        let (dir, name) = split(&path);
        let ok = self.children(&path) == 0;
        let d = self.find(fs, dir).await;
        let r = asking!(fs.op_remove(d, &n(name)));
        let done = self.answered(format!("remove {path}"), ok, r);
        if done {
            self.model.remove(&path);
            self.loose.remove(&path);
        }
        done
    }

    async fn rename(&mut self, fs: &MountFs) {
        let Some(from) = self.pick(|_| true) else {
            return;
        };
        let to = match self.rng.random_bool(0.4) {
            true => self.pick(|_| true).unwrap(),
            false => self.place(),
        };
        let clutter = |p: &str| split(p).1 == ".DS_Store";
        let is_dir = self.model[&from] == Node::Dir;
        // What happens to a stored file under such a name has tests of its own (`chaos_found.rs`).
        if clutter(&to) && !clutter(&from) {
            return;
        }
        let ok = from == to
            || !(is_dir && under(&to, &from))
                && match self.model.get(&to) {
                    None => true,
                    Some(Node::Dir) => is_dir && self.children(&to) == 0,
                    Some(_) => !is_dir,
                };
        let (fd, fname) = split(&from);
        let (td, tname) = split(&to);
        let (a, b) = (self.find(fs, fd).await, self.find(fs, td).await);
        let r = asking!(fs.op_rename(a, &n(fname), b, &n(tname)));
        if self.answered(format!("move {from} to {to}"), ok, r) && from != to {
            self.model.remove(&to);
            self.loose.remove(&to);
            self.moved(&from, Some(&to));
        }
    }

    /// `from` and all that is in it is at `to` now, or nowhere.
    fn moved(&mut self, from: &str, to: Option<&str>) {
        let moved: Vec<String> = self
            .model
            .keys()
            .filter(|p| *p == from || under(p, from))
            .cloned()
            .collect();
        for p in moved {
            let x = self.model.remove(&p).unwrap();
            let loose = self.loose.remove(&p);
            if let Some(to) = to {
                let new = format!("{to}{}", &p[from.len()..]);
                if loose {
                    self.loose.insert(new.clone());
                }
                self.model.insert(new, x);
            }
        }
    }

    /// Another Mac saves a file.
    async fn their_file(&mut self, v: &mut Vault, root: &Path, path: &str) {
        let data = self.bytes();
        let f = root.join("theirs");
        std::fs::write(&f, &data).unwrap();
        let plan = v.plan_put_files(&[(f, path.to_string())], "test").unwrap();
        v.execute_put(plan).await.unwrap();
        self.model.insert(path.to_string(), Node::File(data));
    }
}

struct World {
    disk: Option<SmallDisk>,
    seed: u64,
    root: PathBuf,
    /// The folder with LockTight's own files, and what has to be on the same disk.
    near: PathBuf,
    home: Home,
    id: [u8; 16],
    faulty: Arc<FaultyBackend>,
    backend: DynBackend,
    seen: Arc<one_key::Seen>,
    words: String,
    vault: Option<Vault>,
    other: Option<Vault>,
    theirs: u32,
    dropped: u32,
    folders: u32,
    fs: Option<Arc<MountFs>>,
    hand: Hand,
    uploads: u32,
    cut: u32,
    ended: u32,
    damaged: usize,
    forgotten: u32,
    lists: u32,
    lost: u32,
}

impl World {
    async fn new(seed: u64, root: &Path, tight: bool) -> World {
        let drive = root.join("drive");
        let disk = tight.then(|| SmallDisk::new(root, "small", 400));
        let near = disk.as_ref().map_or(root, |d| d.path()).to_path_buf();
        let home = Home::new(near.join("home")).unwrap();
        let id = new_vault_id();
        let local: DynBackend = Arc::new(LocalBackend::new(&drive));
        let faulty = Arc::new(FaultyBackend::new(local, 0.0, seed | 1));
        let (backend, seen) = one_key::Watch::over(faulty.clone());
        let (mut vault, words) = Vault::create(
            &home,
            BackendSpec::Local { path: drive },
            backend.clone(),
            id,
            PW,
            Geometry::new(256 * 1024).unwrap(),
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        vault.confirm_recovery_kit(&words.to_words()).await.unwrap();
        faulty.set_transient_rate(0.02);
        let mut w = World {
            disk,
            seed,
            root: root.to_path_buf(),
            near,
            home,
            id,
            faulty,
            backend,
            seen,
            words: words.to_words().to_string(),
            vault: Some(vault),
            other: None,
            theirs: 0,
            dropped: 0,
            folders: 0,
            fs: None,
            hand: Hand {
                rng: StdRng::seed_from_u64(seed),
                model: Model::new(),
                loose: BTreeSet::new(),
                log: Vec::new(),
                tight: false,
                refused: 0,
            },
            uploads: 0,
            cut: 0,
            ended: 0,
            damaged: 0,
            forgotten: 0,
            lists: 0,
            lost: 0,
        };
        w.show().await;
        w
    }

    fn fs(&self) -> Arc<MountFs> {
        self.fs.clone().unwrap()
    }

    fn stage(&self) -> PathBuf {
        self.vault.as_ref().unwrap().dir().join("stage")
    }

    async fn show(&mut self) {
        self.try_show().await.unwrap();
    }

    async fn try_show(&mut self) -> Result<(), Error> {
        let opts = MountOptions {
            mountpoint: self.root.join("unused"),
            ssd_cap: 1 << 30,
            ram_cap: 16 << 20,
            speed: locktight_mount::speed::Speed::Normal,
            zip_folders: false,
            nobrowse: true,
        };
        let fs = build_fs(self.vault.as_mut().unwrap(), &opts).await?;
        fs.ask_about_writers(Arc::new(|| Ok(HashMap::new())));
        if self.disk.is_some() {
            // LockTight leaves 1 GiB of this Mac's disk alone, which is more than there is.
            fs.pretend_free(Some(PLENTY));
        }
        self.fs = Some(fs);
        Ok(())
    }

    fn fail(&self, why: &str) -> ! {
        if std::env::var_os("CHAOS_LOG").is_some() {
            println!("{}", self.state());
        }
        panic!(
            "seed {}: {why}\nlast steps:\n{}",
            self.seed,
            self.hand.said()
        );
    }

    /// The vault's process ends without a word, with `stage` as it is on the disk at `kept`.
    /// What waits and what the vault has, for the log of a failure.
    fn state(&self) -> String {
        let fs = self.fs();
        let st = fs.st.lock().unwrap();
        let mut l = Vec::new();
        for r in st.ov.rows() {
            l.push(format!(
                "row {} {:?} in {}, {:?} staged {} deleted {} version {}, now {:?}, {:?}, {:?}",
                r.key,
                r.name,
                r.parent,
                r.kind,
                r.staged,
                r.deleted,
                r.version,
                st.path_of(r.key),
                st.ov.base_uid(r.key),
                st.ov.attached(r.key)
            ));
        }
        let mut todo = vec![(ROOT_ID, String::new())];
        while let Some((id, at)) = todo.pop() {
            for c in st.cat.children(id, true).unwrap() {
                let path = format!("{at}/{}", c.name);
                l.push(format!(
                    "vault {} {path}, {} bytes, deleted {:?}, now {:?}, {:?}",
                    c.node_id,
                    c.size_bytes,
                    c.deleted_at,
                    st.path_of(c.node_id as u64),
                    st.cat.uid_of(c.node_id).unwrap()
                ));
                if c.node_type == NodeType::Dir {
                    todo.push((c.node_id, path));
                }
            }
        }
        l.join("\n")
    }

    async fn end(&mut self, kept: Option<PathBuf>) {
        self.end_and(kept, |_| ()).await;
    }

    /// `then` gets the vault's folder on this Mac when nobody has it open.
    async fn end_and(&mut self, kept: Option<PathBuf>, then: impl FnOnce(&Path)) {
        let stage = self.stage();
        let kept = kept.unwrap_or_else(|| {
            let kept = self.near.join("kept");
            let _ = std::fs::remove_dir_all(&kept);
            copy_dir(&stage, &kept);
            kept
        });
        self.fs = None;
        self.vault = None;
        std::fs::remove_dir_all(&stage).unwrap();
        std::fs::rename(&kept, &stage).unwrap();
        then(stage.parent().unwrap());
        self.vault = Some(
            Vault::unlock(&self.home, self.id, self.backend.clone(), PW, settings())
                .await
                .unwrap(),
        );
        self.show().await;
        self.look_at_what_is_held();
    }

    /// Files that were not on the disk for good wait for the person, who looks at them and keeps
    /// them here. No other file may be held back. While the disk is full even that can be refused,
    /// and then this says so.
    fn look_at_what_is_held(&mut self) -> bool {
        let tight = self.hand.tight;
        let full = |r: &Result<(), Error>| tight && r.as_ref().is_err_and(|e| e.is_disk_full());
        let fs = self.fs();
        let held: Vec<(Option<String>, String)> = {
            let st = fs.st.lock().unwrap();
            let l = st.ov.incomplete();
            l.iter()
                .map(|(k, why)| (st.path_of(*k), why.clone()))
                .collect()
        };
        for (path, why) in held {
            match path {
                Some(p) if self.hand.loose.contains(&p) => {
                    let r = fs.keep_incomplete(&p).map(drop);
                    if full(&r) {
                        self.hand.log.push(format!("   no room to keep {p}"));
                        return false;
                    }
                    r.unwrap();
                    self.hand.log.push(format!("   kept {p}"));
                }
                p => self.fail(&format!("{p:?} is held back: {why}")),
            }
        }
        match fs.settle_all() {
            Ok(()) => self.hand.loose.clear(),
            Err(e) if e.is_disk_full() => {}
            Err(e) => self.fail(&format!("not on the disk for good: {e} ({e:?})")),
        }
        true
    }

    /// The same, and the list of what waits is damaged. It has a second copy.
    async fn end_damaged(&mut self) {
        let fs = self.fs();
        fs.st.lock().unwrap().ov.make_durable().unwrap();
        fs.keep_copy(true);
        drop(fs);
        let kept = self.near.join("kept");
        let _ = std::fs::remove_dir_all(&kept);
        copy_dir(&self.stage(), &kept);
        let (list, journal) = (kept.join("stage.db"), kept.join("stage.db-wal"));
        let how = self.hand.rng.random_range(0..5);
        let mut hurt = |p: &Path| {
            let mut b = std::fs::read(p).unwrap_or_default();
            if b.is_empty() {
                return;
            }
            let at = self.hand.rng.random_range(0..b.len());
            match how {
                0 => b.clear(),
                1 => b.truncate(at),
                2 => b[at..].iter_mut().take(4096).for_each(|x| *x = 0),
                _ => b[at] ^= 1 << (at % 8),
            }
            std::fs::write(p, b).unwrap();
        };
        hurt(&list);
        hurt(&journal);
        self.hand.log.push(format!(
            "   the process ended, and the list is damaged ({how})"
        ));
        self.end(Some(kept)).await;
        let fs = self.fs();
        let mut st = fs.st.lock().unwrap();
        self.damaged += !st.ov.notes().is_empty() as usize;
        st.ov.clear_notes().unwrap();
    }

    /// The same, and this Mac's copies of the vault's file list are damaged, one or all. Changes
    /// that were uploaded with a version which only they had wait again.
    async fn end_list_damaged(&mut self) {
        let unfinished = !self.vault.as_ref().unwrap().is_published();
        let from = self.hand.rng.random_range(0..3);
        let files = &["snapshot.last", "snapshot.next", "catalog.db"][from..];
        let how: Vec<u8> = files.iter().map(|_| self.hand.rng.random()).collect();
        self.hand.log.push(format!(
            "   the process ended, and {files:?} are damaged {how:?}, unfinished: {unfinished}"
        ));
        self.end_and(None, |dir| {
            for (f, how) in files.iter().zip(how) {
                let Ok(mut b) = std::fs::read(dir.join(f)) else {
                    continue;
                };
                let at = b.len() * how as usize / 256;
                match how % 4 {
                    0 => b.clear(),
                    1 => b.truncate(at),
                    2 => b[at..].iter_mut().take(4096).for_each(|x| *x = 0),
                    _ => b[at] ^= 1 << (at % 8),
                }
                std::fs::write(dir.join(f), b).unwrap();
                if *f == "catalog.db" {
                    let _ = std::fs::remove_file(dir.join("catalog.db-wal"));
                    let _ = std::fs::remove_file(dir.join("catalog.db-shm"));
                }
            }
        })
        .await;
        let fs = self.fs();
        let mut st = fs.st.lock().unwrap();
        self.lost += (unfinished && self.vault.as_ref().unwrap().is_published()) as u32;
        self.lists += !st.ov.notes().is_empty() as u32;
        st.ov.clear_notes().unwrap();
    }

    async fn check(&mut self) {
        let page = self.hand.rng.random_range(1..40);
        let got = match view(&self.fs(), page).await {
            Ok(m) => m,
            Err(e) => {
                let held = self.fs().st.lock().unwrap().ov.incomplete().clone();
                self.fail(&format!("{e}; held back: {held:?}"))
            }
        };
        if let Some(d) = difference(&got, &self.hand.model) {
            self.fail(&format!("the folder is wrong:\n  {d}"));
        }
    }

    async fn check_vault(&mut self) {
        let got = stored(self.vault.as_mut().unwrap()).await;
        if let Some(d) = difference(&got, &uploaded(&self.hand.model)) {
            self.fail(&format!("the vault is wrong:\n  {d}"));
        }
    }

    fn waiting(&self) -> Waiting {
        self.fs().st.lock().unwrap().waiting()
    }

    /// Items of the vault that have one of macOS's names on this Mac. They stay in the vault until
    /// they are deleted or something else takes their place there, which is a change.
    fn hidden(&self) -> usize {
        let fs = self.fs();
        let st = fs.st.lock().unwrap();
        let hidden = |r: &&Row| r.is_base() && !r.deleted && st.local_only(r.key);
        st.ov.rows().filter(hidden).count()
    }

    /// The folder was `was`, with `before` waiting, and then the person did one thing.
    fn check_number(&mut self, was: &Model, before: Waiting, hidden: usize, said: usize) {
        let now = self.waiting();
        let (old, new) = (uploaded(was), uploaded(&self.hand.model));
        let is_new = |p: &str| new.get(p).is_some_and(|x| old.get(p) != Some(x));
        if now.last_change <= before.last_change && new.keys().any(|p| is_new(p)) {
            // Then it was put back to where the vault has it, and there is nothing to upload. What
            // is in a folder that was put back has not changed itself.
            let c = preview(&self.fs()).unwrap().changes;
            let mut all: Vec<String> = c.renamed.into_iter().map(|r| r.to).collect();
            all.extend(c.added.into_iter().map(|f| f.path));
            all.extend(c.overwritten.into_iter().map(|f| f.path));
            all.extend(c.dirs_created);
            all.retain(|p| is_new(p) && !is_new(split(p).0));
            if !all.is_empty() {
                self.fail(&format!(
                    "{all:?} changed, and the number of the last change does not say so: \
                     {before:?}, then {now:?}"
                ));
            }
        }
        // Whatever takes a name of macOS's stays on this Mac.
        let to_vault = |l: &String| l.starts_with("move") && !l.ends_with(".DS_Store");
        if old == new
            && *was != self.hand.model
            && !self.hand.log[said..].iter().any(to_vault)
            && (hidden, self.hidden()) == (0, 0)
            && now
                != (Waiting {
                    local: now.local,
                    ..before
                })
        {
            self.fail(&format!(
                "a file of macOS's counts as a change: {before:?}, then {now:?}"
            ));
        }
        if (now.items == 0) != (now.last_change == 0) {
            self.fail(&format!("which change is waiting? {now:?}"));
        }
    }

    fn check_nothing_waits(&mut self) {
        let p = preview(&self.fs()).unwrap();
        if !p.is_empty() || !p.changes.incomplete.is_empty() {
            self.fail(&format!(
                "changes are left after an upload: {:?}",
                p.changes
            ));
        }
        let l = self.fs().st.lock().unwrap().ov.notes().to_vec();
        if !l.is_empty() {
            self.fail(&format!("notes: {l:?}"));
        }
        let w = self.waiting();
        if (w.items, w.last_change) != (0, 0) {
            self.fail(&format!("changes seem to be left after an upload: {w:?}"));
        }
    }

    /// Upload by hand, or on schedule. An upload that was cut off is finished first.
    async fn upload(&mut self, by_hand: bool) -> Result<CommitReport, Error> {
        let fs = self.fs();
        let v = self.vault.as_mut().unwrap();
        if !v.pending_work()?.is_empty() {
            let plan = v.plan_resume().await?;
            v.execute_resume(plan.token).await?;
            refresh(v, &fs, false).await?;
        }
        // The app does this before it shows a preview.
        note_last_upload(v, &fs).await?;
        let token = match by_hand {
            true => Some(preview(&fs)?.token),
            false => {
                fs.st.lock().unwrap().ov.pretend_quiet();
                None
            }
        };
        let work = self.root.join("work");
        commit_staged(v, fs, work, token, (!by_hand).then_some(5000)).await
    }

    async fn complete_upload(&mut self) {
        if let Err(e) = self.upload(true).await {
            self.fail(&format!("upload: {e}"));
        }
        self.uploads += 1;
        self.hand.log.push("   uploaded".into());
    }

    /// Another Mac becomes the vault's writer and changes files or folders that nothing was done to
    /// here. New files may wait in such a folder. Then this Mac is the writer again.
    async fn other_mac(&mut self) {
        let unfinished = !self.vault.as_ref().unwrap().is_published();
        let mine = self.vault.as_mut().unwrap();
        mine.release().await.unwrap();
        // If this Mac's process was ended, its lease has to run out first.
        let lease = Lease::acquire(
            self.backend.clone(),
            mine.lock_codec(),
            "test",
            900,
            Duration::ZERO,
            true,
            RetryPolicy::fast(),
        );
        lease.await.unwrap().release().await.unwrap();
        if self.other.is_none() {
            let home = Home::new(self.root.join("other")).unwrap();
            let v = Vault::recover(
                &home,
                BackendSpec::Local {
                    path: self.root.join("drive"),
                },
                self.backend.clone(),
                &self.words,
                PW,
                KdfParams::INSECURE_FAST,
                settings(),
            );
            self.other = Some(v.await.unwrap());
        }
        let v = self.other.as_mut().unwrap();
        let t = v.plan_takeover().await.unwrap();
        v.take_over_writer(t.token, true).await.unwrap();
        // Stored files that nothing was done to here, in folders that nothing was done to.
        let cat = v.catalog_copy().unwrap();
        let mut clean = Vec::new();
        // The same for folders, and whether nothing of this Mac waits in there.
        let mut dirs: Vec<(String, bool)> = Vec::new();
        {
            let fs = self.fs.as_ref().unwrap();
            let st = fs.st.lock().unwrap();
            let mut todo = vec![(ROOT_ID, String::new())];
            while let Some((id, at)) = todo.pop() {
                for c in cat.children(id, false).unwrap() {
                    let path = format!("{at}/{}", c.name);
                    if st.ov.get(c.node_id as u64).is_some()
                        || st.path_of(c.node_id as u64).is_none()
                    {
                        continue;
                    }
                    match c.node_type {
                        NodeType::Dir => {
                            let inside = |p: Option<String>| p.is_some_and(|p| under(&p, &path));
                            let quiet = !st.ov.rows().any(|r| {
                                inside(st.path_of(r.key))
                                    || r.is_base() && inside(cat.path_of(r.key as i64).ok())
                            });
                            dirs.push((path.clone(), quiet));
                            todo.push((c.node_id, path));
                        }
                        NodeType::File => clean.push(path),
                        NodeType::Symlink => {}
                    }
                }
            }
        }
        clean.sort();
        dirs.sort();
        let folder = match dirs.len() {
            n if n > 0 && self.hand.rng.random_bool(0.6) => {
                Some(dirs[self.hand.rng.random_range(0..n)].clone())
            }
            _ => None,
        };
        let path = match clean.len() {
            _ if folder.is_some() => String::new(),
            n if n > 0 && self.hand.rng.random_bool(0.6) => {
                clean[self.hand.rng.random_range(0..n)].clone()
            }
            _ => {
                self.theirs += 1;
                format!("/theirs {}.txt", self.theirs)
            }
        };
        let what = if let Some((dir, quiet)) = folder {
            self.theirs += 1;
            self.folders += 1;
            let name = format!("theirs {}", self.theirs);
            match self.hand.rng.random_range(0..4) {
                0 if quiet => {
                    let plan = v.plan_rm(std::slice::from_ref(&dir), true).unwrap();
                    v.execute_rm(plan).await.unwrap();
                    self.hand.moved(&dir, None);
                    format!("deletes the folder {dir}")
                }
                0 | 1 => {
                    let path = format!("{dir}/{name}.txt");
                    self.hand.their_file(v, &self.root, &path).await;
                    format!("saves {path}")
                }
                k => {
                    let to = format!("{}/{name}", split(&dir).0);
                    let plan = v.plan_mv(&dir, &to).unwrap();
                    v.execute_edit(plan).await.unwrap();
                    self.hand.moved(&dir, Some(&to));
                    if k == 2 {
                        format!("moves the folder {dir} to {to}")
                    } else {
                        self.hand.model.insert(dir.clone(), Node::Dir);
                        let path = format!("{dir}/{name}.txt");
                        self.hand.their_file(v, &self.root, &path).await;
                        format!("moves the folder {dir} to {to} and saves {path}")
                    }
                }
            }
        } else if clean.contains(&path) && self.hand.rng.random_bool(0.5) {
            let plan = v.plan_rm(std::slice::from_ref(&path), false).unwrap();
            v.execute_rm(plan).await.unwrap();
            self.hand.model.remove(&path);
            self.hand.loose.remove(&path);
            format!("deletes {path}")
        } else {
            self.hand.their_file(v, &self.root, &path).await;
            format!("saves {path}")
        };
        v.release().await.unwrap();
        self.dropped += unfinished as u32;
        self.hand.log.push(format!(
            "   another Mac {what}{}",
            if unfinished {
                ", and an unfinished version is dropped"
            } else {
                ""
            }
        ));
        if self.hand.rng.random_bool(0.4) {
            self.end(None).await;
            self.hand.log.push("   the process ended".into());
        }
        let fs = self.fs();
        let v = self.vault.as_mut().unwrap();
        let t = v.plan_takeover().await.unwrap();
        v.take_over_writer(t.token, true).await.unwrap();
        refresh(v, &fs, true).await.unwrap();
    }

    async fn upload_step(&mut self) {
        match self.hand.rng.random_range(0..10) {
            // Cut off somewhere.
            0..4 => {
                let at = self.hand.rng.random_range(0..60);
                let by_hand = self.hand.rng.random_bool(0.7);
                self.faulty.set_crash_after(Some(at));
                let r = self.upload(by_hand).await;
                let ended = self.hand.rng.random_bool(0.5);
                self.hand.log.push(format!(
                    "   upload with storage that fails after {at} calls: {}{}",
                    r.as_ref().map_or_else(|e| e.to_string(), |_| "done".into()),
                    if ended {
                        ", then the process ended"
                    } else {
                        ""
                    }
                ));
                self.cut += r.is_err() as u32;
                self.faulty.set_crash_after(None);
                if ended && self.hand.rng.random_bool(0.3) {
                    self.end_list_damaged().await;
                } else if ended {
                    self.end(None).await;
                }
            }
            // This Mac forgets it: the power fails before anything about it is on the disk.
            4 => {
                self.fs().settle_all().unwrap();
                self.hand.loose.clear();
                let kept = self.near.join("before");
                let _ = std::fs::remove_dir_all(&kept);
                copy_dir(&self.stage(), &kept);
                self.complete_upload().await;
                self.hand.log.push("   the folder forgot the upload".into());
                self.end(Some(kept)).await;
                self.forgotten += 1;
                self.check().await;
                // A file that was saved again with the contents it had may wait once more.
                let c = preview(&self.fs()).unwrap().changes;
                let again = c.overwritten.iter().all(|f| f.old_size == f.new_size);
                if !again
                    || c.added.len() + c.renamed.len() + c.deleted.len() + c.incomplete.len() > 0
                {
                    self.fail(&format!("not known as uploaded: {c:?}"));
                }
            }
            // While the person goes on.
            5..8 => {
                let fs = self.fs();
                let mut hand = std::mem::replace(
                    &mut self.hand,
                    Hand {
                        rng: StdRng::seed_from_u64(0),
                        model: Model::new(),
                        loose: BTreeSet::new(),
                        log: vec![],
                        tight: false,
                        refused: 0,
                    },
                );
                let more = hand.rng.random_range(1..25);
                hand.log.push("   upload begins".into());
                let person = tokio::spawn(async move {
                    for _ in 0..more {
                        hand.act(&fs).await;
                        let us = hand.rng.random_range(0..2500);
                        tokio::time::sleep(Duration::from_micros(us)).await;
                    }
                    hand
                });
                let by_hand = more % 2 == 0;
                let r = self.upload(by_hand).await;
                self.hand = person.await.unwrap();
                self.hand.log.push(format!(
                    "   upload ends: {}",
                    r.as_ref().map_or_else(|e| e.to_string(), |_| "done".into())
                ));
                match r {
                    // Everything was to go up, so what is left came later, and has to look like it.
                    Ok(done) if by_hand => {
                        let w = self.waiting();
                        if w.items > 0 && w.last_change <= done.last_change {
                            self.fail(&format!(
                                "{w:?} is left and seems dealt with by an upload that looked at \
                                 {}",
                                done.last_change
                            ));
                        }
                    }
                    // What a person approved may have changed by the time it goes up.
                    Ok(_) | Err(Error::Stale(_)) => {}
                    Err(e) => self.fail(&format!("upload: {e}")),
                }
            }
            _ => {
                self.complete_upload().await;
                self.check_vault().await;
                self.check_nothing_waits();
            }
        }
    }
}

impl World {
    /// Another program fills the disk with LockTight's own files for a while, up to 4 KiB to
    /// 4 MiB. Work goes on all the same.
    async fn full_disk(&mut self) {
        let left = 1u64 << self.hand.rng.random_range(12..23);
        self.disk.as_ref().unwrap().fill(left);
        let said = format!("   another program leaves {} KiB on the disk", left >> 10);
        self.hand.log.push(said);
        self.hand.tight = true;
        // LockTight sees it coming, or macOS says so in the middle of something.
        if self.hand.rng.random_bool(0.2) {
            self.hand.log.push("   LockTight knows it".into());
            self.fs().pretend_free(None);
        }
        let mut closed = false;
        for _ in 0..self.hand.rng.random_range(1..15) {
            // Nobody knows about an upload that could not be noted when the program ends then. What
            // was done to its files after it is in `full_disk.rs`.
            let noted = self.fs().st.lock().unwrap().unnoted.is_none();
            match self.hand.rng.random_range(0..12) {
                0 if noted => {
                    self.hand.log.push("   the process ended".into());
                    self.fs = None;
                    self.vault = None;
                    let b = self.backend.clone();
                    let r = match Vault::unlock(&self.home, self.id, b, PW, settings()).await {
                        Ok(v) => {
                            self.vault = Some(v);
                            self.try_show().await
                        }
                        Err(e) => Err(e),
                    };
                    if let Err(e) = r {
                        if !e.is_disk_full() {
                            self.fail(&format!("the vault does not open: {e} ({e:?})"));
                        }
                        self.hand.log.push(format!("   it does not open: {e}"));
                        closed = true;
                        break;
                    }
                    if !self.look_at_what_is_held() {
                        break;
                    }
                }
                1 | 2 => {
                    let by_hand = self.hand.rng.random_bool(0.5);
                    let r = self.upload(by_hand).await;
                    let said = r.as_ref().map_or_else(|e| e.to_string(), |_| "done".into());
                    self.hand.log.push(format!("   upload: {said}"));
                    if let Err(e) = r
                        && !e.is_disk_full()
                    {
                        self.fail(&format!("upload: {e} ({e:?})"));
                    }
                }
                _ => {
                    let fs = self.fs();
                    self.hand.act(&fs).await;
                }
            }
            self.check().await;
        }
        self.disk.as_ref().unwrap().make_room();
        self.hand.log.push("   there is room again".into());
        self.hand.tight = false;
        if let Some(fs) = &self.fs {
            fs.pretend_free(Some(PLENTY));
        }
        if closed {
            self.vault = None;
            let b = self.backend.clone();
            let v = Vault::unlock(&self.home, self.id, b, PW, settings()).await;
            self.vault = Some(v.unwrap());
            self.show().await;
        }
        self.look_at_what_is_held();
        let fs = self.fs();
        let r = note_last_upload(self.vault.as_mut().unwrap(), &fs).await;
        r.unwrap();
    }

    async fn step(&mut self) {
        if self.disk.is_some() && self.hand.rng.random_bool(0.08) {
            self.full_disk().await;
            return self.check().await;
        }
        match self.hand.rng.random_range(0..100) {
            0..88 => {
                let was = self.hand.model.clone();
                let (before, hidden) = (self.waiting(), self.hidden());
                let said = self.hand.log.len();
                let fs = self.fs();
                self.hand.act(&fs).await;
                self.check_number(&was, before, hidden, said);
            }
            88..90 => {
                self.hand.log.push("   the process ended".into());
                self.end(None).await;
                self.ended += 1;
            }
            90 => self.end_damaged().await,
            91 => self.end_list_damaged().await,
            92..95 => self.other_mac().await,
            _ => self.upload_step().await,
        }
        self.check().await;
    }

    /// Everything that LockTight has on this Mac is as it was when `saved` was made. The storage
    /// is as it is now.
    async fn set_back(&mut self, saved: &Path) {
        self.fs = None;
        self.vault = None;
        let home = self.near.join("home");
        std::fs::remove_dir_all(&home).unwrap();
        copy_dir(saved, &home);
        self.vault = Some(
            Vault::unlock(&self.home, self.id, self.backend.clone(), PW, settings())
                .await
                .unwrap(),
        );
        self.show().await;
    }
}

/// Time Machine puts the Mac back to an earlier state, with the changes that waited then. The vault
/// has what was uploaded after that, and nothing old may take its place.
async fn run_set_back(seed: u64) {
    let tmp = tempfile::tempdir().unwrap();
    let mut w = World::new(seed, tmp.path(), false).await;
    for _ in 0..w.hand.rng.random_range(3..60) {
        w.step().await;
    }
    w.fs().settle_all().unwrap();
    w.hand.loose.clear();
    let saved = tmp.path().join("saved");
    copy_dir(&tmp.path().join("home"), &saved);
    let c = preview(&w.fs()).unwrap().changes;
    let waited = c.renamed.len() + c.added.len() + c.overwritten.len() + c.deleted.len();
    w.hand.log.push("   the state is saved".into());
    for _ in 0..w.hand.rng.random_range(3..60) {
        w.step().await;
    }
    w.complete_upload().await;
    w.check_vault().await;
    let now = uploaded(&w.hand.model);

    w.hand.log.push("   set back".into());
    w.set_back(&saved).await;
    // Uploads begin by themselves, and a person begins one by hand.
    let by_hand = w.hand.rng.random_bool(0.5);
    if let Err(e) = w.upload(by_hand).await {
        w.fail(&format!("upload (by hand: {by_hand}): {e}"));
    }
    let has = stored(w.vault.as_mut().unwrap()).await;
    // What was moved then is moved once more, and nothing else happens to it.
    let moved = c.renamed.len() + c.meta_changed.len() > 0 || !c.dirs_created.is_empty();
    let lost: Vec<String> = (now.iter())
        .filter(|(p, x)| has.get(*p) != Some(x))
        .filter(|(_, x)| !(moved && (**x == Node::Dir || has.values().any(|h| h == *x))))
        .map(|(p, x)| format!("{p}: {x:?}"))
        .collect();
    if !lost.is_empty() {
        w.fail(&format!(
            "newer items are gone: {lost:?}\n  there is {has:?}\n  waited {c:?}"
        ));
    }
    println!(
        "seed {seed}: {waited} changes waited then, {} held back; {}",
        w.fs().st.lock().unwrap().ov.incomplete().len(),
        w.seen.assert_one_content_per_key()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_newer_is_lost_after_the_mac_was_set_back() {
    let first = from_env(1, 0).0;
    let last = std::env::var("CHAOS_SEED").map_or(first + 5, |_| first);
    for seed in first..=last {
        run_set_back(seed).await;
    }
}

async fn run(seed: u64, steps: usize, tight: bool) {
    let tmp = tempfile::tempdir().unwrap();
    let mut w = World::new(seed, tmp.path(), tight).await;
    for _ in 0..steps {
        w.step().await;
    }
    w.complete_upload().await;
    w.check_vault().await;
    w.check_nothing_waits();
    println!(
        "seed {seed}: {steps} steps, {} items at the end, {} uploads, {} cut off, {} forgotten, \
         {} dropped, {} folders changed elsewhere, ended {} times, {} damaged lists here, {} of \
         the vault, {} unfinished uploads lost with them, {} times no room; {}",
        w.hand.model.len(),
        w.uploads,
        w.cut,
        w.forgotten,
        w.dropped,
        w.folders,
        w.ended,
        w.damaged,
        w.lists,
        w.lost,
        w.hand.refused,
        w.seen.assert_one_content_per_key()
    );
}

fn from_env(seed: u64, steps: usize) -> (u64, usize) {
    let get = |k: &str| std::env::var(k).ok().and_then(|s| s.parse::<u64>().ok());
    (
        get("CHAOS_SEED").unwrap_or(seed),
        get("CHAOS_OPS").map_or(steps, |x| x as usize),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mount_seed_1() {
    let (seed, steps) = from_env(1, 250);
    run(seed, steps, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mount_seed_2() {
    run(2, 250, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_mac_1() {
    let (seed, steps) = from_env(1, 150);
    run(seed, steps, true).await;
}
