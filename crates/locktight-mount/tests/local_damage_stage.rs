//! Damage to what waits for its upload, and to the cache.
//!
//! Changes made in Finder are only on this Mac until they are uploaded. If the list of them is
//! damaged or lost, its second copy takes over. Whatever happens to the list and the contents: the
//! folder opens, nothing is shown or uploaded as if it were right, and no contents go missing
//! without a word.

use Damage::*;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::fs::MountFs;
use locktight_mount::mount::{MountOptions, build_fs, preview};
use nfsserve::nfs::{filename3, ftype3, sattr3, set_size3};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const PW: &[u8] = b"Local damage 1!";

/// What the folder shows: a path, and a folder, the target of a link, or contents.
type Shown = BTreeMap<String, Option<Vec<u8>>>;

fn n(s: &str) -> filename3 {
    s.as_bytes().to_vec().into()
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let to = to.join(e.file_name());
        match e.file_type().unwrap().is_dir() {
            true => copy_dir(&e.path(), &to),
            // With its times: LockTight sees whether something else changed a file.
            false => {
                let done = std::process::Command::new("/bin/cp")
                    .arg("-p")
                    .args([e.path(), to])
                    .status();
                assert!(done.unwrap().success());
            }
        }
    }
}

fn storage(root: &Path) -> DynBackend {
    Arc::new(LocalBackend::new(&root.join("drive")))
}

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        ..Default::default()
    }
}

async fn open(root: &Path, id: [u8; 16]) -> locktight_core::Result<(Vault, Arc<MountFs>)> {
    let home = Home::new(root.join("home"))?;
    let mut v = Vault::unlock(&home, id, storage(root), PW, settings()).await?;
    let opts = MountOptions {
        mountpoint: root.join("unused"),
        ssd_cap: 64 << 20,
        ram_cap: 64 << 20,
        speed: locktight_mount::speed::Speed::Normal,
        zip_folders: false,
        nobrowse: true,
    };
    let fs = build_fs(&mut v, &opts).await?;
    fs.ask_about_writers(Arc::new(|| Ok(HashMap::new())));
    Ok((v, fs))
}

async fn ino(fs: &MountFs, path: &str) -> u64 {
    let mut i = 1;
    for p in path.split('/').filter(|x| !x.is_empty()) {
        i = fs.op_lookup(i, &n(p)).await.unwrap();
    }
    i
}

async fn save(fs: &MountFs, path: &str, data: &[u8]) {
    let (dir, name) = path.rsplit_once('/').unwrap();
    let empty = sattr3 {
        size: set_size3::size(0),
        ..Default::default()
    };
    let dir = ino(fs, dir).await;
    let id = fs.op_create(dir, &n(name), Some(empty)).await.unwrap().0;
    fs.op_write(id, 0, data).await.unwrap();
    fs.op_commit(id).await.unwrap();
}

fn noise(rng: &mut StdRng, len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    rng.fill(&mut b[..]);
    b
}

/// Everything the folder shows. What is held back and cannot be read is in the second list.
async fn show(fs: &MountFs) -> (Shown, BTreeSet<String>) {
    let mut out = Shown::new();
    let mut held = BTreeSet::new();
    let mut todo = vec![(1u64, String::new())];
    while let Some((dir, at)) = todo.pop() {
        let l = fs.op_readdir(dir, 0, 10_000).await.unwrap();
        for e in l.entries {
            let path = format!("{at}/{}", String::from_utf8_lossy(&e.name.0));
            let what = match e.attr.ftype {
                ftype3::NF3DIR => {
                    todo.push((e.fileid, path.clone()));
                    None
                }
                ftype3::NF3LNK => fs.op_readlink(e.fileid).await.ok().map(|t| t.0),
                _ => match fs.op_read(e.fileid, 0, 4 << 20).await {
                    Ok(d) => Some(d.0),
                    Err(_) => {
                        held.insert(path.clone());
                        continue;
                    }
                },
            };
            assert!(
                out.insert(path.clone(), what).is_none(),
                "{path} is there twice"
            );
        }
    }
    (out, held)
}

async fn vault(root: &Path) -> (Vault, [u8; 16]) {
    let id = new_vault_id();
    let (mut v, words) = Vault::create(
        &Home::new(root.join("home")).unwrap(),
        BackendSpec::Local {
            path: root.join("drive"),
        },
        storage(root),
        id,
        PW,
        Geometry::new(1024 * 1024).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&words.to_words()).await.unwrap();
    (v, id)
}

struct Ready {
    tmp: tempfile::TempDir,
    id: [u8; 16],
    shown: Shown,
    changes: String,
    /// Contents that are nowhere else.
    only_here: Vec<Vec<u8>>,
    /// Saved after the last copy of the list.
    late: Vec<u8>,
}

/// A vault with files, and changes of every kind made in Finder and not uploaded.
async fn prepare() -> Ready {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let mut rng = StdRng::seed_from_u64(11);
    let (mut v, id) = vault(&root).await;
    let src = root.join("src/Docs");
    for i in 0..8 {
        let d = src.join(["letters", "photos"][i % 2]);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(format!("old {i}.bin")), noise(&mut rng, 20_000 + i)).unwrap();
    }
    let plan = v.plan_put(&[src], "/").unwrap();
    v.execute_put(plan).await.unwrap();
    drop(v);

    let (v, fs) = open(&root, id).await.unwrap();
    let mut only_here = Vec::new();
    let docs = ino(&fs, "/Docs").await;
    fs.op_mkdir(docs, &n("new folder")).await.unwrap();
    for (i, p) in [
        "/Docs/new folder/a.txt",
        "/Docs/new folder/b.txt",
        "/Docs/letters/c.txt",
        "/Docs/letters/old 0.bin",
        "/Docs/photos/old 1.bin",
    ]
    .iter()
    .enumerate()
    {
        let data = noise(&mut rng, 3_000 + 40 * i);
        save(&fs, p, &data).await;
        only_here.push(data);
    }
    let letters = ino(&fs, "/Docs/letters").await;
    let photos = ino(&fs, "/Docs/photos").await;
    for (name, to, new) in [
        ("old 2.bin", photos, "moved 2.bin"),
        ("old 4.bin", letters, "renamed 4.bin"),
    ] {
        fs.op_rename(letters, &n(name), to, &n(new)).await.unwrap();
    }
    fs.op_remove(photos, &n("old 3.bin")).await.unwrap();
    fs.settle_all().unwrap();
    // As LockTight does every two seconds.
    let every_two_seconds = || {
        fs.note_closed().unwrap();
        fs.st.lock().unwrap().ov.make_durable().unwrap();
        fs.keep_copy(true);
    };
    every_two_seconds();
    let (shown, held) = show(&fs).await;
    assert!(held.is_empty());
    assert_eq!(shown.len(), 1 + 3 + 8 + 3 - 1);
    let changes = format!("{:?}", preview(&fs).unwrap().changes);
    // The program ends without closing it: the newest part of the list is still in its journal.
    copy_dir(&root.join("home"), &root.join("killed"));
    // The same a moment later, when more was changed and there is no newer copy.
    let late = noise(&mut rng, 7_000);
    save(&fs, "/Docs/late.txt", &late).await;
    copy_dir(&root.join("home"), &root.join("killed later"));
    fs.op_remove(docs, &n("late.txt")).await.unwrap();
    every_two_seconds();
    drop((fs, v));
    std::fs::rename(root.join("home"), root.join("closed")).unwrap();
    // As an older LockTight leaves it, which made no copies.
    let older = root.join("older");
    copy_dir(&root.join("closed"), &older);
    let stage = stage_of(&older, id);
    std::fs::remove_file(stage.join("stage.copy")).unwrap();
    let db = rusqlite::Connection::open(stage.join("stage.db")).unwrap();
    let drop_all: String = db
        .query_row(
            "SELECT group_concat('DROP TRIGGER ' || name, ';') FROM sqlite_master WHERE type = 'trigger'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    db.execute_batch(&format!("{drop_all}; DROP TABLE kept"))
        .unwrap();
    Ready {
        tmp,
        id,
        shown,
        changes,
        only_here,
        late,
    }
}

fn stage_of(home: &Path, id: [u8; 16]) -> PathBuf {
    home.join("vaults").join(hex::encode(id)).join("stage")
}

#[derive(Clone, Copy, Debug)]
enum Damage {
    Gone,
    Empty,
    Cut,
    Bit,
    Zeros,
}

fn hurt(p: &Path, how: Damage, rng: &mut StdRng) {
    let mut d = std::fs::read(p).unwrap();
    let len = d.len();
    match how {
        Gone => return std::fs::remove_file(p).unwrap(),
        Empty => d.clear(),
        Cut => d.truncate(rng.random_range(0..len.max(1))),
        Bit if len > 0 => d[rng.random_range(0..len)] ^= 1 << rng.random_range(0..8),
        Zeros if len > 0 => {
            let at = rng.random_range(0..len) / 4096 * 4096;
            let end = (at + 4096).min(len);
            d[at..end].fill(0);
        }
        _ => {}
    }
    std::fs::write(p, d).unwrap();
}

/// What a person sees after something in the staging area was damaged.
#[derive(PartialEq, Eq)]
struct Seen {
    shown: Shown,
    /// Shown, but it cannot be read.
    broken: BTreeSet<String>,
    held: Vec<String>,
    notes: Vec<String>,
    changes: String,
}

impl std::fmt::Debug for Seen {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let shown = self.shown.iter();
        let shown: Vec<_> = shown
            .map(|(p, d)| format!("{p} ({:?})", d.as_ref().map(|d| (d.len(), d.first()))))
            .collect();
        write!(
            f,
            "{shown:#?}\nbroken {:?}\nheld {:?}\nnotes {:?}",
            self.broken, self.held, self.notes
        )
    }
}

async fn look(root: &Path, id: [u8; 16]) -> Result<Seen, String> {
    let (_v, fs) = open(root, id).await.map_err(|e| e.to_string())?;
    let (shown, broken) = show(&fs).await;
    let p = preview(&fs).map_err(|e| e.to_string())?;
    let notes = fs.st.lock().unwrap().ov.notes().to_vec();
    Ok(Seen {
        shown,
        broken,
        held: p
            .changes
            .incomplete
            .iter()
            .map(|l| l.path.clone())
            .collect(),
        notes,
        changes: format!("{:?}", p.changes),
    })
}

#[derive(Clone, Debug)]
struct Case {
    seed: u64,
    state: &'static str,
    files: Vec<&'static str>,
    how: Damage,
}

impl Case {
    /// Returns what happened in a word, or what is wrong.
    fn run(&self, ready: &Ready) -> Result<String, String> {
        let mut rng = StdRng::seed_from_u64(self.seed);
        let tmp = tempfile::tempdir().unwrap();
        let from = ready.tmp.path();
        copy_dir(&from.join(self.state), &tmp.path().join("home"));
        copy_dir(&from.join("drive"), &tmp.path().join("drive"));
        let stage = stage_of(&tmp.path().join("home"), ready.id);
        for f in &self.files {
            let mut p = stage.join(f);
            if *f == "data" {
                let l = std::fs::read_dir(&p).unwrap();
                let mut l: Vec<PathBuf> = l.map(|e| e.unwrap().path()).collect();
                l.sort();
                p = l[rng.random_range(0..l.len())].clone();
            }
            if !p.exists() {
                return Ok("no such file".into());
            }
            hurt(&p, self.how, &mut rng);
        }
        let rt = tokio::runtime::Runtime::new().unwrap();
        let seen = rt.block_on(look(tmp.path(), ready.id));
        let seen = seen.map_err(|e| format!("does not open: {e}"))?;
        // It stays like that.
        let again = rt.block_on(look(tmp.path(), ready.id));
        if again.as_ref() != Ok(&seen) {
            return Err(format!("first {seen:?}\nthen {again:?}"));
        }
        let mut expected = ready.shown.clone();
        if self.state == "killed later" {
            expected.insert("/Docs/late.txt".into(), Some(ready.late.clone()));
        }
        let same = seen.shown == expected
            && seen.held.is_empty()
            && (seen.changes == ready.changes || self.state == "killed later");
        if same {
            return Ok(match seen.notes.is_empty() {
                true => "nothing changed".into(),
                false => "healed".into(),
            });
        }
        if seen.held.is_empty() && seen.notes.is_empty() {
            return Err(format!("wrong, and nobody is told: {seen:?}"));
        }
        // Whatever was only in this folder is still there, or it is what was damaged itself. What
        // is held back as incomplete is on the disk.
        let on_disk: Vec<Vec<u8>> = std::fs::read_dir(stage.join("data"))
            .unwrap()
            .map(|f| std::fs::read(f.unwrap().path()).unwrap())
            .collect();
        let there = |d: &Vec<u8>| {
            seen.shown.values().any(|s| s.as_ref() == Some(d))
                || !seen.broken.is_empty() && on_disk.contains(d)
        };
        let mut mine: Vec<_> = ready.only_here.iter().collect();
        if self.state == "killed later" {
            mine.push(&ready.late);
        }
        let lost = mine.iter().filter(|d| !there(d)).count();
        let hurt = self.files.iter().filter(|f| **f == "data").count();
        if lost > hurt || lost > seen.broken.len() + seen.held.len() {
            return Err(format!("{lost} lost: {seen:?}"));
        }
        // Found contents are not uploaded by themselves.
        let found = |p: &String| p.starts_with("/Recovered Files ");
        if seen.shown.keys().any(found) && !seen.held.iter().any(found) {
            return Err(format!("found, but not held: {seen:?}"));
        }
        Ok(match (hurt, seen.shown.keys().any(found)) {
            (0, false) => "without the last changes".into(),
            (0, true) => "contents found".into(),
            _ => "held".into(),
        })
    }
}

/// `DAMAGE_ROUNDS` runs more of them.
#[test]
fn a_damaged_list_of_changes_is_replaced_and_no_contents_go_missing() {
    let ready = tokio::runtime::Runtime::new().unwrap().block_on(prepare());
    let rounds: u64 = std::env::var("DAMAGE_ROUNDS").map_or(1, |s| s.parse().unwrap());
    let mut cases = Vec::new();
    for round in 0..rounds {
        for state in ["killed", "killed later", "closed", "older"] {
            for files in [
                &["stage.db"][..],
                &["stage.db-wal"],
                &["stage.db-shm"],
                &["stage.copy"],
                &["stage.db", "stage.db-wal"],
                &["stage.db", "stage.copy"],
                &["data"],
            ] {
                for how in [Gone, Empty, Cut, Bit, Zeros] {
                    cases.push(Case {
                        seed: round * 1000 + cases.len() as u64,
                        state,
                        files: files.to_vec(),
                        how,
                    });
                }
            }
        }
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let out = std::sync::Mutex::new((BTreeMap::<String, usize>::new(), Vec::new()));
    std::thread::scope(|s| {
        for _ in 0..6 {
            s.spawn(|| {
                while let Some(c) =
                    cases.get(next.fetch_add(1, std::sync::atomic::Ordering::SeqCst))
                {
                    let r = std::panic::catch_unwind(AssertUnwindSafe(|| c.run(&ready)));
                    let r = r.unwrap_or_else(|_| Err("it crashed".into()));
                    let mut out = out.lock().unwrap();
                    match r {
                        Ok(what) => {
                            *out.0
                                .entry(format!("{} {}: {what}", c.state, c.files.join(" + ")))
                                .or_default() += 1;
                        }
                        Err(e) => out.1.push(format!("{c:?}: {e}")),
                    }
                }
            });
        }
    });
    let (what, wrong) = out.into_inner().unwrap();
    for (k, n) in &what {
        println!("{n:4}  {k}");
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n\n")
    );
    // The usual case: the list is broken, and everything is still there.
    for list in ["killed stage.db-wal", "closed stage.db"] {
        let healed = what.get(&format!("{list}: healed"));
        assert!(
            healed.is_some_and(|n| *n >= 3 * rounds as usize),
            "{what:?}"
        );
    }
    assert!(
        what.contains_key("older stage.db: contents found"),
        "{what:?}"
    );
}

// ------------------------------------------------------------------------------------ the cache

/// A vault in which `/Docs/keep` is kept offline and `/Docs/other` was read.
async fn prepare_cache(root: &Path) -> ([u8; 16], BTreeMap<String, Vec<u8>>) {
    let mut rng = StdRng::seed_from_u64(12);
    let (mut v, id) = vault(root).await;
    let src = root.join("src/Docs");
    let mut files = BTreeMap::new();
    for i in 0..6 {
        let name = format!("{}/{i}.bin", ["keep", "other"][i % 2]);
        let p = src.join(&name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let data = noise(&mut rng, 900_000);
        std::fs::write(p, &data).unwrap();
        files.insert(format!("/Docs/{name}"), data);
    }
    let plan = v.plan_put(&[src], "/").unwrap();
    v.execute_put(plan).await.unwrap();
    drop(v);
    let (v, fs) = open(root, id).await.unwrap();
    fs.pin("/Docs/keep").await.unwrap();
    for (p, d) in &files {
        assert!(read(&fs, p).await.as_ref() == Some(d));
    }
    copy_dir(&root.join("home"), &root.join("killed"));
    drop((v, fs));
    std::fs::rename(root.join("home"), root.join("closed")).unwrap();
    (id, files)
}

async fn read(fs: &MountFs, path: &str) -> Option<Vec<u8>> {
    let i = ino(fs, path).await;
    fs.op_read(i, 0, 4 << 20).await.ok().map(|d| d.0)
}

fn pages_in(cache: &Path) -> Vec<PathBuf> {
    let dirs = std::fs::read_dir(cache.join("pages")).unwrap();
    let files = dirs.flat_map(|d| std::fs::read_dir(d.unwrap().path()).unwrap());
    let mut l: Vec<PathBuf> = files.map(|f| f.unwrap().path()).collect();
    l.sort();
    l
}

/// Everything in the cache can be downloaded again, except the list of what is kept offline.
#[test]
fn a_damaged_cache_starts_anew_and_still_keeps_files_offline() {
    let tmp = tempfile::tempdir().unwrap();
    let rt = || tokio::runtime::Runtime::new().unwrap();
    let (id, files) = rt().block_on(prepare_cache(tmp.path()));
    let mut cases = Vec::new();
    for state in ["killed", "closed"] {
        for hurt in [
            &["index.db"][..],
            &["index.db-wal"],
            &["offline.json"],
            &["index.db", "offline.json"],
            &["index.db", "index.db-wal", "offline.json"],
            &["pages"],
        ] {
            for how in [Gone, Empty, Cut, Bit, Zeros] {
                cases.push((cases.len() as u64, state, hurt, how));
            }
        }
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    let told = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..6 {
            s.spawn(|| {
                while let Some((seed, state, what, how)) =
                    cases.get(next.fetch_add(1, std::sync::atomic::Ordering::SeqCst))
                {
                    let case = format!("{state} {what:?} {how:?}");
                    let mut rng = StdRng::seed_from_u64(*seed);
                    let mine = tempfile::tempdir().unwrap();
                    let root = mine.path();
                    copy_dir(&tmp.path().join(state), &root.join("home"));
                    copy_dir(&tmp.path().join("drive"), &root.join("drive"));
                    let vault = root.join("home/vaults").join(hex::encode(id));
                    let cache = vault.join("cache");
                    for w in *what {
                        let mut p = cache.join(w);
                        if *w == "pages" {
                            let l = pages_in(&cache);
                            p = l[rng.random_range(0..l.len())].clone();
                        }
                        if p.exists() {
                            hurt(&p, *how, &mut rng);
                        }
                    }
                    // Left over from a page that was being written, long ago.
                    let left = pages_in(&cache)[0].with_extension("tmp");
                    std::fs::write(&left, b"half a page").unwrap();
                    let old = std::time::SystemTime::now() - Duration::from_secs(600);
                    let f = std::fs::File::options().write(true).open(&left).unwrap();
                    f.set_modified(old).unwrap();

                    rt().block_on(async {
                        let (_v, fs) = open(root, id).await.expect(&case);
                        let notes = fs.st.lock().unwrap().ov.notes().to_vec();
                        let pins = fs.pins();
                        if pins.is_empty() {
                            assert!(what.len() > 1 && notes.len() == 1, "{case}: {notes:?}");
                            told.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            fs.pin("/Docs/keep").await.unwrap();
                        } else {
                            assert_eq!(pins, ["/Docs/keep"], "{case}");
                            assert!(notes.is_empty(), "{case}: {notes:?}");
                        }
                        // As the mount does right after opening.
                        fs.check_cache();
                        fs.vault_changed();
                        let whole = || {
                            let s = fs.store.pages.stats();
                            s.pinned_bytes > 2_700_000 && s.bytes < 4 << 20
                        };
                        for _ in 0..500 {
                            if whole() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                        assert!(whole(), "{case}: {:?}", fs.store.pages.stats());
                        if *what == ["pages"] {
                            // The same size with other contents is found when it is read.
                            for p in files.keys() {
                                read(&fs, p).await.expect(&case);
                            }
                        }
                        // Nothing takes up space that the index does not know.
                        let l = pages_in(&cache);
                        let on_disk: u64 = l.iter().map(|p| p.metadata().unwrap().len()).sum();
                        let s = fs.store.pages.stats();
                        assert_eq!(on_disk, s.bytes + s.pinned_bytes, "{case}: {l:?}");
                        // Without the Internet.
                        std::fs::rename(root.join("drive"), root.join("away")).unwrap();
                        fs.store.ram.clear();
                        for (p, d) in files.iter().filter(|(p, _)| p.contains("/keep/")) {
                            assert!(read(&fs, p).await.as_ref() == Some(d), "{case}: {p}");
                        }
                    });
                }
            });
        }
    });
    let told = told.into_inner();
    assert!((4..=14).contains(&told), "{told}");
}
