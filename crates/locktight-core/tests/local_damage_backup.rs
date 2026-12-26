//! Damage to the files that a backup keeps on this Mac: its record of what each version holds
//! (`index.db`) and its settings (`backup.json`). The next run must notice it. What it uploads is
//! restored with the key file alone and compared with this Mac, because a wrong entry would
//! otherwise be found only when somebody needs the backup.
//!
//! And damage to the small files in storage that every restore needs: the backup's settings and
//! the lists of its versions.

use locktight_core::backend::faulty::FaultyBackend;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::backup::key::BackupKey;
use locktight_core::backup::restore::{Source, VersionSel};
use locktight_core::backup::{Backup, BackupParams, InitOptions, backups_dir};
use locktight_core::home::Home;
use rand::rngs::StdRng;
use rand::{Rng, RngExt, SeedableRng};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

type Tree = BTreeMap<String, Vec<u8>>;

fn params() -> BackupParams {
    BackupParams {
        blob_size: 2 * 1024 * 1024,
        piece_size: 256 * 1024,
        zstd_level: 3,
        check_fraction: 1.0,
        keep_versions: 2,
        upload_chunk: 256 * 1024,
        upload_concurrency: 2,
        slice_size: 256 * 1024,
        retry: RetryPolicy::fast(),
    }
}

fn tree(dir: &Path) -> Tree {
    fn walk(base: &Path, d: &Path, out: &mut Tree) {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(base, &p, out);
            } else {
                let rel = p.strip_prefix(base).unwrap().to_str().unwrap().to_string();
                out.insert(rel, std::fs::read(&p).unwrap());
            }
        }
    }
    let mut out = Tree::new();
    walk(dir, dir, &mut out);
    out
}

fn copy_dir(from: &Path, to: &Path) {
    let _ = std::fs::remove_dir_all(to);
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let (p, t) = (e.path(), to.join(e.file_name()));
        if p.is_dir() {
            copy_dir(&p, &t);
        } else {
            std::fs::copy(&p, &t).unwrap();
        }
    }
}

struct Set {
    tmp: tempfile::TempDir,
    home: Home,
    backend: DynBackend,
    key: BackupKey,
    src: PathBuf,
    rng: StdRng,
    n: u32,
    /// What the versions held.
    versions: BTreeMap<u64, Tree>,
}

impl Set {
    async fn new(seed: u64) -> Set {
        let tmp = tempfile::tempdir().unwrap();
        let home = Home::new(tmp.path().join("home")).unwrap();
        let drive = tmp.path().join("drive");
        let backend: DynBackend = Arc::new(LocalBackend::new(&drive));
        let src = tmp.path().join("Documents");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("keep.txt"), b"always here").unwrap();
        let (mut b, rep) = Backup::init(
            &home,
            "main",
            BackendSpec::Local { path: drive },
            backend.clone(),
            InitOptions {
                folders: vec![src.clone()],
                excludes: None,
                existing_key: None,
                key_dir: Some(tmp.path().join("usb")),
                passphrase: None,
                allow_synced: false,
                params: params(),
            },
        )
        .await
        .unwrap();
        let text = std::fs::read_to_string(rep.key_file.unwrap()).unwrap();
        let key = BackupKey::parse(&text, None).unwrap();
        b.verify_key(&key, None).unwrap();
        let mut s = Set {
            tmp,
            home,
            backend,
            key,
            src,
            rng: StdRng::seed_from_u64(seed),
            n: 0,
            versions: BTreeMap::new(),
        };
        for _ in 0..50 {
            s.write();
        }
        for _ in 0..3 {
            for _ in 0..4 {
                s.write();
            }
            let v = b.run().await.unwrap().version;
            s.versions.insert(v, tree(&s.src));
        }
        s
    }

    fn write(&mut self) {
        self.n += 1;
        let n = self.rng.random_range(1..40_000);
        let mut data = vec![0u8; n];
        self.rng.fill_bytes(&mut data);
        let dir = if self.n.is_multiple_of(2) { "sub/" } else { "" };
        std::fs::write(self.src.join(format!("{dir}f{}", self.n)), data).unwrap();
    }

    fn record(&self) -> PathBuf {
        backups_dir(&self.home).join("main")
    }

    fn save(&self) {
        copy_dir(&self.record(), &self.tmp.path().join("good/record"));
        copy_dir(
            &self.tmp.path().join("drive"),
            &self.tmp.path().join("good/drive"),
        );
        copy_dir(&self.src, &self.tmp.path().join("good/src"));
    }

    fn reset(&self) {
        copy_dir(&self.tmp.path().join("good/record"), &self.record());
        copy_dir(
            &self.tmp.path().join("good/drive"),
            &self.tmp.path().join("drive"),
        );
    }

    async fn restored(&self, sel: VersionSel) -> Result<(u64, Tree, Vec<String>), String> {
        let to = self.tmp.path().join("restored");
        let _ = std::fs::remove_dir_all(&to);
        let no = |e: locktight_core::error::Error| format!("{sel:?} does not open: {e}");
        let src = Source::open(self.backend.clone(), &self.key)
            .await
            .map_err(no)?;
        let rep = src.restore(sel, &to, &[], false).await.map_err(no)?;
        Ok((rep.version, tree(&to.join("Documents")), rep.problems))
    }
}

/// A record made by a LockTight without checksums and second copies.
fn from_older_version(record: &Path) {
    for f in ["backup.copy", "index.copy"] {
        let _ = std::fs::remove_file(record.join(f));
    }
    let db = rusqlite::Connection::open(record.join("index.db")).unwrap();
    let names: String = db
        .query_row(
            "SELECT group_concat('DROP TRIGGER ' || name, ';') FROM sqlite_master WHERE type = 'trigger'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    db.execute_batch(&format!("{names}; DROP TABLE kept"))
        .unwrap();
    let p = record.join("backup.json");
    let mut j: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    j.as_object_mut().unwrap().remove("sum");
    std::fs::write(&p, serde_json::to_vec_pretty(&j).unwrap()).unwrap();
}

const KINDS: &[&str] = &[
    "a flipped bit",
    "a page of zeros",
    "cut short",
    "garbage",
    "empty",
    "gone",
];

fn harm(rng: &mut StdRng, f: &Path, kind: &str) {
    let mut d = std::fs::read(f).unwrap();
    match kind {
        "a flipped bit" => {
            let i = rng.random_range(0..d.len());
            d[i] ^= 1 << rng.random_range(0..8);
        }
        "a page of zeros" => {
            let at = rng.random_range(0..d.len()) / 4096 * 4096;
            let end = (at + 4096).min(d.len());
            d[at..end].fill(0);
        }
        "cut short" => d.truncate(rng.random_range(1..d.len())),
        "garbage" => {
            let at = rng.random_range(0..d.len());
            let end = (at + 512).min(d.len());
            rng.fill_bytes(&mut d[at..end]);
        }
        "empty" => d.clear(),
        _ => {
            std::fs::remove_file(f).unwrap();
            return;
        }
    }
    std::fs::write(f, d).unwrap();
}

/// What became of one damaged file: nothing wrong, or what the test saw.
async fn after(s: &mut Set, file: &str, kind: &str) -> Result<&'static str, String> {
    s.reset();
    let f = s.record().join(file);
    harm(&mut s.rng, &f, kind);
    // The status is what a person looks at first.
    if let Ok(b) = Backup::open(&s.home, "main", s.backend.clone(), params()) {
        b.status().map_err(|e| format!("no status: {e}"))?;
    }
    let mut b = match Backup::open(&s.home, "main", s.backend.clone(), params()) {
        Ok(b) => b,
        Err(e) => return says(&e.to_string()),
    };
    let rep = match b.run().await {
        Ok(r) => r,
        Err(e) => return says(&e.to_string()),
    };
    let now = tree(&s.src);
    let (v, got, problems) = s.restored(VersionSel::Latest).await?;
    if v != rep.version || got != now || !problems.is_empty() {
        let bad = now.iter().filter(|(k, d)| got.get(*k) != Some(d)).count();
        return Err(format!(
            "the new version {v} is not what is on this Mac: {bad} file(s) wrong, {problems:?}"
        ));
    }
    let (v, got, problems) = s.restored(VersionSel::Previous).await?;
    let Some(want) = s.versions.get(&v) else {
        return Err(format!("the version before is {v}"));
    };
    for (k, d) in &got {
        if want.get(k) != Some(d) {
            return Err(format!("{k} of version {v} came back wrong"));
        }
    }
    if got.len() != want.len() {
        return Err(format!("version {v} lost files: {problems:?}"));
    }
    let said = rep.warnings.iter().any(|w| w.contains("second copy"));
    Ok(if said { "healed" } else { "no harm" })
}

fn says(e: &str) -> Result<&'static str, String> {
    if e.contains("can be restored with your backup key file") {
        Ok("told")
    } else {
        Err(format!("no way out: {e}"))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn any_file_of_a_backup_can_be_damaged() {
    let rounds: usize = std::env::var("DAMAGE_ROUNDS")
        .ok()
        .and_then(|r| r.parse().ok())
        .unwrap_or(2);
    let mut s = Set::new(11).await;
    s.save();
    let mut bad: Vec<String> = Vec::new();
    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    for _ in 0..rounds {
        for file in ["index.db", "backup.json", "index.copy", "backup.copy"] {
            for kind in KINDS {
                let times = if file == "index.db" && *kind == "a flipped bit" {
                    8
                } else {
                    1
                };
                for _ in 0..times {
                    match after(&mut s, file, kind).await {
                        Ok(w) => *counts.entry(format!("{file}: {w}")).or_default() += 1,
                        Err(e) => {
                            *counts.entry(format!("{file}: WRONG")).or_default() += 1;
                            bad.push(format!("{file}, {kind}: {e}"));
                        }
                    }
                }
            }
        }
    }
    eprintln!("{counts:?}");
    assert!(bad.is_empty(), "{} of them:\n{}", bad.len(), bad.join("\n"));
}

fn open(s: &Set) -> locktight_core::error::Result<Backup> {
    Backup::open(&s.home, "main", s.backend.clone(), params())
}

/// The blobs in storage.
fn blobs(s: &Set) -> usize {
    std::fs::read_dir(s.tmp.path().join("drive/LockTight"))
        .unwrap()
        .flatten()
        .filter(|e| e.metadata().unwrap().len() == params().blob_size)
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_from_an_older_version_goes_on_and_gets_a_second_copy() {
    let mut s = Set::new(12).await;
    from_older_version(&s.record());
    s.write();
    let rep = open(&s).unwrap().run().await.unwrap();
    assert_eq!((rep.version, rep.files_uploaded), (4, 1), "{rep:?}");
    assert!(rep.warnings.is_empty(), "{:?}", rep.warnings);
    s.save();
    for f in ["index.db", "backup.json"] {
        assert_eq!(
            after(&mut s, f, "empty").await,
            Err("the version before is 4".into())
        );
    }
    assert_eq!(
        s.restored(VersionSel::Latest).await.unwrap().1,
        tree(&s.src)
    );

    // Nobody could open what is made for a damaged public key, also without a checksum.
    from_older_version(&s.record());
    let p = s.record().join("backup.json");
    let mut j: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    let key = j["public"]["x25519_pk"].as_str().unwrap().to_string();
    let other = if key.starts_with('A') { "B" } else { "A" };
    j["public"]["x25519_pk"] = format!("{other}{}", &key[1..]).into();
    std::fs::write(&p, serde_json::to_vec_pretty(&j).unwrap()).unwrap();
    assert!(says(&open(&s).err().unwrap().to_string()).is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_both_copies_damaged_there_is_a_way_out() {
    let mut s = Set::new(13).await;
    for f in ["backup.json", "backup.copy"] {
        let f = s.record().join(f);
        harm(&mut s.rng, &f, "cut short");
    }
    assert_eq!(says(&open(&s).err().unwrap().to_string()), Ok("told"));
    // It can be restored, forgotten and set up again.
    let last = *s.versions.keys().last().unwrap();
    let (v, got, _) = s.restored(VersionSel::Latest).await.unwrap();
    assert!(v == last && got == s.versions[&last]);
    Backup::forget(&s.home, "main").unwrap();
    assert!(!s.record().exists());
}

/// The record and its second copy are lost: everything is stored again, and what was there before
/// stays until there are new versions. The one that the person keeps stays after that too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_record_everything_is_stored_again() {
    let mut s = Set::new(14).await;
    open(&s).unwrap().pin(Some(2)).unwrap();
    for f in ["index.db", "index.copy"] {
        let f = s.record().join(f);
        harm(&mut s.rng, &f, "garbage");
        harm(&mut s.rng, &f, "cut short");
    }
    s.write();
    let files = tree(&s.src).len() as u64;
    let rep = open(&s).unwrap().run().await.unwrap();
    assert_eq!((rep.version, rep.files_uploaded), (4, files));
    assert!(
        rep.warnings.iter().any(|w| w.contains("stored again")),
        "{:?}",
        rep.warnings
    );
    for v in [2, 3] {
        assert_eq!(
            s.restored(VersionSel::Number(v)).await.unwrap().1,
            s.versions[&v]
        );
    }
    let rep = open(&s).unwrap().run().await.unwrap();
    assert_eq!((rep.version, rep.files_uploaded), (5, 0));
    assert!(rep.warnings.is_empty(), "said once: {:?}", rep.warnings);
    assert!(s.restored(VersionSel::Number(3)).await.is_err(), "replaced");
    assert_eq!(
        s.restored(VersionSel::Number(2)).await.unwrap().1,
        s.versions[&2]
    );

    open(&s).unwrap().pin(None).unwrap();
    open(&s).unwrap().run().await.unwrap();
    assert!(s.restored(VersionSel::Number(2)).await.is_err());
    assert_eq!(blobs(&s), open(&s).unwrap().status().unwrap().blobs);
}

/// The list of what an earlier key's backup has decides when that can go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_earlier_backup_stays_if_its_list_is_damaged() {
    let mut s = Set::new(15).await;
    let mut b = open(&s).unwrap();
    let usb = s.tmp.path().join("usb2");
    let rep = b.new_key(Some(usb), None, false).await.unwrap();
    let text = std::fs::read_to_string(rep.key_file.unwrap()).unwrap();
    b.verify_key(&BackupKey::parse(&text, None).unwrap(), None)
        .unwrap();
    drop(b);
    let earlier = std::fs::read_dir(s.record())
        .unwrap()
        .flatten()
        .find(|e| e.file_name().to_string_lossy().starts_with("earlier-"))
        .unwrap()
        .path();
    let good = std::fs::read(&earlier).unwrap();
    harm(&mut s.rng, &earlier, "cut short");
    for _ in 0..2 {
        let rep = open(&s).unwrap().run().await.unwrap();
        assert_eq!(rep.old_backups.len(), 1);
        assert!(
            rep.old_backups[0].why.contains("damaged"),
            "{:?}",
            rep.old_backups
        );
    }
    // `s` has the earlier key.
    assert_eq!(
        s.restored(VersionSel::Latest).await.unwrap().1,
        s.versions[&3]
    );
    std::fs::write(&earlier, good).unwrap();
    let rep = open(&s).unwrap().run().await.unwrap();
    assert_eq!(rep.old_backups.len(), 0);
    assert!(s.restored(VersionSel::Latest).await.is_err());
}

fn stored(s: &Set) -> Vec<PathBuf> {
    let d = std::fs::read_dir(s.tmp.path().join("drive/LockTight")).unwrap();
    d.flatten().map(|e| e.path()).collect()
}

fn is_small(p: &Path) -> bool {
    p.metadata().unwrap().len() != params().blob_size
}

/// Which small files appeared in storage while a run made a version.
async fn made(s: &Set) -> (u64, Vec<PathBuf>, Vec<String>) {
    let before = stored(s);
    let rep = open(s).unwrap().run().await.unwrap();
    let new = stored(s).into_iter().filter(|p| !before.contains(p));
    (
        rep.version,
        new.filter(|p| is_small(p)).collect(),
        rep.warnings,
    )
}

/// Time Machine puts the whole Mac back to an earlier state, with LockTight's record of the backup
/// and all files. The next backup has these old files, so the versions made since then are the only
/// place with the newer ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_the_mac_was_set_back_newer_versions_stay() {
    let mut s = Set::new(16).await;
    s.save();
    for _ in 0..2 {
        s.write();
        std::fs::remove_file(s.src.join(format!("f{}", s.n / 2 * 2 - 21))).unwrap();
        let (v, ..) = made(&s).await;
        s.versions.insert(v, tree(&s.src));
    }
    // The Mac is set back. What is on the storage stays as it is.
    copy_dir(&s.tmp.path().join("good/record"), &s.record());
    copy_dir(&s.tmp.path().join("good/src"), &s.src);
    for round in 0..3 {
        s.write();
        let (v, _, warnings) = made(&s).await;
        assert_eq!(v, 6 + round);
        let now = tree(&s.src);
        assert_eq!(
            s.restored(VersionSel::Latest).await.unwrap(),
            (v, now, vec![])
        );
        for v in [4, 5] {
            let got = s.restored(VersionSel::Number(v)).await;
            assert_eq!(got, Ok((v, s.versions[&v].clone(), vec![])));
        }
        let told = |w: &String| w.contains("did not make versions 4, 5");
        assert_eq!(warnings.iter().any(told), round == 0, "{warnings:?}");
        let status = open(&s).unwrap().status().unwrap();
        assert_eq!(status.unknown_versions, [4, 5]);
        let left = (status.unknown_until.unwrap() - locktight_core::catalog::now_unix()) / 86_400;
        assert!((29..=30).contains(&left), "{left} days");
    }
    // A month later they go, with everything that only they needed.
    for f in ["backup.json", "backup.copy"] {
        let f = s.record().join(f);
        let mut j: serde_json::Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
        j.as_object_mut().unwrap().remove("sum");
        for t in j["unknown"].as_object_mut().unwrap().values_mut() {
            *t = (t.as_i64().unwrap() - 30 * 86_400).into();
        }
        std::fs::write(&f, serde_json::to_vec_pretty(&j).unwrap()).unwrap();
    }
    let (v, _, warnings) = made(&s).await;
    assert_eq!((v, warnings), (9, vec![]));
    for v in [4, 5] {
        assert!(s.restored(VersionSel::Number(v)).await.is_err());
    }
    let status = open(&s).unwrap().status().unwrap();
    assert_eq!(
        (status.unknown_versions, status.unknown_until),
        (vec![], None)
    );
    assert_eq!(blobs(&s), status.blobs);
}

/// A version whose list and data were deleted cannot be restored, so it does not count as one of
/// the two that are always kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_version_that_is_lost_does_not_count() {
    let mut s = Set::new(17).await;
    s.write();
    let before = stored(&s);
    assert_eq!(made(&s).await.0, 4);
    for p in stored(&s).iter().filter(|p| !before.contains(p)) {
        std::fs::remove_file(p).unwrap();
    }
    // It was made a day ago, so it is not one that the storage does not list yet.
    for f in ["index.db", "index.copy"] {
        let db = rusqlite::Connection::open(s.record().join(f)).unwrap();
        db.execute_batch("UPDATE versions SET created_at = created_at - 86400")
            .unwrap();
    }
    s.write();
    let (v, _, warnings) = made(&s).await;
    assert_eq!(v, 5);
    assert!(
        (warnings.iter()).any(|w| w.contains("version 4") && w.contains("cannot be restored")),
        "{warnings:?}"
    );
    assert_eq!(s.restored(VersionSel::Previous).await.unwrap().0, 3);
    assert_eq!(
        s.restored(VersionSel::Number(3)).await,
        Ok((3, s.versions[&3].clone(), vec![]))
    );
}

const HARMS: [&str; 4] = ["a flipped bit", "a page of zeros", "cut short", "empty"];

/// The settings, without which nothing opens: the only file that is there twice, with the copies
/// that were damaged earlier.
fn settings_files(s: &Set) -> Vec<PathBuf> {
    let all = stored(s);
    let name = |p: &Path| p.to_str().unwrap().split('~').next().unwrap().to_string();
    let second = all.iter().find(|p| p.to_str().unwrap().contains('~'));
    let settings = name(second.expect("the settings are there only once"));
    all.into_iter().filter(|p| name(p) == settings).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn damaged_settings_are_written_again() {
    let mut s = Set::new(18).await;
    for kind in HARMS.into_iter().chain(["gone"]) {
        for p in settings_files(&s) {
            harm(&mut s.rng, &p, kind);
        }
        assert!(s.restored(VersionSel::Latest).await.is_err(), "{kind}");
        s.write();
        let (v, _, told) = made(&s).await;
        assert!(told[0].contains("written again"), "{kind}: {told:?}");
        s.versions.insert(v, tree(&s.src));
        for (sel, v) in [(VersionSel::Latest, v), (VersionSel::Previous, v - 1)] {
            let got = s.restored(sel).await;
            assert_eq!(got, Ok((v, s.versions[&v].clone(), vec![])), "{kind}");
        }
        assert_eq!(made(&s).await.2, Vec::<String>::new(), "{kind}");
        s.versions.insert(v + 1, tree(&s.src));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_list_is_written_again() {
    let mut s = Set::new(19).await;
    for kind in HARMS {
        s.write();
        let (v, new, _) = made(&s).await;
        s.versions.insert(v, tree(&s.src));
        assert_eq!(new.len(), 1, "{new:?}");
        harm(&mut s.rng, &new[0], kind);
        assert!(s.restored(VersionSel::Number(v)).await.is_err(), "{kind}");
        s.write();
        let (next, _, told) = made(&s).await;
        assert!(told[0].contains("written again"), "{kind}: {told:?}");
        s.versions.insert(next, tree(&s.src));
        for v in [v, next] {
            let got = s.restored(VersionSel::Number(v)).await;
            assert_eq!(got, Ok((v, s.versions[&v].clone(), vec![])), "{kind}");
        }
    }
}

/// An upload whose answer was lost is sent again, so storage can have two files of one name. If one
/// of them is damaged, a restore takes the other, whichever comes first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restore_takes_the_good_one_of_two_copies() {
    let mut s = Set::new(20).await;
    let (_, now) = s.versions.pop_last().unwrap();
    let mut names = stored(&s);
    names.retain(|p| !p.to_str().unwrap().contains('~'));
    for p in names {
        let second = PathBuf::from(format!("{}~2", p.display()));
        let always_twice = second.exists();
        let good = std::fs::read(&p).unwrap();
        for (damaged, whole) in [(&p, &second), (&second, &p)] {
            for kind in HARMS {
                std::fs::write(whole, &good).unwrap();
                std::fs::write(damaged, &good).unwrap();
                harm(&mut s.rng, damaged, kind);
                let got = s.restored(VersionSel::Latest).await;
                let got = got.unwrap_or_else(|e| panic!("{kind} in {}: {e}", damaged.display()));
                assert!(got.1 == now, "{kind} in {}: {:?}", damaged.display(), got.2);
            }
        }
        std::fs::write(&p, &good).unwrap();
        match always_twice {
            true => std::fs::write(&second, &good).unwrap(),
            false => std::fs::remove_file(&second).unwrap(),
        }
    }
}

/// A run is cut off at every single call, and the call at that moment arrives or does not. The
/// next run finds nothing wrong, because nothing is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_run_that_was_cut_off_is_no_damage() {
    let mut s = Set::new(77).await;
    // All files of the first versions go. The run after the next one removes their blobs.
    std::fs::remove_dir_all(&s.src).unwrap();
    std::fs::create_dir_all(s.src.join("sub")).unwrap();
    for i in 0..60 {
        if i == 30 {
            open(&s).unwrap().run().await.unwrap();
        }
        s.write();
    }
    s.save();
    let now = tree(&s.src);
    let mut wrong = Vec::new();
    let (mut cut, mut removed) = (0, 0);
    for arrives in [false, true] {
        for n in 0.. {
            s.reset();
            let faulty = Arc::new(FaultyBackend::new(s.backend.clone(), 0.0, 9));
            faulty.set_crash_after(Some(n));
            faulty.set_last_arrives(arrives);
            let mut b = Backup::open(&s.home, "main", faulty.clone(), params()).unwrap();
            let r = b.run().await;
            drop(b);
            if faulty.calls_left() >= 0 {
                removed = r.unwrap().blobs_deleted;
                break;
            }
            cut += 1;
            let mut b = open(&s).unwrap();
            let rep = b.run().await.unwrap();
            let case = format!("call {n} (arrives: {arrives})");
            if !rep.damaged_blobs.is_empty() || !rep.warnings.is_empty() {
                let what = (rep.damaged_blobs.len(), rep.warnings);
                wrong.push(format!("{case}: {what:?}"));
            }
            let (v, got, problems) = s.restored(VersionSel::Latest).await.unwrap();
            assert!(
                v == rep.version && got == now && problems.is_empty(),
                "{case}"
            );
            let st = b.status().unwrap();
            assert_eq!((st.versions.len(), st.blobs), (2, blobs(&s)), "{case}");
        }
    }
    assert!(
        cut > 40 && removed > 0,
        "{cut} calls, {removed} blobs removed"
    );
    assert!(
        wrong.is_empty(),
        "{} of {cut}:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
