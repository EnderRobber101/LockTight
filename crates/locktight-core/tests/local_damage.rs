//! This Mac's own files, damaged, lost or set back in time.
//!
//! LockTight's folder on this Mac is on a disk without checksums, so a byte of it can go wrong
//! without anyone noticing, a power cut can leave zeros, and a copy of the folder can bring back
//! an old state. Whatever happens to it: nothing panics, what is published is right, and what
//! this Mac cannot do any more it says.

use Damage::*;
use locktight_core::Error;
use locktight_core::backend::faulty::FaultyBackend;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, ObjectKind, RetryPolicy};
use locktight_core::catalog::{NodeType, ROOT_ID};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::{Home, write_atomic};
use locktight_core::vault::{Settings, Vault, new_vault_id};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use std::collections::BTreeMap;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const PW: &[u8] = b"Local damage 1!";

type Model = BTreeMap<String, Vec<u8>>;

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        slice_size: 256 * 1024,
        ..Default::default()
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let dest = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &dest);
        } else {
            std::fs::copy(e.path(), dest).unwrap();
        }
    }
}

fn noise(rng: &mut StdRng, n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    rng.fill(&mut b[..]);
    b
}

struct Prepared {
    tmp: tempfile::TempDir,
    id: [u8; 16],
    words: String,
    model: Model,
}

fn storage(root: &Path) -> DynBackend {
    Arc::new(LocalBackend::new(&root.join("drive")))
}

/// Unlock the vault that this Mac's list names, as every command and the app do.
async fn open(root: &Path) -> locktight_core::Result<Vault> {
    let home = Home::new(root.join("home"))?;
    let (id, entry) = home.select_vault(None)?;
    assert_eq!(entry.backend, place(root));
    Vault::unlock(&home, id, storage(root), PW, settings()).await
}

fn place(root: &Path) -> BackendSpec {
    BackendSpec::Local {
        path: root.join("drive"),
    }
}

/// Use the recovery words on the Mac whose folder is `home`.
async fn recover(root: &Path, home: &str, words: &str, pw: &[u8]) -> locktight_core::Result<Vault> {
    let home = Home::new(root.join(home))?;
    let (kdf, s) = (KdfParams::INSECURE_FAST, settings());
    Vault::recover(&home, place(root), storage(root), words, pw, kdf, s).await
}

async fn add(v: &mut Vault, root: &Path, name: &str, data: &[u8]) -> locktight_core::Result<()> {
    let from = root.join("src").join(name);
    std::fs::create_dir_all(from.parent().unwrap()).unwrap();
    std::fs::write(&from, data).unwrap();
    upload(v, &from).await
}

async fn upload(v: &mut Vault, from: &Path) -> locktight_core::Result<()> {
    let plan = v.plan_put(&[from.to_path_buf()], "/")?;
    v.execute_put(plan).await.map(|_| ())
}

/// A vault with some history. `old` holds this Mac's files as they were two versions earlier.
async fn prepare() -> Prepared {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let mut rng = StdRng::seed_from_u64(7);
    let id = new_vault_id();
    let home = Home::new(root.join("home")).unwrap();
    let (mut v, words) = Vault::create(
        &home,
        place(&root),
        storage(&root),
        id,
        PW,
        Geometry::new(1024 * 1024).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&words.to_words()).await.unwrap();
    let docs = root.join("src/Docs");
    let mut model = Model::new();
    for round in 0..4 {
        for i in 0..12 {
            let len = [900, 40_000, 260_000][rng.random_range(0..3)];
            let data = noise(&mut rng, len);
            let rel = format!("round {round}/file {i}.bin");
            let p = docs.join(&rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, &data).unwrap();
            model.insert(format!("/Docs/{rel}"), data);
        }
        if round == 2 {
            drop(v);
            copy_dir(&root.join("home"), &root.join("old"));
            v = open(&root).await.unwrap();
        }
        upload(&mut v, &docs).await.unwrap();
    }
    v.set_name("Damage").await.unwrap();
    drop(v);
    Prepared {
        tmp,
        id,
        words: words.to_words().to_string(),
        model,
    }
}

impl Prepared {
    /// This Mac and the storage once more, to be damaged.
    fn again(&self) -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        for d in ["home", "drive"] {
            copy_dir(&self.tmp.path().join(d), &tmp.path().join(d));
        }
        // The place of the storage is part of what is copied.
        let root = tmp.path().to_path_buf();
        let home = Home::new(root.join("home")).unwrap();
        let created = home.load_config().unwrap().vaults[&hex::encode(self.id)].created_at;
        home.register_vault(&self.id, place(&root), created)
            .unwrap();
        (tmp, root)
    }

    fn dir(&self, root: &Path) -> PathBuf {
        root.join("home/vaults").join(hex::encode(self.id))
    }

    /// All files LockTight keeps on this Mac for this vault, as paths below its folder.
    fn local_files(&self) -> Vec<String> {
        let vault = format!("vaults/{}", hex::encode(self.id));
        let dir = std::fs::read_dir(self.tmp.path().join("home").join(&vault)).unwrap();
        let mut files: Vec<String> = dir
            .map(|e| e.unwrap())
            .filter(|e| e.file_type().unwrap().is_file())
            .map(|e| format!("{vault}/{}", e.file_name().to_string_lossy()))
            .collect();
        files.extend(["config.json".into(), "install_id".into()]);
        files.sort();
        files
    }
}

/// What another Mac gets to see: `want`, and nothing wrong with it.
async fn published(root: &Path, words: &str, want: &Model) {
    let mut v = recover(root, "home2", words, b"other mac").await.unwrap();
    assert!(!v.was_here());
    assert!(
        contents(&mut v).await.unwrap() == *want,
        "wrong contents were published"
    );
    let r = v.verify(true).await.unwrap();
    assert!(r.is_clean(), "{r:?}");
}

async fn contents(v: &mut Vault) -> locktight_core::Result<Model> {
    let files: Vec<String> = v
        .catalog()
        .subtree(ROOT_ID, false)?
        .into_iter()
        .filter(|(_, n)| n.node_type == NodeType::File)
        .map(|(p, _)| p)
        .collect();
    let mut out = Model::new();
    for p in files {
        let data = v.read_to_memory(&p).await?;
        out.insert(p, data);
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug)]
enum Damage {
    Gone,
    Empty,
    Cut,
    Bit,
    Zeros,
    Old,
}

fn hurt(p: &Path, old: &Path, how: Damage, rng: &mut StdRng) {
    let mut d = std::fs::read(p).unwrap();
    let n = d.len();
    match how {
        Gone => {
            std::fs::remove_file(p).unwrap();
            return;
        }
        Empty => d.clear(),
        Cut => d.truncate(rng.random_range(0..n.max(1))),
        Bit if n > 0 => d[rng.random_range(0..n)] ^= 1 << rng.random_range(0..8),
        Zeros if n > 0 => {
            let at = rng.random_range(0..n) / 4096 * 4096;
            let end = (at + 4096).min(n);
            d[at..end].fill(0);
        }
        Old => match std::fs::read(old) {
            Ok(o) => d = o,
            Err(_) => return,
        },
        _ => {}
    }
    std::fs::write(p, d).unwrap();
}

/// The vault on this Mac after one of its files was damaged: it opens and shows what is in it, if
/// need be with the recovery words, and the next upload is right.
async fn still_right(ready: &Prepared, root: &Path, rng: &mut StdRng) {
    let mut v = match open(root).await {
        Ok(v) => v,
        Err(e) => {
            // Without these it cannot be opened, and it says what to do.
            assert!(
                e.to_string().contains("recovery kit") || matches!(e, Error::BadPassphrase),
                "{e}"
            );
            let v = recover(root, "home", &ready.words, PW).await.unwrap();
            assert!(v.was_here());
            v
        }
    };
    assert!(
        contents(&mut v).await.unwrap() == ready.model,
        "shows wrong contents"
    );
    if v.kit_pending() {
        v.confirm_recovery_kit(&ready.words).await.unwrap();
    }
    let new = noise(rng, 300_000);
    add(&mut v, root, "new.bin", &new).await.unwrap();
    drop(v);
    let mut want = ready.model.clone();
    want.insert("/new.bin".into(), new);
    published(root, &ready.words, &want).await;
    // The next time there is nothing to mend.
    let mut v = open(root).await.unwrap();
    assert_eq!(v.take_notes(), Vec::<String>::new());
    assert!(contents(&mut v).await.unwrap() == want);
}

/// Each kind of damage to each file. `DAMAGE_ROUNDS` does it more than once, each time in another
/// place, and `DAMAGE_ONLY` names one file.
#[test]
fn any_file_can_be_damaged() {
    let rt = || tokio::runtime::Runtime::new().unwrap();
    let ready = rt().block_on(prepare());
    let rounds: u64 = std::env::var("DAMAGE_ROUNDS").map_or(1, |s| s.parse().unwrap());
    let only = std::env::var("DAMAGE_ONLY").unwrap_or_default();
    let kinds = [Gone, Empty, Cut, Bit, Zeros, Old];
    let mut cases = Vec::new();
    for round in 0..rounds {
        for file in ready.local_files().iter().filter(|f| f.ends_with(&only)) {
            cases.extend(kinds.map(|how| (round * 1000 + cases.len() as u64, file.clone(), how)));
        }
    }
    // The earlier copy names the folder it was made in.
    cases.retain(|(_, file, how)| !(file == "config.json" && matches!(how, Old)));
    let next = std::sync::atomic::AtomicUsize::new(0);
    let failed = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..6 {
            s.spawn(|| {
                while let Some((seed, file, how)) =
                    cases.get(next.fetch_add(1, std::sync::atomic::Ordering::SeqCst))
                {
                    // One that fails does not keep the others from running.
                    let one = std::panic::catch_unwind(AssertUnwindSafe(|| {
                        let mut rng = StdRng::seed_from_u64(*seed);
                        let (_tmp, root) = ready.again();
                        let old = ready.tmp.path().join("old").join(file);
                        hurt(&root.join("home").join(file), &old, *how, &mut rng);
                        rt().block_on(still_right(&ready, &root, &mut rng));
                    }));
                    if one.is_err() {
                        failed.lock().unwrap().push((*seed, file.clone(), *how));
                    }
                }
            });
        }
    });
    let failed = failed.into_inner().unwrap();
    assert!(
        failed.is_empty(),
        "{} of {}: {failed:#?}",
        failed.len(),
        cases.len()
    );
}

const DAMAGED: &str = "copy of the file list was damaged";

/// The upload of a new version stops when only its file list is missing on storage. Then this
/// Mac's list is damaged. The list was signed before its upload began, so nothing is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_that_waits_for_its_upload_survives_damage() {
    let ready = prepare().await;
    for (how, signed) in [
        (Cut, true),
        (Gone, true),
        (Zeros, true),
        (Cut, false),
        (Bit, true),
    ] {
        let mut rng = StdRng::seed_from_u64(5);
        let (_tmp, root) = ready.again();
        let faulty = Arc::new(FaultyBackend::new(storage(&root), 0.0, 1));
        let home = Home::new(root.join("home")).unwrap();
        let mut v = Vault::unlock(&home, ready.id, faulty.clone(), PW, settings())
            .await
            .unwrap();
        let before = v.version();
        faulty.set_fail_put_kind(Some(ObjectKind::Catalog));
        add(&mut v, &root, "new.bin", b"waits").await.unwrap_err();
        assert_eq!(v.version(), before + 1);
        drop(v);

        let dir = ready.dir(&root);
        hurt(
            &dir.join("catalog.db"),
            Path::new("/nowhere"),
            how,
            &mut rng,
        );
        if !signed {
            std::fs::remove_file(dir.join("snapshot.next")).unwrap();
        }
        let mut v = open(&root).await.unwrap();
        let notes = v.take_notes();
        let mut want = ready.model.clone();
        if signed {
            want.insert("/new.bin".into(), b"waits".to_vec());
            assert_eq!(v.version(), before + 1, "{how:?} {notes:?}");
            assert!(contents(&mut v).await.unwrap() == want);
            let plan = v.plan_resume().await.unwrap();
            assert_eq!(plan.publish_version, Some(before + 1));
            v.execute_resume(plan.token).await.unwrap();
        } else {
            // Then the vault is as it was, and that is said.
            assert_eq!(v.version(), before);
            assert_eq!(notes.len(), 1, "{notes:?}");
            assert!(notes[0].contains(DAMAGED), "{notes:?}");
            assert!(contents(&mut v).await.unwrap() == want);
            add(&mut v, &root, "new.bin", b"again").await.unwrap();
            want.insert("/new.bin".into(), b"again".to_vec());
        }
        drop(v);
        published(&root, &ready.words, &want).await;
    }
}

/// The list and both of its signed copies are damaged. Nothing made from it may reach storage, also
/// not when an upload that was cut off is finished. The newest list on storage takes its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_damaged_list_without_a_good_copy_is_not_published() {
    let ready = prepare().await;
    for waits in [true, false] {
        let (_tmp, root) = ready.again();
        let faulty = Arc::new(FaultyBackend::new(storage(&root), 0.0, 1));
        let home = Home::new(root.join("home")).unwrap();
        let mut v = Vault::unlock(&home, ready.id, faulty.clone(), PW, settings())
            .await
            .unwrap();
        let before = v.version();
        if waits {
            faulty.set_fail_put_kind(Some(ObjectKind::Catalog));
            add(&mut v, &root, "new.bin", b"waits").await.unwrap_err();
        }
        assert_eq!(v.version(), before + waits as u64);
        drop(v);

        // One index says something else than its table. The files are all still in there.
        let dir = ready.dir(&root);
        let sql = rusqlite::Connection::open(dir.join("catalog.db")).unwrap();
        sql.execute_batch(
            "PRAGMA writable_schema = ON;
             DELETE FROM sqlite_master WHERE name = 'extents_blob';",
        )
        .unwrap();
        sql.close().unwrap();
        std::fs::write(dir.join("snapshot.last"), b"broken").unwrap();
        let _ = std::fs::write(dir.join("snapshot.next"), b"broken");

        let mut v = open(&root).await.unwrap();
        if waits {
            let plan = v.plan_resume().await.unwrap();
            assert_eq!(plan.publish_version, None, "{plan:?}");
        }
        let mut want = ready.model.clone();
        add(&mut v, &root, "next.bin", b"next").await.unwrap();
        want.insert("/next.bin".into(), b"next".to_vec());
        let notes = v.take_notes();
        let say = match waits {
            true => "list of it was damaged. The vault is as it was before that upload",
            false => DAMAGED,
        };
        assert!(notes.len() == 1 && notes[0].contains(say), "{notes:?}");
        assert_eq!(v.version(), before + 1);
        assert!(v.catalog().damage().unwrap().is_none());
        drop(v);
        published(&root, &ready.words, &want).await;
    }
}

/// Another program writes to the list while the vault is open. The change that comes next is not
/// made from that list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn damage_while_the_vault_is_open_is_not_published() {
    let ready = prepare().await;
    let (_tmp, root) = ready.again();
    let mut v = open(&root).await.unwrap();
    add(&mut v, &root, "one.bin", b"one").await.unwrap();
    let mut want = ready.model.clone();
    want.insert("/one.bin".into(), b"one".to_vec());
    let sql = rusqlite::Connection::open(ready.dir(&root).join("catalog.db")).unwrap();
    let hit = sql
        .execute(
            "UPDATE nodes SET name = 'wrong' WHERE name = 'file 3.bin'",
            [],
        )
        .unwrap();
    assert!(hit > 0);
    drop(sql);
    // One comparison counts for a minute, so it takes a new handle to see it at once.
    let mut v2 = open(&root).await.unwrap();
    assert!(v2.take_notes()[0].contains(DAMAGED));
    assert!(contents(&mut v2).await.unwrap() == want);
    // The first one goes on with the list that the second put there.
    add(&mut v, &root, "two.bin", b"two").await.unwrap();
    want.insert("/two.bin".into(), b"two".to_vec());
    drop((v, v2));
    published(&root, &ready.words, &want).await;
    let mut v = open(&root).await.unwrap();
    assert!(contents(&mut v).await.unwrap() == want);
}

/// One program changes the vault while others open it again and again. None of them takes a
/// change for damage.
#[test]
fn a_change_in_another_program_is_not_damage() {
    let rt = || tokio::runtime::Runtime::new().unwrap();
    let ready = rt().block_on(prepare());
    let (_tmp, root) = ready.again();
    let done = std::sync::atomic::AtomicBool::new(false);
    let opened = std::sync::atomic::AtomicUsize::new(0);
    use std::sync::atomic::Ordering::SeqCst;
    let mut want = ready.model.clone();
    std::thread::scope(|s| {
        for _ in 0..3 {
            s.spawn(|| {
                rt().block_on(async {
                    while !done.load(SeqCst) {
                        let mut v = open(&root).await.unwrap();
                        assert_eq!(v.take_notes(), Vec::<String>::new());
                        let n = v.catalog().subtree(ROOT_ID, false).unwrap().len();
                        assert!(n >= ready.model.len(), "{n}");
                        opened.fetch_add(1, SeqCst);
                    }
                })
            });
        }
        let changes = s.spawn(|| {
            let r = std::panic::catch_unwind(AssertUnwindSafe(|| {
                rt().block_on(async {
                    let mut v = open(&root).await.unwrap();
                    for i in 0..25 {
                        let name = format!("more {i}.bin");
                        add(&mut v, &root, &name, name.as_bytes()).await.unwrap();
                    }
                    assert_eq!(v.take_notes(), Vec::<String>::new());
                })
            }));
            done.store(true, SeqCst);
            r.unwrap();
        });
        changes.join().unwrap();
    });
    for i in 0..25 {
        let name = format!("more {i}.bin");
        want.insert(format!("/{name}"), name.into_bytes());
    }
    assert!(opened.load(SeqCst) > 5);
    rt().block_on(published(&root, &ready.words, &want));
}

/// This Mac's list is gone, and so is every list on storage. That is not an empty vault.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_emptied_storage_is_not_an_empty_vault() {
    let ready = prepare().await;
    let (_tmp, root) = ready.again();
    for f in ["catalog.db", "snapshot.last"] {
        std::fs::remove_file(ready.dir(&root).join(f)).unwrap();
    }
    let drive = root.join("drive");
    std::fs::rename(&drive, root.join("elsewhere")).unwrap();
    std::fs::create_dir(&drive).unwrap();
    // As when the disk with the vault is not connected.
    let e = open(&root).await.err().expect("refused");
    assert!(matches!(e, Error::StorageGone(_)), "{e}");
    std::fs::create_dir(drive.join("LockTight")).unwrap();
    let e = open(&root).await.err().expect("refused");
    assert!(matches!(e, Error::VaultGone(_)), "{e}");
    assert!(e.to_string().contains("Nothing was changed"), "{e}");
    // It comes back with the files.
    std::fs::remove_dir_all(&drive).unwrap();
    std::fs::rename(root.join("elsewhere"), &drive).unwrap();
    let mut v = open(&root).await.unwrap();
    assert!(contents(&mut v).await.unwrap() == ready.model);
}

/// The words set a new passphrase, and nothing else changes on this Mac.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forgotten_passphrase_is_replaced_with_the_words() {
    let ready = prepare().await;
    let (_tmp, root) = ready.again();
    let home = Home::new(root.join("home")).unwrap();
    let quick = Vault::enable_quick_unlock(&home, ready.id, PW).unwrap();
    let dir = ready.dir(&root);
    std::fs::create_dir(dir.join("stage")).unwrap();
    std::fs::write(dir.join("stage/waits"), b"not uploaded yet").unwrap();
    let file = |f: &str| std::fs::read(dir.join(f)).unwrap();
    let kept = ["state.json", "vault.json", "snapshot.last", "place.json"].map(file);

    let mut v = recover(&root, "home", &ready.words, b"Another one!")
        .await
        .unwrap();
    assert!(v.was_here() && !v.kit_pending());
    assert_eq!(v.take_notes(), Vec::<String>::new());
    assert!(contents(&mut v).await.unwrap() == ready.model);
    drop(v);
    assert!(kept == ["state.json", "vault.json", "snapshot.last", "place.json"].map(file));
    assert_eq!(file("stage/waits"), b"not uploaded yet");
    assert_eq!(home.load_config().unwrap().vaults.len(), 1);
    assert!(matches!(open(&root).await, Err(Error::BadPassphrase)));
    let s = storage(&root);
    Vault::unlock(&home, ready.id, s.clone(), b"Another one!", settings())
        .await
        .unwrap();
    Vault::unlock_quick(&home, ready.id, s, &quick, settings())
        .await
        .unwrap();

    // Other words change nothing.
    let other = locktight_core::crypto::RecoverySeed::generate().to_words();
    let kept = file("keyfile.json");
    let r = recover(&root, "home", &other, b"A third one!").await;
    assert!(matches!(r, Err(Error::NotFound(_))));
    assert_eq!(file("keyfile.json"), kept);
}

/// The way out when storage lost the newest version and this Mac's copies of it are gone, too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_words_accept_an_older_vault() {
    let ready = prepare().await;
    let (_tmp, root) = ready.again();
    let mut v = open(&root).await.unwrap();
    let newest = v.version();
    copy_dir(&root.join("drive"), &root.join("before"));
    add(&mut v, &root, "lost.bin", b"lost").await.unwrap();
    drop(v);
    for f in ["catalog.db", "snapshot.last"] {
        std::fs::remove_file(ready.dir(&root).join(f)).unwrap();
    }
    std::fs::remove_dir_all(root.join("drive")).unwrap();
    std::fs::rename(root.join("before"), root.join("drive")).unwrap();
    let e = open(&root).await.err().expect("refused");
    assert!(matches!(e, Error::Rollback(_)), "{e}");
    let mut v = recover(&root, "home", &ready.words, PW).await.unwrap();
    let notes = v.take_notes();
    assert!(
        notes.iter().any(|n| n.contains(&format!("is v{newest}"))),
        "{notes:?}"
    );
    assert!(contents(&mut v).await.unwrap() == ready.model);
    drop(v);
    let mut v = open(&root).await.unwrap();
    add(&mut v, &root, "new.bin", b"new").await.unwrap();
    drop(v);
    let mut want = ready.model.clone();
    want.insert("/new.bin".into(), b"new".to_vec());
    published(&root, &ready.words, &want).await;
}

/// Many programs start at once on a Mac that has no LockTight folder yet, and each of them writes
/// its own small files.
#[test]
fn many_programs_share_the_small_files() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("home");
    let ids: Vec<[u8; 16]> = (0..12).map(|_| new_vault_id()).collect();
    let seen = std::sync::Mutex::new(std::collections::BTreeSet::new());
    std::thread::scope(|s| {
        for (i, id) in ids.iter().enumerate() {
            let (root, seen) = (&root, &seen);
            s.spawn(move || {
                let home = Home::new(root.clone()).unwrap();
                seen.lock().unwrap().insert(home.install_id().unwrap());
                std::fs::create_dir_all(home.vault_dir(id)).unwrap();
                home.register_vault(id, BackendSpec::Drive, i as i64)
                    .unwrap();
                assert!(
                    home.load_config()
                        .unwrap()
                        .vaults
                        .contains_key(&hex::encode(id))
                );
                seen.lock().unwrap().insert(home.install_id().unwrap());
            });
        }
    });
    assert_eq!(seen.into_inner().unwrap().len(), 1, "one Mac has one id");
    let home = Home::new(root.clone()).unwrap();
    let all = home.load_config().unwrap();
    assert_eq!(all.vaults.len(), ids.len());

    // The list comes back from the vaults' folders. A vault that was removed does not.
    home.forget_vault(&ids[0]).unwrap();
    let me = home.install_id().unwrap();
    std::fs::write(root.join("config.json"), "{").unwrap();
    std::fs::remove_file(root.join("install_id")).unwrap();
    std::fs::write(root.join("install_id"), &me).unwrap();
    let again = home.load_config().unwrap();
    assert_eq!(again.vaults.len(), ids.len() - 1);
    assert!(again.vaults.iter().all(|(id, e)| all.vaults[id] == *e));
    assert_eq!(home.install_id().unwrap(), me);
    // The id is known in two places.
    std::fs::write(root.join("install_id"), [0u8; 24]).unwrap();
    assert_eq!(home.install_id().unwrap(), me);
    assert_eq!(
        std::fs::read(root.join("install_id")).unwrap(),
        me.as_bytes()
    );

    // Whoever reads a file that many write sees all of one of them.
    let f = root.join("shared.json");
    let (texts, done): (Vec<Vec<u8>>, _) = (
        (1..7u8)
            .map(|i| vec![b'0' + i; 20_000 * i as usize])
            .collect(),
        std::sync::atomic::AtomicUsize::new(0),
    );
    write_atomic(&f, &texts[0]).unwrap();
    std::thread::scope(|s| {
        for t in &texts {
            let (f, done) = (&f, &done);
            s.spawn(move || {
                for _ in 0..20 {
                    write_atomic(f, t).unwrap();
                }
                done.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            });
        }
        while done.load(std::sync::atomic::Ordering::SeqCst) < texts.len() {
            assert!(texts.contains(&std::fs::read(&f).unwrap()));
        }
    });
    let left: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.contains("tmp"))
        .collect();
    assert_eq!(left, Vec::<String>::new());
}
