//! The third review of 2026-12-23, replayed on the core: contents that an upload leaves out never
//! reach storage in any form (R3), and a vault takes no files until someone has shown that they
//! have its recovery words, whatever happened to this Mac's record of it (R4). An approval to put
//! the file list back is for what was shown, not for as many missing files of other names (R7).

mod copies;

use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{
    Backend, BackendSpec, BlobUpload, DynBackend, ObjectInfo, ObjectKind, RetryPolicy,
};
use locktight_core::consts::BLOB_HEADER_LEN;
use locktight_core::crypto::KdfParams;
use locktight_core::error::{Error, Result};
use locktight_core::format::{BlobHeader, Geometry, UploadChunk, decrypt_frames};
use locktight_core::home::Home;
use locktight_core::kit::KitState;
use locktight_core::names::ObjectName;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const PASS: &[u8] = b"pw-a";
const BLOB: u64 = 1024 * 1024;

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        slice_size: 128 * 1024,
        ..Default::default()
    }
}

// ---------------------------------------------------------------- storage that keeps everything

type Sent = Arc<Mutex<BTreeMap<[u8; 16], Vec<u8>>>>;

/// Keeps a copy of every blob that was ever sent, also of the ones that were given up or deleted.
struct Recording {
    inner: LocalBackend,
    sent: Sent,
}

struct RecordingUpload {
    id: [u8; 16],
    inner: Box<dyn BlobUpload>,
    sent: Sent,
}

#[async_trait::async_trait]
impl BlobUpload for RecordingUpload {
    async fn put_chunk(&mut self, c: &UploadChunk) -> Result<()> {
        {
            let mut sent = self.sent.lock().unwrap();
            let b = sent.entry(self.id).or_default();
            b.truncate(c.offset as usize);
            b.extend_from_slice(&c.data);
        }
        self.inner.put_chunk(c).await
    }
    async fn finish(&mut self) -> Result<String> {
        self.inner.finish().await
    }
    async fn abort(&mut self) {
        self.inner.abort().await
    }
}

#[async_trait::async_trait]
impl Backend for Recording {
    fn describe(&self) -> String {
        self.inner.describe()
    }
    async fn prepare(&self) -> Result<()> {
        self.inner.prepare().await
    }
    async fn put_named(&self, k: ObjectKind, name: &str, d: bytes::Bytes) -> Result<String> {
        self.inner.put_named(k, name, d).await
    }
    async fn get_named(&self, k: ObjectKind, name: &str) -> Result<Option<bytes::Bytes>> {
        self.inner.get_named(k, name).await
    }
    async fn create_named(&self, k: ObjectKind, name: &str, d: bytes::Bytes) -> Result<String> {
        self.inner.create_named(k, name, d).await
    }
    async fn list(&self) -> Result<Vec<ObjectInfo>> {
        self.inner.list().await
    }
    async fn begin_blob(&self, id: &[u8; 16], total: u64) -> Result<Box<dyn BlobUpload>> {
        Ok(Box::new(RecordingUpload {
            id: *id,
            inner: self.inner.begin_blob(id, total).await?,
            sent: self.sent.clone(),
        }))
    }
    async fn read_range(&self, id: &str, offset: u64, len: u64) -> Result<bytes::Bytes> {
        self.inner.read_range(id, offset, len).await
    }
    async fn delete(&self, id: &str) -> Result<()> {
        self.inner.delete(id).await
    }
    async fn trash(&self, id: &str) -> Result<()> {
        self.inner.trash(id).await
    }
}

struct Fx {
    tmp: tempfile::TempDir,
    v: Vault,
    words: String,
    sent: Sent,
}

impl Fx {
    async fn new() -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let sent = Sent::default();
        let drive = tmp.path().join("drive");
        let storage: DynBackend = Arc::new(Recording {
            inner: LocalBackend::new(&drive),
            sent: sent.clone(),
        });
        let (mut v, seed) = Vault::create(
            &Home::new(tmp.path().join("mac")).unwrap(),
            BackendSpec::Local { path: drive },
            storage,
            new_vault_id(),
            PASS,
            Geometry::new(BLOB).unwrap(),
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
        std::fs::create_dir(tmp.path().join("D")).unwrap();
        Fx {
            tmp,
            v,
            words: seed.to_words().to_string(),
            sent,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.tmp.path().join("D").join(name)
    }

    fn write(&self, name: &str, data: &[u8]) -> PathBuf {
        let p = self.path(name);
        std::fs::write(&p, data).unwrap();
        p
    }

    /// As for files on a disk that cannot be cloned to this one.
    fn no_clones(&self) {
        let dir = self.v.dir().join("clones");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::write(&dir, b"in the way").unwrap();
    }

    /// Everything readable in every blob that was ever sent, opened with the keys that a new Mac
    /// gets from the recovery words: the plaintext, and whatever is compressed in it.
    async fn readable(&self) -> Vec<Vec<u8>> {
        let home = tempfile::tempdir_in(self.tmp.path()).unwrap().keep();
        let drive = self.tmp.path().join("drive");
        let v = Vault::recover(
            &Home::new(home).unwrap(),
            BackendSpec::Local {
                path: drive.clone(),
            },
            Arc::new(LocalBackend::new(&drive)),
            &self.words,
            b"pw-b",
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        let ctx = v.read_ctx(None).unwrap();
        let mut out = Vec::new();
        for (id, ct) in self.sent.lock().unwrap().iter() {
            // One that was cut off: its whole frames.
            let g = ctx.geometry;
            let mut frames = 0;
            while frames < g.frame_count() && {
                let (off, len) = g.ct_span(0, frames);
                off + len <= ct.len() as u64
            } {
                frames += 1;
            }
            if frames == 0 {
                continue;
            }
            // Parity is made of what is encrypted already.
            if BlobHeader::decode(&ctx.keys, &ct[..BLOB_HEADER_LEN]).is_err() {
                continue;
            }
            let (off, len) = g.ct_span(0, frames - 1);
            let ct = &ct[off as usize..(off + len) as usize];
            let pt = decrypt_frames(&ctx.keys, g, id, 0, ct).unwrap();
            for at in places(&pt, &[0x28, 0xB5, 0x2F, 0xFD]) {
                let mut text = Vec::new();
                let d = zstd::stream::read::Decoder::new(&pt[at..]).unwrap();
                let _ = d.single_frame().take(8 << 20).read_to_end(&mut text);
                out.push(text);
            }
            out.push(pt);
        }
        out
    }

    async fn was_sent(&self, marker: &[u8]) -> bool {
        let readable = self.readable().await;
        readable.iter().any(|t| places(t, marker).next().is_some())
    }
}

/// Where `what` is in `data`.
fn places<'a>(data: &'a [u8], what: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    (0..data.len()).filter(move |i| data[*i] == what[0] && data[*i..].starts_with(what))
}

/// Contents of `size` bytes with `marker` near the start and near the end.
fn marked(size: usize, marker: &str, compressible: bool) -> Vec<u8> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut d: Vec<u8> = (0..size)
        .map(|i| {
            if compressible {
                return b"the same words again and again. "[i % 32];
            }
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    let m = marker.as_bytes();
    d[..m.len()].copy_from_slice(m);
    d[size - m.len()..].copy_from_slice(m);
    d
}

const OLD: &str = "<<contents-in-the-vault>>";
const A: &str = "<<contents-reviewed-as-A>>";
const B: &str = "<<contents-changed-to--B>>";
const CALM: &str = "<<another-file-of-the-run>>";

/// The review's sequence for every way a file is read: a replacement A is reviewed together with
/// a second file, A becomes B, and the upload goes on without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn contents_that_were_left_out_are_in_no_object() {
    for cloned in [true, false] {
        for (size, compressible) in [
            (4_000, false),
            (40_000, true),
            (9 << 20, false),
            (9 << 20, true),
            (66 << 20, true),
        ] {
            for replaces in [true, false] {
                let case = format!("{size}, {compressible}, clones {cloned}, replaces {replaces}");
                let mut fx = Fx::new().await;
                if !cloned {
                    fx.no_clones();
                }
                let p = fx.write("x.dat", &marked(4_000, OLD, false));
                if replaces {
                    let plan = fx.v.plan_put(std::slice::from_ref(&p), "/").unwrap();
                    fx.v.execute_put(plan).await.unwrap();
                }
                fx.write("x.dat", &marked(size, A, compressible));
                let calm = fx.write("calm.dat", &marked(2_500_000, CALM, true));
                let plan = fx.v.plan_put(&[p.clone(), calm.clone()], "/").unwrap();
                fx.write("x.dat", &marked(size, B, compressible));
                let r = fx.v.execute_put(plan).await.unwrap();
                assert_eq!((r.files, r.left_out.len()), (1, 1), "{case}: {r:?}");
                assert!(
                    fx.was_sent(CALM.as_bytes()).await,
                    "{case}: the test can see"
                );
                assert!(!fx.was_sent(B.as_bytes()).await, "{case}: B was sent");
                assert!(!fx.was_sent(A.as_bytes()).await, "{case}: A was sent");
                // Reviewed as it is now, it goes up.
                let plan = fx.v.plan_put(&[p], "/").unwrap();
                fx.v.execute_put(plan).await.unwrap();
                assert!(fx.was_sent(B.as_bytes()).await, "{case}");
                assert!(fx.v.verify(true).await.unwrap().is_clean());
            }
        }
    }
}

/// A file that is written to all the time, and one that ends early, leave nothing behind either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_that_changes_while_it_is_read_leaves_nothing_behind() {
    for size in [9 << 20, 66 << 20] {
        let mut fx = Fx::new().await;
        fx.no_clones();
        let calm = fx.write("calm.dat", &marked(2_500_000, CALM, true));
        let p = fx.write("busy.dat", &marked(size, B, false));
        let stop = Arc::new(AtomicBool::new(false));
        let writer = {
            let (p, stop) = (p.clone(), stop.clone());
            std::thread::spawn(move || {
                use std::os::unix::fs::FileExt;
                let f = std::fs::File::options().write(true).open(p).unwrap();
                while !stop.load(Ordering::Relaxed) {
                    f.write_all_at(B.as_bytes(), 1000).unwrap();
                    std::thread::sleep(Duration::from_micros(200));
                }
            })
        };
        // As for a backup, where nobody reviewed anything.
        let mut plan = fx.v.plan_put(&[p, calm], "/").unwrap();
        for e in &mut plan.entries {
            e.reviewed = None;
        }
        let r = fx.v.execute_put(plan).await.unwrap();
        stop.store(true, Ordering::Relaxed);
        writer.join().unwrap();
        assert_eq!((r.files, r.left_out.len()), (1, 1), "{r:?}");
        assert!(r.left_out[0].reason.contains("kept changing"), "{r:?}");
        assert!(fx.was_sent(CALM.as_bytes()).await);
        assert!(!fx.was_sent(B.as_bytes()).await, "{size}");
    }
}

// ---------------------------------------------------------------- R4: proof of the recovery words

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let to = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &to);
        } else {
            std::fs::copy(e.path(), to).unwrap();
        }
    }
}

/// A Mac with a vault that is opened anew for every step, as after a restart.
struct Mac {
    tmp: tempfile::TempDir,
    id: [u8; 16],
    pass: &'static [u8],
}

impl Mac {
    /// A new vault whose words nobody has seen: saving the recovery kit failed.
    async fn with_a_failed_kit() -> (Mac, String) {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("drive");
        let (v, seed) = Vault::create(
            &Home::new(tmp.path().join("home")).unwrap(),
            BackendSpec::Local { path: path.clone() },
            Arc::new(LocalBackend::new(&path)),
            new_vault_id(),
            PASS,
            Geometry::new(BLOB).unwrap(),
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        let id = v.vault_id();
        let words = seed.to_words().to_string();
        (
            Mac {
                tmp,
                id,
                pass: PASS,
            },
            words,
        )
    }

    /// The vault that version dc6ac3c made. That version wrote no record of the kit.
    fn with_the_older_versions_vault() -> (Mac, String) {
        let kept = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/dc6ac3c");
        let tmp = tempfile::tempdir().unwrap();
        copy_dir(&kept, tmp.path());
        let id = std::fs::read_to_string(kept.join("vault_id.txt")).unwrap();
        let mac = Mac {
            tmp,
            id: hex::decode(id.trim()).unwrap().try_into().unwrap(),
            pass: b"pass",
        };
        let words = std::fs::read_to_string(kept.join("words.txt")).unwrap();
        (mac, words.trim().to_string())
    }

    fn drive(&self) -> PathBuf {
        self.tmp.path().join("drive")
    }

    fn stored(&self) -> BTreeMap<std::ffi::OsString, Vec<u8>> {
        std::fs::read_dir(self.drive().join("LockTight"))
            .unwrap()
            .map(|e| e.unwrap())
            // The trash is a folder.
            .filter(|e| e.file_type().unwrap().is_file())
            .map(|e| (e.file_name(), std::fs::read(e.path()).unwrap()))
            .collect()
    }

    fn dir(&self) -> PathBuf {
        let vaults = self.tmp.path().join("home/vaults");
        vaults.join(hex::encode(self.id))
    }

    fn state(&self) -> PathBuf {
        self.dir().join("state.json")
    }

    async fn open(&self) -> Vault {
        Vault::unlock(
            &Home::new(self.tmp.path().join("home")).unwrap(),
            self.id,
            Arc::new(LocalBackend::new(&self.drive())),
            self.pass,
            settings(),
        )
        .await
        .unwrap()
    }

    /// Another Mac, with nothing but the words. The vault's files on it, if it opens.
    async fn restore(&self, words: &str) -> Result<BTreeMap<String, Vec<u8>>> {
        let clean = tempfile::tempdir().unwrap();
        let mut v = Vault::recover(
            &Home::new(clean.path().join("home")).unwrap(),
            BackendSpec::Local { path: self.drive() },
            Arc::new(LocalBackend::new(&self.drive())),
            words,
            b"pw-b",
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await?;
        let out = clean.path().join("out");
        v.get("/", &out, false).await?;
        let mut files = BTreeMap::new();
        let mut dirs = vec![out.clone()];
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    dirs.push(p);
                } else {
                    let name = p.strip_prefix(&out).unwrap().display().to_string();
                    files.insert(name, std::fs::read(p).unwrap());
                }
            }
        }
        Ok(files)
    }

    /// Every way that changes the vault is closed, and nothing reaches storage. What is there can
    /// still be read.
    async fn takes_no_files(&self, v: &mut Vault, case: &str) {
        let before = self.stored();
        let f = self.tmp.path().join("new.txt");
        std::fs::write(&f, b"new").unwrap();
        let plan = v.plan_put(&[f], "/").unwrap();
        let mut refused = vec![v.execute_put(plan).await.unwrap_err()];
        refused.push(v.mkdir("/new folder").await.unwrap_err());
        refused.push(v.hold_write().await.unwrap_err());
        if let Some(n) = v.list("/", false).unwrap().first() {
            let path = format!("/{}", n.name);
            refused.push(v.mv(&path, "/moved").await.unwrap_err());
        }
        for e in refused {
            assert!(matches!(e, Error::KitPending), "{case}: {e:?}");
        }
        assert!(self.stored() == before, "{case}: something was uploaded");
        assert!(v.verify(true).await.unwrap().is_clean(), "{case}");
    }

    async fn put(&self, v: &mut Vault, name: &str, data: &[u8]) {
        let f = self.tmp.path().join(name);
        std::fs::write(&f, data).unwrap();
        let plan = v.plan_put(&[f], "/").unwrap();
        v.execute_put(plan).await.unwrap();
    }
}

/// The review's first history: the kit could not be saved, and then the record of that was lost.
/// Every way in which it can be lost, or say something else than a confirmation of this kit.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_or_damaged_record_is_no_proof_of_the_words() {
    let (other, others) = Mac::with_a_failed_kit().await;
    other
        .open()
        .await
        .confirm_recovery_kit(&others)
        .await
        .unwrap();
    let confirmed: serde_json::Value =
        serde_json::from_slice(&std::fs::read(other.state()).unwrap()).unwrap();
    assert!(confirmed["kit_confirmed"].is_string());
    let whole = |m: &Mac| std::fs::read(m.state()).unwrap();
    type Damage<'a> = Box<dyn Fn(&Mac) -> Option<Vec<u8>> + 'a>;
    let cases: Vec<(&str, Damage)> = vec![
        ("missing", Box::new(|_| None)),
        ("empty", Box::new(|_| Some(vec![]))),
        (
            "cut off",
            Box::new(|m| Some(whole(m)[..whole(m).len() / 2].to_vec())),
        ),
        ("null", Box::new(|_| Some(b"null".to_vec()))),
        ("not a record", Box::new(|_| Some(b"[true]".to_vec()))),
        (
            "of an older version",
            Box::new(|_| Some(br#"{"uploaded_version":1,"high_water":1,"tail":null}"#.to_vec())),
        ),
        (
            "says only that nothing is pending",
            Box::new(|m| {
                let mut v: serde_json::Value = serde_json::from_slice(&whole(m)).unwrap();
                v["kit_pending"] = false.into();
                Some(serde_json::to_vec(&v).unwrap())
            }),
        ),
        (
            "names another vault's kit",
            Box::new(|m| {
                let mut v: serde_json::Value = serde_json::from_slice(&whole(m)).unwrap();
                v["kit_confirmed"] = confirmed["kit_confirmed"].clone();
                v["kit_pending"] = false.into();
                Some(serde_json::to_vec(&v).unwrap())
            }),
        ),
    ];
    for (case, damage) in cases {
        let (mac, lost) = Mac::with_a_failed_kit().await;
        match damage(&mac) {
            Some(b) => std::fs::write(mac.state(), b).unwrap(),
            None => std::fs::remove_file(mac.state()).unwrap(),
        }
        assert_eq!(Vault::kit_state_in(&mac.dir()), KitState::Unknown, "{case}");
        let mut v = mac.open().await;
        assert_eq!(v.kit_state(), KitState::Unknown, "{case}");
        mac.takes_no_files(&mut v, case).await;

        // Nobody knows whether the words were kept, so nothing replaces them unasked.
        let before = mac.stored();
        assert!(v.new_recovery_kit(false).await.is_err(), "{case}");
        assert!(mac.stored() == before, "{case}");
        let words = v.new_recovery_kit(true).await.unwrap().to_words();
        mac.takes_no_files(&mut v, case).await;
        drop(v);

        // The same after a restart, until the new words are shown.
        let mut v = mac.open().await;
        mac.takes_no_files(&mut v, case).await;
        v.confirm_recovery_kit(&words).await.unwrap();
        drop(v);
        assert_eq!(Vault::kit_state_in(&mac.dir()), KitState::Confirmed);
        mac.put(&mut mac.open().await, "a.txt", b"kept").await;
        let there = mac.restore(&words).await.unwrap();
        assert_eq!(there, BTreeMap::from([("a.txt".into(), b"kept".to_vec())]));
        assert!(mac.restore(&lost).await.is_err(), "{case}: the lost words");
    }
}

/// The review's second history: a vault of the version before, which wrote no record, so that it
/// can be one whose setup never finished. Its owner shows the words once, and nothing else changes.
#[tokio::test(flavor = "multi_thread")]
async fn a_vault_of_an_older_version_asks_for_its_words_once() {
    let (mac, words) = Mac::with_the_older_versions_vault();
    assert_eq!(Vault::kit_state_in(&mac.dir()), KitState::Unknown);
    let mut v = mac.open().await;
    mac.takes_no_files(&mut v, "older version").await;
    let (_, others) = Mac::with_a_failed_kit().await;
    let e = v.confirm_recovery_kit(&others).await.unwrap_err();
    assert!(matches!(e, Error::BadRecoveryKit(_)), "{e:?}");
    mac.takes_no_files(&mut v, "wrong words").await;

    let before = mac.stored();
    v.confirm_recovery_kit(&words).await.unwrap();
    assert!(mac.stored() == before, "showing the words changes nothing");
    drop(v);
    let mut v = mac.open().await;
    assert_eq!(v.kit_state(), KitState::Confirmed);
    mac.put(&mut v, "later.txt", b"later").await;
    let there = mac.restore(&words).await.unwrap();
    assert_eq!(there["later.txt"], b"later");
    assert!(there.len() > 1, "{:?}", there.keys());
}

/// A kit that works is given up only when its replacement is known to be in someone's hands.
#[tokio::test(flavor = "multi_thread")]
async fn the_earlier_words_work_until_the_new_ones_are_shown() {
    for keep_the_old in [true, false] {
        let (mac, old) = Mac::with_the_older_versions_vault();
        let files = mac.restore(&old).await.unwrap();
        let mut v = mac.open().await;
        // Asked for twice: the first of the new kits was lost as well.
        let lost = v.new_recovery_kit(true).await.unwrap().to_words();
        let new = v.new_recovery_kit(true).await.unwrap().to_words();
        drop(v);
        assert_eq!(mac.restore(&old).await.unwrap(), files);
        assert_eq!(mac.restore(&new).await.unwrap(), files);

        // Either one can be shown. The others are given up then, and only then.
        let (shown, given_up) = if keep_the_old {
            (old.as_str(), new.as_str())
        } else {
            (new.as_str(), old.as_str())
        };
        let mut v = mac.open().await;
        v.confirm_recovery_kit(shown).await.unwrap();
        mac.put(&mut v, "a.txt", b"a").await;
        assert!(v.check_control_files().await.unwrap().is_empty());
        let small = copies::small_files(&v, v.backend()).await;
        assert_eq!((small.settings, small.others), (2, 0), "settings are left");
        drop(v);
        assert_eq!(mac.open().await.kit_state(), KitState::Confirmed);
        assert_eq!(mac.restore(shown).await.unwrap().len(), files.len() + 1);
        assert!(mac.restore(given_up).await.is_err());
        assert!(mac.restore(&lost).await.is_err());
    }
}

/// The settings file that the words open is damaged on storage. That can be repaired before the
/// words are shown, or nobody could ever show them.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_settings_file_can_be_repaired_before_the_words_are_shown() {
    let (mac, words) = Mac::with_the_older_versions_vault();
    let mut v = mac.open().await;
    let name = locktight_core::names::config_name(&v.config.recovery_public);
    let file = mac.drive().join("LockTight").join(name);
    let mut b = std::fs::read(&file).unwrap();
    let at = b.len() / 2;
    b[at] ^= 1;
    std::fs::write(&file, b).unwrap();
    let e = v.confirm_recovery_kit(&words).await.unwrap_err();
    assert!(e.to_string().contains("the words are right"), "{e}");
    let plan = v.plan_repair().await.unwrap();
    v.execute_repair(plan).await.unwrap();
    mac.takes_no_files(&mut v, "repaired").await;
    v.confirm_recovery_kit(&words).await.unwrap();
    assert!(!mac.restore(&words).await.unwrap().is_empty());
}

/// A Mac that has opened the vault with the words has shown them.
#[tokio::test(flavor = "multi_thread")]
async fn recovering_with_the_words_shows_them() {
    let (mac, words) = Mac::with_the_older_versions_vault();
    let home = Home::new(mac.tmp.path().join("other")).unwrap();
    let v = Vault::recover(
        &home,
        BackendSpec::Local { path: mac.drive() },
        Arc::new(LocalBackend::new(&mac.drive())),
        &words,
        b"pw-b",
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    assert_eq!(v.kit_state(), KitState::Confirmed);
    assert_eq!(Vault::kit_state_in(v.dir()), KitState::Confirmed);
}

// ---------------------------------------------------------------- R7: what the approval is for

/// The newest file list is gone, and so is one more object at a time: the same number of them, but
/// other files are affected. What was shown for one case approves nothing in another one.
#[tokio::test(flavor = "multi_thread")]
async fn an_approval_to_restore_the_file_list_is_for_the_files_it_showed() {
    let (mac, words) = Mac::with_a_failed_kit().await;
    let mut v = mac.open().await;
    v.confirm_recovery_kit(&words).await.unwrap();
    v.set_parity(2, 1).await.unwrap();
    for i in 0..4u8 {
        let data = marked(900_000, &format!("<<file-{i}>>"), false);
        mac.put(&mut v, &format!("{i}.bin"), &data).await;
    }
    let names = v.object_names();
    let folder = mac.drive().join("LockTight");
    let (mut blobs, mut parity) = (vec![], vec![]);
    for o in LocalBackend::new(&mac.drive()).list().await.unwrap() {
        match names.decode(&o.name) {
            Some(ObjectName::Blob(_)) => blobs.push(o.name),
            Some(ObjectName::Parity(_)) => parity.push(o.name),
            _ => {}
        }
    }
    let newest = names.snapshot(v.version());
    assert!(
        blobs.len() >= 3 && parity.len() >= 2,
        "{blobs:?} {parity:?}"
    );
    for f in copies::with_copies(&folder.join(newest)) {
        std::fs::remove_file(f).unwrap();
    }

    for kind in [blobs, parity] {
        // One preview for each object that can be the missing one.
        let mut shown: Vec<(u64, Vec<String>)> = Vec::new();
        for name in &kind {
            let away = mac.tmp.path().join("away");
            std::fs::rename(folder.join(name), &away).unwrap();
            let p = v.plan_catalog_recovery().await.unwrap();
            assert!(p.allowed, "{}", p.reason);
            assert_eq!(p.missing_blobs + p.missing_parity, 1);
            let again = v.plan_catalog_recovery().await.unwrap();
            assert_eq!(again.token, p.token, "nothing changed");

            // The approvals of the earlier cases are refused now, before anything is changed.
            let but_the_lock = || {
                let mut all = mac.stored();
                all.retain(|n, _| names.decode(n.to_str().unwrap()) != Some(ObjectName::Lock));
                all
            };
            let before = but_the_lock();
            for (token, files) in &shown {
                assert_ne!(*token, p.token, "{files:?} and {:?}", p.affected_files);
                let e = v.recover_catalog_from_local(*token).await.unwrap_err();
                assert!(matches!(e, Error::Stale(_)), "{e:?}");
            }
            assert!(but_the_lock() == before, "something was changed");
            shown.push((p.token, p.affected_files));
            std::fs::rename(&away, folder.join(name)).unwrap();
        }
        assert!(shown.len() >= 2);
    }
    let p = v.plan_catalog_recovery().await.unwrap();
    v.recover_catalog_from_local(p.token).await.unwrap();
    assert!(v.verify(true).await.unwrap().is_clean());
}
