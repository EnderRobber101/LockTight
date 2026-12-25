//! Reading in the Finder folder while the data of files is moved to other blobs, by this Mac or
//! by another one, and while the connection comes and goes.

use locktight_core::backend::faulty::FaultyBackend;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::check::{CheckOptions, CheckOutcome};
use locktight_core::crypto::KdfParams;
use locktight_core::format::{Geometry, blob_name};
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::fs::MountFs;
use locktight_mount::mount::{MountOptions, build_fs, follower, take_in};
use locktight_mount::speed::Speed;
use nfsserve::nfs::{filename3, nfsstat3};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn settings() -> Settings {
    Settings {
        retry: RetryPolicy::fast(),
        lease_settle: Duration::ZERO,
        upload_chunk: 256 * 1024,
        slice_size: 128 * 1024,
        ..Default::default()
    }
}

fn rnd(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// A zip file with one stored file in it.
fn zip_of(name: &str, data: &[u8]) -> Vec<u8> {
    let u16s = |v: &[u16]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>();
    let u32s = |v: &[u32]| v.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>();
    let (len, name_len) = (data.len() as u32, name.len() as u16);
    let crc = 0; // nobody checks it here
    let mut z = b"PK\x03\x04".to_vec();
    z.extend(u16s(&[20, 0, 0, 0, 0x5421]));
    z.extend(u32s(&[crc, len, len]));
    z.extend(u16s(&[name_len, 0]));
    z.extend(name.as_bytes());
    z.extend(data);
    let at = z.len() as u32;
    z.extend(b"PK\x01\x02");
    z.extend(u16s(&[20, 20, 0, 0, 0, 0x5421]));
    z.extend(u32s(&[crc, len, len]));
    z.extend(u16s(&[name_len, 0, 0, 0, 0]));
    z.extend(u32s(&[0, 0]));
    z.extend(name.as_bytes());
    let size = z.len() as u32 - at;
    z.extend(b"PK\x05\x06");
    z.extend(u16s(&[0, 0, 1, 1]));
    z.extend(u32s(&[size, at]));
    z.extend(u16s(&[0]));
    z
}

fn n(s: &str) -> filename3 {
    s.as_bytes().to_vec().into()
}

async fn ino(fs: &MountFs, path: &str) -> u64 {
    let mut i = 1;
    for p in path.split('/').filter(|x| !x.is_empty()) {
        i = fs.op_lookup(i, &n(p)).await.unwrap();
    }
    i
}

/// The Finder folder of an open vault, which follows it as in the app.
async fn folder(v: &mut Vault, root: &Path) -> Arc<MountFs> {
    let opts = MountOptions {
        mountpoint: root.join("unused-mountpoint"),
        ssd_cap: 1 << 30,
        ram_cap: 64 << 20,
        speed: Speed::Normal,
        zip_folders: true,
        nobrowse: true,
    };
    let fs = build_fs(v, &opts).await.unwrap();
    v.follower = Some(follower(&fs));
    fs.newer_lists_are_looked_for();
    fs
}

async fn read(fs: &MountFs, path: &str) -> Result<Vec<u8>, nfsstat3> {
    let id = ino(fs, path).await;
    Ok(fs.op_read(id, 0, 1 << 20).await?.0)
}

/// The main Mac `a`, and the vault opened on a second Mac `b` with its Finder folder.
struct Macs {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    a: Vault,
    b: Vault,
    fs: Arc<MountFs>,
    /// The connection of each Mac.
    links: [Arc<FaultyBackend>; 2],
}

impl Macs {
    async fn with(files: &[(&str, &[u8])]) -> Macs {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let drive = root.join("drive");
        let spec = BackendSpec::Local {
            path: drive.clone(),
        };
        let backend: DynBackend = Arc::new(LocalBackend::new(&drive));
        let links = [1, 2].map(|i| Arc::new(FaultyBackend::new(backend.clone(), 0.0, i)));
        let (mut a, seed) = Vault::create(
            &Home::new(root.join("mac-a")).unwrap(),
            spec.clone(),
            links[0].clone(),
            new_vault_id(),
            b"pw",
            Geometry::new(1024 * 1024).unwrap(),
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        a.confirm_recovery_kit(&seed.to_words()).await.unwrap();
        for (name, data) in files {
            put(&mut a, &root, name, data).await;
        }
        let mut b = Vault::recover(
            &Home::new(root.join("mac-b")).unwrap(),
            spec,
            links[1].clone(),
            &seed.to_words(),
            b"pw-b",
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        let fs = folder(&mut b, &root).await;
        Macs {
            _tmp: tmp,
            root,
            a,
            b,
            fs,
            links,
        }
    }

    async fn put(&mut self, name: &str, data: &[u8]) {
        put(&mut self.a, &self.root, name, data).await;
    }

    /// The main Mac deletes a file and cleans up, so what was in the same blob is moved.
    async fn move_data_next_to(&mut self, name: &str) {
        let gone = self.a.plan_rm(&[name.to_string()], false).unwrap();
        self.a.execute_rm(gone).await.unwrap();
        let old = self.a.plan_gc(Some(0)).await.unwrap();
        self.a.execute_gc(old).await.unwrap();
        let moves = self.a.plan_defrag(0.1, None).unwrap();
        self.a.execute_defrag(moves).await.unwrap();
        let old = self.a.plan_gc(Some(0)).await.unwrap();
        self.a.execute_gc(old).await.unwrap();
    }

    /// Read a whole file in the second Mac's Finder folder.
    async fn read(&self, path: &str) -> Result<Vec<u8>, nfsstat3> {
        read(&self.fs, path).await
    }

    /// Someone looks for a newer file list when one is wanted, as the mount does.
    async fn look(&mut self) {
        let wanted = self.fs.newer_list_wanted();
        tokio::time::timeout(Duration::from_secs(5), wanted)
            .await
            .expect("nobody asked for a newer list");
        let _ = self.b.look_for_newer_list().await;
        self.fs.looked_for_newer_list();
    }

    fn connected(&self, yes: bool) {
        self.links[1].set_crash_after((!yes).then_some(0));
    }
}

fn again_later<T>(r: &Result<T, nfsstat3>) -> bool {
    matches!(r, Err(nfsstat3::NFS3ERR_JUKEBOX))
}

async fn put(v: &mut Vault, root: &Path, name: &str, data: &[u8]) {
    let dir = root.join("src");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(name), data).unwrap();
    let plan = v.plan_put(&[dir.join(name)], "/").unwrap();
    v.execute_put(plan).await.unwrap();
}

/// `first` is in a full blob with `other`. The second Mac keeps the newest blob on its disk, and
/// that one is `last`.
async fn with_two_blobs(first: &[u8]) -> Macs {
    let (other, last) = (rnd(900_000, 101), rnd(900_000, 102));
    Macs::with(&[("first", first), ("other", &other), ("last", &last)]).await
}

#[tokio::test]
async fn a_file_opens_when_the_main_mac_has_moved_its_data() {
    let first = rnd(50_000, 1);
    let mut m = with_two_blobs(&first).await;
    m.move_data_next_to("/other").await;
    m.put("third", &rnd(50_000, 3)).await;

    let r = m.read("first").await;
    assert!(again_later(&r), "{:?}", r.map(|d| d.len()));
    let id = ino(&m.fs, "first").await;
    assert!(again_later(&m.fs.op_write(id, 0, b"x").await));
    m.look().await;
    assert_eq!(m.read("first").await.unwrap(), first);
    assert_eq!(m.read("third").await.unwrap(), rnd(50_000, 3));
}

/// Nobody waits for ever for data that is lost.
#[tokio::test]
async fn a_file_whose_data_is_lost_is_an_error_soon() {
    let mut m = with_two_blobs(&rnd(50_000, 1)).await;
    let c = m.b.catalog();
    let node = c.resolve("/first").unwrap().unwrap().node_id;
    let blob = blob_name(&c.extents_of(node).unwrap()[0].blob_id);
    std::fs::remove_file(m.root.join("drive/LockTight").join(blob)).unwrap();
    let r = m.read("first").await;
    assert!(again_later(&r), "{:?}", r.map(|d| d.len()));
    m.look().await;
    for _ in 0..3 {
        let r = m.read("first").await;
        assert!(
            matches!(r, Err(nfsstat3::NFS3ERR_IO)),
            "{:?}",
            r.map(|d| d.len())
        );
    }
    // The next upload gives it another chance.
    m.put("second", &rnd(50_000, 2)).await;
    take_in(&mut m.b, &m.fs).await.unwrap();
    let r = m.read("first").await;
    assert!(again_later(&r), "{:?}", r.map(|d| d.len()));
}

/// A check has the vault while it runs, which can be for hours.
#[tokio::test]
async fn the_folder_follows_when_a_check_finds_a_newer_list() {
    let first = rnd(50_000, 1);
    let mut m = with_two_blobs(&first).await;
    m.move_data_next_to("/other").await;
    m.put("third", &rnd(50_000, 3)).await;
    let r = m.read("first").await;
    assert!(again_later(&r), "{:?}", r.map(|d| d.len()));

    let r = m.b.check(&CheckOptions::default(), Arc::default()).await;
    assert!(
        matches!(&r, Ok(CheckOutcome::Finished(r)) if r.is_clean()),
        "{r:?}"
    );
    assert_eq!(m.read("first").await.unwrap(), first);
    assert_eq!(m.read("third").await.unwrap(), rnd(50_000, 3));
    // Nothing is left for the next sync.
    assert!(!take_in(&mut m.b, &m.fs).await.unwrap().2);
}

/// The same when it is the running check that is asked to look.
#[tokio::test]
async fn a_running_check_looks_for_a_newer_list_when_asked() {
    let mut m = with_two_blobs(&rnd(50_000, 1)).await;
    // The check begins with this list.
    take_in(&mut m.b, &m.fs).await.unwrap();
    let wanted = m.b.progress.clone();
    wanted.newer_list_wanted.store(true, Ordering::SeqCst);
    m.put("third", &rnd(50_000, 3)).await;
    let r = m.b.check(&CheckOptions::default(), Arc::default()).await;
    assert!(
        matches!(&r, Ok(CheckOutcome::Finished(r)) if r.is_clean()),
        "{r:?}"
    );
    assert!(!wanted.newer_list_wanted.load(Ordering::SeqCst));
    assert_eq!(m.read("third").await.unwrap(), rnd(50_000, 3));
}

/// A zip file that cannot be read right now is not an empty folder.
#[tokio::test]
async fn a_zip_folder_is_not_empty_after_the_connection_was_lost() {
    let inside = rnd(3_000, 9);
    let zip = zip_of("inside.bin", &inside);
    let last = rnd(1_200_000, 5);
    let m = Macs::with(&[("a.zip", &zip), ("last", &last)]).await;
    m.connected(false);
    let dir = ino(&m.fs, "a.zip.contents").await;
    let r = m.fs.op_readdir(dir, 0, 100).await;
    assert!(
        matches!(r, Err(nfsstat3::NFS3ERR_IO)),
        "without a connection: {} entries",
        r.map_or(-1, |r| r.entries.len() as i64)
    );
    m.connected(true);
    let r = m.fs.op_readdir(dir, 0, 100).await.unwrap();
    assert_eq!(r.entries.len(), 1);
    assert_eq!(m.read("a.zip.contents/inside.bin").await.unwrap(), inside);
}

/// Finder asks for the attributes of everything in a folder that it shows.
#[tokio::test]
async fn listing_a_folder_downloads_nothing_of_its_zip_files() {
    let zips: Vec<Vec<u8>> = (0..5).map(|i| zip_of("in", &rnd(300_000, i + 1))).collect();
    let names: Vec<String> = (0..5).map(|i| format!("{i}.zip")).collect();
    let files: Vec<(&str, &[u8])> = names
        .iter()
        .zip(&zips)
        .map(|(n, z)| (n.as_str(), z.as_slice()))
        .collect();
    let m = Macs::with(&files).await;
    let before = m.fs.store.stats().bytes_downloaded;
    let all = m.fs.op_readdir(1, 0, 100).await.unwrap().entries;
    assert_eq!(all.len(), 10);
    for e in &all {
        let id = m.fs.op_lookup(1, &e.name).await.unwrap();
        let a = m.fs.op_getattr(id).await.unwrap();
        assert_eq!(a.fileid, e.fileid);
        assert_eq!(format!("{a:?}"), format!("{:?}", e.attr));
        if a.mode == 0o555 {
            assert_eq!(m.fs.op_lookup(id, &n("..")).await.unwrap(), 1);
        }
    }
    assert_eq!(m.fs.store.stats().bytes_downloaded, before);
}

/// What a program gets that reads every file with nothing in the caches, in the middle of a
/// request of a job.
fn read_all(fs: &Arc<MountFs>, files: &[(String, Vec<u8>)]) -> Vec<String> {
    let (fs, files) = (fs.clone(), files.to_vec());
    let reader = std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            fs.store.pages.clear_unpinned();
            fs.store.ram.clear();
            let mut wrong = Vec::new();
            for (name, data) in files {
                match read(&fs, &name).await {
                    Ok(d) if d == data => {}
                    Ok(_) => wrong.push(format!("{name} is wrong")),
                    Err(e) => wrong.push(format!("{name}: {e:?}")),
                }
            }
            wrong
        })
    });
    reader.join().unwrap()
}

/// The same vault, ready for `job`, as often as it is needed.
struct Prepared {
    m: Macs,
    files: Vec<(String, Vec<u8>)>,
}

impl Prepared {
    /// Do `job` once for each of its requests, each time with a look at all files before that one.
    fn look_at_every_request(self, job: impl AsyncFn(&mut Vault) + Sync) {
        let id = self.m.a.vault_id();
        let (root, files) = (self.m.root.clone(), &self.files);
        let next = AtomicI64::new(0);
        let end = AtomicI64::new(i64::MAX);
        let wrong = Mutex::new(Vec::new());
        let one = async |n: i64| {
            let here = root.join(format!("at-{n}"));
            std::fs::create_dir(&here).unwrap();
            for part in ["mac-a", "drive"] {
                let cp = std::process::Command::new("cp")
                    .arg("-Rc")
                    .args([root.join(part), here.join(part)])
                    .status();
                assert!(cp.unwrap().success());
            }
            let link = Arc::new(FaultyBackend::new(
                Arc::new(LocalBackend::new(&here.join("drive"))),
                0.0,
                1,
            ));
            let home = Home::new(here.join("mac-a")).unwrap();
            let mut v = Vault::unlock(&home, id, link.clone(), b"pw", settings())
                .await
                .unwrap();
            let fs = folder(&mut v, &here).await;
            let found = Arc::new(Mutex::new(Vec::new()));
            let (f, all, out) = (fs.clone(), files.clone(), found.clone());
            link.at_call(n, move || *out.lock().unwrap() = read_all(&f, &all));
            job(&mut v).await;
            if link.clear_call() {
                end.fetch_min(n, Ordering::SeqCst);
            }
            let found = found.lock().unwrap();
            if !found.is_empty() {
                let m = format!("before request {n}: {}", found.join(", "));
                wrong.lock().unwrap().push(m);
            }
            assert_eq!(read_all(&fs, files), Vec::<String>::new());
            std::fs::remove_dir_all(&here).unwrap();
        };
        std::thread::scope(|s| {
            for _ in 0..6 {
                s.spawn(|| {
                    let rt = tokio::runtime::Runtime::new().unwrap();
                    loop {
                        let n = next.fetch_add(1, Ordering::SeqCst);
                        if n >= end.load(Ordering::SeqCst) {
                            break;
                        }
                        rt.block_on(one(n));
                    }
                });
            }
        });
        let requests = end.into_inner();
        println!("{requests} requests");
        let wrong = wrong.into_inner().unwrap();
        assert!(requests > 10 && wrong.is_empty(), "{wrong:#?}");
    }
}

/// What Clean Up moved is deleted at its old place as soon as the new one is published.
#[test]
fn every_file_opens_at_any_moment_of_a_clean_up() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let ready = rt.block_on(async {
        let files: Vec<(String, Vec<u8>)> = (0..4)
            .map(|i| (format!("f{i}"), rnd(100_000, i + 1)))
            .collect();
        let mut m = Macs::with(&[]).await;
        for (i, (name, data)) in files.iter().enumerate() {
            m.put(name, data).await;
            m.put(&format!("other{i}"), &rnd(800_000, 50 + i as u64))
                .await;
        }
        m.put("last", &rnd(900_000, 60)).await;
        let others: Vec<String> = (0..4).map(|i| format!("/other{i}")).collect();
        let gone = m.a.plan_rm(&others, false).unwrap();
        m.a.execute_rm(gone).await.unwrap();
        Prepared { m, files }
    });
    ready.look_at_every_request(async |v| {
        let gc = v.plan_gc(Some(0)).await.unwrap();
        let moves = v.plan_defrag_after(&gc, 0.1, None).unwrap();
        let r = v.execute_cleanup(gc, Some(moves), 0.1).await.unwrap();
        assert!(r.defrag.chunks_moved >= 4, "{r:?}");
    });
}

/// A repair replaces a damaged blob. The files in its sound parts could be read before.
#[test]
fn every_sound_file_opens_at_any_moment_of_a_repair() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let ready = rt.block_on(async {
        let files: Vec<(String, Vec<u8>)> = (0..12)
            .map(|i| (format!("f{i}"), rnd(300_000, i + 1)))
            .collect();
        let mut m = Macs::with(&[]).await;
        m.a.set_parity(3, 1).await.unwrap();
        for (name, data) in &files {
            m.put(name, data).await;
        }
        let c = m.a.catalog();
        let node = c.resolve("/f0").unwrap().unwrap().node_id;
        let blob = blob_name(&c.extents_of(node).unwrap()[0].blob_id);
        let p = m.root.join("drive/LockTight").join(blob);
        let mut d = std::fs::read(&p).unwrap();
        d[100_000] ^= 1;
        std::fs::write(&p, d).unwrap();
        let r = m.a.check(&CheckOptions::default(), Arc::default()).await;
        assert!(
            matches!(&r, Ok(CheckOutcome::Finished(r)) if r.damaged_blobs.len() == 1),
            "{r:?}"
        );
        // The first file is the damaged one.
        Prepared {
            m,
            files: files[1..].to_vec(),
        }
    });
    ready.look_at_every_request(async |v| {
        let plan = v.plan_repair().await.unwrap();
        let r = v.execute_repair(plan).await.unwrap();
        assert!(r.failed.is_empty(), "{r:?}");
    });
}
