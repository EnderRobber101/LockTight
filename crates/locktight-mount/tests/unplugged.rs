//! The vault is on an external disk, and that is pulled out while the Finder folder is open.
//!
//! What is on this Mac stays usable, changes wait here, and what needs the disk says so. When the
//! disk is back everything goes on, and nothing counts as damaged or deleted.

use locktight_core::Error;
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::check::{CheckOptions, CheckOutcome};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::fs::MountFs;
use locktight_mount::mount::{MountOptions, build_fs, commit_staged, preview, refresh};
use nfsserve::nfs::{filename3, nfsstat3, sattr3, set_size3};
use small_disk::SmallDisk;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

#[path = "../../locktight-core/tests/small_disk/mod.rs"]
mod small_disk;

const MB: usize = 1024 * 1024;

fn n(s: &str) -> filename3 {
    s.as_bytes().to_vec().into()
}

fn rnd(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E3779B97F4A7C15) | 1;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x as u8
    };
    (0..len).map(|_| next()).collect()
}

struct Fx {
    disk: Arc<SmallDisk>,
    tmp: tempfile::TempDir,
    v: Vault,
    fs: Arc<MountFs>,
    files: BTreeMap<String, Vec<u8>>,
}

impl Fx {
    async fn new() -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let disk = Arc::new(SmallDisk::new(tmp.path(), "vault", 1500));
        let b: DynBackend = Arc::new(LocalBackend::new(disk.path()));
        // The waiting times of real use: what the disk is needed for must fail at once.
        let settings = Settings {
            retry: RetryPolicy::default(),
            lease_settle: Duration::ZERO,
            ..Default::default()
        };
        let (mut v, words) = Vault::create(
            &Home::new(tmp.path().join("home")).unwrap(),
            BackendSpec::Local {
                path: disk.path().into(),
            },
            b,
            new_vault_id(),
            b"pw",
            Geometry::new(4 * MB as u64).unwrap(),
            KdfParams::INSECURE_FAST,
            settings,
        )
        .await
        .unwrap();
        v.confirm_recovery_kit(&words.to_words()).await.unwrap();
        let mut files = BTreeMap::new();
        for (name, len) in [("big", 12 * MB), ("small", 5000), ("other", 7000)] {
            let data = rnd(len, len as u64);
            std::fs::write(tmp.path().join(name), &data).unwrap();
            let plan = v.plan_put(&[tmp.path().join(name)], "/").unwrap();
            v.execute_put(plan).await.unwrap();
            files.insert(name.to_string(), data);
        }
        let o = MountOptions {
            mountpoint: tmp.path().join("unused"),
            ssd_cap: 1 << 30,
            ram_cap: 16 << 20,
            speed: locktight_mount::speed::Speed::Normal,
            zip_folders: false,
            nobrowse: true,
        };
        let fs = build_fs(&mut v, &o).await.unwrap();
        fs.ask_about_writers(Arc::new(|| Ok(Default::default())));
        Fx {
            disk,
            tmp,
            v,
            fs,
            files,
        }
    }

    async fn read(&self, name: &str, at: usize) -> Result<Vec<u8>, nfsstat3> {
        let id = self.fs.op_lookup(1, &n(name)).await?;
        self.fs.op_read(id, at as u64, 65536).await.map(|r| r.0)
    }

    async fn save(&mut self, name: &str, data: Vec<u8>) {
        let id = match self.fs.op_lookup(1, &n(name)).await {
            Ok(id) => id,
            Err(_) => self.fs.op_create(1, &n(name), None).await.unwrap().0,
        };
        let empty = sattr3 {
            size: set_size3::size(0),
            ..Default::default()
        };
        self.fs.op_setattr(id, empty).await.unwrap();
        for (i, part) in data.chunks(256 * 1024).enumerate() {
            let at = i as u64 * 256 * 1024;
            self.fs.op_write(id, at, part).await.unwrap();
        }
        self.fs.op_commit(id).await.unwrap();
        self.files.insert(name.into(), data);
    }

    async fn upload(&mut self) -> Result<(), Error> {
        let token = preview(&self.fs)?.token;
        self.fs.st.lock().unwrap().ov.pretend_quiet();
        let work = self.tmp.path().join("work");
        commit_staged(&mut self.v, self.fs.clone(), work, Some(token), None)
            .await
            .map(drop)
    }

    /// Every file is here and right, in Finder and in the vault.
    async fn all_well(&mut self, when: &str) {
        for (name, data) in &self.files {
            for at in (0..data.len().max(1)).step_by(65536) {
                let want = &data[at..data.len().min(at + 65536)];
                match self.read(name, at).await {
                    Ok(got) => assert!(got == want, "{when}: {name} at {at}"),
                    Err(e) => panic!("{when}: {name} at {at}: {e:?}"),
                }
            }
        }
        assert!(preview(&self.fs).unwrap().is_empty(), "{when}");
        for (name, data) in &self.files {
            let got = self.v.read_to_memory(&format!("/{name}")).await.unwrap();
            assert!(got == *data, "{when}: {name}");
        }
        let o = CheckOptions {
            restart: true,
            ..Default::default()
        };
        match self.v.check(&o, Arc::new(AtomicBool::new(false))).await {
            Ok(CheckOutcome::Finished(r)) => assert!(r.is_clean(), "{when}: {r:?}"),
            r => panic!("{when}: {r:?}"),
        }
    }
}

/// It takes no time to say that the disk is not there: no waiting as for the Internet.
fn at_once(since: Instant, what: &str) {
    assert!(since.elapsed() < Duration::from_secs(20), "{what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_folder_is_used_without_the_disk() {
    let mut fx = Fx::new().await;
    // The newest blob is always here. "big" is in others.
    let there = fx.files["small"].clone();
    assert_eq!(fx.read("small", 0).await.unwrap(), there);

    fx.disk.unplug();
    let t = Instant::now();
    // What is here can still be read, and the rest cannot.
    assert_eq!(fx.read("small", 0).await.unwrap(), there);
    let e = fx.read("big", MB).await.unwrap_err();
    assert!(matches!(e, nfsstat3::NFS3ERR_IO), "{e:?}");
    at_once(t, "a read");
    // Work goes on.
    fx.save("small", rnd(6000, 1)).await;
    fx.save("new", rnd(3 * MB, 2)).await;
    fx.fs.op_mkdir(1, &n("dir")).await.unwrap();
    fx.fs
        .op_rename(1, &n("other"), 1, &n("other 2"))
        .await
        .unwrap();
    let other = fx.files.remove("other").unwrap();
    fx.files.insert("other 2".into(), other);
    let t = Instant::now();
    for _ in 0..2 {
        let e = fx.upload().await.unwrap_err();
        assert!(matches!(e, Error::StorageGone(_)), "{e:?}");
        assert!(e.to_string().contains("connect"), "{e}");
    }
    let fs = fx.fs.clone();
    let e = refresh(&mut fx.v, &fs, true).await.map(drop);
    assert!(
        matches!(e, Ok(()) | Err(Error::StorageGone(_))),
        "{:?}",
        e.unwrap_err()
    );
    at_once(t, "an upload");
    assert_eq!(fx.read("small", 0).await.unwrap(), fx.files["small"]);
    assert_eq!(preview(&fx.fs).unwrap().changes.overwritten.len(), 1);

    fx.disk.plug();
    fx.upload().await.unwrap();
    fx.all_well("the disk is back").await;
}

/// The disk goes away in the middle of reads and uploads. `PULLS=40` does it more often.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_disk_is_pulled_out_at_any_moment() {
    let mut fx = Fx::new().await;
    let pulls = std::env::var("PULLS").map_or(8, |n| n.parse().unwrap());
    let mut failed = 0;
    for i in 0..pulls {
        let after = Duration::from_millis((i / 2) * (i / 2) * 4);
        let when = format!("round {i}, pulled out after {after:?}");
        fx.save("small", rnd(6000, 100 + i)).await;
        fx.save(&format!("new{i}"), rnd(3 * MB, 200 + i)).await;
        fx.fs.store.ram.clear();
        fx.fs.store.pages.clear_unpinned();
        let d = fx.disk.clone();
        let puller = std::thread::spawn(move || {
            std::thread::sleep(after);
            d.unplug();
        });
        let mut more = 0;
        while !puller.is_finished() {
            more += 1;
            if i % 2 == 0 {
                if let Err(e) = fx.upload().await {
                    assert!(!e.is_disk_full(), "{when}: {e}");
                    assert!(!e.to_string().contains("damage"), "{when}: {e}");
                    failed += 1;
                    break;
                }
                fx.save("small", rnd(6000, 1000 * i + more)).await;
                fx.save("again", rnd(MB, 1000 * i + more)).await;
                continue;
            }
            fx.fs.store.ram.clear();
            fx.fs.store.pages.clear_unpinned();
            let mut there = true;
            for at in (0..12 * MB).step_by(65536) {
                match fx.read("big", at).await {
                    Ok(d) => assert!(d == fx.files["big"][at..at + 65536], "{when}: {at}"),
                    Err(e) => {
                        assert!(matches!(e, nfsstat3::NFS3ERR_IO), "{when}: {e:?}");
                        there = false;
                        break;
                    }
                }
            }
            if !there {
                failed += 1;
                break;
            }
        }
        puller.join().unwrap();
        fx.disk.plug();
        // An upload that was cut off at its very end is finished by hand first.
        if !fx.v.pending_work().unwrap().is_empty() {
            let plan = fx.v.plan_resume().await.unwrap();
            fx.v.execute_resume(plan.token).await.unwrap();
            let fs = fx.fs.clone();
            refresh(&mut fx.v, &fs, false).await.unwrap();
        }
        fx.upload().await.unwrap_or_else(|e| panic!("{when}: {e}"));
        fx.all_well(&when).await;
    }
    assert!(failed > pulls / 3, "{failed}");
}
