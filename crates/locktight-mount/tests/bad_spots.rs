//! Stored files that are damaged or cannot be read, seen from Finder: only what needs the damaged
//! bytes fails, and the vault opens in any case.

use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::consts::FRAME_PLAINTEXT;
use locktight_core::crypto::KdfParams;
use locktight_core::format::{Geometry, blob_name};
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::fs::MountFs;
use locktight_mount::mount::{MountOptions, build_fs};
use locktight_mount::speed::Speed;
use nfsserve::nfs::{filename3, nfsstat3};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const BLOB: u64 = 4 * 1024 * 1024;
const MIB: usize = 1024 * 1024;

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

struct Fx {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    v: Vault,
    files: BTreeMap<String, Vec<u8>>,
    words: String,
    backend: DynBackend,
}

/// Forty small files, one of 10 MiB and forty more in three blobs. The last blob is not full.
async fn fixture() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let drive = root.join("drive");
    let home = Home::new(root.join("home")).unwrap();
    let backend: DynBackend = Arc::new(LocalBackend::new(&drive));
    let (mut v, seed) = Vault::create(
        &home,
        BackendSpec::Local { path: drive },
        backend.clone(),
        new_vault_id(),
        b"pw",
        Geometry::new(BLOB).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
    let src = root.join("src/D");
    std::fs::create_dir_all(&src).unwrap();
    let mut files = BTreeMap::new();
    for i in 0..40 {
        files.insert(format!("/D/a{i:02}"), rnd(20_000 + i, i as u64 + 1));
        files.insert(format!("/D/c{i:02}"), rnd(20_000 + i, i as u64 + 101));
    }
    files.insert("/D/big".into(), rnd(10 * MIB, 500));
    for (p, data) in &files {
        std::fs::write(root.join(format!("src{p}")), data).unwrap();
    }
    let plan = v.plan_put(&[src], "/").unwrap();
    v.execute_put(plan).await.unwrap();
    Fx {
        _tmp: tmp,
        root,
        v,
        files,
        words: seed.to_words().to_string(),
        backend,
    }
}

fn opts(root: &Path) -> MountOptions {
    MountOptions {
        mountpoint: root.join("unused-mountpoint"),
        ssd_cap: 1 << 30,
        ram_cap: 64 << 20,
        speed: Speed::Normal,
        zip_folders: true,
        nobrowse: true,
    }
}

impl Fx {
    fn blob_path(&self, id: &[u8; 16]) -> PathBuf {
        self.root.join("drive/LockTight").join(blob_name(id))
    }

    /// Whether bytes `[from, to)` of a file lie in frame `frame` of `blob`.
    fn needs(&self, path: &str, (from, to): (u64, u64), blob: &[u8; 16], frame: u64) -> bool {
        let c = self.v.catalog();
        let n = c.resolve(path).unwrap().unwrap();
        let ext = c.extents_of(n.node_id).unwrap();
        let size = FRAME_PLAINTEXT as u64;
        ext.iter().any(|e| {
            // Random data is stored as it is, so an offset in the file is one in the blob.
            let (a, b) = (
                e.file_offset.max(from),
                (e.file_offset + e.uncompressed_len).min(to),
            );
            let at = |x: u64| e.blob_offset + x - e.file_offset;
            &e.blob_id == blob && a < b && at(a) < (frame + 1) * size && at(b) > frame * size
        })
    }
}

async fn read(fs: &MountFs, path: &str, off: u64, len: u32) -> Result<Vec<u8>, nfsstat3> {
    let mut id = 1;
    for p in path.split('/').filter(|x| !x.is_empty()) {
        let name: filename3 = p.as_bytes().to_vec().into();
        id = fs.op_lookup(id, &name).await?;
    }
    fs.op_read(id, off, len).await.map(|r| r.0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_reads_that_need_the_damaged_bytes_fail() {
    const FRAME: u64 = 5;
    for unreadable in [false, true] {
        let mut fx = fixture().await;
        let small = fx.v.catalog().resolve("/D/a20").unwrap().unwrap();
        let blob = fx.v.catalog().extents_of(small.node_id).unwrap()[0].blob_id;
        // The tail has a copy on this Mac.
        let tail = fx.v.catalog().active_tail().unwrap().unwrap();
        assert_ne!(tail.blob_id, blob);
        let path = fx.blob_path(&blob);
        let mut data = std::fs::read(&path).unwrap();
        // Behind the header, a frame has 16 bytes more than its contents.
        data[64 + FRAME as usize * (FRAME_PLAINTEXT + 16) + 1000] ^= 1;
        std::fs::write(&path, &data).unwrap();
        if unreadable {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let fs = build_fs(&mut fx.v, &opts(&fx.root)).await.unwrap();
        let (mut good, mut bad) = (0, 0);
        for (p, data) in &fx.files {
            for off in (0..data.len()).step_by(MIB / 2) {
                let to = (off + MIB / 2).min(data.len());
                let got = read(&fs, p, off as u64, (MIB / 2) as u32).await;
                let span = (off as u64, to as u64);
                let hurt = match unreadable {
                    true => (0..BLOB / FRAME_PLAINTEXT as u64).any(|f| fx.needs(p, span, &blob, f)),
                    false => fx.needs(p, span, &blob, FRAME),
                };
                match got {
                    Ok(b) => {
                        assert!(!hurt, "{p} at {off} is damaged");
                        assert!(b == data[off..to], "{p} at {off} differs");
                        good += 1;
                    }
                    Err(e) => {
                        assert!(hurt, "{p} at {off}: {e:?}");
                        bad += 1;
                    }
                }
            }
        }
        assert!(bad > 0 && good > 40, "{bad} failed, {good} did not");
        // Once the bytes are good again, so are the reads.
        if !unreadable {
            data[64 + FRAME as usize * (FRAME_PLAINTEXT + 16) + 1000] ^= 1;
            std::fs::write(&path, &data).unwrap();
            for (p, data) in fx.files.iter().filter(|(p, _)| *p != "/D/big") {
                let got = read(&fs, p, 0, MIB as u32).await.unwrap();
                assert!(got == *data, "{p}");
            }
        }
    }
}

/// The newest blob has no parity, and a new Mac has no copy of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_mac_opens_a_vault_with_a_damaged_last_blob() {
    for gone in [false, true] {
        let fx = fixture().await;
        let tail = fx.v.catalog().active_tail().unwrap().unwrap().blob_id;
        let path = fx.blob_path(&tail);
        if gone {
            std::fs::remove_file(&path).unwrap();
        } else {
            let mut data = std::fs::read(&path).unwrap();
            data[64 + 1000] ^= 1;
            std::fs::write(&path, &data).unwrap();
        }
        let home = Home::new(fx.root.join("mac2")).unwrap();
        let mut v = Vault::recover(
            &home,
            BackendSpec::Local {
                path: fx.root.join("drive"),
            },
            fx.backend.clone(),
            &fx.words,
            b"pw2",
            KdfParams::INSECURE_FAST,
            settings(),
        )
        .await
        .unwrap();
        let fs = build_fs(&mut v, &opts(&fx.root.join("mac2")))
            .await
            .unwrap();
        let mut good = 0;
        for (p, data) in &fx.files {
            let hurt = match gone {
                true => (0..BLOB / FRAME_PLAINTEXT as u64)
                    .any(|f| fx.needs(p, (0, data.len() as u64), &tail, f)),
                false => fx.needs(p, (0, data.len() as u64), &tail, 0),
            };
            if !hurt {
                let mut got = Vec::new();
                while got.len() < data.len() {
                    let part = read(&fs, p, got.len() as u64, MIB as u32).await;
                    got.extend(part.unwrap_or_else(|e| panic!("{p}: {e:?}")));
                }
                assert!(got == *data, "{p} differs");
                good += 1;
            }
        }
        assert!(good >= 40 && good < fx.files.len(), "{good}");
    }
}
