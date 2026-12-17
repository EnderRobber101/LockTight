//! Production geometry (256 MiB blobs) with a file larger than two blobs. Slow and disk-hungry,
//! so it is ignored by default:
//!
//!   cargo test --release -p locktight-core --test large -- --ignored --nocapture

use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::consts::PRODUCTION_BLOB_SIZE;
use locktight_core::crypto::{KdfParams, fill_random};
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn file_sha512(p: &Path) -> Vec<u8> {
    use sha2::Digest;
    let mut h = sha2::Sha512::new();
    let mut f = std::fs::File::open(p).unwrap();
    let mut buf = vec![0u8; 8 << 20];
    loop {
        let n = f.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    h.finalize().to_vec()
}

fn mbps(bytes: u64, d: Duration) -> String {
    format!("{:.0} MB/s", bytes as f64 / d.as_secs_f64() / 1e6)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "writes ~2 GB to disk; run explicitly in release mode"]
async fn production_blobs_with_a_650mb_file() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src/Big");
    std::fs::create_dir_all(src.join("small")).unwrap();
    let big = src.join("movie.mov");
    let size: u64 = 650_000_000;
    {
        let mut f = std::io::BufWriter::with_capacity(8 << 20, std::fs::File::create(&big).unwrap());
        let mut buf = vec![0u8; 8 << 20];
        let mut left = size;
        while left > 0 {
            let n = left.min(buf.len() as u64) as usize;
            fill_random(&mut buf[..n]);
            f.write_all(&buf[..n]).unwrap();
            left -= n as u64;
        }
    }
    for i in 0..200 {
        std::fs::write(src.join(format!("small/note{i}.txt")), format!("note {i}\n").repeat(200 + i)).unwrap();
    }
    let want = file_sha512(&big);

    let drive = tmp.path().join("drive");
    let id = new_vault_id();
    let backend: DynBackend = Arc::new(LocalBackend::new(&drive, &id));
    let home = Home::new(tmp.path().join("home")).unwrap();
    let settings = Settings { retry: RetryPolicy::fast(), lease_settle: Duration::ZERO, ..Default::default() };
    let (mut v, _) = Vault::create(
        &home,
        BackendSpec::Local { path: drive.clone() },
        backend,
        id,
        b"pw",
        Geometry::new(PRODUCTION_BLOB_SIZE).unwrap(),
        KdfParams::INSECURE_FAST,
        settings,
    )
    .await
    .unwrap();

    let t = Instant::now();
    let plan = v.plan_put(std::slice::from_ref(&src), "/").unwrap();
    let rep = v.execute_put(plan).await.unwrap();
    let put_time = t.elapsed();
    assert_eq!(rep.files, 201);
    assert_eq!(rep.blobs_written, 3, "650 MB + notes fit in three 256 MiB blobs");

    // Every blob on "Drive" is exactly 256 MiB.
    let mut sizes = vec![];
    for shard in std::fs::read_dir(drive.join(format!("LockTight/vault-{}/blobs", hex(&id)))).unwrap() {
        for b in std::fs::read_dir(shard.unwrap().path()).unwrap() {
            sizes.push(b.unwrap().metadata().unwrap().len());
        }
    }
    assert_eq!(sizes, vec![PRODUCTION_BLOB_SIZE; 3]);

    let out = tmp.path().join("out");
    std::fs::create_dir_all(&out).unwrap();
    let t = Instant::now();
    let g = v.get("/Big", &out, false).await.unwrap();
    let get_time = t.elapsed();
    assert_eq!(g.files, 201);
    assert_eq!(file_sha512(&out.join("Big/movie.mov")), want);
    assert_eq!(std::fs::read(out.join("Big/small/note7.txt")).unwrap(), "note 7\n".repeat(207).as_bytes());

    let t = Instant::now();
    let rep = v.verify(true).await.unwrap();
    let verify_time = t.elapsed();
    assert!(rep.is_clean(), "{rep:?}");

    eprintln!(
        "put {} ({}), get+verify-on-write {} ({}), full verify {} ({})",
        fmt(put_time),
        mbps(size, put_time),
        fmt(get_time),
        mbps(size, get_time),
        fmt(verify_time),
        mbps(size, verify_time)
    );
}

fn fmt(d: Duration) -> String {
    format!("{:.2}s", d.as_secs_f64())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
