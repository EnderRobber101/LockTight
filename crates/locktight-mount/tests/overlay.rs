//! Phase 3: the mount's filesystem driven directly (as the NFS server would), against a vault on
//! a local mock Drive: Finder-style edits, the Pre-Flight Diff, commit, stable file ids, zip
//! browsing, the encrypted SSD cache, Slow Internet Mode, pinning and discarding.

use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::catalog::NodeType;
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::commit;
use locktight_mount::fs::MountFs;
use locktight_mount::mount::{MountOptions, build_fs, commit_staged};
use nfsserve::nfs::{filename3, nfsstat3, nfstime3, sattr3, set_mtime, set_size3};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const BLOB: u64 = 1024 * 1024;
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

/// A zip with a stored entry and a deflated one inside a folder.
fn make_zip(stored: &[u8], deflated_plain: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
    enc.write_all(deflated_plain).unwrap();
    let deflated = enc.finish().unwrap();
    let entries: Vec<(&str, u16, &[u8], usize)> = vec![
        ("readme.txt", 0, stored, stored.len()),
        ("folder/data.bin", 8, &deflated, deflated_plain.len()),
    ];
    let (mut out, mut cd) = (Vec::new(), Vec::new());
    for (name, method, data, plain_len) in &entries {
        let off = out.len() as u32;
        out.extend(0x0403_4b50u32.to_le_bytes());
        out.extend([20, 0, 0, 0]);
        out.extend(method.to_le_bytes());
        out.extend([0u8; 8]);
        out.extend((data.len() as u32).to_le_bytes());
        out.extend((*plain_len as u32).to_le_bytes());
        out.extend((name.len() as u16).to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out.extend(name.as_bytes());
        out.extend(*data);
        cd.extend(0x0201_4b50u32.to_le_bytes());
        cd.extend([20, 0, 20, 0, 0, 0]);
        cd.extend(method.to_le_bytes());
        cd.extend([0u8; 8]);
        cd.extend((data.len() as u32).to_le_bytes());
        cd.extend((*plain_len as u32).to_le_bytes());
        cd.extend((name.len() as u16).to_le_bytes());
        cd.extend([0u8; 12]);
        cd.extend(off.to_le_bytes());
        cd.extend(name.as_bytes());
    }
    let cd_off = out.len() as u32;
    out.extend(&cd);
    out.extend(0x0605_4b50u32.to_le_bytes());
    out.extend([0u8; 4]);
    out.extend((entries.len() as u16).to_le_bytes());
    out.extend((entries.len() as u16).to_le_bytes());
    out.extend((cd.len() as u32).to_le_bytes());
    out.extend(cd_off.to_le_bytes());
    out.extend(0u16.to_le_bytes());
    out
}

struct Fx {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    v: Vault,
    files: BTreeMap<String, Vec<u8>>,
}

async fn fixture() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_path_buf();
    let drive = root.join("drive");
    let home = Home::new(root.join("home")).unwrap();
    let backend: DynBackend = Arc::new(LocalBackend::new(&drive));
    let (mut v, seed) = Vault::create(
        &home,
        BackendSpec::Local {
            path: drive.clone(),
        },
        backend,
        new_vault_id(),
        b"pw",
        Geometry::new(BLOB).unwrap(),
        KdfParams::INSECURE_FAST,
        settings(),
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
    let src = root.join("src");
    let mut files = BTreeMap::new();
    let mut add = |p: &str, data: Vec<u8>| {
        let f = src.join(p.trim_start_matches('/'));
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(&f, &data).unwrap();
        files.insert(p.to_string(), data);
    };
    add("/docs/a.txt", b"the original a".to_vec());
    add("/docs/b.bin", rnd(5 * MIB / 2 + 99, 1));
    add("/docs/sub/c.txt", b"see you".to_vec());
    add("/old/x.txt", b"to be deleted".to_vec());
    add("/keep.txt", b"0123456789".to_vec());
    add("/big.bin", rnd(6 * MIB, 2));
    add(
        "/archive.zip",
        make_zip(b"stored text", &rnd(3 * MIB, 3).repeat(1)),
    );
    let items: Vec<PathBuf> = std::fs::read_dir(&src)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    let plan = v.plan_put(&items, "/").unwrap();
    v.execute_put(plan).await.unwrap();
    Fx {
        _tmp: tmp,
        root,
        v,
        files,
    }
}

fn opts(root: &Path, slow: bool) -> MountOptions {
    MountOptions {
        mountpoint: root.join("unused-mountpoint"),
        ssd_cap: 1 << 30,
        ram_cap: 64 << 20,
        speed: if slow {
            locktight_mount::speed::Speed::Slow
        } else {
            locktight_mount::speed::Speed::Normal
        },
        zip_folders: true,
        nobrowse: true,
    }
}

fn n(s: &str) -> filename3 {
    s.as_bytes().to_vec().into()
}

async fn ino(fs: &MountFs, path: &str) -> Result<u64, nfsstat3> {
    let mut i = 1;
    for p in path.split('/').filter(|x| !x.is_empty()) {
        i = fs.op_lookup(i, &n(p)).await?;
    }
    Ok(i)
}

async fn read_all(fs: &MountFs, id: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let (b, eof) = fs.op_read(id, out.len() as u64, MIB as u32).await.unwrap();
        out.extend_from_slice(&b);
        if eof {
            return out;
        }
        assert!(!b.is_empty(), "short read without EOF");
    }
}

async fn write_all(fs: &MountFs, id: u64, data: &[u8]) {
    for (i, c) in data.chunks(MIB).enumerate() {
        fs.op_write(id, (i * MIB) as u64, c).await.unwrap();
    }
}

/// Folder listing, paginated three entries at a time (exercises the readdir cookies).
async fn list(fs: &MountFs, id: u64) -> Vec<String> {
    let mut out = Vec::new();
    let mut after = 0;
    loop {
        let r = fs.op_readdir(id, after, 3).await.unwrap();
        for e in &r.entries {
            out.push(String::from_utf8(e.name.0.clone()).unwrap());
            after = e.fileid;
        }
        if r.end {
            break;
        }
    }
    out.sort();
    out
}

async fn create(fs: &MountFs, dir: &str, name: &str) -> u64 {
    let d = ino(fs, dir).await.unwrap();
    fs.op_create(d, &n(name), Some(sattr3::default()))
        .await
        .unwrap()
        .0
}

#[tokio::test]
async fn finder_edits_are_staged_previewed_and_committed() {
    let mut fx = fixture().await;
    let fs = build_fs(&mut fx.v, &opts(&fx.root, false)).await.unwrap();

    // Reads go through the page cache and match the vault.
    for p in ["/docs/a.txt", "/docs/b.bin", "/big.bin"] {
        let id = ino(&fs, p).await.unwrap();
        assert_eq!(read_all(&fs, id).await, fx.files[p], "{p}");
    }
    assert_eq!(
        list(&fs, 1).await,
        [
            "archive.zip",
            "archive.zip.contents",
            "big.bin",
            "docs",
            "keep.txt",
            "old"
        ]
    );

    // The SSD cache holds ciphertext only.
    let needle = &fx.files["/docs/b.bin"][MIB..MIB + 64];
    let mut cached = 0;
    for e in walk(&fx.v.dir().join("cache/pages")) {
        let b = std::fs::read(&e).unwrap();
        cached += 1;
        assert!(
            !b.windows(needle.len()).any(|w| w == needle),
            "plaintext in {e:?}"
        );
    }
    assert!(cached > 0, "nothing was cached");

    // Zip browsing.
    let z = ino(&fs, "/archive.zip.contents").await.unwrap();
    assert_eq!(list(&fs, z).await, ["folder", "readme.txt"]);
    let r = ino(&fs, "/archive.zip.contents/readme.txt").await.unwrap();
    assert_eq!(read_all(&fs, r).await, b"stored text");
    let d = ino(&fs, "/archive.zip.contents/folder/data.bin")
        .await
        .unwrap();
    assert_eq!(read_all(&fs, d).await, rnd(3 * MIB, 3));
    let (part, _) = fs.op_read(d, 2 * MIB as u64 + 5, 1000).await.unwrap();
    assert_eq!(part, rnd(3 * MIB, 3)[2 * MIB + 5..2 * MIB + 1005]);
    assert!(matches!(
        fs.op_write(d, 0, b"x").await.unwrap_err(),
        nfsstat3::NFS3ERR_ROFS
    ));

    // --- Finder-style edits.
    let new_txt = create(&fs, "/docs", "new.txt").await;
    write_all(&fs, new_txt, b"hello").await;
    let docs = ino(&fs, "/docs").await.unwrap();
    let ds = create(&fs, "/docs", ".DS_Store").await;
    write_all(&fs, ds, b"finder junk").await;
    let (newdir, _) = fs.op_mkdir(1, &n("newdir")).await.unwrap();
    fs.op_mkdir(newdir, &n("inner")).await.unwrap();
    let f_bin = create(&fs, "/newdir/inner", "f.bin").await;
    let fdata = rnd(3 * MIB + 7, 9);
    write_all(&fs, f_bin, &fdata).await;
    // Move a vault file into the new folder.
    fs.op_rename(docs, &n("a.txt"), newdir, &n("a-renamed.txt"))
        .await
        .unwrap();
    // Delete a file, then its folder.
    let old = ino(&fs, "/old").await.unwrap();
    assert!(matches!(
        fs.op_remove(1, &n("old")).await.unwrap_err(),
        nfsstat3::NFS3ERR_NOTEMPTY
    ));
    fs.op_remove(old, &n("x.txt")).await.unwrap();
    fs.op_remove(1, &n("old")).await.unwrap();
    // Partial overwrite of a vault file (copy-on-write download first).
    let keep = ino(&fs, "/keep.txt").await.unwrap();
    fs.op_write(keep, 2, b"ZZ").await.unwrap();
    assert_eq!(read_all(&fs, keep).await, b"01ZZ456789");
    // Truncate + rewrite, then swap names with b.bin via a temporary name.
    let c = ino(&fs, "/docs/sub/c.txt").await.unwrap();
    let sa = sattr3 {
        size: set_size3::size(0),
        ..Default::default()
    };
    fs.op_setattr(c, sa).await.unwrap();
    write_all(&fs, c, b"new").await;
    let sub = ino(&fs, "/docs/sub").await.unwrap();
    fs.op_rename(docs, &n("b.bin"), docs, &n("tmp"))
        .await
        .unwrap();
    fs.op_rename(sub, &n("c.txt"), docs, &n("b.bin"))
        .await
        .unwrap();
    fs.op_rename(docs, &n("tmp"), sub, &n("c.txt"))
        .await
        .unwrap();
    // A symlink and a date change on an untouched file.
    fs.op_symlink(1, &n("link"), &b"docs/b.bin".to_vec().into())
        .await
        .unwrap();
    let big = ino(&fs, "/big.bin").await.unwrap();
    let sa = sattr3 {
        mtime: set_mtime::SET_TO_CLIENT_TIME(nfstime3 {
            seconds: 1_600_000_000,
            nseconds: 0,
        }),
        ..Default::default()
    };
    fs.op_setattr(big, sa).await.unwrap();
    // Moving a folder into itself is refused.
    let inner = ino(&fs, "/newdir/inner").await.unwrap();
    assert!(matches!(
        fs.op_rename(1, &n("newdir"), inner, &n("x"))
            .await
            .unwrap_err(),
        nfsstat3::NFS3ERR_INVAL
    ));

    // The merged view already shows the result.
    assert_eq!(
        list(&fs, 1).await,
        [
            "archive.zip",
            "archive.zip.contents",
            "big.bin",
            "docs",
            "keep.txt",
            "link",
            "newdir"
        ]
    );
    assert_eq!(
        list(&fs, docs).await,
        [".DS_Store", "b.bin", "new.txt", "sub"]
    );
    assert_eq!(
        read_all(&fs, ino(&fs, "/docs/b.bin").await.unwrap()).await,
        b"new"
    );
    let moved_c = ino(&fs, "/docs/sub/c.txt").await.unwrap();
    assert_eq!(read_all(&fs, moved_c).await, fx.files["/docs/b.bin"]);

    // --- Pre-Flight Diff.
    let prep = commit::prepare(&fs.st.lock().unwrap()).unwrap();
    let ch = &prep.changes;
    let added: Vec<&str> = ch.added.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(added, ["/docs/new.txt", "/newdir/inner/f.bin", "/link"]);
    assert_eq!(ch.deleted.len(), 1);
    assert_eq!(ch.deleted[0].path, "/old/x.txt");
    let renamed: Vec<(String, String)> = ch
        .renamed
        .iter()
        .map(|r| (r.from.clone(), r.to.clone()))
        .collect();
    assert!(renamed.contains(&("/docs/a.txt".into(), "/newdir/a-renamed.txt".into())));
    assert!(renamed.contains(&("/docs/b.bin".into(), "/docs/sub/c.txt".into())));
    assert!(renamed.contains(&("/docs/sub/c.txt".into(), "/docs/b.bin".into())));
    let over: Vec<&str> = ch.overwritten.iter().map(|o| o.path.as_str()).collect();
    assert!(over.contains(&"/keep.txt") && over.contains(&"/docs/b.bin"));
    assert_eq!(ch.dirs_created, ["/newdir", "/newdir/inner"]);
    assert_eq!(prep.local_only, 1, ".DS_Store stays local");

    // A preview token goes stale when something changes.
    let stale = prep.token;
    fs.op_write(new_txt, 5, b"!").await.unwrap();
    let work = fx.root.join("work");
    let err = commit_staged(&mut fx.v, fs.clone(), work.clone(), Some(stale), None)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("changed since the preview"),
        "{err}"
    );

    // --- Commit.
    let rep = commit_staged(&mut fx.v, fs.clone(), work, None, None)
        .await
        .unwrap();
    assert!(rep.files_uploaded >= 4, "{rep:?}");
    let mut want = fx.files.clone();
    want.remove("/docs/a.txt");
    want.remove("/old/x.txt");
    let b = want.remove("/docs/b.bin").unwrap();
    want.insert("/docs/sub/c.txt".into(), b);
    want.insert("/docs/b.bin".into(), b"new".to_vec());
    want.insert("/docs/new.txt".into(), b"hello!".to_vec());
    want.insert("/newdir/a-renamed.txt".into(), b"the original a".to_vec());
    want.insert("/newdir/inner/f.bin".into(), fdata.clone());
    want.insert("/keep.txt".into(), b"01ZZ456789".to_vec());
    for (p, data) in &want {
        assert_eq!(&fx.v.read_to_memory(p).await.unwrap(), data, "vault {p}");
    }
    for gone in ["/docs/a.txt", "/old", "/docs/.DS_Store"] {
        assert!(fx.v.catalog().resolve(gone).unwrap().is_none(), "{gone}");
    }
    let link = fx.v.catalog().resolve("/link").unwrap().unwrap();
    assert_eq!(link.node_type, NodeType::Symlink);
    assert_eq!(link.symlink_target.as_deref(), Some("docs/b.bin"));
    assert_eq!(
        fx.v.catalog().resolve("/big.bin").unwrap().unwrap().mtime,
        1_600_000_000
    );

    // Only the local-only .DS_Store is still staged, and file ids the client holds still work.
    {
        let st = fs.st.lock().unwrap();
        let left: Vec<&str> = st.ov.rows().map(|r| r.name.as_str()).collect();
        assert_eq!(left, [".DS_Store"]);
    }
    assert_eq!(ino(&fs, "/docs/new.txt").await.unwrap(), new_txt);
    assert_eq!(read_all(&fs, new_txt).await, b"hello!");
    assert_eq!(read_all(&fs, f_bin).await, fdata);
    assert_eq!(ino(&fs, "/newdir").await.unwrap(), newdir);
    assert_eq!(read_all(&fs, ds).await, b"finder junk");

    // A fresh mount (new session) shows the same tree from the committed catalog.
    drop(fs);
    let fs = build_fs(&mut fx.v, &opts(&fx.root, false)).await.unwrap();
    for (p, data) in &want {
        let id = ino(&fs, p).await.unwrap();
        assert_eq!(&read_all(&fs, id).await, data, "remount {p}");
    }
    assert!(
        ino(&fs, "/docs/.DS_Store").await.is_ok(),
        "local-only file kept"
    );
}

#[tokio::test]
async fn staged_writes_survive_a_restart_and_can_be_discarded() {
    let mut fx = fixture().await;
    let fs = build_fs(&mut fx.v, &opts(&fx.root, false)).await.unwrap();
    let id = create(&fs, "/docs", "draft.txt").await;
    write_all(&fs, id, b"unsaved work").await;
    let docs = ino(&fs, "/docs").await.unwrap();
    fs.op_rename(docs, &n("a.txt"), 1, &n("a-moved.txt"))
        .await
        .unwrap();
    fs.settle_all().unwrap(); // as when the mount ends
    drop(fs);

    let fs = build_fs(&mut fx.v, &opts(&fx.root, false)).await.unwrap();
    let id = ino(&fs, "/docs/draft.txt").await.unwrap();
    assert_eq!(read_all(&fs, id).await, b"unsaved work");
    assert!(ino(&fs, "/a-moved.txt").await.is_ok());
    assert!(ino(&fs, "/docs/a.txt").await.is_err());

    // Discard just the rename: a.txt is back where it was; the draft stays.
    assert_eq!(fs.discard(Some("/a-moved.txt")).unwrap(), 1);
    assert!(ino(&fs, "/docs/a.txt").await.is_ok());
    assert!(ino(&fs, "/docs/draft.txt").await.is_ok());
    // Discard everything.
    fs.discard(None).unwrap();
    assert!(ino(&fs, "/docs/draft.txt").await.is_err());
    assert!(fs.st.lock().unwrap().ov.is_empty());
    assert!(commit::prepare(&fs.st.lock().unwrap()).unwrap().is_empty());
}

#[tokio::test]
async fn slow_mode_reads_only_what_is_asked_and_pins_survive_eviction() {
    let mut fx = fixture().await;
    let big = fx.files["/big.bin"].clone();

    // Standard mode: a sequential read triggers read-ahead.
    let fs = build_fs(&mut fx.v, &opts(&fx.root, false)).await.unwrap();
    let id = ino(&fs, "/big.bin").await.unwrap();
    fs.op_read(id, 0, 64 * 1024).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let standard = fs.store.stats().bytes_downloaded;
    assert!(standard > 3 * MIB as u64, "read-ahead fetched {standard}");
    drop(fs);
    std::fs::remove_dir_all(fx.v.dir().join("cache")).unwrap();

    // Slow mode: only the page holding the requested bytes.
    let fs = build_fs(&mut fx.v, &opts(&fx.root, true)).await.unwrap();
    let id = ino(&fs, "/big.bin").await.unwrap();
    let (b, _) = fs.op_read(id, 0, 64 * 1024).await.unwrap();
    assert_eq!(b, big[..64 * 1024]);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let slow = fs.store.stats().bytes_downloaded;
    assert!(slow <= 2 * MIB as u64, "slow mode fetched {slow}");

    // Pin /docs, then empty the cache: pinned pages stay and reads need no downloads.
    fs.pin("/docs").await.unwrap();
    fs.store.pages.set_cap(0);
    fs.store.pages.evict(None);
    fs.store.ram.clear();
    let before = fs.store.stats().bytes_downloaded;
    let b = ino(&fs, "/docs/b.bin").await.unwrap();
    assert_eq!(read_all(&fs, b).await, fx.files["/docs/b.bin"]);
    assert_eq!(
        fs.store.stats().bytes_downloaded,
        before,
        "pinned data was evicted"
    );
    assert_eq!(fs.store.pages.pins(), ["/docs"]);
    // big.bin was not pinned, so its page was evicted.
    let id = ino(&fs, "/big.bin").await.unwrap();
    fs.op_read(id, 0, 1024).await.unwrap();
    assert!(fs.store.stats().bytes_downloaded > before);
    fs.unpin("/docs").await.unwrap();
    assert_eq!(fs.store.pages.stats().pinned_pages, 0);
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}

/// Flip one bit at `off` in `path`.
fn flip(path: &Path, off: u64) {
    use std::os::unix::fs::FileExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let mut b = [0u8; 1];
    f.read_exact_at(&mut b, off).unwrap();
    f.write_all_at(&[b[0] ^ 1], off).unwrap();
}

#[tokio::test]
async fn a_tampered_ssd_cache_page_is_refetched_not_served() {
    let mut fx = fixture().await;
    let fs = build_fs(&mut fx.v, &opts(&fx.root, true)).await.unwrap();
    let id = ino(&fs, "/docs/b.bin").await.unwrap();
    assert_eq!(read_all(&fs, id).await, fx.files["/docs/b.bin"]);
    let pages = walk(&fx.v.dir().join("cache/pages"));
    assert!(!pages.is_empty());
    // Damage every cached page and empty the RAM cache, so the next read must use the SSD.
    for p in &pages {
        let len = std::fs::metadata(p).unwrap().len();
        flip(p, len / 2);
    }
    fs.store.ram.clear();
    let before = fs.store.stats().bytes_downloaded;
    assert_eq!(
        read_all(&fs, id).await,
        fx.files["/docs/b.bin"],
        "a damaged cached page was served"
    );
    assert!(
        fs.store.stats().bytes_downloaded > before,
        "damaged pages must be downloaded again"
    );
    // The bad pages were replaced: a third read needs no download.
    fs.store.ram.clear();
    let again = fs.store.stats().bytes_downloaded;
    assert_eq!(read_all(&fs, id).await, fx.files["/docs/b.bin"]);
    assert_eq!(fs.store.stats().bytes_downloaded, again);
}

#[tokio::test]
async fn a_blob_damaged_on_drive_gives_an_error_never_wrong_bytes() {
    let mut fx = fixture().await;
    let node = fx.v.catalog().resolve("/big.bin").unwrap().unwrap();
    let ext = fx.v.catalog().extents_of(node.node_id).unwrap();
    let blob = locktight_core::format::blob_name(&ext[0].blob_id);
    let path = fx.root.join("drive/LockTight").join(blob);
    let fs = build_fs(&mut fx.v, &opts(&fx.root, true)).await.unwrap();
    // Damage the middle of the file's first blob before anything was cached.
    let off = std::fs::metadata(&path).unwrap().len() / 2;
    flip(&path, off);
    let id = ino(&fs, "/big.bin").await.unwrap();
    let want = &fx.files["/big.bin"];
    let mut pos = 0u64;
    let mut failed_at = None;
    while pos < want.len() as u64 {
        match fs.op_read(id, pos, MIB as u32).await {
            Ok((b, eof)) => {
                assert_eq!(
                    &b[..],
                    &want[pos as usize..pos as usize + b.len()],
                    "wrong bytes at {pos}"
                );
                pos += b.len() as u64;
                if eof {
                    break;
                }
            }
            Err(e) => {
                assert!(matches!(e, nfsstat3::NFS3ERR_IO), "unexpected error {e:?}");
                failed_at.get_or_insert(pos);
                pos += MIB as u64; // like a copy tool skipping ahead
            }
        }
    }
    let bad = failed_at.expect("the damaged range was not reported");
    // Nothing damaged was cached as good: the same range still fails after the RAM cache is
    // emptied (it is downloaded and checked again).
    fs.store.ram.clear();
    assert!(fs.op_read(id, bad, MIB as u32).await.is_err());
}

/// The Active Tail is read from `tail.bin`. If that file goes bad while the vault is open, reads
/// use the blob on Drive, and the next upload does not build on the damaged copy.
#[tokio::test]
async fn a_tail_damaged_while_open_is_read_from_drive() {
    let mut fx = fixture().await;
    let fs = build_fs(&mut fx.v, &opts(&fx.root, true)).await.unwrap();
    let tail = fx.v.dir().join("tail.bin");
    let len = std::fs::metadata(&tail).unwrap().len();
    let row = fx.v.catalog().active_tail().unwrap().unwrap();
    let mut in_tail = Vec::new();
    for (path, want) in &fx.files {
        let node = fx.v.catalog().resolve(path).unwrap().unwrap();
        let ext = fx.v.catalog().extents_of(node.node_id).unwrap();
        if ext.iter().all(|e| e.blob_id == row.blob_id) {
            let id = ino(&fs, path).await.unwrap();
            assert_eq!(read_all(&fs, id).await, *want, "{path}");
            in_tail.push((path, id));
        }
    }
    assert!(!in_tail.is_empty());
    assert_eq!(
        fs.store.stats().bytes_downloaded,
        0,
        "the tail is on this Mac: nothing to download"
    );

    for part in 0..len.div_ceil(MIB as u64) {
        flip(&tail, part * MIB as u64 + 5);
    }
    fs.store.ram.clear();
    for (path, id) in &in_tail {
        assert_eq!(read_all(&fs, *id).await, fx.files[*path], "{path}");
    }
    assert!(fs.store.stats().bytes_downloaded > 0);

    // The next upload continues the tail: from a fresh copy, not from the damaged one.
    let more = fx.root.join("more.bin");
    std::fs::write(&more, rnd(99_999, 8)).unwrap();
    let plan = fx.v.plan_put(&[more], "/").unwrap();
    fx.v.execute_put(plan).await.unwrap();
    fx.v.ensure_tail_cache().await.unwrap();
    let fs = build_fs(&mut fx.v, &opts(&fx.root, true)).await.unwrap();
    for (path, _) in &in_tail {
        let id = ino(&fs, path).await.unwrap();
        assert_eq!(read_all(&fs, id).await, fx.files[*path], "{path}");
    }
    let id = ino(&fs, "/more.bin").await.unwrap();
    assert_eq!(read_all(&fs, id).await, rnd(99_999, 8));
}
