//! The Finder folder as macOS sees it: through the NFS server, over a real connection. The other
//! tests call the folder's functions directly.

mod nfs;

use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::fs::{MountFs, NfsFs};
use locktight_mount::mount::{MountOptions, build_fs, commit_staged, preview_for};
use locktight_mount::speed::Speed;
use nfs::{Args, Fh, Nfs};
use nfsserve::tcp::{NFSTcp, NFSTcpListener};
use nfsserve::vfs::NFSFileSystem;
use rand::rngs::StdRng;
use rand::{Rng, RngExt, SeedableRng};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

struct Fx {
    tmp: tempfile::TempDir,
    v: Vault,
    fs: Arc<MountFs>,
    port: u16,
    root: Fh,
}

/// A vault with these files (path, contents), as the Finder folder, behind its server.
async fn fixture(files: impl IntoIterator<Item = (String, Vec<u8>)>) -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let path = root.join("drive");
    let backend: DynBackend = Arc::new(LocalBackend::new(&path));
    let (mut v, seed) = Vault::create(
        &Home::new(root.join("home")).unwrap(),
        BackendSpec::Local { path },
        backend,
        new_vault_id(),
        b"pw",
        Geometry::new(1024 * 1024).unwrap(),
        KdfParams::INSECURE_FAST,
        Settings {
            retry: RetryPolicy::fast(),
            lease_settle: Duration::ZERO,
            upload_chunk: 256 * 1024,
            slice_size: 128 * 1024,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    v.confirm_recovery_kit(&seed.to_words()).await.unwrap();
    let src = root.join("src");
    std::fs::create_dir_all(&src).unwrap();
    for (name, data) in files {
        let p = src.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, data).unwrap();
    }
    let items: Vec<_> = (std::fs::read_dir(&src).unwrap())
        .map(|e| e.unwrap().path())
        .collect();
    if !items.is_empty() {
        let plan = v.plan_put(&items, "/").unwrap();
        v.execute_put(plan).await.unwrap();
    }
    let s = serve(&mut v, root).await;
    Fx {
        tmp,
        v,
        fs: s.fs,
        port: s.port,
        root: s.root,
    }
}

/// The Finder folder of a vault, and where its server listens.
struct Served {
    fs: Arc<MountFs>,
    port: u16,
    root: Fh,
}

async fn serve(v: &mut Vault, at: &std::path::Path) -> Served {
    let opts = MountOptions {
        mountpoint: at.join("unused"),
        ssd_cap: 1 << 30,
        ram_cap: 64 << 20,
        speed: Speed::Normal,
        zip_folders: true,
        nobrowse: true,
    };
    let fs = build_fs(v, &opts).await.unwrap();
    // Nothing is open.
    fs.ask_about_writers(Arc::new(|| Ok(Default::default())));
    let l = NFSTcpListener::bind("127.0.0.1:0", NfsFs(fs.clone())).await;
    let l = l.unwrap();
    let port = l.get_listen_port();
    tokio::spawn(async move { l.handle_forever().await });
    let root = NfsFs(fs.clone()).id_to_fh(1).data;
    Served { fs, port, root }
}

impl Fx {
    /// Upload what was changed in the folder.
    async fn upload(&mut self) {
        let fs = self.fs.clone();
        self.upload_from(fs).await;
    }

    async fn upload_from(&mut self, fs: Arc<MountFs>) {
        let work = self.tmp.path().join("work");
        let r = commit_staged(&mut self.v, fs, work, None, None).await;
        r.unwrap();
    }

    async fn upload_of(&mut self, s: &Served) {
        self.upload_from(s.fs.clone()).await;
    }

    /// The folder once more, after the vault was changed behind its back.
    async fn serve_again(&mut self) -> Served {
        serve(&mut self.v, self.tmp.path()).await
    }

    /// Empty files in the catalog only, as if they had been uploaded.
    fn add_rows(&mut self, dir: i64, names: impl Iterator<Item = String>) {
        let like = self.v.catalog().children(dir, false).unwrap().remove(0);
        let c = self.v.catalog().conn();
        c.execute_batch("BEGIN").unwrap();
        for name in names {
            let sql = "INSERT INTO nodes (parent_id, name, node_type, mtime, mode, sha512)
                       SELECT parent_id, ?1, node_type, mtime, mode, ?3 FROM nodes
                       WHERE node_id = ?2";
            let empty = locktight_core::crypto::sha512(b"").to_vec();
            c.prepare_cached(sql)
                .unwrap()
                .execute((name, like.node_id, empty))
                .unwrap();
        }
        c.execute_batch("COMMIT").unwrap();
    }
}

fn many(n: usize) -> Vec<(String, Vec<u8>)> {
    let one = |i| (format!("many/a photo with number {i:05}.jpg"), vec![]);
    (0..n).map(one).collect()
}

/// More files than fit into one answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_big_folder_is_listed_whole() {
    let fx = fixture(many(5000)).await;
    let mut c = Nfs::connect(fx.port).await;
    let (dir, _) = c.walk(&fx.root, "many").await.unwrap();
    let want: BTreeSet<String> = (many(5000).into_iter())
        .map(|(p, _)| p.strip_prefix("many/").unwrap().to_string())
        .collect();
    for count in [65536, 8192, 1000] {
        let all = c.list(&dir, count).await.unwrap();
        assert_eq!(all.len(), want.len(), "{count} bytes at a time");
        assert_eq!(
            all.into_iter().map(|e| e.name).collect::<BTreeSet<_>>(),
            want
        );
    }
}

/// However little room a client gives an answer: it gets on, or it is told that this is too
/// little. An answer with nothing in it that is not the end either would be asked for again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn little_room_for_a_listing() {
    let long = |i| (format!("d/{}{i:03}", "n".repeat(252)), vec![]);
    let fx = fixture((0..40).map(long)).await;
    let mut c = Nfs::connect(fx.port).await;
    let (dir, _) = c.walk(&fx.root, "d").await.unwrap();
    let mut worked = 0;
    for count in (0..700).chain([4096, 20_000, u32::MAX]) {
        let plus = c.readdirplus(&dir, 0, [0; 8], (count, count)).await;
        for r in [c.readdir(&dir, 0, [0; 8], count).await, plus] {
            match r {
                Ok(p) => {
                    assert!(!p.entries.is_empty() && (p.end == (p.entries.len() == 40)));
                    worked += 1;
                }
                Err(e) => assert_eq!(e, nfs::TOOSMALL, "{count}"),
            }
        }
    }
    assert!(worked > 100, "{worked}");
    assert_eq!(c.list(&dir, 600).await.unwrap().len(), 40);
}

/// Things change while a listing is under way. What stays is there once, whatever else happens.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_listing_while_things_change() {
    let mut fx = fixture(many(600)).await;
    let mut c = Nfs::connect(fx.port).await;
    let (dir, _) = c.walk(&fx.root, "many").await.unwrap();
    for i in 0..300 {
        let f = c.create(&dir, &format!("new {i:03}")).await.unwrap();
        c.write(&f, 0, b"new").await.unwrap();
    }
    // Half of the listing, then changes, then an upload, then the other half.
    let mut seen: Vec<String> = Vec::new();
    let (mut after, mut verifier, mut turn) = (0, [0; 8], 0);
    loop {
        let p = c.readdir(&dir, after, verifier, 4000).await.unwrap();
        seen.extend(p.entries.iter().map(|e| e.name.clone()));
        if p.end {
            break;
        }
        (after, verifier) = (p.entries.last().unwrap().cookie, p.verifier);
        turn += 1;
        match turn {
            2 => {
                for i in (0..600).step_by(3) {
                    let name = format!("a photo with number {i:05}.jpg");
                    c.remove(&dir, &name).await.unwrap();
                }
                for i in (0..300).step_by(3) {
                    let (a, b) = (format!("new {i:03}"), format!("renamed {i:03}"));
                    c.rename((&dir, &a), (&dir, &b)).await.unwrap();
                }
            }
            3 => fx.upload().await,
            4 => {
                let f = c.create(&dir, "one more").await.unwrap();
                c.write(&f, 0, b"new").await.unwrap();
            }
            _ => {}
        }
    }
    assert!(turn > 6, "{turn}");
    let all: BTreeSet<&String> = seen.iter().collect();
    assert_eq!(all.len(), seen.len(), "something is there twice");
    for i in (0..600).filter(|i| i % 3 != 0) {
        let name = format!("a photo with number {i:05}.jpg");
        assert!(all.contains(&name), "{name}");
    }
    for i in (0..300).filter(|i| i % 3 != 0) {
        assert!(all.contains(&format!("new {i:03}")), "new {i:03}");
    }
    let now = c.list(&dir, 65536).await.unwrap();
    assert_eq!(now.len(), 400 + 300 + 1);
}

/// What one program does in a folder of its own. After every step the folder has to say what the
/// program did, no matter what else goes on.
async fn program(port: u16, root: Fh, p: u64) -> BTreeMap<String, Vec<u8>> {
    let mut rng = StdRng::seed_from_u64(p);
    let mut c = Nfs::connect(port).await;
    let (dir, _) = c.walk(&root, &format!("p{p}")).await.unwrap();
    let mut has = BTreeMap::new();
    for e in c.list(&dir, 4096).await.unwrap() {
        let (f, _) = c.lookup(&dir, &e.name).await.unwrap();
        has.insert(e.name, c.read_all(&f, 65536).await.unwrap());
    }
    assert_eq!(has.len(), 5);
    for step in 0..400 {
        let name = format!("f{}", rng.random_range(0..12));
        let there = has.contains_key(&name);
        match rng.random_range(0..9) {
            0..=2 => {
                let mut data = vec![0; rng.random_range(0..200_000)];
                rng.fill_bytes(&mut data);
                let f = c.create(&dir, &name).await.unwrap();
                for (i, piece) in data.chunks(65536).enumerate() {
                    c.write(&f, i as u64 * 65536, piece).await.unwrap();
                }
                c.commit(&f).await.unwrap();
                has.insert(name, data);
            }
            3 if there => {
                let (f, a) = c.lookup(&dir, &name).await.unwrap();
                let at = rng.random_range(0..=a.size + 10);
                c.write(&f, at, b"in the middle").await.unwrap();
                let data = has.get_mut(&name).unwrap();
                data.resize(data.len().max(at as usize + 13), 0);
                data[at as usize..at as usize + 13].copy_from_slice(b"in the middle");
            }
            4 if there => {
                let to = format!("f{}", rng.random_range(0..12));
                c.rename((&dir, &name), (&dir, &to)).await.unwrap();
                let data = has.remove(&name).unwrap();
                has.insert(to, data);
            }
            5 if there => {
                c.remove(&dir, &name).await.unwrap();
                has.remove(&name);
            }
            6 if there => {
                let (f, _) = c.lookup(&dir, &name).await.unwrap();
                let size = rng.random_range(0..100_000);
                c.setattr(&f, None, Some(size), None).await.unwrap();
                has.get_mut(&name).unwrap().resize(size as usize, 0);
            }
            7 => {
                let l = c.list(&dir, 1000).await.unwrap();
                let l: BTreeSet<String> = l.into_iter().map(|e| e.name).collect();
                let want: BTreeSet<String> = has.keys().cloned().collect();
                assert_eq!(l, want, "program {p}, step {step}");
            }
            _ if there => {
                let (f, a) = c.lookup(&dir, &name).await.unwrap();
                let data = c.read_all(&f, 65536).await.unwrap();
                assert!(data == has[&name], "program {p}, step {step}: {name}");
                assert_eq!(a.size as usize, data.len());
            }
            _ => assert!(c.lookup(&dir, &name).await.is_err()),
        }
    }
    has
}

/// Several programs work at once while uploads go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn several_programs_at_once_during_uploads() {
    let files =
        (0..6).flat_map(|p| (0..5).map(move |i| (format!("p{p}/f{i}"), vec![p as u8; 30_000 * i])));
    let mut fx = fixture(files).await;
    let tasks: Vec<_> = (0..6)
        .map(|p| tokio::spawn(program(fx.port, fx.root.clone(), p)))
        .collect();
    let mut uploads = 0;
    while !tasks.iter().all(|t| t.is_finished()) {
        fx.upload().await;
        uploads += 1;
    }
    assert!(uploads > 2, "{uploads}");
    let mut all = Vec::new();
    for t in tasks {
        all.push(t.await.unwrap());
    }
    for turn in 0..3 {
        // The folder as it is, after one more upload, and opened anew.
        let s = if turn == 2 {
            Some(fx.serve_again().await)
        } else {
            None
        };
        let (port, root) = s
            .as_ref()
            .map_or((fx.port, &fx.root), |s| (s.port, &s.root));
        let mut c = Nfs::connect(port).await;
        for (p, has) in all.iter().enumerate() {
            let (dir, _) = c.walk(root, &format!("p{p}")).await.unwrap();
            assert_eq!(c.list(&dir, 65536).await.unwrap().len(), has.len());
            for (name, data) in has {
                let (f, _) = c.lookup(&dir, name).await.unwrap();
                assert!(
                    c.read_all(&f, 65536).await.unwrap() == *data,
                    "{turn}: p{p}/{name}"
                );
            }
        }
        fx.upload().await;
        for (p, has) in all.iter().enumerate() {
            for (name, data) in has {
                let stored = fx.v.read_to_memory(&format!("/p{p}/{name}")).await.unwrap();
                assert!(stored == *data, "{turn}: p{p}/{name} in the vault");
            }
        }
    }
    let live = fx.v.catalog().subtree(1, false).unwrap().len();
    assert_eq!(live, 1 + 6 + all.iter().map(|h| h.len()).sum::<usize>());
}

/// `é` can be one letter or `e` with an accent after it. A Mac takes both for the same name, and
/// most programs ask for the second form although the folder shows the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn names_with_accents_are_found_in_every_spelling() {
    let whole = [
        "caf\u{e9}.txt",
        "\u{d55c}\u{ae00}.txt",
        "\u{d55c}/\u{e9}t\u{e9}.txt",
    ];
    let parts = [
        "cafe\u{301}.txt",
        "\u{1112}\u{1161}\u{11ab}\u{1100}\u{1173}\u{11af}.txt",
        "\u{1112}\u{1161}\u{11ab}/e\u{301}te\u{301}.txt",
    ];
    for (stored, asked) in [(whole, parts), (parts, whole)] {
        let files = stored.map(|n| (n.to_string(), n.as_bytes().to_vec()));
        let mut fx = fixture(files).await;
        let mut c = Nfs::connect(fx.port).await;
        for (s, a) in stored.iter().zip(asked) {
            for name in [s, a] {
                let (fh, at) = (c.walk(&fx.root, name).await).unwrap_or_else(|e| panic!("{e}"));
                assert_eq!(c.read_all(&fh, 100).await.unwrap(), s.as_bytes());
                assert_eq!(at.fileid, c.walk(&fx.root, s).await.unwrap().1.fileid);
            }
        }
        // A program that saves the file under the other form changes this one.
        let f = c.create(&fx.root, asked[0]).await.unwrap();
        c.write(&f, 0, b"saved").await.unwrap();
        let f = c.create(&fx.root, "temporary").await.unwrap();
        c.write(&f, 0, b"replaced").await.unwrap();
        let to = (&fx.root, asked[1]);
        c.rename((&fx.root, "temporary"), to).await.unwrap();
        let dir = asked[2].split('/').next().unwrap();
        assert_eq!(c.mkdir(&fx.root, dir, 0o755).await.unwrap_err(), nfs::EXIST);
        assert_eq!(c.create_new(&fx.root, asked[1]).await, Err(nfs::EXIST));
        assert_eq!(c.list(&fx.root, 4096).await.unwrap().len(), 3);
        fx.upload().await;
        assert_eq!(c.list(&fx.root, 4096).await.unwrap().len(), 3);
        let has = |p: &str| fx.v.catalog().resolve(p).unwrap().map(|n| n.size_bytes);
        assert_eq!(has(&format!("/{}", stored[0])), Some(5));
        assert_eq!(has(&format!("/{}", stored[1])), Some(8));
        assert_eq!(fx.v.catalog().children(1, false).unwrap().len(), 3);
        // And it can be deleted, or get another name.
        c.remove(&fx.root, asked[0]).await.unwrap();
        let a = (&fx.root, asked[1]);
        c.rename(a, (&fx.root, "plain")).await.unwrap();
        fx.upload().await;
        let left = fx.v.catalog().children(1, false).unwrap();
        let left: BTreeSet<_> = left.into_iter().map(|n| n.name).collect();
        let dir = stored[2].split('/').next().unwrap();
        assert_eq!(left, BTreeSet::from(["plain".to_string(), dir.to_string()]));
    }
}

/// A Mac's disk takes names of 255 letters. In Korean that is up to 765 bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn long_names_as_on_a_disk() {
    let mut fx = fixture([]).await;
    let mut c = Nfs::connect(fx.port).await;
    let mut names = Vec::new();
    for (i, letter) in ["a", "\u{e9}", "\u{d55c}", "\u{1112}"].iter().enumerate() {
        let name = letter.repeat(255);
        let f = c.create(&fx.root, &name).await.unwrap();
        c.write(&f, 0, &[i as u8]).await.unwrap();
        let more = letter.repeat(256);
        let r = c.create(&fx.root, &more).await;
        assert_eq!(r, Err(nfs::NAMETOOLONG));
        assert_eq!(
            c.mkdir(&fx.root, &more, 0o755).await.unwrap_err(),
            nfs::NAMETOOLONG
        );
        let r = c.rename((&fx.root, &name), (&fx.root, &more)).await;
        assert_eq!(r, Err(nfs::NAMETOOLONG));
        names.push(name);
    }
    fx.upload().await;
    let l = c.list(&fx.root, 2000).await.unwrap();
    let l: BTreeSet<String> = l.into_iter().map(|e| e.name).collect();
    assert_eq!(l, names.iter().cloned().collect());
    let out = fx.tmp.path().join("out");
    std::fs::create_dir(&out).unwrap();
    fx.v.get("/", &out, false).await.unwrap();
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), names.len());
}

/// A program that has a document open compares its time with the one it saw last. An upload must
/// not look like a change by somebody else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_does_not_change_a_files_time() {
    let mut fx = fixture([]).await;
    let mut c = Nfs::connect(fx.port).await;
    let mut was = Vec::new();
    for i in 0..4u32 {
        let f = c.create(&fx.root, &format!("f{i}")).await.unwrap();
        c.write(&f, 0, b"text").await.unwrap();
        if i % 2 == 1 {
            // As `cp -p` and Finder do it.
            let t = Some((1_600_000_000 + i, 123_456_789));
            c.setattr(&f, None, None, t).await.unwrap();
        }
        was.push((c.getattr(&f).await.unwrap(), f));
    }
    fx.upload().await;
    for (a, f) in &was {
        assert_eq!(c.getattr(f).await.unwrap(), *a);
    }
}

/// A new folder gets the permissions that were asked for, and only a program can be run. Reading
/// and writing are up to the owner, whatever the mode says (see `nfsproc3_access`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn permissions_mean_something() {
    let mut fx = fixture([]).await;
    let mut c = Nfs::connect(fx.port).await;
    let (dir, a) = c.mkdir(&fx.root, "private", 0o700).await.unwrap();
    assert_eq!(a.mode, 0o700);
    let f = c.create(&dir, "f").await.unwrap();
    let (rest, run) = (0x1f, 0x20);
    for upload in [false, true] {
        for (mode, runs) in [(0o644, false), (0o755, true), (0o444, false), (0o500, true)] {
            c.setattr(&f, Some(mode), None, None).await.unwrap();
            if upload {
                fx.upload().await;
            }
            assert_eq!(c.getattr(&f).await.unwrap().mode, mode);
            let got = c.access(&f, rest | run).await.unwrap();
            assert_eq!(got, rest | if runs { run } else { 0 }, "{mode:o}");
        }
        assert_eq!(c.getattr(&dir).await.unwrap().mode, 0o700);
        assert_eq!(c.access(&dir, rest | run).await.unwrap(), rest | run);
    }
}

/// What LockTight does not have is refused in a way that programs know.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hard_links_and_devices_are_not_supported() {
    let fx = fixture([]).await;
    let mut c = Nfs::connect(fx.port).await;
    let f = c.create(&fx.root, "f").await.unwrap();
    // LINK
    let a = Args::new().opaque(&f).opaque(&fx.root).opaque(b"g");
    let (st, mut r) = c.call(15, &a).await;
    r.post_op_attr();
    r.wcc();
    r.done();
    assert_eq!(st, nfs::NOTSUPP);
    // MKNOD of a named pipe
    let a = Args::new().opaque(&fx.root).opaque(b"pipe").u32(7);
    let (st, mut r) = c.call(11, &a.sattr(Some(0o644), None, None)).await;
    r.wcc();
    r.done();
    assert_eq!(st, nfs::NOTSUPP);
    assert_eq!(c.list(&fx.root, 4096).await.unwrap().len(), 1);
}

/// SETATTR with a guard is for a file that nobody changed since.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_guarded_change_of_a_changed_file_is_refused() {
    let fx = fixture([]).await;
    let mut c = Nfs::connect(fx.port).await;
    let f = c.create(&fx.root, "f").await.unwrap();
    c.write(&f, 0, b"text").await.unwrap();
    let a = c.getattr(&f).await.unwrap();
    for (guard, want) in [((a.ctime.0 - 5, 0), 10002), (a.ctime, nfs::OK)] {
        let args = Args::new().opaque(&f).sattr(None, Some(0), None);
        let (st, mut r) = c.call(2, &args.u32(1).u32(guard.0).u32(guard.1)).await;
        r.wcc();
        r.done();
        assert_eq!(st, want);
        let left = c.getattr(&f).await.unwrap().size;
        assert_eq!(left, if want == nfs::OK { 0 } else { 4 });
    }
}

/// Handles of something that is gone, or that LockTight never gave out, in every request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stale_handles_are_answered_in_full() {
    let fx = fixture([]).await;
    let mut c = Nfs::connect(fx.port).await;
    let gone = c.mkdir(&fx.root, "d", 0o755).await.unwrap().0;
    c.rmdir(&fx.root, "d").await.unwrap();
    let mut forged = fx.root.clone();
    *forged.last_mut().unwrap() ^= 1;
    for fh in [&gone, &forged, &vec![1, 2, 3], &vec![]] {
        let mut say: Vec<u32> = vec![
            c.getattr(fh).await.unwrap_err(),
            c.setattr(fh, Some(0o700), None, None).await.unwrap_err(),
            c.lookup(fh, "x").await.unwrap_err(),
            c.readlink(fh).await.unwrap_err(),
            c.read(fh, 0, 10).await.unwrap_err(),
            c.write(fh, 0, b"x").await.unwrap_err(),
            c.create(fh, "x").await.unwrap_err(),
            c.create_new(fh, "x").await.unwrap_err(),
            c.mkdir(fh, "x", 0o755).await.unwrap_err(),
            c.symlink(fh, "x", "y").await.unwrap_err(),
            c.remove(fh, "x").await.unwrap_err(),
            c.rmdir(fh, "x").await.unwrap_err(),
            c.rename((fh, "x"), (&fx.root, "y")).await.unwrap_err(),
            c.readdir(fh, 0, [0; 8], 4096).await.err().unwrap(),
            c.readdirplus(fh, 0, [0; 8], (4096, 4096))
                .await
                .err()
                .unwrap(),
            c.commit(fh).await.unwrap_err(),
        ];
        if fh != &gone {
            say.push(c.access(fh, 1).await.unwrap_err());
        }
        // STALE or BADHANDLE, or no such file.
        assert!(say.iter().all(|e| [2, 70, 10001].contains(e)), "{say:?}");
    }
    // FSSTAT, FSINFO and PATHCONF
    for p in [18, 19, 20] {
        let (st, mut r) = c.call(p, &Args::new().opaque(&forged)).await;
        r.post_op_attr();
        r.done();
        assert_eq!(st, nfs::STALE);
    }
}

/// A vault from before this version can have two items whose names differ only in how they are
/// spelled. Each is found by its own name, and neither hides the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_items_that_look_the_same_are_both_there() {
    let (whole, parts) = ("caf\u{e9}", "cafe\u{301}");
    let mut fx = fixture([(whole.to_string(), b"whole".to_vec())]).await;
    // As the earlier version stored it: whatever name came was a new one.
    fx.add_rows(1, [parts.to_string()].into_iter());
    let again = fx.serve_again().await;
    let mut c = Nfs::connect(again.port).await;
    for _ in 0..2 {
        assert_eq!(c.list(&again.root, 4096).await.unwrap().len(), 2);
        for (name, data) in [(whole, &b"whole"[..]), (parts, b"")] {
            let (f, _) = c.walk(&again.root, name).await.unwrap();
            assert_eq!(c.read_all(&f, 1000).await.unwrap(), data);
        }
        fx.upload_of(&again).await;
    }
    // A change of one leaves the other alone.
    let f = c.create(&again.root, parts).await.unwrap();
    c.write(&f, 0, b"new").await.unwrap();
    fx.upload_of(&again).await;
    let size = |n: &str| fx.v.catalog().child(1, n).unwrap().map(|n| n.size_bytes);
    assert_eq!((size(whole), size(parts)), (Some(5), Some(3)));
    c.remove(&again.root, whole).await.unwrap();
    fx.upload_of(&again).await;
    let size = |n: &str| fx.v.catalog().child(1, n).unwrap().map(|n| n.size_bytes);
    assert_eq!((size(whole), size(parts)), (None, Some(3)));
}

/// Only capital letters are changed: another name, but a Mac's disk would call it the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_with_other_capital_letters() {
    let mut fx = fixture([("Dir/readme.txt".to_string(), b"text".to_vec())]).await;
    let mut c = Nfs::connect(fx.port).await;
    let (d, before) = c.walk(&fx.root, "Dir").await.unwrap();
    c.rename((&d, "readme.txt"), (&d, "README.txt"))
        .await
        .unwrap();
    c.rename((&fx.root, "Dir"), (&fx.root, "DIR"))
        .await
        .unwrap();
    fx.upload().await;
    let (f, _) = c.walk(&fx.root, "DIR/README.txt").await.unwrap();
    assert_eq!(c.read_all(&f, 100).await.unwrap(), b"text");
    assert_eq!(
        c.walk(&fx.root, "DIR").await.unwrap().1.fileid,
        before.fileid
    );
    assert_eq!(c.walk(&fx.root, "Dir").await, Err(nfs::NOENT));
    let c = fx.v.catalog();
    assert!(c.resolve("/DIR/README.txt").unwrap().is_some());
    assert_eq!(c.children(1, false).unwrap().len(), 1);
}

/// Folders in folders, as deep as somebody likes. Nothing may get lost, hang or crash.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn very_deep_folders() {
    let mut fx = fixture([]).await;
    let mut c = Nfs::connect(fx.port).await;
    let mut at = fx.root.clone();
    let mut depth = 0;
    let why = loop {
        match c.mkdir(&at, "d", 0o755).await {
            Ok((next, _)) => at = next,
            Err(e) => break e,
        }
        depth += 1;
        assert!(depth < 20_000, "there is no end");
    };
    // macOS itself takes paths of at most 1,024 bytes.
    assert_eq!((why, depth), (nfs::NAMETOOLONG, 999));
    assert_eq!(c.create(&at, "f").await, Err(nfs::NAMETOOLONG));
    let up = "/d".repeat(depth - 1);
    let (at, _) = c.walk(&fx.root, &up).await.unwrap();
    let f = c.create(&at, "f").await.unwrap();
    c.write(&f, 0, b"deep").await.unwrap();
    fx.upload().await;
    assert!(
        fx.v.catalog()
            .resolve(&format!("{up}/f"))
            .unwrap()
            .is_some()
    );
    // Moved below something else, it gets deeper still. Nothing goes missing.
    let (other, _) = c.mkdir(&fx.root, "other", 0o755).await.unwrap();
    c.rename((&fx.root, "d"), (&other, "d")).await.unwrap();
    assert_eq!(c.read_all(&f, 100).await.unwrap(), b"deep");
    fx.upload().await;
    assert!(
        fx.v.catalog()
            .resolve(&format!("/other{up}/f"))
            .unwrap()
            .is_some()
    );
    assert_eq!(fx.v.catalog().subtree(1, false).unwrap().len(), depth + 3);
    // Neither when it is restored to a disk. These are the innermost 530 levels: more than the
    // 1,024 bytes that macOS takes as a path, and all of them would take a minute.
    let out = fx.tmp.path().join("out");
    std::fs::create_dir(&out).unwrap();
    let from = format!("/other{}", "/d".repeat(depth - 1 - 530));
    let rep = fx.v.get(&from, &out, false).await.unwrap();
    assert_eq!((rep.files, rep.failed.len()), (1, 0), "{:?}", rep.failed);
    assert_eq!(rep.dirs, 532);
    // It can be deleted, from the bottom up or all at once.
    c.remove(&at, "f").await.unwrap();
    fx.upload().await;
    let plan = fx.v.plan_rm(&["/other/d".to_string()], true).unwrap();
    fx.v.execute_rm(plan).await.unwrap();
    assert_eq!(fx.v.catalog().subtree(1, false).unwrap().len(), 2);
}

/// A program looks at a folder with very many files.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifty_thousand_files_in_one_folder() {
    let n = 50_000;
    let mut fx = fixture([("many/first".to_string(), vec![])]).await;
    let dir = fx.v.catalog().resolve("/many").unwrap().unwrap().node_id;
    // Uploading that many is not what this is about.
    let one = |i: usize| format!("a photo with number {i:05}.jpg");
    fx.add_rows(dir, (0..n).map(one));
    let again = fx.serve_again().await;
    let mut c = Nfs::connect(again.port).await;
    let (d, _) = c.walk(&again.root, "many").await.unwrap();
    let t = std::time::Instant::now();
    let all = c.list(&d, 65536).await.unwrap();
    let took = t.elapsed();
    assert_eq!(all.len(), n + 1);
    println!("listed in {took:?}");
    let t = std::time::Instant::now();
    for i in (0..n).step_by(100) {
        c.lookup(&d, &one(i)).await.unwrap();
    }
    println!("500 names found in {:?}", t.elapsed());
    assert!(took < Duration::from_secs(5), "{took:?}");
}

/// Something inside LockTight fails while a request changes what is in memory. Every program still
/// gets an answer, and LockTight knows that it cannot go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_an_internal_error_every_request_is_answered() {
    let fx = fixture([("a".to_string(), b"a".to_vec())]).await;
    let mut c = Nfs::connect(fx.port).await;
    let (f, _) = c.walk(&fx.root, "a").await.unwrap();
    assert!(!fx.fs.has_failed());
    let fs = fx.fs.clone();
    let failed = std::thread::spawn(move || {
        let _st = fs.st.lock().unwrap();
        panic!("a mistake in the program");
    });
    assert!(failed.join().is_err());
    assert!(fx.fs.has_failed());
    let r = fx.root.clone();
    let all = async {
        assert_eq!(c.getattr(&f).await, Err(nfs::IO));
        assert_eq!(c.lookup(&r, "a").await, Err(nfs::IO));
        assert_eq!(c.setattr(&f, Some(0o600), None, None).await, Err(nfs::IO));
        assert_eq!(c.read(&f, 0, 10).await, Err(nfs::IO));
        assert_eq!(c.write(&f, 0, b"b").await, Err(nfs::IO));
        assert_eq!(c.commit(&f).await, Err(nfs::IO));
        assert_eq!(c.access(&f, 1).await, Err(nfs::IO));
        assert_eq!(c.readlink(&f).await, Err(nfs::IO));
        assert_eq!(c.create(&r, "b").await, Err(nfs::IO));
        assert_eq!(c.mkdir(&r, "b", 0o755).await, Err(nfs::IO));
        assert_eq!(c.symlink(&r, "b", "a").await, Err(nfs::IO));
        assert_eq!(c.remove(&r, "a").await, Err(nfs::IO));
        assert_eq!(c.rmdir(&r, "a").await, Err(nfs::IO));
        assert_eq!(c.rename((&r, "a"), (&r, "b")).await, Err(nfs::IO));
        assert_eq!(c.list(&r, 4096).await.err(), Some(nfs::IO));
        let l = c.readdirplus(&r, 0, [0; 8], (4096, 4096)).await;
        assert_eq!(l.err(), Some(nfs::IO));
        c.getattr(&f).await
    };
    let r = tokio::time::timeout(Duration::from_secs(20), all).await;
    assert_eq!(r.expect("a request got no answer"), Err(nfs::IO));
}

/// Before it shows what an upload would do, LockTight asks macOS which files are open, and macOS asks
/// this very server about them. So the server has to answer while LockTight waits, even if there is
/// only one thread for everything. (Uploads run on the vault's own thread.)
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn the_server_answers_while_a_preview_waits_for_macos() {
    let fx = fixture([("a".to_string(), b"a".to_vec())]).await;
    let mut c = Nfs::connect(fx.port).await;
    let (f, _) = c.walk(&fx.root, "a").await.unwrap();
    c.write(&f, 0, b"half").await.unwrap();
    let (asks, mut asked) = tokio::sync::mpsc::unbounded_channel();
    let (answered, answer) = std::sync::mpsc::channel::<()>();
    let answer = std::sync::Mutex::new(answer);
    fx.fs.ask_about_writers(Arc::new(move || {
        asks.send(()).unwrap();
        let r = answer.lock().unwrap().recv_timeout(Duration::from_secs(5));
        r.map_err(|_| std::io::ErrorKind::TimedOut)?;
        Ok(HashMap::from([(2, "Pages".to_string())]))
    }));
    let fs = fx.fs.clone();
    let preview = tokio::spawn(async move { preview_for(&fs, true).map(drop) });
    asked.recv().await.unwrap();
    c.getattr(&f).await.unwrap();
    answered.send(()).unwrap();
    preview.await.unwrap().unwrap();
    let open = fx.fs.st.lock().unwrap().open_in.len();
    assert_eq!(open, 1, "the server did not answer in time");
}
