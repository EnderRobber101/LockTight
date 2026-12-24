//! What another program on this Mac, a crafted file or a full disk can do to the mount.

use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::crypto::KdfParams;
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::fs::{MountFs, NfsFs, SMALL_FILE, STAGE_FLOOR, STAGE_RESERVE};
use locktight_mount::mount::{MountOptions, build_fs};
use locktight_mount::speed::Speed;
use nfsserve::nfs::{filename3, nfsstat3, sattr3, set_size3};
use nfsserve::tcp::{MAX_CONNECTIONS, NFSTcp, NFSTcpListener};
use nfsserve::vfs::NFSFileSystem;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MIB: usize = 1024 * 1024;
const GIB: u64 = 1024 * 1024 * 1024;

fn n(s: &str) -> filename3 {
    s.as_bytes().to_vec().into()
}

struct Fx {
    tmp: tempfile::TempDir,
    fs: Arc<MountFs>,
    _v: Vault,
}

/// A vault holding `files`, as the mount shows it.
async fn fixture(files: &[(&str, Vec<u8>)]) -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let backend: DynBackend = Arc::new(LocalBackend::new(&root.join("drive")));
    let (mut v, seed) = Vault::create(
        &Home::new(root.join("home")).unwrap(),
        BackendSpec::Local {
            path: root.join("drive"),
        },
        backend,
        new_vault_id(),
        b"pw",
        Geometry::new(MIB as u64).unwrap(),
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
    let mut items = Vec::new();
    for (name, data) in files {
        let p = root.join("src").join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, data).unwrap();
        items.push(p);
    }
    if !items.is_empty() {
        let plan = v.plan_put(&items, "/").unwrap();
        v.execute_put(plan).await.unwrap();
    }
    let opts = MountOptions {
        mountpoint: root.join("unused-mountpoint"),
        ssd_cap: 1 << 30,
        ram_cap: 64 << 20,
        speed: Speed::Normal,
        zip_folders: true,
        nobrowse: true,
    };
    let fs = build_fs(&mut v, &opts).await.unwrap();
    Fx { tmp, fs, _v: v }
}

async fn server() -> (Fx, u16) {
    let fx = fixture(&[]).await;
    let l = NFSTcpListener::bind("127.0.0.1:0", NfsFs(fx.fs.clone()))
        .await
        .unwrap();
    let port = l.get_listen_port();
    tokio::spawn(async move { l.handle_forever().await });
    (fx, port)
}

/// An NFS NULL call, the smallest there is. Whether the server answered it in time.
async fn answers(s: &mut TcpStream, wait: Duration) -> bool {
    static XID: AtomicU32 = AtomicU32::new(1);
    let xid = XID.fetch_add(1, Ordering::Relaxed); // the server skips repeated numbers
    let mut m = Vec::new();
    for w in [xid, 0, 2, 100_003, 3, 0, 0, 0, 0, 0] {
        m.extend(w.to_be_bytes());
    }
    let mut call = (0x8000_0000 | m.len() as u32).to_be_bytes().to_vec();
    call.extend(m);
    let reply = async {
        s.write_all(&call).await?;
        let len = s.read_u32().await? & 0x7FFF_FFFF;
        let mut body = vec![0u8; len as usize];
        s.read_exact(&mut body).await?;
        Ok::<_, std::io::Error>(body)
    };
    matches!(tokio::time::timeout(wait, reply).await, Ok(Ok(b)) if b[..4] == xid.to_be_bytes())
}

/// Whether the server closes the connection in time.
async fn closes(s: &mut TcpStream, wait: Duration) -> bool {
    let mut b = [0u8; 1];
    matches!(
        tokio::time::timeout(wait, s.read(&mut b)).await,
        Ok(Ok(0)) | Ok(Err(_))
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clients_that_vanish_do_not_stop_the_server() {
    let (_fx, port) = server().await;
    for _ in 0..300 {
        let s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        // Closing resets the connection, often before the server has looked at it.
        let l = libc_linger();
        // SAFETY: a valid socket and a linger struct of the right size.
        unsafe {
            use std::os::fd::AsRawFd;
            libc::setsockopt(
                s.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&raw const l).cast(),
                size_of::<libc::linger>() as libc::socklen_t,
            );
        }
        drop(s);
    }
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert!(answers(&mut s, Duration::from_secs(5)).await);
}

fn libc_linger() -> libc::linger {
    libc::linger {
        l_onoff: 1,
        l_linger: 0,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_huge_message_is_refused_without_waiting_for_it() {
    let (_fx, port) = server().await;
    // One piece that claims 2 GB, and pieces that add up without an end.
    let mut one = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    one.write_all(&0xFFFF_FFFFu32.to_be_bytes()).await.unwrap();
    assert!(closes(&mut one, Duration::from_secs(5)).await);

    let mut many = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut piece = (MIB as u32).to_be_bytes().to_vec(); // not the last one
    piece.resize(4 + MIB, 0);
    let mut sent = 0;
    while sent < 64 && many.write_all(&piece).await.is_ok() {
        sent += 1;
    }
    assert!(sent < 64, "the server took {sent} MiB of one message");

    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert!(answers(&mut s, Duration::from_secs(5)).await);
}

#[test]
fn a_field_that_claims_more_than_it_has_takes_no_memory() {
    use nfsserve::xdr::XDR;
    let mut claims = 0xFFFF_FFF0u32.to_be_bytes().to_vec();
    claims.extend([1, 2, 3, 4]);
    let mut bytes: Vec<u8> = Vec::new();
    assert!(bytes.deserialize(&mut &claims[..]).is_err());
    assert!(bytes.capacity() < MIB);
    let mut words: Vec<u32> = Vec::new();
    assert!(words.deserialize(&mut &claims[..]).is_err());
    assert!(words.capacity() < MIB);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_connections_cannot_lock_the_mac_out() {
    let (_fx, port) = server().await;
    // One that is in use keeps working all along.
    let mut used = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert!(answers(&mut used, Duration::from_secs(5)).await);
    let mut idle = Vec::new();
    for _ in 1..MAX_CONNECTIONS {
        idle.push(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut extra = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert!(closes(&mut extra, Duration::from_secs(5)).await);
    assert!(answers(&mut used, Duration::from_secs(5)).await);
    // The silent ones are closed, and there is room again.
    assert!(closes(idle.last_mut().unwrap(), Duration::from_secs(20)).await);
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert!(answers(&mut s, Duration::from_secs(5)).await);
}

// ------------------------------------------------------------------------------------ full disk

fn staged_files(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut dirs = vec![root.join("home")];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            if e.file_type().unwrap().is_dir() {
                dirs.push(e.path());
            } else if e.path().parent().unwrap().ends_with("stage/data") {
                out.push(e.file_name().to_string_lossy().into_owned());
            }
        }
    }
    out
}

#[tokio::test]
async fn copies_stop_while_the_mac_still_has_room() {
    let big = vec![5u8; SMALL_FILE as usize + 3 * MIB];
    let fx = fixture(&[
        ("big.bin", big.clone()),
        ("note.txt", b"0123456789".to_vec()),
    ])
    .await;
    let fs = &fx.fs;
    let level = || fs.disk_room().unwrap().level;
    let mib = vec![9u8; MIB];
    let data = &mib[..];

    fs.pretend_free(Some(20 * GIB));
    assert_eq!(level(), "ok");
    assert_eq!(fs.space().1, 20 * GIB - STAGE_RESERVE);
    let (id, _) = fs
        .op_create(1, &n("movie.mov"), Some(sattr3::default()))
        .await
        .unwrap();
    for i in 0..SMALL_FILE / MIB as u64 {
        fs.op_write(id, i * MIB as u64, data).await.unwrap();
    }

    // Changes wait and there is less than twice the reserve: a warning, nothing is refused.
    fs.pretend_free(Some(7 * GIB));
    assert_eq!(level(), "low");
    fs.op_write(id, SMALL_FILE, data).await.unwrap();

    // At the reserve, a large file grows no further, and the program is told why.
    fs.pretend_free(Some(STAGE_RESERVE + 1000));
    let end = SMALL_FILE + MIB as u64;
    let r = fs.op_write(id, end, data).await;
    assert!(matches!(r, Err(nfsstat3::NFS3ERR_NOSPC)), "{r:?}");
    assert_eq!(level(), "full");
    assert!(fs.disk_room().unwrap().refused_at.is_some());
    let grow = sattr3 {
        size: set_size3::size(200 * MIB as u64),
        ..Default::default()
    };
    assert!(matches!(
        fs.op_setattr(id, grow).await,
        Err(nfsstat3::NFS3ERR_NOSPC)
    ));
    // What is there stays, and can be written over.
    let (b, _) = fs.op_read(id, end - 4, 100).await.unwrap();
    assert_eq!(b, [9u8; 4]);
    fs.op_write(id, 0, &[1, 2, 3]).await.unwrap();

    // Changing a large file of the vault needs a whole copy: refused, and nothing is left over.
    let v = fs.op_lookup(1, &n("big.bin")).await.unwrap();
    let before = staged_files(fx.tmp.path());
    assert!(matches!(
        fs.op_write(v, 0, b"x").await,
        Err(nfsstat3::NFS3ERR_NOSPC)
    ));
    assert_eq!(staged_files(fx.tmp.path()), before);
    let (b, _) = fs.op_read(v, 0, 8).await.unwrap();
    assert_eq!(b, [5u8; 8]);

    // A document can still be saved, until 1 GiB is left.
    fs.pretend_free(Some(3 * GIB));
    assert_eq!(fs.space().1, SMALL_FILE);
    let note = fs.op_lookup(1, &n("note.txt")).await.unwrap();
    fs.op_write(note, 10, b" and more").await.unwrap();
    fs.pretend_free(Some(STAGE_FLOOR));
    assert_eq!(fs.space().1, 0);
    assert!(matches!(
        fs.op_write(note, 19, b"!").await,
        Err(nfsstat3::NFS3ERR_NOSPC)
    ));

    // With room again, everything works and the warning is gone.
    fs.pretend_free(Some(50 * GIB));
    assert_eq!(level(), "ok");
    assert!(fs.disk_room().unwrap().refused_at.is_none());
    fs.op_write(id, end, data).await.unwrap();
    fs.op_write(v, 0, b"x").await.unwrap();
    fs.op_write(note, 19, b"!").await.unwrap();
    let (b, _) = fs.op_read(note, 0, 100).await.unwrap();
    assert_eq!(b, b"0123456789 and more!");
}

#[tokio::test]
async fn an_offset_past_the_end_of_all_files_is_an_error() {
    let fx = fixture(&[]).await;
    let (id, _) = fx
        .fs
        .op_create(1, &n("f"), Some(sattr3::default()))
        .await
        .unwrap();
    assert!(matches!(
        fx.fs.op_write(id, u64::MAX, b"xy").await,
        Err(nfsstat3::NFS3ERR_FBIG)
    ));
    // The reported space is the disk's own.
    let (total, free) = NfsFs(fx.fs.clone()).space();
    assert!(total > free && total < 1 << 50, "{total} {free}");
}

// ----------------------------------------------------------------------------------- bad zips

/// A ZIP64 file whose end record says the directory is at `offset`, `size` bytes long.
fn zip64(offset: u64, size: u64, record_at: u64) -> Vec<u8> {
    let mut z = vec![0u8; 100];
    let at = if record_at == 0 {
        z.len() as u64
    } else {
        record_at
    };
    z.extend(0x0606_4b50u32.to_le_bytes());
    z.extend(44u64.to_le_bytes());
    z.extend([0u8; 12]);
    z.extend(1u64.to_le_bytes());
    z.extend(1u64.to_le_bytes());
    z.extend(size.to_le_bytes());
    z.extend(offset.to_le_bytes());
    z.extend(0x0706_4b50u32.to_le_bytes());
    z.extend(0u32.to_le_bytes());
    z.extend(at.to_le_bytes());
    z.extend(1u32.to_le_bytes());
    z.extend(0x0605_4b50u32.to_le_bytes());
    z.extend([0u8; 4]);
    z.extend([0xFF; 12]);
    z.extend(0u16.to_le_bytes());
    z
}

#[tokio::test]
async fn crafted_zips_only_show_as_empty_folders() {
    let fx = fixture(&[
        ("wrap.zip", zip64(u64::MAX - 10, 100, 0)),
        ("far.zip", zip64(1 << 40, 100, 0)),
        ("huge.zip", zip64(0, u64::MAX, 0)),
        ("record.zip", zip64(0, 100, u64::MAX - 5)),
    ])
    .await;
    for z in ["wrap", "far", "huge", "record"] {
        let t = Instant::now();
        let d = fx
            .fs
            .op_lookup(1, &n(&format!("{z}.zip.contents")))
            .await
            .unwrap();
        let r = fx.fs.op_readdir(d, 0, 100).await.unwrap();
        assert!(r.entries.is_empty(), "{z}");
        assert!(t.elapsed() < Duration::from_secs(5), "{z}");
    }
}
