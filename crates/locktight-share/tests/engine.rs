//! What can go wrong with sharing, tried against the real server over TLS on 127.0.0.1.

mod common;

use async_trait::async_trait;
use bytes::Bytes;
use common::*;
use locktight_share::config::{AclConfig, ShareConfig, ShareEntry, ShareMode};
use locktight_share::tls::generate_self_signed;
use locktight_share::tracker::{AttemptOutcome, ConnectionTracker, IpFilter, IpLogQuery, unix_now};
use locktight_share::{
    EntryMeta, Events, MemoryShareFs, Result, ShareError, ShareEvent, ShareFs, ShareHandle,
    ShareServer, Timing, TransferKind, port_is_free,
};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// The vault in memory, with a look at how it is used, and slower if a test wants that.
#[derive(Default)]
struct Watched {
    inner: MemoryShareFs,
    /// The longest piece that was read at once.
    longest: AtomicU64,
    /// Milliseconds that every read takes.
    slow: AtomicU64,
    /// The free space after every look at it, from the last to the first.
    free: Mutex<Vec<u64>>,
    /// Uploads that there was no room for.
    refused: AtomicU64,
    /// What a program on the Mac is writing.
    in_use: Mutex<Vec<String>>,
}

impl Watched {
    fn not_in_use(&self, path: &str) -> Result<()> {
        match self.in_use.lock().unwrap().iter().any(|p| p == path) {
            true => Err(ShareError::Locked("a program has it open".into())),
            false => Ok(()),
        }
    }
}

#[async_trait]
impl ShareFs for Watched {
    async fn stat(&self, path: &str) -> Result<Option<EntryMeta>> {
        self.inner.stat(path).await
    }
    async fn list(&self, dir: &str) -> Result<Vec<EntryMeta>> {
        self.inner.list(dir).await
    }
    async fn read_range(&self, path: &str, offset: u64, len: u64) -> Result<Bytes> {
        self.longest.fetch_max(len, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(self.slow.load(Ordering::Relaxed))).await;
        self.inner.read_range(path, offset, len).await
    }
    async fn write_from_temp(&self, path: &str, t: &Path, len: u64, replace: bool) -> Result<bool> {
        self.not_in_use(path)?;
        self.inner.write_from_temp(path, t, len, replace).await
    }
    async fn may_replace(&self, path: &str) -> Result<()> {
        self.not_in_use(path)
    }
    async fn mkdir(&self, path: &str) -> Result<()> {
        self.inner.mkdir(path).await
    }
    async fn delete(&self, path: &str) -> Result<()> {
        self.not_in_use(path)?;
        self.inner.delete(path).await
    }
    async fn rename(&self, src: &str, dst: &str, replace: bool) -> Result<bool> {
        self.not_in_use(dst)?;
        self.inner.rename(src, dst, replace).await
    }
    fn free_disk_bytes(&self) -> Option<u64> {
        let next = self.free.lock().unwrap().pop();
        next.or_else(|| self.inner.free_disk_bytes())
    }
    fn free_more(&self) -> bool {
        self.inner.free_more()
    }
    fn no_room(&self) {
        self.refused.fetch_add(1, Ordering::Relaxed);
    }
    fn vault_writable(&self) -> bool {
        self.inner.vault_writable()
    }
    fn note_activity(&self, kind: TransferKind, name: &str) {
        self.inner.note_activity(kind, name)
    }
}

struct Site {
    fs: Arc<Watched>,
    handle: ShareHandle,
    addr: SocketAddr,
    conn: TlsConnector,
    config: ShareConfig,
    temp: tempfile::TempDir,
    events: Arc<Mutex<Vec<ShareEvent>>>,
}

const RW: ShareMode = ShareMode::ReadWrite;
const RO: ShareMode = ShareMode::ReadOnly;
const DROP: ShareMode = ShareMode::DropBox;

/// Every share here is called like its folder, and `/a` has the login a / a-password.
fn shares(all: &[(&str, ShareMode)]) -> Vec<ShareEntry> {
    let one = |(name, mode): &(&str, ShareMode)| {
        let pass = format!("{name}-password");
        share(name, name, &format!("/{name}"), *mode, name, &pass)
    };
    all.iter().map(one).collect()
}

fn login(name: &str) -> String {
    basic_auth(name, &format!("{name}-password"))
}

async fn site_with(all: &[(&str, ShareMode)], timing: Timing) -> Site {
    let fs = Arc::new(Watched::default());
    for (name, _) in all {
        fs.inner.add_dir(&format!("/{name}"));
    }
    let config = ShareConfig {
        enabled: true,
        acl: AclConfig {
            allowlist: vec!["127.0.0.1".into()],
            ..Default::default()
        },
        shares: shares(all),
        tls: Some(generate_self_signed(&[], &[]).unwrap().stored),
        ..Default::default()
    };
    let temp = tempfile::tempdir().unwrap();
    let events: Arc<Mutex<Vec<ShareEvent>>> = Arc::default();
    let seen = events.clone();
    let tell: Events = Arc::new(move |e| seen.lock().unwrap().push(e));
    let incoming = temp.path().join("incoming");
    let handle = ShareServer::create(
        config.clone(),
        fs.clone(),
        incoming.clone(),
        Default::default(),
        Some(tell),
        timing,
    )
    .unwrap();
    let there = handle.listen_on(&["127.0.0.1:0".parse().unwrap()]).await;
    assert_eq!(there[0].error, None);
    Site {
        fs,
        addr: there[0].addr,
        conn: tls_connector_for(&config.tls.as_ref().unwrap().cert_der_b64),
        handle,
        config,
        temp,
        events,
    }
}

async fn site(all: &[(&str, ShareMode)]) -> Site {
    site_with(all, Timing::default()).await
}

impl Site {
    async fn client(&self) -> Client {
        Client::connect(self.addr, &self.conn).await.unwrap()
    }

    /// One request with the login of the share, on a connection of its own.
    async fn ask(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
        let auth = login(path.split('/').nth(1).unwrap());
        let mut all = vec![("Authorization", auth.as_str())];
        all.extend_from_slice(headers);
        let mut c = self.client().await;
        c.ask(method, path, &all, body).await.unwrap()
    }

    async fn status(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> u16 {
        self.ask(method, path, headers, body).await.status
    }

    fn certificate(&self) -> &str {
        &self.config.tls.as_ref().unwrap().cert_der_b64
    }

    fn old_device(&self) -> TlsConnector {
        old_device(self.certificate())
    }

    fn allow_tls12(&mut self, on: bool) {
        self.config.allow_tls12 = on;
        self.handle.update_config(self.config.clone()).unwrap();
    }

    /// What came of the last attempt.
    fn last_outcome(&self) -> AttemptOutcome {
        self.handle.query_ips(&IpLogQuery::default()).items[0].last_outcome
    }

    fn incoming(&self) -> Vec<String> {
        let all = std::fs::read_dir(self.temp.path().join("incoming")).unwrap();
        all.map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    fn read(&self, path: &str) -> Option<String> {
        let b = self.fs.inner.read_raw(path)?;
        Some(String::from_utf8_lossy(&b).into_owned())
    }
}

fn some_bytes(len: usize) -> Vec<u8> {
    (0..len as u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect()
}

/// Waits until something is so.
async fn until(what: &str, mut so: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(5);
    while !so() {
        assert!(Instant::now() < end, "never happened: {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn files_are_sent_in_pieces_and_every_range_is_right() {
    let s = site(&[("a", RO)]).await;
    let film = some_bytes(9_000_001);
    s.fs.inner.add_file("/a/film.mp4", &film);
    s.fs.inner.add_file("/a/empty", b"");

    let all = s.ask("GET", "/a/film.mp4", &[], b"").await;
    assert_eq!((all.status, all.body == film), (200, true));
    assert_eq!(all.header("content-type"), "video/mp4");
    assert_eq!(all.header("accept-ranges"), "bytes");
    assert_eq!(s.fs.longest.load(Ordering::Relaxed), 1024 * 1024);

    for (range, from, to) in [
        ("bytes=0-0", 0, 1),
        ("bytes=1048575-1048577", 1_048_575, 1_048_578),
        ("bytes=3000000-", 3_000_000, film.len()),
        ("bytes=-7", film.len() - 7, film.len()),
    ] {
        let r = s.ask("GET", "/a/film.mp4", &[("Range", range)], b"").await;
        assert_eq!((r.status, r.body == film[from..to]), (206, true), "{range}");
        let said = format!("bytes {from}-{}/{}", to - 1, film.len());
        assert_eq!(r.header("content-range"), said);
    }
    let r = s
        .ask("GET", "/a/film.mp4", &[("Range", "bytes=9000001-")], b"")
        .await;
    assert_eq!(
        (r.status, r.header("content-range")),
        (416, "bytes */9000001")
    );
    // Several at once, and a range of nothing: the whole file is a right answer.
    let two = [("Range", "bytes=0-1,5-6")];
    let r = s.ask("GET", "/a/film.mp4", &two, b"").await;
    assert_eq!((r.status, r.body.len()), (200, film.len()));
    let r = s
        .ask("GET", "/a/empty", &[("Range", "bytes=0-")], b"")
        .await;
    assert_eq!((r.status, r.body.len()), (200, 0));

    let head = s.ask("HEAD", "/a/film.mp4", &[], b"").await;
    assert_eq!(
        (head.status, head.header("content-length")),
        (200, "9000001")
    );
    // The client has it already, or has another one.
    let tag = head.header("etag").to_string();
    let same = [("If-None-Match", tag.as_str())];
    assert_eq!(s.status("GET", "/a/film.mp4", &same, b"").await, 304);
    let rest = [("Range", "bytes=5-"), ("If-Range", tag.as_str())];
    assert_eq!(s.status("GET", "/a/film.mp4", &rest, b"").await, 206);
    let rest = [("Range", "bytes=5-"), ("If-Range", "\"other\"")];
    assert_eq!(s.status("GET", "/a/film.mp4", &rest, b"").await, 200);
}

/// The beginning of one version must never be followed by the end of another.
#[tokio::test]
async fn a_file_that_changes_while_it_is_sent_ends_the_download() {
    let s = site(&[("a", RO)]).await;
    s.fs.inner.add_file("/a/film", &[1u8; 40_000_000]);
    let mut c = s.client().await;
    let auth = login("a");
    let auth = [("Authorization", auth.as_str())];
    c.send("GET", "/a/film", &auth, b"").await.unwrap();
    let (r, len) = c.read_head().await.unwrap();
    assert_eq!((r.status, len), (200, 40_000_000));
    s.fs.inner.add_file("/a/film", &[2u8; 40_000_000]);
    let mut got = Vec::new();
    let end = c.tls.read_to_end(&mut got).await;
    assert!(end.is_err() || got.len() < len);
    assert!(!got.contains(&2));
}

const TLS12_OFF: &str = "TLS 1.2 not allowed any more";

/// Turning off, blocking and changing a share end what is running, at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_running_download_is_cut_by_everything_that_should_cut_it() {
    type Change = fn(&mut ShareConfig);
    let cases: [(&str, Option<Change>); 10] = [
        ("stop", None),
        ("block", Some(|c| c.acl.blocklist.push("127.0.0.1".into()))),
        ("not allowed any more", Some(|c| c.acl.allowlist.clear())),
        ("share off", Some(|c| c.shares[0].enabled = false)),
        ("share removed", Some(|c| drop(c.shares.remove(0)))),
        (
            "other password",
            Some(|c| c.shares[0].password = "another-one".into()),
        ),
        (
            "other folder",
            Some(|c| c.shares[0].root_path = "/b".into()),
        ),
        ("fewer rights", Some(|c| c.shares[0].mode = DROP)),
        (
            "other certificate",
            Some(|c| c.tls = Some(generate_self_signed(&[], &[]).unwrap().stored)),
        ),
        (TLS12_OFF, Some(|c| c.allow_tls12 = false)),
    ];
    for (what, change) in cases {
        let mut s = site(&[("a", RO), ("b", RO)]).await;
        s.fs.inner.add_file("/a/film", &vec![7u8; 60_000_000]);
        s.fs.slow.store(5, Ordering::Relaxed);
        if what == TLS12_OFF {
            s.allow_tls12(true);
            s.conn = s.old_device();
        }
        let mut c = s.client().await;
        let auth = login("a");
        let auth = [("Authorization", auth.as_str())];
        c.send("GET", "/a/film", &auth, b"").await.unwrap();
        let (_, len) = c.read_head().await.unwrap();
        c.read_body(1_000_000).await.unwrap();

        let start = Instant::now();
        match change {
            None => s.handle.stop(),
            Some(change) => {
                let mut new = s.config.clone();
                change(&mut new);
                s.handle.update_config(new).unwrap();
            }
        }
        let mut rest = Vec::new();
        let end = c.tls.read_to_end(&mut rest).await;
        assert!(
            end.is_err(),
            "{what}: the connection ended as if nothing was wrong"
        );
        assert!(rest.len() < len / 2, "{what}: {} more bytes", rest.len());
        assert!(start.elapsed() < Duration::from_secs(1), "{what}");
        assert!(s.handle.finished(Duration::from_secs(1)).await, "{what}");
        assert_eq!(s.handle.status().active_connections, 0, "{what}");
    }
}

/// A device hears of it whatever it is doing at that moment. A Mac ignores a reset if the data
/// before it has filled its buffer, and a reset is never sent again.
#[tokio::test(flavor = "multi_thread")]
async fn every_device_hears_that_it_was_cut() {
    const LOADING: [Option<u64>; 7] = [
        None,
        None,
        None,
        Some(100_000_000),
        Some(30_000_000),
        Some(10_000_000),
        // It takes nothing at all, as with a film that is paused.
        Some(0),
    ];
    let s = site(&[("a", RO), ("b", RW)]).await;
    s.fs.inner.add_file("/a/film", &vec![7u8; 20_000_000]);
    let mut blocked = s.config.clone();
    blocked.acl.blocklist.push("127.0.0.1".into());
    for round in 0..12 {
        let cut = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut devices = Vec::new();
        for speed in LOADING {
            let (mut c, cut) = (s.client().await, cut.clone());
            devices.push(tokio::spawn(async move {
                let auth = login("a");
                let auth = [("Authorization", auth.as_str())];
                let mut buf = vec![0u8; 64 * 1024];
                // It asks for the file again and again, until it hears that this is over.
                while c.send("GET", "/a/film", &auth, b"").await.is_ok() {
                    let Ok((_, mut left)) = c.read_head().await else {
                        break;
                    };
                    left -= c.read_body(1).await.map_or(0, |b| b.len());
                    while left > 0 {
                        while speed == Some(0) && !cut.load(Ordering::Relaxed) {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                        }
                        let n = left.min(buf.len());
                        match c.tls.read(&mut buf[..n]).await {
                            Ok(1..) if !cut.load(Ordering::Relaxed) => {
                                if let Some(speed @ 1..) = speed {
                                    let us = n as u64 * 1_000_000 / speed;
                                    tokio::time::sleep(Duration::from_micros(us)).await;
                                }
                            }
                            Ok(1..) => {}
                            _ => return,
                        }
                        left -= n.min(left);
                    }
                }
            }));
        }
        for n in 0..2 {
            let mut c = s.client().await;
            devices.push(tokio::spawn(async move {
                let head = format!(
                    "PUT /b/{n} HTTP/1.1\r\nHost: m\r\nAuthorization: {}\r\n\
                     Content-Length: 99000000000\r\n\r\n",
                    login("b")
                );
                let _ = c.tls.write_all(head.as_bytes()).await;
                while c.tls.write_all(&[1; 64 * 1024]).await.is_ok() {}
            }));
        }
        tokio::time::sleep(Duration::from_millis(40 + round * 7)).await;
        s.handle.update_config(blocked.clone()).unwrap();
        cut.store(true, Ordering::Relaxed);
        for (n, d) in devices.into_iter().enumerate() {
            let heard = tokio::time::timeout(Duration::from_secs(5), d).await;
            assert!(heard.is_ok(), "round {round}: device {n} was never told");
            heard.unwrap().unwrap();
        }
        assert!(s.handle.finished(Duration::from_secs(1)).await);
        s.handle.update_config(s.config.clone()).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_of_one_share_leaves_the_others_alone() {
    let s = site(&[("a", RO), ("b", RW)]).await;
    let film = some_bytes(6_000_000);
    s.fs.inner.add_file("/a/film", &film);
    s.fs.slow.store(20, Ordering::Relaxed);
    let mut c = s.client().await;
    let auth = login("a");
    let auth = [("Authorization", auth.as_str())];
    c.send("GET", "/a/film", &auth, b"").await.unwrap();
    let (_, len) = c.read_head().await.unwrap();
    let mut new = s.config.clone();
    new.shares[1].enabled = false;
    new.idle_auto_off_minutes = None;
    new.acl.allowlist.push("10.0.0.0/8".into());
    s.handle.update_config(new).unwrap();
    assert_eq!(s.status("GET", "/b/x", &[], b"").await, 403);
    assert!(c.read_body(len).await.unwrap() == film);
    // The same connection goes on being used.
    assert_eq!(
        c.ask("HEAD", "/a/film", &auth, b"").await.unwrap().status,
        200
    );
}

/// Connections that are not doing anything at that moment are not forgotten either.
#[tokio::test]
async fn stopping_finds_connections_in_every_state() {
    let s = site(&[("a", RW)]).await;
    s.fs.inner.add_file("/a/x", b"x");
    // Not encrypted yet, idle after a request, and in the middle of an upload.
    let mut raw = TcpStream::connect(s.addr).await.unwrap();
    let auth = login("a");
    let auth = [("Authorization", auth.as_str())];
    let mut idle = s.client().await;
    assert_eq!(
        idle.ask("GET", "/a/x", &auth, b"").await.unwrap().status,
        200
    );
    let mut up = s.client().await;
    let head = format!(
        "PUT /a/new HTTP/1.1\r\nHost: m\r\nAuthorization: {}\r\nContent-Length: 1000\r\n\r\nabc",
        auth[0].1
    );
    up.tls.write_all(head.as_bytes()).await.unwrap();
    up.tls.flush().await.unwrap();
    until("the upload has begun", || s.incoming().len() == 1).await;
    until("all three are there", || {
        s.handle.status().active_connections == 3
    })
    .await;

    s.handle.stop();
    assert!(s.handle.finished(Duration::from_secs(1)).await);
    let mut b = [0u8; 10];
    assert!(!matches!(raw.read(&mut b).await, Ok(1..)));
    assert!(!matches!(idle.tls.read(&mut b).await, Ok(1..)));
    assert!(!matches!(up.tls.read(&mut b).await, Ok(1..)));
    assert_eq!(s.incoming(), Vec::<String>::new());
    assert_eq!(s.read("/a/new"), None);
    assert!(TcpStream::connect(s.addr).await.is_err());
    // It cannot be used again by accident.
    assert_eq!(s.handle.listen_on(&[s.addr]).await, []);
}

#[tokio::test]
async fn sharing_ends_when_nobody_uses_it_but_not_during_a_download() {
    let timing = Timing {
        minute: Duration::from_millis(400),
        ..Default::default()
    };
    let s = site_with(&[("a", RO)], timing).await;
    let mut c = s.config.clone();
    c.idle_auto_off_minutes = Some(1);
    s.handle.update_config(c).unwrap();
    s.fs.inner.add_file("/a/film", &vec![7u8; 12 << 20]);
    s.fs.slow.store(100, Ordering::Relaxed);
    // Twelve pieces, longer than two of these minutes.
    let start = Instant::now();
    let r = s.ask("GET", "/a/film", &[], b"").await;
    assert_eq!(r.body.len(), 12 << 20);
    assert!(start.elapsed() > timing.minute * 2 && s.handle.is_running());

    // A Mac that has the share open and asks now and then does not count.
    let mut mac = s.client().await;
    let auth = login("a");
    let auth = [("Authorization", auth.as_str()), ("Depth", "0")];
    let start = Instant::now();
    while mac.ask("PROPFIND", "/a/", &auth, b"").await.is_ok() {
        assert!(start.elapsed() < timing.minute * 4, "it goes on for ever");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!s.handle.is_running());
    assert_eq!(*s.events.lock().unwrap(), [ShareEvent::IdleOff]);
}

#[tokio::test]
async fn uploads_of_every_kind() {
    let s = site(&[("a", RW)]).await;
    // As Finder does it: in chunks, without a length.
    let chunked = [
        ("Transfer-Encoding", "chunked"),
        ("X-Expected-Entity-Length", "11"),
    ];
    let r = s
        .ask(
            "PUT",
            "/a/f.txt",
            &chunked,
            b"6\r\nhello \r\n5\r\nworld\r\n0\r\n\r\n",
        )
        .await;
    assert_eq!(
        (r.status, s.read("/a/f.txt")),
        (201, Some("hello world".into()))
    );
    let tag = r.header("etag").to_string();
    assert!(tag.starts_with('"'));

    // Only if it is still the one that the client knows.
    let mine = [("If-Match", tag.as_str())];
    let r = s.ask("PUT", "/a/f.txt", &mine, b"second").await;
    assert_eq!((r.status, s.read("/a/f.txt")), (204, Some("second".into())));
    assert_ne!(r.header("etag"), tag);
    assert_eq!(s.status("PUT", "/a/f.txt", &mine, b"third").await, 412);
    let new = [("If-None-Match", "*")];
    assert_eq!(s.status("PUT", "/a/f.txt", &new, b"fourth").await, 412);
    assert_eq!(s.read("/a/f.txt"), Some("second".into()));

    // A piece of a file is not a file, and neither is something compressed.
    let part = [("Content-Range", "bytes 0-2/6")];
    assert_eq!(s.status("PUT", "/a/f.txt", &part, b"abc").await, 400);
    let zip = [("Content-Encoding", "gzip")];
    assert_eq!(s.status("PUT", "/a/f.txt", &zip, b"abc").await, 400);
    assert_eq!(s.read("/a/f.txt"), Some("second".into()));

    // No folder for it, a folder in its place, and an empty file.
    assert_eq!(s.status("PUT", "/a/no/f.txt", &[], b"abc").await, 409);
    s.fs.inner.add_dir("/a/dir");
    assert_eq!(s.status("PUT", "/a/dir", &[], b"abc").await, 409);
    assert_eq!(s.status("PUT", "/a/", &[], b"abc").await, 403);
    assert_eq!(s.status("PUT", "/a/empty", &[], b"").await, 201);
    assert_eq!(s.read("/a/empty"), Some("".into()));
    assert_eq!(s.incoming(), Vec::<String>::new());
}

#[tokio::test]
async fn an_upload_stops_when_the_disk_gets_full() {
    const GIB: u64 = 1 << 30;
    let s = site(&[("a", RW)]).await;
    // It is known before the upload begins.
    s.fs.inner.set_free_bytes(Some(6 * GIB));
    let long = [
        ("Transfer-Encoding", "chunked"),
        ("X-Expected-Entity-Length", "2000000000"),
    ];
    assert_eq!(s.status("PUT", "/a/f", &long, b"0\r\n\r\n").await, 507);
    assert_eq!(s.fs.refused.load(Ordering::Relaxed), 1);

    // Downloads that are kept to be faster give way to it.
    s.fs.inner.set_free_bytes(Some(4 * GIB));
    s.fs.inner.set_cache_bytes(2 * GIB);
    assert_eq!(s.status("PUT", "/a/small", &[], b"abc").await, 201);
    assert_eq!(s.fs.inner.free_disk_bytes(), Some(6 * GIB));
    assert_eq!(s.fs.refused.load(Ordering::Relaxed), 1);

    // It is noticed while it comes in.
    *s.fs.free.lock().unwrap() = vec![GIB, 50 * GIB];
    let mut c = s.client().await;
    let auth = login("a");
    let head = format!(
        "PUT /a/f HTTP/1.1\r\nHost: m\r\nAuthorization: {auth}\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    c.tls.write_all(head.as_bytes()).await.unwrap();
    let mut piece = b"100000\r\n".to_vec();
    piece.extend_from_slice(&vec![1u8; 1 << 20]);
    piece.extend_from_slice(b"\r\n");
    let mut sent = 0;
    while sent < 200 && c.tls.write_all(&piece).await.is_ok() {
        sent += 1;
    }
    assert!((32..200).contains(&sent), "{sent} MiB");
    until("the rest of it is gone", || s.incoming().is_empty()).await;
    assert_eq!(s.read("/a/f"), None);
}

#[tokio::test]
async fn an_upload_that_stops_moving_is_given_up() {
    let timing = Timing {
        stalled: Duration::from_millis(200),
        next_request: Duration::from_millis(300),
        ..Default::default()
    };
    let s = site_with(&[("a", RW)], timing).await;
    let mut c = s.client().await;
    let head = format!(
        "PUT /a/f HTTP/1.1\r\nHost: m\r\nAuthorization: {}\r\nContent-Length: 1000\r\n\r\nabc",
        login("a")
    );
    c.tls.write_all(head.as_bytes()).await.unwrap();
    until("the upload has begun", || s.incoming().len() == 1).await;
    // Only this user can read it, and nobody else can even look into the folder.
    let dir = s.temp.path().join("incoming");
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&dir.join(&s.incoming()[0])), 0o600);
    let (r, _) = c.read_head().await.unwrap();
    assert_eq!(r.status, 400);
    assert_eq!((s.incoming().len(), s.read("/a/f")), (0, None));
    // And a connection on which no request comes is closed.
    let mut idle = s.client().await;
    let mut b = [0u8; 10];
    let end = tokio::time::timeout(Duration::from_secs(3), idle.tls.read(&mut b)).await;
    assert!(!matches!(end.expect("it stays open for ever"), Ok(1..)));
}

#[tokio::test]
async fn leftovers_of_an_earlier_time_are_deleted_and_nothing_else() {
    let temp = tempfile::tempdir().unwrap();
    std::fs::write(temp.path().join("webdav-0011.part"), b"half").unwrap();
    std::fs::write(temp.path().join("other"), b"whole").unwrap();
    let config = ShareConfig {
        tls: Some(generate_self_signed(&[], &[]).unwrap().stored),
        ..Default::default()
    };
    let fs = Arc::new(MemoryShareFs::new());
    let dir = temp.path().to_path_buf();
    let (new, timing) = (Default::default(), Timing::default());
    ShareServer::create(config, fs, dir, new, None, timing).unwrap();
    let left: Vec<_> = std::fs::read_dir(temp.path()).unwrap().collect();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].as_ref().unwrap().file_name(), "other");
}

/// Uploads of the same name at the same time: in a Drop-box the first one stays.
#[tokio::test(flavor = "multi_thread")]
async fn a_drop_box_never_replaces_anything() {
    let s = Arc::new(site(&[("a", DROP)]).await);
    let mut all = Vec::new();
    for n in 0..12 {
        let s = s.clone();
        all.push(tokio::spawn(async move {
            let text = format!("from {n}");
            (
                s.status("PUT", "/a/photo", &[], text.as_bytes()).await,
                text,
            )
        }));
    }
    let mut won = Vec::new();
    for t in all {
        let (status, text) = t.await.unwrap();
        assert!(matches!(status, 201 | 409), "{status}");
        if status == 201 {
            won.push(text);
        }
    }
    assert_eq!(won.len(), 1);
    assert_eq!(s.read("/a/photo").as_ref(), won.first());

    // Apps want to see the folder before they upload something. They learn nothing else.
    s.fs.inner.add_file("/a/dir/secret.txt", b"secret");
    for (path, status) in [
        ("/a/", 207),
        ("/a/dir/", 207),
        ("/a/new", 404),
        ("/a/photo", 403),
    ] {
        let r = s.ask("PROPFIND", path, &[("Depth", "1")], b"").await;
        assert_eq!(r.status, status, "{path}");
        assert!(
            !r.text().contains("photo") && !r.text().contains("secret"),
            "{}",
            r.text()
        );
        assert_eq!(
            r.text().matches("<D:response>").count(),
            usize::from(status == 207)
        );
    }
    for (method, path) in [
        ("GET", "/a/photo"),
        ("GET", "/a/no"),
        ("HEAD", "/a/photo"),
        ("DELETE", "/a/photo"),
        ("LOCK", "/a/photo"),
        ("PROPPATCH", "/a/photo"),
    ] {
        assert_eq!(
            s.status(method, path, &[], b"").await,
            403,
            "{method} {path}"
        );
    }
    for method in ["MOVE", "COPY"] {
        let to = [("Destination", "/a/other")];
        assert_eq!(s.status(method, "/a/photo", &to, b"").await, 403);
    }
    assert_eq!(s.status("MKCOL", "/a/2026", &[], b"").await, 201);
    assert_eq!(s.status("MKCOL", "/a/2026", &[], b"").await, 405);
    assert_eq!(s.status("PUT", "/a/2026/x", &[], b"x").await, 201);
}

#[tokio::test]
async fn guessing_is_stopped_also_with_the_password_of_another_share() {
    let s = site(&[("a", RO), ("b", RO)]).await;
    s.fs.inner.add_file("/a/x", b"x");
    let wrong = basic_auth("b", "wrong-password");
    let mut c = s.client().await;
    let mut tries = 0;
    loop {
        let r = c
            .ask("GET", "/b/", &[("Authorization", &wrong)], b"")
            .await
            .unwrap();
        if r.status == 429 {
            assert!(r.header("retry-after").parse::<u64>().unwrap() > 200);
            break;
        }
        assert_eq!(r.status, 401);
        tries += 1;
        let right = login("a");
        let r = c
            .ask("GET", "/a/x", &[("Authorization", &right)], b"")
            .await
            .unwrap();
        assert!(r.status == 200 || r.status == 429);
        assert!(tries < 20);
    }
    assert_eq!(tries, 5);
    // The owner lets the device try again.
    s.handle.forgive("127.0.0.1".parse().unwrap());
    assert_eq!(s.status("GET", "/a/x", &[], b"").await, 200);
    let log = s.handle.query_ips(&IpLogQuery {
        filter: IpFilter::All,
        expand_ip: Some("127.0.0.1".parse().unwrap()),
        ..Default::default()
    });
    let events = log.items[0].events.as_ref().unwrap();
    for wanted in [
        AttemptOutcome::Allowed,
        AttemptOutcome::AuthFailed,
        AttemptOutcome::RateLimited,
    ] {
        assert!(events.iter().any(|e| e.outcome == wanted), "{wanted:?}");
    }
}

#[tokio::test]
async fn a_share_that_is_off_says_so_only_after_the_login() {
    let s = site(&[("a", RO)]).await;
    let mut new = s.config.clone();
    new.shares[0].enabled = false;
    s.handle.update_config(new.clone()).unwrap();
    let mut c = s.client().await;
    assert_eq!(c.ask("GET", "/a/", &[], b"").await.unwrap().status, 401);
    let r = s.ask("PROPFIND", "/a/", &[], b"").await;
    assert_eq!(r.status, 403);
    assert!(r.text().contains("switched off"), "{}", r.text());
    new.shares[0].disabled_reason = Some("its folder was moved".into());
    s.handle.update_config(new).unwrap();
    let r = s.ask("PROPFIND", "/a/", &[], b"").await;
    assert_eq!(
        (r.status, r.text().as_str()),
        (410, "its folder was moved\n")
    );
}

/// A disk that cannot be read for a moment is no reason to switch a share off.
#[tokio::test]
async fn only_a_folder_that_is_gone_switches_its_share_off() {
    let s = site(&[("a", RO), ("b", RO)]).await;
    s.fs.inner.add_file("/a/x", b"x");
    s.fs.inner.break_stats(1);
    let r = s.ask("GET", "/a/x", &[], b"").await;
    assert_eq!(r.status, 500);
    assert!(!r.text().contains("disk"), "{}", r.text());
    assert_eq!(s.status("GET", "/a/x", &[], b"").await, 200);
    assert_eq!(*s.events.lock().unwrap(), []);

    s.fs.inner.remove_raw("/a");
    assert_eq!(s.status("GET", "/a/x", &[], b"").await, 410);
    assert_eq!(s.status("GET", "/a/x", &[], b"").await, 410);
    let events = s.events.lock().unwrap().clone();
    assert_eq!(events.len(), 1);
    assert!(matches!(&events[0], ShareEvent::ShareOff { id, .. } if id == "a"));
    assert!(s.handle.config().shares[1].enabled);
}

fn hrefs(xml: &str) -> Vec<String> {
    let parts = xml.split("<D:response><D:href>").skip(1);
    parts.map(|p| p.split('<').next().unwrap().into()).collect()
}

#[tokio::test]
async fn names_of_every_kind_can_be_listed_and_opened() {
    let s = site(&[("a", RW)]).await;
    let names = [
        "plain.txt",
        "with space.txt",
        "50% & <more> \"quotes\" 'n #1?.txt",
        "Müller 한국어 🎉",
        "back\\slash",
        "semi;colon+plus=equals,comma@at",
        "bell\u{7}",
        "line\nbreak",
        "%41",
    ];
    for dir in ["", "/My Folder (50%)", "/My Folder (50%)/한 글"] {
        for n in names {
            s.fs.inner.add_file(&format!("/a{dir}/{n}"), n.as_bytes());
        }
    }
    // From folder to folder, only with what the server says, as a client does.
    let mut open = vec!["/a/".to_string()];
    let mut files = 0;
    while let Some(dir) = open.pop() {
        let r = s.ask("PROPFIND", &dir, &[("Depth", "1")], b"").await;
        assert_eq!(r.status, 207, "{dir}");
        let all = hrefs(&r.text());
        // The folder calls itself what the client called it.
        assert_eq!(all[0], dir);
        assert!(!r.text().contains(['\u{7}', '\u{0}']));
        for href in &all[1..] {
            assert!(
                href.is_ascii() && !href.contains([' ', '"', '\'', '&']),
                "{href}"
            );
            if href.ends_with('/') {
                open.push(href.clone());
                continue;
            }
            let r = s.ask("GET", href, &[], b"").await;
            assert_eq!(r.status, 200, "{href}");
            assert!(names.contains(&r.text().as_str()), "{href} is {}", r.text());
            files += 1;
        }
    }
    assert_eq!(files, 3 * names.len());
}

#[tokio::test]
async fn clients_get_the_properties_that_they_ask_for() {
    let s = site(&[("a", RW)]).await;
    s.fs.inner.add_file("/a/x.jpg", b"12345");
    s.fs.inner.set_free_bytes(Some(7 << 30));
    let ask = |props: &str| {
        format!(
            "<propfind xmlns=\"DAV:\" xmlns:q=\"http://q/?a&amp;b\"><prop>{props}</prop></propfind>"
        )
    };
    let zero = [("Depth", "0")];

    let body = ask("<getcontentlength/><q:other/><resourcetype/>");
    let t = s
        .ask("PROPFIND", "/a/x.jpg", &zero, body.as_bytes())
        .await
        .text();
    let (found, missing) = t.split_once("200 OK").unwrap();
    assert!(
        found.contains("<D:getcontentlength>5</D:getcontentlength><D:resourcetype/>"),
        "{t}"
    );
    assert!(
        missing.contains("<N:other xmlns:N=\"http://q/?a&amp;b\"/>"),
        "{t}"
    );
    assert!(missing.contains("404 Not Found"), "{t}");
    assert!(!t.contains("getetag"), "{t}");

    // How full it is: 2 GiB until the 5 GiB that stay free.
    // How much there is in the whole vault is not told.
    let body = ask("<quota-available-bytes/><quota-used-bytes/><getcontentlength/>");
    let t = s
        .ask("PROPFIND", "/a/", &zero, body.as_bytes())
        .await
        .text();
    assert!(t.contains("<D:quota-available-bytes>2147483648</"), "{t}");
    let missing = t.split_once("200 OK").unwrap().1;
    assert!(
        missing.contains("<D:quota-used-bytes/><D:getcontentlength/>"),
        "{t}"
    );

    for (all, value) in [("allprop", true), ("propname", false)] {
        let body = format!("<propfind xmlns=\"DAV:\"><{all}/></propfind>");
        let t = s
            .ask("PROPFIND", "/a/x.jpg", &zero, body.as_bytes())
            .await
            .text();
        assert_eq!(t.contains("image/jpeg"), value, "{t}");
        assert!(
            t.contains("getcontenttype") && t.contains("supportedlock"),
            "{t}"
        );
        assert!(!t.contains("404") && !t.contains("quota"), "{t}");
    }
    // Nonsense, something endless, and another request.
    let long = format!(
        "<propfind xmlns=\"DAV:\"><prop>{}</prop></propfind>",
        " ".repeat(70_000)
    );
    for bad in ["<", "<propfind/>", "<prop xmlns=\"DAV:\"/>", long.as_str()] {
        assert_eq!(
            s.status("PROPFIND", "/a/", &zero, bad.as_bytes()).await,
            400
        );
    }
    let endless = s
        .ask("PROPFIND", "/a/", &[("Depth", "infinity")], b"")
        .await;
    assert!(endless.status == 403 && endless.text().contains("propfind-finite-depth"));

    // What a client sets is not kept, and it is told so. Windows wants to hear something else.
    let set = "<D:propertyupdate xmlns:D=\"DAV:\"><D:set><D:prop><D:getlastmodified>x</D:getlastmodified>\
               <Z:Win32FileAttributes xmlns:Z=\"urn:schemas-microsoft-com:\">20</Z:Win32FileAttributes>\
               </D:prop></D:set></D:propertyupdate>";
    let r = s.ask("PROPPATCH", "/a/x.jpg", &[], set.as_bytes()).await;
    let t = r.text();
    let (taken, refused) = t.split_once("200 OK").unwrap();
    assert_eq!(r.status, 207);
    assert!(
        taken.contains("Win32FileAttributes") && !taken.contains("getlastmodified"),
        "{t}"
    );
    assert!(
        refused.contains("getlastmodified") && refused.contains("403 Forbidden"),
        "{t}"
    );
}

#[tokio::test]
async fn locks_hold_off_everyone_else() {
    let s = site(&[("a", RW)]).await;
    s.fs.inner.add_file("/a/x", b"first");
    let zero = [("Depth", "0"), ("Timeout", "Second-600")];
    let r = s.ask("LOCK", "/a/x", &zero, FINDER_LOCK).await;
    assert_eq!(r.status, 200);
    let token = r.header("lock-token").to_string();
    assert!(token.starts_with("<urn:uuid:") && r.text().contains(&token[1..token.len() - 1]));
    let mine = format!("({token})");
    let mine = [("If", mine.as_str())];

    // Without the token nothing goes, with it everything does.
    assert_eq!(s.status("LOCK", "/a/x", &zero, FINDER_LOCK).await, 423);
    assert_eq!(s.status("PUT", "/a/x", &[], b"other").await, 423);
    assert_eq!(s.status("DELETE", "/a/x", &[], b"").await, 423);
    let away = [("Destination", "/a/y")];
    assert_eq!(s.status("MOVE", "/a/x", &away, b"").await, 423);
    s.fs.inner.add_file("/a/z", b"z");
    assert_eq!(
        s.status("COPY", "/a/z", &[("Destination", "/a/x")], b"")
            .await,
        423
    );
    let wrong = [("If", "(<urn:uuid:00000000-0000-4000-8000-000000000000>)")];
    assert_eq!(s.status("PUT", "/a/x", &wrong, b"other").await, 412);
    assert_eq!(s.read("/a/x"), Some("first".into()));
    assert_eq!(s.status("PUT", "/a/x", &mine, b"second").await, 204);

    // It can be seen, it can be extended, and only its owner ends it.
    let t = s
        .ask("PROPFIND", "/a/x", &[("Depth", "0")], b"")
        .await
        .text();
    assert!(
        t.contains("<D:activelock>") && t.contains("<D:lockroot><D:href>/a/x</"),
        "{t}"
    );
    let r = s.ask("LOCK", "/a/x", &mine, b"").await;
    assert_eq!((r.status, r.header("lock-token")), (200, ""));
    assert!(r.text().contains(&token[1..token.len() - 1]));
    let no = [(
        "Lock-Token",
        "<urn:uuid:00000000-0000-4000-8000-000000000000>",
    )];
    assert_eq!(s.status("UNLOCK", "/a/x", &no, b"").await, 409);
    assert_eq!(s.status("UNLOCK", "/a/x", &[], b"").await, 400);
    let yes = [("Lock-Token", token.as_str())];
    assert_eq!(s.status("UNLOCK", "/a/x", &yes, b"").await, 204);
    assert_eq!(s.status("PUT", "/a/x", &[], b"third").await, 204);

    // A lock on a name that is free makes an empty file, which the client fills.
    let r = s.ask("LOCK", "/a/new", &zero, FINDER_LOCK).await;
    assert_eq!((r.status, s.read("/a/new")), (201, Some("".into())));
    let mine = format!("</a/new> ({})", r.header("lock-token"));
    assert_eq!(
        s.status("PUT", "/a/new", &[("If", &mine)], b"full").await,
        204
    );
    // It is gone with the file.
    assert_eq!(
        s.status("DELETE", "/a/new", &[("If", &mine)], b"").await,
        204
    );
    assert_eq!(s.status("PUT", "/a/new", &[], b"again").await, 201);
    // Shared locks and nonsense.
    let shared = String::from_utf8_lossy(FINDER_LOCK).replace("exclusive", "shared");
    assert_eq!(
        s.status("LOCK", "/a/x", &zero, shared.as_bytes()).await,
        403
    );
    assert_eq!(s.status("LOCK", "/a/x", &zero, b"<x/>").await, 400);
    assert_eq!(s.status("LOCK", "/a/x", &[], b"").await, 412);
}

/// macOS sends new contents when a program closes a file, and says nothing if that fails. But it
/// asks for a lock when the program opens the file, and then the program hears a no.
#[tokio::test]
async fn a_client_hears_of_a_no_before_it_sends_anything() {
    let s = site(&[("a", RW), ("drop", DROP)]).await;
    s.fs.inner.add_file("/a/base.db", b"here");
    s.fs.inner.add_file("/a/other", b"other");
    s.fs.in_use.lock().unwrap().push("/a/base.db".into());
    let zero = [("Depth", "0"), ("Timeout", "Second-600")];
    let r = s.ask("LOCK", "/a/base.db", &zero, FINDER_LOCK).await;
    assert_eq!((r.status, r.header("lock-token")), (423, ""));
    assert!(r.text().contains("a program has it open"), "{}", r.text());
    // Only the head is sent, and the answer comes.
    let mut c = s.client().await;
    let auth = login("a");
    let head = format!(
        "PUT /a/base.db HTTP/1.1\r\nHost: x\r\nAuthorization: {auth}\r\n\
         Content-Length: 1000000\r\n\r\n"
    );
    c.tls.write_all(head.as_bytes()).await.unwrap();
    assert_eq!(c.read_head().await.unwrap().0.status, 423);
    let over = [("Destination", "/a/base.db")];
    assert_eq!(s.status("MOVE", "/a/other", &over, b"").await, 423);
    assert_eq!(s.status("COPY", "/a/other", &over, b"").await, 423);
    assert_eq!(s.status("DELETE", "/a/base.db", &[], b"").await, 423);
    assert_eq!(s.read("/a/base.db"), Some("here".into()));
    assert_eq!(s.read("/a/other"), Some("other".into()));
    assert_eq!(s.status("GET", "/a/base.db", &[], b"").await, 200);
    assert_eq!(s.incoming(), Vec::<String>::new());
    // The folder around it can be locked, and other files too.
    assert_eq!(s.status("LOCK", "/a/", &zero, FINDER_LOCK).await, 200);
    s.fs.in_use.lock().unwrap().clear();
    let s = site(&[("a", RW)]).await;
    s.fs.inner.add_file("/a/x", b"x");
    s.fs.inner.set_free_bytes(Some(4 << 30));
    assert_eq!(s.status("LOCK", "/a/x", &zero, FINDER_LOCK).await, 507);
    assert_eq!(s.status("LOCK", "/a/new", &zero, FINDER_LOCK).await, 507);
    assert_eq!(s.read("/a/new"), None);
    s.fs.inner.set_free_bytes(None);
    assert_eq!(s.status("LOCK", "/a/x", &zero, FINDER_LOCK).await, 200);
}

#[tokio::test]
async fn moving_and_copying_never_destroys_a_folder() {
    let s = site(&[("a", RW)]).await;
    s.fs.inner.add_file("/a/dir/in/file", b"file");
    s.fs.inner.add_file("/a/other/x", b"x");
    s.fs.inner.add_file("/a/f", b"f");
    for (method, from, to, status) in [
        ("MOVE", "/a/dir", "/a/dir", 403),
        ("MOVE", "/a/dir", "/a/dir/", 403),
        ("COPY", "/a/f", "/a/f", 403),
        ("MOVE", "/a/dir", "/a/dir/in/dir", 403),
        ("MOVE", "/a/dir/in/file", "/a/dir", 403),
        ("MOVE", "/a/dir", "/a/other", 409),
        ("MOVE", "/a/f", "/a/other", 409),
        ("MOVE", "/a/dir", "/a/f", 409),
        ("COPY", "/a/f", "/a/other", 409),
        ("COPY", "/a/dir", "/a/new", 403),
        ("MOVE", "/a/f", "/a/no/f", 409),
        ("MOVE", "/a/none", "/a/new", 404),
        ("MOVE", "/a/", "/a/new", 403),
        ("MOVE", "/a/f", "/a/", 403),
        ("MOVE", "/a/f", "/a/%2e%2e/f", 403),
        ("MOVE", "/a/f", "/b/f", 403),
        ("MOVE", "/a/f", "https://mac.local:8443/a/../b/f", 403),
        ("MOVE", "/a/f", "/a/.DS_Store", 403),
    ] {
        let to = [("Destination", to)];
        assert_eq!(
            s.status(method, from, &to, b"").await,
            status,
            "{method} {from} {to:?}"
        );
    }
    let left = [
        ("/a/dir/in/file", "file"),
        ("/a/other/x", "x"),
        ("/a/f", "f"),
    ];
    for (path, text) in left {
        assert_eq!(s.read(path).as_deref(), Some(text), "{path}");
    }
    let named = [("Destination", "https://100.64.0.7:8443/a/new%20name")];
    assert_eq!(s.status("MOVE", "/a/dir", &named, b"").await, 201);
    assert_eq!(s.read("/a/new name/in/file"), Some("file".into()));
    let raw = [("Destination", "/a/뮤직")];
    assert_eq!(s.status("COPY", "/a/f", &raw, b"").await, 201);
    assert_eq!(s.read("/a/뮤직"), Some("f".into()));
    assert_eq!(
        s.status("DELETE", "/a/new%20name", &[("Depth", "0")], b"")
            .await,
        400
    );
    assert_eq!(s.status("DELETE", "/a/new%20name", &[], b"").await, 204);
    assert_eq!(s.read("/a/new name/in/file"), None);
    assert_eq!(s.status("DELETE", "/a/new%20name", &[], b"").await, 404);
    assert_eq!(s.status("DELETE", "/a/", &[], b"").await, 403);
}

/// How a Mac saves a document on a share: into a folder of its own first, then to its place.
#[tokio::test]
async fn files_of_macos_do_not_get_in_the_way() {
    let s = site(&[("a", RW)]).await;
    s.fs.inner.add_file("/a/doc.txt", b"old");
    let tmp = "/a/.TemporaryItems";
    assert_eq!(s.status("MKCOL", tmp, &[], b"").await, 201);
    assert_eq!(
        s.status("MKCOL", &format!("{tmp}/folders.501"), &[], b"")
            .await,
        201
    );
    let new = format!("{tmp}/folders.501/doc.txt");
    assert_eq!(s.status("PUT", &new, &[], b"new").await, 201);
    assert_eq!(s.ask("GET", &new, &[], b"").await.text(), "new");
    let place = [("Destination", "/a/doc.txt")];
    assert_eq!(s.status("MOVE", &new, &place, b"").await, 204);
    assert_eq!(s.read("/a/doc.txt"), Some("new".into()));
    let t = s.ask("PROPFIND", "/a/", &[], b"").await.text();
    assert!(!t.contains("TemporaryItems"), "{t}");

    // These never get into the vault. But a Mac reads some of them again right after making them,
    // and gives the whole copy up if they are gone.
    for name in ["._doc.txt", ".DS_Store", ".Trashes/501/x"] {
        let path = format!("/a/{name}");
        assert_eq!(s.status("GET", &path, &[], b"").await, 404, "{name}");
        assert_eq!(s.status("PUT", &path, &[], b"").await, 201, "{name}");
        assert_eq!(s.ask("GET", &path, &[], b"").await.text(), "", "{name}");
        let r = s.ask("LOCK", &path, &[("Depth", "0")], FINDER_LOCK).await;
        assert_eq!(r.status, 200, "{name}");
        let token = r.header("lock-token").to_string();
        let mine = format!("({token})");
        let mine = [("If", mine.as_str())];
        assert_eq!(s.status("PUT", &path, &mine, b"tags").await, 204, "{name}");
        assert_eq!(s.status("PUT", &path, &[], b"other").await, 423, "{name}");
        let yes = [("Lock-Token", token.as_str())];
        assert_eq!(s.status("UNLOCK", &path, &yes, b"").await, 204, "{name}");
        let r = s.ask("GET", &path, &[("Range", "bytes=1-2")], b"").await;
        assert_eq!((r.status, r.text().as_str()), (206, "ag"), "{name}");
        let t = s.ask("PROPFIND", &path, &[("Depth", "0")], b"").await;
        assert!(t.status == 207 && t.text().contains("<D:getcontentlength>4<"));
        assert_eq!(s.read(&path), None);
        let t = s.ask("PROPFIND", "/a/", &[], b"").await.text();
        assert_eq!(hrefs(&t), ["/a/", "/a/doc.txt"]);
        let page = s.ask("GET", "/a/", &[], b"").await.text();
        assert!(!page.contains("._") && !page.contains("DS_Store"), "{page}");

        let to = [("Destination", "/a/._other"), ("Overwrite", "F")];
        assert_eq!(s.status("COPY", &path, &to, b"").await, 201, "{name}");
        assert_eq!(s.status("MOVE", &path, &to, b"").await, 412, "{name}");
        assert_eq!(s.status("MOVE", &path, &to[..1], b"").await, 204, "{name}");
        assert_eq!(s.status("GET", &path, &[], b"").await, 404, "{name}");
        // It cannot become a real file.
        assert_eq!(s.status("MOVE", "/a/._other", &place, b"").await, 404);
        assert_eq!(s.ask("GET", "/a/._other", &[], b"").await.text(), "tags");
        assert_eq!(s.status("DELETE", "/a/._other", &[], b"").await, 204);
        assert_eq!(s.status("DELETE", "/a/._other", &[], b"").await, 204);
        assert_eq!(s.status("GET", "/a/._other", &[], b"").await, 404);
    }
    assert_eq!(s.read("/a/doc.txt"), Some("new".into()));

    // A big one is taken, and is not there afterwards.
    assert_eq!(s.status("PUT", "/a/._big", &[], b"small").await, 201);
    let big = vec![1; (1 << 20) + 1];
    assert_eq!(s.status("PUT", "/a/._big", &[], &big[1..]).await, 204);
    assert_eq!(s.ask("GET", "/a/._big", &[], b"").await.body, big[1..]);
    assert_eq!(s.status("PUT", "/a/._big", &[], &big).await, 204);
    assert_eq!(s.status("GET", "/a/._big", &[], b"").await, 404);
    assert_eq!(s.incoming(), Vec::<String>::new());
    // One that does not arrive completely changes nothing.
    assert_eq!(s.status("PUT", "/a/._x", &[], b"whole").await, 201);
    let mut c = s.client().await;
    let head = format!(
        "PUT /a/._x HTTP/1.1\r\nHost: x\r\nAuthorization: {}\r\nContent-Length: 9\r\n\r\nhalf",
        login("a")
    );
    c.tls.write_all(head.as_bytes()).await.unwrap();
    c.tls.shutdown().await.unwrap();
    let _ = c.tls.read_to_end(&mut Vec::new()).await;
    assert_eq!(s.ask("GET", "/a/._x", &[], b"").await.text(), "whole");
}

#[tokio::test]
async fn tags_go_with_their_file() {
    let s = site(&[("a", RW), ("drop", DROP)]).await;
    for path in ["/a/x", "/a/dir/in", "/drop/x"] {
        s.fs.inner.add_file(path, b"1");
    }
    for path in ["/a/._x", "/a/dir/._in", "/a/._dir"] {
        assert_eq!(s.status("PUT", path, &[], b"tags").await, 201);
    }
    // A folder takes what is in it along. A Mac moves the file of the folder itself.
    let to = [("Destination", "/a/moved")];
    assert_eq!(s.status("MOVE", "/a/dir", &to, b"").await, 201);
    assert_eq!(s.ask("GET", "/a/moved/._in", &[], b"").await.text(), "tags");
    assert_eq!(s.status("GET", "/a/dir/._in", &[], b"").await, 404);
    let to = [("Destination", "/a/._moved")];
    assert_eq!(s.status("MOVE", "/a/._dir", &to, b"").await, 201);
    // Something new with the same name does not get the tags of what was deleted.
    for (path, tags) in [("/a/x", "/a/._x"), ("/a/moved", "/a/moved/._in")] {
        assert_eq!(s.status("DELETE", path, &[], b"").await, 204);
        assert_eq!(s.status("GET", tags, &[], b"").await, 404, "{tags}");
    }
    assert_eq!(s.status("GET", "/a/._moved", &[], b"").await, 404);
    // Nobody can read in a folder for uploads, so nothing is held for it.
    assert_eq!(s.status("PUT", "/drop/._x", &[], b"tags").await, 201);
    assert_eq!(s.status("PUT", "/drop/._x", &[], b"tags").await, 201);
}

#[tokio::test]
async fn it_listens_where_it_should_and_says_what_is_wrong() {
    let s = site(&[("a", RO)]).await;
    s.fs.inner.add_file("/a/x", b"x");
    let mut old = s.client().await;
    let auth = login("a");
    let auth = [("Authorization", auth.as_str())];
    assert_eq!(
        old.ask("GET", "/a/x", &auth, b"").await.unwrap().status,
        200
    );

    // Another program has the port.
    let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = other.local_addr().unwrap();
    let there = s.handle.listen_on(&[taken]).await;
    let why = there[0].error.as_deref().unwrap();
    assert_eq!((there.len(), there[0].addr), (1, taken));
    assert!(why.contains(&taken.port().to_string()), "{why}");
    // The old address is closed, and so is whoever came through it.
    assert!(TcpStream::connect(s.addr).await.is_err());
    assert!(old.ask("GET", "/a/x", &auth, b"").await.is_err());
    assert_eq!(s.handle.listen_addr(), None);

    assert!(!port_is_free(taken.port()));

    // It is tried again, and both can be used at the same time.
    drop(other);
    let there = s.handle.listen_on(&[taken, s.addr]).await;
    assert!(there.iter().all(|l| l.error.is_none()), "{there:?}");
    for addr in [taken, s.addr] {
        let mut c = Client::connect(addr, &s.conn).await.unwrap();
        assert_eq!(c.ask("GET", "/a/x", &auth, b"").await.unwrap().status, 200);
        // Nothing changes for those who are connected.
        assert_eq!(s.handle.listen_on(&[taken, s.addr]).await, there);
        assert_eq!(c.ask("GET", "/a/x", &auth, b"").await.unwrap().status, 200);
    }
    // The port is free again as soon as it has stopped.
    s.handle.stop();
    assert!(s.handle.finished(Duration::from_secs(1)).await);
    for _ in 0..20 {
        let fs = s.fs.clone();
        let dir = s.temp.path().join("again");
        let timing = Timing::default();
        let devices = Default::default();
        let new = ShareServer::create(s.config.clone(), fs, dir, devices, None, timing).unwrap();
        let there = new.listen_on(&[s.addr]).await;
        assert_eq!(there[0].error, None);
        // Connections that the server ends itself are not over for macOS yet.
        let mut c = Client::connect(s.addr, &s.conn).await.unwrap();
        let bye = [auth[0], ("Connection", "close")];
        let r = c.ask("GET", "/a/x", &bye, b"").await.unwrap();
        assert_eq!(r.status, 200);
        assert!(c.ask("GET", "/a/x", &auth, b"").await.is_err());
        let mut c = Client::connect(s.addr, &s.conn).await.unwrap();
        let r = c.ask("GET", "/a/x", &auth, b"").await.unwrap();
        assert_eq!(r.status, 200);
        new.stop();
        assert!(new.finished(Duration::from_secs(1)).await);
    }
}

/// macOS would let sharing take a port away from a program that listens on every address.
#[tokio::test]
#[ignore = "if the firewall is on, macOS asks whether this test may listen on every address"]
async fn a_port_of_a_program_that_listens_everywhere_is_left_alone() {
    let s = site(&[("a", RO)]).await;
    for any in ["0.0.0.0:0", "[::]:0"] {
        let other = std::net::TcpListener::bind(any).unwrap();
        let port = other.local_addr().unwrap().port();
        assert!(!port_is_free(port));
        let there = s.handle.listen_on(&[([127, 0, 0, 1], port).into()]).await;
        let why = there[0].error.as_deref().unwrap();
        assert!(why.contains(&port.to_string()), "{why}");
        drop(other);
        assert!(port_is_free(port));
    }
}

/// The list of devices outlives the server, and it says what the rules say now.
#[tokio::test]
async fn the_list_of_devices_goes_on_with_the_next_server() {
    let s = site(&[("a", RO)]).await;
    let devices = ConnectionTracker::default();
    let mut config = s.config.clone();
    config.acl.allowlist.clear();
    for n in 1..=2 {
        let dir = s.temp.path().join("next");
        let timing = Timing::default();
        let (fs, config) = (s.fs.clone(), config.clone());
        let new = ShareServer::create(config, fs, dir, devices.clone(), None, timing).unwrap();
        let there = new.listen_on(&["127.0.0.1:0".parse().unwrap()]).await;
        assert!(Client::connect(there[0].addr, &s.conn).await.is_err());
        let all = devices.query(&IpLogQuery::default());
        assert_eq!((all.items.len(), all.items[0].attempt_count), (1, n));
    }
    let blocked = IpLogQuery {
        filter: IpFilter::Blocked,
        ..Default::default()
    };
    let now = unix_now();
    for (allowed, n) in [(false, 1), (true, 0)] {
        let rules = |_: IpAddr| allowed;
        assert_eq!(devices.query_with(&blocked, Some(&rules)).items.len(), n);
        assert_eq!(devices.waiting(now - 60, rules), n);
    }
    assert_eq!(devices.waiting(now + 60, |_| false), 0);
    // A wrong password is another matter.
    let ip = "127.0.0.1".parse().unwrap();
    devices.record(ip, AttemptOutcome::AuthFailed, None, None);
    assert_eq!(devices.query_with(&blocked, Some(&|_| true)).items.len(), 1);
    assert_eq!(devices.waiting(now - 60, |_| false), 0);
}

#[tokio::test]
async fn a_new_certificate_is_used_at_once() {
    let s = site(&[("a", RO)]).await;
    s.fs.inner.add_file("/a/x", b"x");
    let mut new = s.config.clone();
    new.tls = Some(
        generate_self_signed(&["new.local".into()], &[])
            .unwrap()
            .stored,
    );
    s.handle.update_config(new.clone()).unwrap();
    // A client that knows the old one does not accept it, and that is written down.
    assert!(Client::connect(s.addr, &s.conn).await.is_err());
    until("it is in the list", || {
        s.last_outcome() == AttemptOutcome::TlsFailed
    })
    .await;
    let conn = tls_connector_for(&new.tls.as_ref().unwrap().cert_der_b64);
    let mut c = Client::connect(s.addr, &conn).await.unwrap();
    let auth = login("a");
    let r = c
        .ask("GET", "/a/x", &[("Authorization", &auth)], b"")
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    // Settings without one are refused, and everything stays as it was.
    new.tls = None;
    assert!(s.handle.update_config(new).is_err());
    assert!(s.handle.config().tls.is_some());
}

/// The connection is as safe against quantum computers as the vault, if the client can do that too.
#[tokio::test]
async fn the_key_exchange_is_post_quantum() {
    let s = site(&[("a", RO)]).await;
    let c = s.client().await;
    let (_, tls) = c.tls.get_ref();
    assert_eq!(
        tls.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    let group = tls.negotiated_key_exchange_group().unwrap().name();
    assert_eq!(group, rustls::NamedGroup::X25519MLKEM768);
}

/// TLS 1.2 is for the devices that the person lets in by it. The others notice nothing.
#[tokio::test]
async fn tls_1_2_gets_in_only_while_the_person_allows_it() {
    let mut s = site(&[("a", RO)]).await;
    s.fs.inner.add_file("/a/x", b"x");
    let (auth, wrong) = (login("a"), basic_auth("a", "a-passwort"));
    let auth = [("Authorization", auth.as_str())];
    let old = s.old_device();
    let mut new = s.client().await;
    assert!(!s.config.allow_tls12);
    assert!(Client::connect(s.addr, &old).await.is_err());
    // The person learns that it has nothing to do with the certificate.
    until("it is in the list", || {
        s.last_outcome() == AttemptOutcome::OldTls
    })
    .await;

    s.allow_tls12(true);
    let mut c = Client::connect(s.addr, &old).await.unwrap();
    let r = c.ask("GET", "/a/x", &auth, b"").await.unwrap();
    assert_eq!((r.status, r.text().as_str()), (200, "x"));
    let (_, tls) = c.tls.get_ref();
    assert_eq!(
        tls.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_2)
    );
    assert_eq!(
        tls.negotiated_cipher_suite().unwrap().suite(),
        rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    );
    // It needs the same login as every other device.
    let wrong = [("Authorization", wrong.as_str())];
    let r = c.ask("GET", "/a/x", &wrong, b"").await.unwrap();
    assert_eq!(r.status, 401);

    // Whoever has both gets the better one, with the exchange that is post-quantum.
    let both = [&rustls::version::TLS12, &rustls::version::TLS13];
    let both = device_with(&both, s.certificate());
    let d = Client::connect(s.addr, &both).await.unwrap();
    let (_, tls) = d.tls.get_ref();
    assert_eq!(
        tls.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );
    let group = tls.negotiated_key_exchange_group().unwrap().name();
    assert_eq!(group, rustls::NamedGroup::X25519MLKEM768);

    s.allow_tls12(false);
    assert!(c.ask("GET", "/a/x", &auth, b"").await.is_err());
    assert!(Client::connect(s.addr, &old).await.is_err());
    // This one was there all the time.
    let r = new.ask("GET", "/a/x", &auth, b"").await.unwrap();
    assert_eq!(r.status, 200);
}

/// The device has the right keys then, and gets nothing by them.
#[tokio::test(flavor = "multi_thread")]
async fn a_handshake_that_began_before_tls_1_2_was_switched_off_leads_nowhere() {
    use std::io::{Read, Write};
    let mut s = site(&[("a", RO)]).await;
    s.fs.inner.add_file("/a/x", b"x");
    let request = format!(
        "GET /a/x HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: {}\r\n\r\n",
        login("a")
    );
    for off in [false, true] {
        s.allow_tls12(true);
        let mut tcp = std::net::TcpStream::connect(s.addr).unwrap();
        let name = "127.0.0.1".try_into().unwrap();
        let config = s.old_device().config().clone();
        let mut tls = rustls::ClientConnection::new(config, name).unwrap();
        tls.write_tls(&mut tcp).unwrap();
        while !tls.wants_write() {
            assert!(tls.read_tls(&mut tcp).unwrap() > 0);
            tls.process_new_packets().unwrap();
        }
        assert!(tls.is_handshaking());
        s.allow_tls12(!off);
        let mut stream = rustls::Stream::new(&mut tls, &mut tcp);
        let sent = stream.write_all(request.as_bytes());
        let mut got = Vec::new();
        let end = stream.read_to_end(&mut got);
        let got = String::from_utf8_lossy(&got);
        if off {
            assert!(sent.is_err() || end.is_err(), "{got}");
            assert_eq!(got, "");
            until("it is in the list", || {
                s.last_outcome() == AttemptOutcome::OldTls
            })
            .await;
        } else {
            assert!(got.starts_with("HTTP/1.1 200 "), "{got}");
        }
    }
}

/// The first message of a device that has this version, and none that is newer.
fn hello(version: u16, ciphers: &[u16]) -> Vec<u8> {
    fn with_length(bytes: usize, content: &[u8]) -> Vec<u8> {
        let length = (content.len() as u32).to_be_bytes();
        [&length[4 - bytes..], content].concat()
    }
    let numbers = |all: &[u16]| {
        all.iter()
            .flat_map(|n| n.to_be_bytes())
            .collect::<Vec<u8>>()
    };
    let extension =
        |kind: u16, content: &[u8]| [&kind.to_be_bytes()[..], &with_length(2, content)].concat();
    let extensions = [
        // X25519 and P-256.
        extension(10, &with_length(2, &numbers(&[0x001d, 0x0017]))),
        extension(11, &[1, 0]),
        // ECDSA with P-256 and SHA-256.
        extension(13, &with_length(2, &numbers(&[0x0403]))),
    ]
    .concat();
    let body = [
        &version.to_be_bytes()[..],
        &[7; 32],
        &[0],
        &with_length(2, &numbers(ciphers)),
        &[1, 0],
        &with_length(2, &extensions),
    ]
    .concat();
    let message = [&[1][..], &with_length(3, &body)].concat();
    [&[22, 3, 1][..], &with_length(2, &message)].concat()
}

/// The switch is for TLS 1.2 as it is safe today. Nothing older comes in by it.
#[tokio::test]
async fn nothing_that_is_broken_gets_in_by_the_switch() {
    let mut s = site(&[("a", RO)]).await;
    /// The first bytes of the answer.
    async fn answer(s: &Site, version: u16, ciphers: &[u16]) -> Vec<u8> {
        let mut tcp = TcpStream::connect(s.addr).await.unwrap();
        tcp.write_all(&hello(version, ciphers)).await.unwrap();
        let mut got = vec![0; 4096];
        let n = tcp.read(&mut got).await.unwrap();
        got.truncate(n);
        got
    }
    // An alert that ends the connection, with its number.
    let refused = |got: &[u8]| (got[0] == 21 && got[5] == 2).then(|| got[6]);
    const PROTOCOL_VERSION: Option<u8> = Some(70);
    const HANDSHAKE_FAILURE: Option<u8> = Some(40);
    const GOOD: [u16; 2] = [0xc02c, 0xc02b];

    let got = answer(&s, 0x0303, &GOOD).await;
    assert_eq!(refused(&got), PROTOCOL_VERSION);
    s.allow_tls12(true);
    for (what, version) in [("SSL 3", 0x0300), ("TLS 1.0", 0x0301), ("TLS 1.1", 0x0302)] {
        let got = answer(&s, version, &GOOD).await;
        assert_eq!(refused(&got), PROTOCOL_VERSION, "{what}");
    }
    for (what, cipher) in [
        ("RSA for the keys", 0x009c),
        ("CBC", 0xc009),
        ("CBC with SHA-256", 0xc023),
        ("3DES", 0xc008),
        ("RC4", 0xc007),
        ("no encryption", 0xc006),
    ] {
        let got = answer(&s, 0x0303, &[cipher]).await;
        assert_eq!(refused(&got), HANDSHAKE_FAILURE, "{what}");
    }
    assert_eq!(s.last_outcome(), AttemptOutcome::OldTls);

    // A record of the handshake with a server hello in it. The end of its random number tells a
    // device with TLS 1.3 that somebody in between made it use TLS 1.2 (RFC 8446, section 4.1.3).
    let got = answer(&s, 0x0303, &GOOD).await;
    assert_eq!((got[0], got[5], &got[9..11]), (22, 2, &[3, 3][..]));
    assert_eq!(&got[35..43], b"DOWNGRD\x01");
}

#[tokio::test]
async fn one_device_cannot_use_up_all_connections() {
    let s = site(&[("a", RO)]).await;
    let mut all = Vec::new();
    for _ in 0..24 {
        all.push(s.client().await);
    }
    assert!(Client::connect(s.addr, &s.conn).await.is_err());
    let log = s.handle.query_ips(&IpLogQuery::default());
    assert_eq!(
        log.items[0].last_outcome,
        AttemptOutcome::TooManyConnections
    );
    all.pop();
    until("there is room again", || {
        s.handle.status().active_connections == 23
    })
    .await;
    s.client().await;
}

#[tokio::test]
async fn answers_say_what_a_browser_must_not_do() {
    let s = site(&[("a", RO)]).await;
    s.fs.inner
        .add_file("/a/page.html", b"<script>alert(1)</script>");
    let r = s.ask("GET", "/a/page.html", &[], b"").await;
    assert_eq!(r.header("content-type"), "application/octet-stream");
    assert_eq!(r.header("x-content-type-options"), "nosniff");
    let policy = r.header("content-security-policy");
    assert!(policy.starts_with("sandbox; default-src 'none';"));
    assert!(!policy.contains("script"));
    assert_eq!(r.header("cache-control"), "no-store");
    // Safari does not play a film in a sandbox. Scripts are not allowed in any file.
    for (name, sandbox) in [
        ("film.mp4", false),
        ("song.m4a", false),
        ("paper.PDF", false),
        ("picture.png", true),
        ("notes.txt", true),
        ("drawing.svg", true),
        ("page.xhtml", true),
        ("no ending", true),
    ] {
        s.fs.inner.add_file(&format!("/a/{name}"), b"x");
        let path = format!("/a/{}", name.replace(' ', "%20"));
        for method in ["GET", "HEAD"] {
            let r = s.ask(method, &path, &[], b"").await;
            let policy = r.header("content-security-policy");
            assert_eq!(r.status, 200, "{name}");
            assert_eq!(policy.starts_with("sandbox;"), sandbox, "{name}");
            assert!(policy.contains("default-src 'none';"), "{name}");
            assert!(!policy.contains("script"), "{name}");
        }
    }
    // Methods that do not exist here.
    let r = s.ask("POST", "/a/", &[], b"").await;
    assert_eq!(
        (r.status, r.header("allow")),
        (405, "OPTIONS, GET, HEAD, PROPFIND")
    );
    let r = s.ask("OPTIONS", "/a/", &[], b"").await;
    assert_eq!((r.status, r.header("dav")), (200, "1"));
}

#[tokio::test]
async fn a_browser_gets_a_list_that_can_do_nothing() {
    let s = site(&[("a", RO), ("b", RW), ("c", DROP)]).await;
    let names = [
        "Zoo.txt",
        "apple.txt",
        "50% & <more> \"quotes\" 'n #1?.txt",
        "<script>alert(1)",
        "\"><img src=x onerror=alert(1)>",
        "javascript:alert(1)",
        "Müller 한국어 🎉",
        "bell\u{7}",
        "%41",
    ];
    for dir in ["", "/My \"Folder\" <b>", "/My \"Folder\" <b>/한 글"] {
        for n in names {
            s.fs.inner.add_file(&format!("/a{dir}/{n}"), n.as_bytes());
        }
    }
    s.fs.inner.add_file("/a/.DS_Store", b"x");
    s.fs.inner.add_dir("/a/Empty");
    let links = |html: &str| -> Vec<String> {
        let parts = html.split("href=\"").skip(1);
        parts.map(|p| p.split('"').next().unwrap().into()).collect()
    };
    // From folder to folder and back up, only by what can be pressed.
    let mut open = vec!["/a/".to_string()];
    let mut seen = std::collections::HashSet::new();
    let mut files = 0;
    while let Some(dir) = open.pop() {
        if !seen.insert(dir.clone()) {
            continue;
        }
        let r = s.ask("GET", &dir, &[], b"").await;
        assert_eq!(r.status, 200, "{dir}");
        assert_eq!(r.header("content-type"), "text/html; charset=utf-8");
        assert_eq!(r.header("cache-control"), "no-store");
        assert_eq!(r.header("x-content-type-options"), "nosniff");
        let policy = r.header("content-security-policy");
        assert!(policy.starts_with("default-src 'none'; style-src 'sha256-"));
        assert!(!policy.contains("unsafe") && !policy.contains("script"));
        let html = r.text();
        for bad in [
            "<script",
            "<img",
            "onerror=alert(1)>",
            "<more>",
            "<b>",
            "DS_Store",
            "\u{7}",
        ] {
            assert!(!html.contains(bad), "{bad} in {html}");
        }
        for href in links(&html) {
            assert!(
                href.starts_with("/a/") && !href.contains(['<', '\'', ' ', ':']),
                "{href}"
            );
            if href.ends_with('/') {
                open.push(href);
                continue;
            }
            let r = s.ask("GET", &href, &[], b"").await;
            assert!(names.contains(&r.text().as_str()), "{href} is {}", r.text());
            files += 1;
        }
    }
    assert_eq!(files, 3 * names.len());
    assert!(seen.len() == 4 && seen.contains("/a/Empty/"), "{seen:?}");
    let without = s.ask("GET", "/a", &[], b"").await;
    assert_eq!(without.text(), s.ask("GET", "/a/", &[], b"").await.text());
    // Folders first, and then by name, no matter how it is written.
    let html = s.ask("GET", "/a/", &[], b"").await.text();
    let at = |n: &str| {
        html.find(&format!("<bdi>{n}</bdi>"))
            .unwrap_or_else(|| panic!("{n}"))
    };
    assert!(at("Empty") < at("apple.txt") && at("apple.txt") < at("Zoo.txt"));
    assert!(html.contains("<bdi>Zoo.txt</bdi><small>7 bytes</small>"));
    assert!(!html.contains("Folder above"));
    let r = s.ask("GET", "/a/Empty/", &[], b"").await;
    assert!(r.text().contains("This folder is empty.") && r.text().contains("Folder above"));

    // How long the page would be is not said, because nobody has written it. No page without the
    // login or in a Drop-box.
    let head = s.ask("HEAD", "/a/", &[], b"").await;
    assert_eq!((head.status, head.body.len()), (200, 0));
    assert_eq!(head.header("content-type"), "text/html; charset=utf-8");
    assert_eq!(head.header("content-length"), "");
    let mut c = s.client().await;
    let r = c.ask("GET", "/a/", &[], b"").await.unwrap();
    assert_eq!((r.status, r.text().as_str()), (401, ""));
    let other = [("Authorization", &*login("b"))];
    let r = c.ask("GET", "/a/", &other, b"").await.unwrap();
    assert_eq!(r.status, 401);
    assert_eq!(s.status("GET", "/b/", &[], b"").await, 200);
    assert_eq!(s.status("GET", "/c/", &[], b"").await, 403);
    // A page of somebody else cannot send anything here with the login of the browser: a browser
    // asks first, and gets no permission.
    let ask = [
        ("Origin", "https://evil.example"),
        ("Access-Control-Request-Method", "PUT"),
    ];
    let r = s.ask("OPTIONS", "/b/", &ask, b"").await;
    assert!(!r.headers.keys().any(|k| k.starts_with("access-control")));
}

/// A folder with very many files is not written down as a whole before it is sent.
#[tokio::test]
async fn long_lists_are_sent_in_pieces() {
    let s = site(&[("a", RO)]).await;
    let name = |i: usize| format!("photo & more {i:05}.jpg");
    for i in 0..5000 {
        s.fs.inner.add_file(&format!("/a/Big/{}", name(i)), b"x");
    }
    for i in 0..3 {
        s.fs.inner.add_file(&format!("/a/Small/{}", name(i)), b"x");
    }
    let auth = login("a");
    let auth = ("Authorization", auth.as_str());
    let one = ("Depth", "1");
    // Also one after the other on the same connection.
    let mut c = s.client().await;
    for _ in 0..2 {
        for (dir, n) in [("Big", 5000), ("Small", 3)] {
            let path = format!("/a/{dir}/");
            let r = c.ask("PROPFIND", &path, &[auth, one], b"").await.unwrap();
            assert_eq!(r.status, 207);
            assert_eq!(r.header("content-type"), "application/xml; charset=utf-8");
            let whole = r.header("transfer-encoding") != "chunked";
            assert_eq!(whole, dir == "Small");
            let xml = r.text();
            assert!(xml.ends_with("</D:response>\n</D:multistatus>\n"));
            let all = hrefs(&xml);
            assert_eq!((all.len(), all[0].as_str()), (n + 1, path.as_str()));
            for (i, href) in all[1..].iter().enumerate() {
                let name = name(i).replace(' ', "%20").replace('&', "%26");
                assert_eq!(*href, format!("{path}{name}"));
            }
            let r = c.ask("GET", &path, &[auth], b"").await.unwrap();
            let page = r.text();
            assert_eq!(page.matches("<li>").count(), n);
            assert!(page.ends_with("</li>\n</ul>\n</body>\n</html>\n"));
        }
    }
    // It comes in pieces of some size, and switching off ends it in the middle.
    c.send("PROPFIND", "/a/Big/", &[auth, one], b"")
        .await
        .unwrap();
    let (r, _) = c.read_head().await.unwrap();
    assert_eq!(r.status, 207);
    for _ in 0..3 {
        let piece = c.read_piece().await.unwrap();
        assert!((64 << 10..80 << 10).contains(&piece.len()));
    }
    // A client that cannot take pieces gets all of it, and then the connection ends.
    let old = format!("GET /a/Big/ HTTP/1.0\r\nAuthorization: {}\r\n\r\n", auth.1);
    let mut c = s.client().await;
    c.tls.write_all(old.as_bytes()).await.unwrap();
    let mut all = String::new();
    let _ = c.tls.read_to_string(&mut all).await;
    assert!(all.starts_with("HTTP/1.0 200") && !all.contains("chunked"));
    assert_eq!(all.matches("<li>").count(), 5000);
    assert!(all.ends_with("</html>\n"));
}

/// A client can send as much as it likes. LockTight reads only so much of it, and keeps less.
#[tokio::test]
async fn everything_that_a_client_sends_has_a_limit() {
    let s = site(&[("a", RW)]).await;
    s.fs.inner.add_file("/a/x", b"x");
    let long = |n: usize| format!("/a/{}", "n".repeat(n));
    let deep = |n: usize| format!("/a{}", "/n".repeat(n));
    assert_eq!(s.status("GET", &long(4000), &[], b"").await, 404);
    assert_eq!(s.status("GET", &deep(2000), &[], b"").await, 404);
    for path in [long(4096), deep(2049), long(60_000)] {
        for method in ["GET", "PUT", "PROPFIND", "LOCK", "MKCOL", "DELETE", "MOVE"] {
            assert_eq!(s.status(method, &path, &[], b"").await, 400, "{method}");
        }
        for method in ["COPY", "MOVE"] {
            let to = [("Destination", path.as_str())];
            assert_eq!(s.status(method, "/a/x", &to, b"").await, 400, "{method}");
        }
    }
    for (n, status) in [(100, 412), (101, 400)] {
        let many = "([\"no\"])".repeat(n);
        let shown = [("If", many.as_str())];
        assert_eq!(s.status("PUT", "/a/x", &shown, b"y").await, status);
    }
    // All of the first lines together.
    let much = "x".repeat(200_000);
    assert_eq!(s.status("GET", "/a/x", &[("X", &much)], b"").await, 431);
    assert_eq!(s.read("/a/x").as_deref(), Some("x"));

    // What the list of devices keeps of a request.
    let strange = "M".repeat(50_000);
    for auth in [login("a"), login("nobody")] {
        let mut c = s.client().await;
        let auth = [("Authorization", auth.as_str())];
        let r = c.ask(&strange, "/a/x", &auth, b"").await.unwrap();
        assert!([401, 405].contains(&r.status), "{}", r.status);
    }
    let q = IpLogQuery {
        expand_ip: Some("127.0.0.1".parse().unwrap()),
        ..Default::default()
    };
    let log = s.handle.query_ips(&q);
    let events = log.items[0].events.as_ref().unwrap();
    assert!(events.len() > 30);
    let methods: Vec<&str> = events.iter().filter_map(|e| e.method.as_deref()).collect();
    assert!(methods.contains(&"?") && methods.contains(&"PUT"));
    assert!(methods.iter().all(|m| m.len() < 10), "{methods:?}");
}

/// Passwords and keys must not get into a log by way of `{:?}`.
#[test]
fn nothing_secret_is_printed() {
    let tls = generate_self_signed(&[], &[]).unwrap().stored;
    let config = ShareConfig {
        shares: shares(&[("a", RO)]),
        tls: Some(tls.clone()),
        ..Default::default()
    };
    let text = format!("{config:?}");
    assert!(text.contains(&tls.fingerprint_sha256), "{text}");
    assert!(
        !text.contains("a-password") && !text.contains(&tls.key_der_b64),
        "{text}"
    );
}
