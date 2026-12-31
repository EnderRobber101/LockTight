//! Local Sharing of an unlocked vault as a whole: what the app asks for, what devices get, and that
//! nothing goes on once the vault is locked.
//!
//! Only this Mac's own addresses are used, and nothing is announced in the network, so macOS has
//! nothing to ask.

#[path = "../../locktight-share/tests/common/mod.rs"]
mod common;

use common::{Client, basic_auth, old_device, tls_connector_for};
use locktight_core::backend::local::LocalBackend;
use locktight_core::backend::{BackendSpec, DynBackend, RetryPolicy};
use locktight_core::crypto::{KdfParams, SecretKey32};
use locktight_core::format::Geometry;
use locktight_core::home::Home;
use locktight_core::vault::{Settings, Vault, new_vault_id};
use locktight_mount::control::Request;
use locktight_mount::fs::{MountFs, VaultShare};
use locktight_mount::mount::{MountOptions, build_fs};
use locktight_mount::networks::{Address, Kind};
use locktight_mount::sharing::{Devices, FILE, Sharing, SharingState};
use locktight_share::{
    AttemptOutcome, ShareConfig, ShareFs, load_encrypted_config, port_is_free,
    save_encrypted_config,
};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

const PASSWORD: &str = "a long password";

/// One that nothing uses. macOS does not give these to clients.
fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let first = 20_000 + (std::process::id() % 5_000) as u16 * 4;
    loop {
        let p = first + NEXT.fetch_add(1, Ordering::Relaxed);
        if port_is_free(p) {
            return p;
        }
    }
}

struct Fx {
    fs: Arc<MountFs>,
    sharing: Arc<Sharing>,
    keeps: tokio::task::JoinHandle<()>,
    /// The vault's folder on this Mac.
    dir: PathBuf,
    id: [u8; 16],
    key: SecretKey32,
    port: u16,
    _v: Vault,
    _tmp: tempfile::TempDir,
}

impl Drop for Fx {
    fn drop(&mut self) {
        self.keeps.abort();
        self.sharing.kill();
    }
}

impl Fx {
    /// A vault with some folders, unlocked. It was never shared.
    async fn new() -> Fx {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        let drive: DynBackend = Arc::new(LocalBackend::new(&root.join("drive")));
        let (mut v, words) = Vault::create(
            &Home::new(root.join("home")).unwrap(),
            BackendSpec::Local {
                path: root.join("drive"),
            },
            drive,
            new_vault_id(),
            b"pw",
            Geometry::new(1024 * 1024).unwrap(),
            KdfParams::INSECURE_FAST,
            Settings {
                retry: RetryPolicy::fast(),
                lease_settle: Duration::ZERO,
                upload_chunk: 256 * 1024,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        v.confirm_recovery_kit(&words.to_words()).await.unwrap();
        let src = root.join("src");
        for (path, text) in [
            ("media/film.txt", "a film"),
            ("media/old/first.txt", "the first one"),
            ("inbox/note.txt", "a note"),
            ("private/diary.txt", "nobody reads this"),
            ("plain.txt", "not a folder"),
        ] {
            std::fs::create_dir_all(src.join(path).parent().unwrap()).unwrap();
            std::fs::write(src.join(path), text).unwrap();
        }
        let all = ["media", "inbox", "private", "plain.txt"].map(|n| src.join(n));
        let plan = v.plan_put(&all, "/").unwrap();
        v.execute_put(plan).await.unwrap();
        let o = MountOptions {
            mountpoint: root.join("unused"),
            ssd_cap: 1 << 30,
            ram_cap: 16 << 20,
            speed: locktight_mount::speed::Speed::Normal,
            zip_folders: true,
            nobrowse: true,
        };
        let fs = build_fs(&mut v, &o).await.unwrap();
        fs.ask_about_writers(Arc::new(|| Ok(Default::default())));
        fs.pretend_free(Some(50 << 30));
        let (dir, id, key) = (v.dir().to_path_buf(), v.vault_id(), v.sharing_key());
        let sharing = Self::open(&fs, &dir, id, &key);
        sharing.unlocked().await;
        let f = Fx {
            keeps: tokio::spawn(sharing.clone().keep()),
            fs,
            sharing,
            dir,
            id,
            key,
            port: free_port(),
            _v: v,
            _tmp: tmp,
        };
        f.ok(json!({"do": "set", "change": {"port": f.port, "bind_interfaces": ["lo0"]}}))
            .await;
        f
    }

    fn open(
        fs: &Arc<MountFs>,
        dir: &std::path::Path,
        id: [u8; 16],
        key: &SecretKey32,
    ) -> Arc<Sharing> {
        let s = Sharing::new(fs.clone(), dir, id, key.clone(), true);
        s.announcer().pretend();
        s
    }

    /// The vault is locked, and LockTight ends. Then it is opened again.
    async fn restart(&mut self) {
        self.sharing.locked().await;
        self.keeps.abort();
        self.sharing = Self::open(&self.fs, &self.dir, self.id, &self.key);
        self.sharing.unlocked().await;
        self.keeps = tokio::spawn(self.sharing.clone().keep());
    }

    /// Shares `/media` for reading and `/inbox` for writing, with this Mac as an allowed device.
    async fn shared() -> Fx {
        let f = Fx::new().await;
        f.share("media", "/media", "read_only").await;
        f.share("inbox", "/inbox", "read_write").await;
        f.ok(json!({"do": "allow", "address": "127.0.0.1"})).await;
        f.ok(json!({"do": "turn", "on": true})).await;
        f
    }

    async fn ok(&self, what: Value) -> Value {
        ask(&self.sharing, what).await.unwrap()
    }

    /// Why it does not do that.
    async fn no(&self, what: Value) -> String {
        ask(&self.sharing, what).await.unwrap_err()
    }

    async fn state(&self) -> SharingState {
        serde_json::from_value(self.ok(json!({"do": "state"})).await).unwrap()
    }

    async fn devices(&self, query: Value) -> Devices {
        let page = self.ok(json!({"do": "devices", "query": query})).await;
        serde_json::from_value(page).unwrap()
    }

    /// Adds a share, or changes the one with this name.
    async fn share(&self, slug: &str, root_path: &str, mode: &str) {
        let state = self.state().await;
        let old = state.shares.iter().find(|s| s.slug == slug);
        let mut share = json!({
            "slug": slug, "root_path": root_path, "mode": mode, "username": "me",
        });
        match old {
            Some(old) => share["id"] = json!(old.id),
            None => share["password"] = json!(PASSWORD),
        }
        self.ok(json!({"do": "share", "share": share})).await;
    }

    async fn id_of(&self, slug: &str) -> String {
        let state = self.state().await;
        let share = state.shares.iter().find(|s| s.slug == slug).unwrap();
        share.id.clone()
    }

    fn file(&self) -> PathBuf {
        self.dir.join(FILE)
    }

    /// The settings as they are on the disk.
    fn saved(&self) -> ShareConfig {
        load_encrypted_config(&self.file(), self.key.expose(), &self.id).unwrap()
    }

    fn addr(&self) -> SocketAddr {
        ([127, 0, 0, 1], self.port).into()
    }

    /// A device that knows the certificate.
    async fn client(&self) -> std::io::Result<Client> {
        let tls = self.saved().tls.as_ref().unwrap().cert_der_b64.clone();
        Client::connect(self.addr(), &tls_connector_for(&tls)).await
    }

    /// One that has TLS 1.2 and nothing newer.
    async fn old_client(&self) -> std::io::Result<Client> {
        let tls = self.saved().tls.as_ref().unwrap().cert_der_b64.clone();
        Client::connect(self.addr(), &old_device(&tls)).await
    }

    /// The answer to one request on a connection of its own: its number and the text.
    async fn get(&self, path: &str) -> (u16, String) {
        self.with(path, PASSWORD).await
    }

    async fn with(&self, path: &str, password: &str) -> (u16, String) {
        let auth = basic_auth("me", password);
        let mut c = self.client().await.unwrap();
        let r = c.ask("GET", path, &[("Authorization", &auth)], b"").await;
        let r = r.unwrap();
        (r.status, r.text())
    }

    /// The vault as an app on this Mac sees it.
    fn vault(&self) -> VaultShare {
        VaultShare::new(self.fs.clone(), Arc::new(AtomicBool::new(true)))
    }

    async fn is_closed(&self) -> bool {
        TcpStream::connect(self.addr()).await.is_err()
    }
}

/// As the app asks.
async fn ask(sharing: &Sharing, what: Value) -> Result<Value, String> {
    let line = json!({"cmd": "sharing", "ask": what}).to_string();
    match serde_json::from_str(&line).unwrap() {
        Request::Sharing { ask } => sharing.request(ask).await,
        other => panic!("{other:?}"),
    }
    .map_err(|e| e.to_string())
}

/// Wait until it is so.
async fn soon(what: &str, mut is_so: impl AsyncFnMut() -> bool) {
    let start = Instant::now();
    while !is_so().await {
        assert!(start.elapsed() < Duration::from_secs(15), "{what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

const FILM: (u16, &str) = (200, "a film");

fn is(got: &(u16, String), want: (u16, &str)) -> bool {
    (got.0, got.1.as_str()) == want
}

#[tokio::test(flavor = "multi_thread")]
async fn it_is_off_until_the_person_shares_a_folder() {
    let f = Fx::new().await;
    let s = f.state().await;
    assert!(!s.on && s.shares.is_empty() && s.certificate.is_none());
    assert!(f.is_closed().await);
    assert!(!f.sharing.summary().on);
    let why = f.no(json!({"do": "turn", "on": true})).await;
    assert!(why.contains("Add a folder"), "{why}");

    // Shares that make no sense.
    let bad = [
        ("media", "/movies", PASSWORD, "not there"),
        ("media", "/plain.txt", PASSWORD, "not a folder"),
        ("media", "/media", "short", "8 characters"),
        ("my media", "/media", PASSWORD, "part of its address"),
        ("", "/media", PASSWORD, "1 to 48"),
        ("media", "/media/../private", PASSWORD, ""),
        ("media", "media", PASSWORD, ""),
    ];
    for (slug, path, password, want) in bad {
        let share = json!({
            "slug": slug, "root_path": path, "username": "me", "password": password,
        });
        let why = f.no(json!({"do": "share", "share": share})).await;
        assert!(why.contains(want), "{slug} {path}: {why}");
        assert!(!why.contains(PASSWORD));
    }
    assert!(f.state().await.shares.is_empty());

    // One that does. Without a mode it is for reading only.
    let share = json!({
        "slug": "Media", "root_path": "/media", "username": " me ", "password": PASSWORD,
    });
    f.ok(json!({"do": "share", "share": share})).await;
    let s = f.state().await;
    assert!(!s.on, "only the person switches it on");
    let one = &s.shares[0];
    assert_eq!((one.slug.as_str(), one.username.as_str()), ("media", "me"));
    assert_eq!(serde_json::to_value(one.mode).unwrap(), json!("read_only"));
    assert!(one.enabled);
    let why = f.no(json!({"do": "share", "share": share})).await;
    assert!(why.contains("already has the name"), "{why}");

    // Nobody has allowed this device yet.
    let s = f.ok(json!({"do": "turn", "on": true})).await;
    assert_eq!(s["on"], json!(true));
    assert!(f.client().await.is_err());
    f.ok(json!({"do": "allow", "address": "127.0.0.1"})).await;
    assert!(is(&f.get("/media/film.txt").await, FILM));
    assert_eq!(f.with("/media/film.txt", "wrong password").await.0, 401);
    // What is not shared does not even exist.
    assert_eq!(f.get("/private/diary.txt").await.0, 401);
    assert_eq!(f.get("/media/%2e%2e/private/diary.txt").await.0, 403);

    f.ok(json!({"do": "turn", "on": false})).await;
    assert!(f.is_closed().await);
    assert!(!f.saved().enabled);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_settings_are_encrypted_and_only_on_this_mac() {
    let mut f = Fx::shared().await;
    let raw = std::fs::read(f.file()).unwrap();
    for word in [PASSWORD, "media", "inbox", "127.0.0.1", "username", "lo0"] {
        let there = raw.windows(word.len()).any(|w| w == word.as_bytes());
        assert!(!there, "{word} can be read");
    }
    let mode = std::fs::metadata(f.file()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    // The app gets the password only if it asks for exactly that.
    let state = f.ok(json!({"do": "state"})).await.to_string();
    let key = f.saved().tls.as_ref().unwrap().key_der_b64.clone();
    assert!(!state.contains(PASSWORD) && !state.contains(&key));
    let id = f.id_of("media").await;
    let p = f.ok(json!({"do": "password", "id": id})).await;
    assert_eq!(p["password"], json!(PASSWORD));
    assert!(
        f.no(json!({"do": "password", "id": "x"}))
            .await
            .contains("not there")
    );

    // What is written into a log has none.
    let line = json!({"cmd": "sharing", "ask": {"do": "share", "share": {
        "slug": "films", "root_path": "/media", "username": "me", "password": PASSWORD,
    }}});
    let request: Request = serde_json::from_value(line).unwrap();
    assert!(!format!("{request:?}").contains(PASSWORD));

    // It is all there after a restart, and off, because that is the default.
    let before = f.state().await;
    f.restart().await;
    let after = f.state().await;
    assert!(before.on && !after.on && f.is_closed().await);
    assert_eq!(after.shares, before.shares);
    assert_eq!(after.certificate, before.certificate);
    assert_eq!(after.allowlist, ["127.0.0.1"]);
    f.ok(json!({"do": "turn", "on": true})).await;
    assert!(is(&f.get("/media/film.txt").await, FILM));

    // Nothing of it is ever uploaded.
    let drive = f.dir.parent().unwrap().parent().unwrap().parent().unwrap();
    let on_drive = std::fs::read_dir(drive.join("drive")).unwrap().flatten();
    for e in on_drive {
        assert!(!e.file_name().to_string_lossy().contains("sharing"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_goes_on_when_the_vault_is_locked() {
    for stays in ["reset_off", "stay_on_when_unlocked"] {
        let mut f = Fx::shared().await;
        f.ok(json!({"do": "set", "change": {"lock_behavior": stays}}))
            .await;
        let auth = basic_auth("me", PASSWORD);
        let auth = [("Authorization", auth.as_str())];
        let mut idle = f.client().await.unwrap();
        let r = idle.ask("GET", "/media/film.txt", &auth, b"").await;
        assert_eq!(r.unwrap().status, 200);
        // One device has sent half of a file.
        let mut busy = f.client().await.unwrap();
        let head = format!(
            "PUT /inbox/half.bin HTTP/1.1\r\nHost: mac.local\r\nAuthorization: {}\r\n\
             Content-Length: 2000000\r\n\r\n",
            auth[0].1
        );
        busy.tls.write_all(head.as_bytes()).await.unwrap();
        busy.tls.write_all(&vec![7; 1_000_000]).await.unwrap();
        busy.tls.flush().await.unwrap();
        let incoming = || {
            std::fs::read_dir(VaultShare::incoming(&f.fs))
                .unwrap()
                .count()
        };
        soon("the upload has begun", async || incoming() == 1).await;
        assert_eq!(f.sharing.summary().clients, 1);

        let start = Instant::now();
        f.sharing.locked().await;
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "{:?}",
            start.elapsed()
        );
        assert!(f.is_closed().await);
        assert!(
            idle.ask("GET", "/media/film.txt", &auth, b"")
                .await
                .is_err()
        );
        assert!(busy.read_head().await.is_err());
        assert_eq!(incoming(), 0);
        assert_eq!(f.vault().stat("/inbox/half.bin").await.unwrap(), None);
        assert!(!f.sharing.summary().on && f.sharing.summary().clients == 0);
        // Not even the person can switch it on now.
        let why = f.no(json!({"do": "turn", "on": true})).await;
        assert!(why.contains("being locked"), "{why}");
        f.sharing.look_again().await;
        assert!(f.is_closed().await);

        // macOS refused to close the folder, so the vault stays open.
        f.sharing.unlocked().await;
        let s = f.state().await;
        if stays == "reset_off" {
            assert!(!s.on && f.is_closed().await);
            let why = s.notice.unwrap();
            assert!(why.contains("about to be locked"), "{why}");
            assert!(f.sharing.summary().notice);
            f.ok(json!({"do": "turn", "on": true})).await;
            assert_eq!(f.state().await.notice, None);
        } else {
            assert!(s.on && s.notice.is_none());
        }
        assert!(is(&f.get("/media/film.txt").await, FILM));
        // The same after a real lock.
        f.restart().await;
        assert_eq!(f.state().await.on, stays != "reset_off");
        assert_eq!(f.state().await.notice, None);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sleeping_mac_shares_nothing() {
    for stays in ["reset_off", "stay_on_when_unlocked"] {
        let f = Fx::shared().await;
        f.ok(json!({"do": "set", "change": {"lock_behavior": stays}}))
            .await;
        let mut c = f.client().await.unwrap();
        f.ok(json!({"do": "sleep"})).await;
        assert!(c.ask("GET", "/", &[], b"").await.is_err());
        assert!(f.is_closed().await && !f.state().await.on);
        // macOS wakes up for a moment now and then.
        f.sharing.look_again().await;
        assert!(f.is_closed().await);
        let why = f.no(json!({"do": "turn", "on": true})).await;
        assert!(why.contains("sleep"), "{why}");

        f.ok(json!({"do": "awake"})).await;
        let s = f.state().await;
        if stays == "reset_off" {
            assert!(!s.on && s.notice.unwrap().contains("went to sleep"));
        } else {
            assert!(s.on && is(&f.get("/media/film.txt").await, FILM));
        }

        // A vault that is locked for the sleep stays locked.
        f.ok(json!({"do": "sleep"})).await;
        f.sharing.locked().await;
        f.ok(json!({"do": "awake"})).await;
        assert!(f.is_closed().await && !f.state().await.on);
        // And it does not matter if the app says it twice, or without a reason.
        f.sharing.unlocked().await;
        let on = f.state().await.on;
        f.ok(json!({"do": "awake"})).await;
        assert_eq!(f.state().await.on, on);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_person_decides_which_devices_come_in() {
    let f = Fx::shared().await;
    f.ok(json!({"do": "remove_rule", "address": "127.0.0.1"}))
        .await;
    f.ok(json!({"do": "clear_devices"})).await;
    assert!(f.client().await.is_err());
    assert_eq!(f.sharing.summary().waiting, 1);
    let page = f.devices(json!({})).await;
    let d = &page.items[0];
    assert_eq!(
        (page.total_tracked, d.allowed, d.blocked),
        (1, false, false)
    );
    assert_eq!(d.seen.last_outcome, AttemptOutcome::BlockedNotAllowlisted);

    f.ok(json!({"do": "allow", "address": "127.0.0.1"})).await;
    assert_eq!(f.sharing.summary().waiting, 0);
    assert!(f.devices(json!({})).await.items[0].allowed);
    let auth = basic_auth("me", PASSWORD);
    let auth = [("Authorization", auth.as_str())];
    let mut c = f.client().await.unwrap();
    let r = c.ask("GET", "/media/film.txt", &auth, b"").await.unwrap();
    assert_eq!(r.status, 200);
    let page = f.devices(json!({"filter": "active", "expand_ip": "127.0.0.1"}));
    let page = page.await;
    let events = page.items[0].seen.events.as_ref().unwrap();
    assert_eq!(events[0].share_slug.as_deref(), Some("media"));

    // Blocked, whoever else is allowed, and at once.
    f.ok(json!({"do": "block", "address": "127.0.0.1"})).await;
    assert!(c.ask("GET", "/media/film.txt", &auth, b"").await.is_err());
    assert!(f.client().await.is_err());
    let d = f.devices(json!({})).await.items.remove(0);
    assert_eq!((d.allowed, d.blocked), (false, true));
    // Without that rule it is a device that nobody has decided about.
    f.ok(json!({"do": "remove_rule", "address": "127.0.0.1"}))
        .await;
    let d = f.devices(json!({})).await.items.remove(0);
    assert_eq!((d.allowed, d.blocked), (false, false));
    f.ok(json!({"do": "block", "address": "127.0.0.1"})).await;
    let s = f.state().await;
    assert_eq!(
        (s.allowlist.len(), s.blocklist),
        (0, vec!["127.0.0.1".into()])
    );
    f.ok(json!({"do": "allow", "address": "127.0.0.0/8"})).await;
    assert!(
        f.client().await.is_err(),
        "the network is allowed, and not this device"
    );
    // Also when everyone else is let in.
    let open = json!({"do": "set", "change": {"acl_mode": "blocklist"}});
    f.ok(open.clone()).await;
    assert!(f.client().await.is_err());
    f.ok(json!({"do": "allow", "address": "127.0.0.1"})).await;
    assert!(f.client().await.is_ok());
    assert!(f.state().await.blocklist.is_empty());
    // It is allowed by the rule for its network already.
    assert_eq!(f.state().await.allowlist, ["127.0.0.0/8"]);

    // A device in a network that is blocked.
    f.ok(json!({"do": "block", "address": "127.0.0.0/8"})).await;
    let why = f.no(json!({"do": "allow", "address": "127.0.0.1"})).await;
    assert!(why.contains("127.0.0.0/8 is blocked"), "{why}");
    f.ok(json!({"do": "remove_rule", "address": "127.0.0.0/8"}))
        .await;
    assert!(f.client().await.is_ok());
    // Not the whole internet, and nothing that is no address.
    for bad in ["0.0.0.0/0", "::/0", "my phone", ""] {
        let why = f.no(json!({"do": "allow", "address": bad})).await;
        assert!(!why.is_empty());
        assert!(f.state().await.allowlist.is_empty());
    }
    assert_eq!(f.saved().acl.allowlist.len(), 0);
}

/// All devices of the Wi-Fi with one press, by whichever of their addresses they come in.
#[tokio::test(flavor = "multi_thread")]
async fn a_whole_network_is_let_in_by_all_of_its_addresses() {
    let f = Fx::new().await;
    let at = |interface: &str, kind, ip: &str, prefix| Address {
        interface: interface.into(),
        kind,
        ip: ip.parse().unwrap(),
        prefix,
        scope: if ip.starts_with("fe80") { 7 } else { 0 },
    };
    f.sharing.pretend_addresses(vec![
        at("en0", Kind::Lan, "192.168.1.20", 24),
        at("en0", Kind::Lan, "fd12:3456:789a:1::12", 64),
        at("en0", Kind::Lan, "fd12:3456:789a:1::13", 64),
        at("en0", Kind::Lan, "fe80::1:1", 64),
        at("utun4", Kind::Tailscale, "100.70.12.5", 32),
        at("utun4", Kind::Tailscale, "fd7a:115c:a1e0::5", 128),
    ]);
    let wifi = json!({"do": "allow_network", "interface": "en0"});
    f.ok(wifi.clone()).await;
    let home = ["192.168.1.0/24", "fd12:3456:789a:1::/64", "fe80::/64"];
    assert_eq!(f.state().await.allowlist, home);
    f.ok(wifi.clone()).await;
    assert_eq!(f.state().await.allowlist, home);
    // What the page shows about it is one of these rules.
    let networks = f.state().await.networks;
    let shown = |n: usize| networks[n].addresses[0].network.clone();
    assert_eq!([shown(0), shown(1)], ["192.168.1.0/24", "100.64.0.0/10"]);
    f.ok(json!({"do": "allow_network", "interface": "utun4"}))
        .await;
    let rules = f.state().await.allowlist;
    assert_eq!(rules[3..], ["100.64.0.0/10", "fd7a:115c:a1e0::/48"]);

    // All of it or nothing.
    f.ok(json!({"do": "remove_rule", "address": "192.168.1.0/24"}))
        .await;
    f.ok(json!({"do": "block", "address": "fe80::/10"})).await;
    let before = f.state().await;
    assert!(f.no(wifi).await.contains("fe80::/10 is blocked"));
    let gone = f.no(json!({"do": "allow_network", "interface": "en9"}));
    assert!(gone.await.contains("not in that network"));
    let after = f.state().await;
    assert_eq!(after.allowlist, before.allowlist);
    assert_eq!(f.saved().acl.allowlist, before.allowlist);
}

/// Whoever typed a wrong password too often can try again when the person allows the device.
#[tokio::test(flavor = "multi_thread")]
async fn an_allowed_device_can_try_again() {
    let f = Fx::shared().await;
    for _ in 0..5 {
        assert_eq!(f.with("/media/film.txt", "wrong password").await.0, 401);
    }
    assert_eq!(f.get("/media/film.txt").await.0, 429);
    f.ok(json!({"do": "allow", "address": "127.0.0.1"})).await;
    assert!(is(&f.get("/media/film.txt").await, FILM));
}

#[tokio::test(flavor = "multi_thread")]
async fn damaged_settings_never_stop_the_vault() {
    let mut f = Fx::shared().await;
    let good = std::fs::read(f.file()).unwrap();
    let mut damaged = good.clone();
    damaged[40] ^= 1;
    let mut newer = good.clone();
    newer[5] += 1;
    let short = good[..20].to_vec();
    for (bytes, want) in [
        (&damaged, "damaged"),
        (&newer, "newer version"),
        (&short, "damaged"),
        (&Vec::new(), "damaged"),
    ] {
        f.sharing.locked().await;
        std::fs::write(f.file(), bytes).unwrap();
        f.restart().await;
        let s = f.state().await;
        assert!(s.unreadable.unwrap().contains(want));
        assert!(!s.on && f.is_closed().await && f.sharing.summary().notice);
        // Nothing is changed that could still be read by another version.
        for ask in [
            json!({"do": "turn", "on": true}),
            json!({"do": "set", "change": {"port": 9000}}),
            json!({"do": "allow", "address": "127.0.0.1"}),
        ] {
            assert!(f.no(ask).await.contains(want));
        }
        assert!(
            f.no(json!({"do": "turn", "on": false}))
                .await
                .contains(want)
        );
        f.sharing.locked().await;
        assert_eq!(std::fs::read(f.file()).unwrap(), *bytes);
    }

    // The person can begin anew, and the old file is kept.
    f.restart().await;
    f.ok(json!({"do": "start_over"})).await;
    let s = f.state().await;
    assert!(s.unreadable.is_none() && s.shares.is_empty() && !s.on);
    assert!(!f.file().exists());
    assert!(f.dir.join("sharing.enc.old").exists());
    f.ok(json!({"do": "set", "change": {"port": f.port, "bind_interfaces": ["lo0"]}}))
        .await;
    f.share("media", "/media", "read_only").await;
    // Settings that can be read are not thrown away.
    f.ok(json!({"do": "start_over"})).await;
    assert_eq!(f.state().await.shares.len(), 1);

    // The key of another vault does not open them.
    f.sharing.locked().await;
    let other = SecretKey32::random();
    let s = Fx::open(&f.fs, &f.dir, f.id, &other);
    s.unlocked().await;
    f.sharing = s;
    assert!(f.state().await.unreadable.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_share_is_switched_off_when_its_folder_is_gone() {
    let mut f = Fx::shared().await;
    let gone = async |f: &Fx, slug: &str| {
        let s = f.state().await;
        let s = s.shares.iter().find(|s| s.slug == slug).unwrap();
        (!s.enabled).then(|| s.disabled_reason.clone().unwrap())
    };
    let auth = basic_auth("me", PASSWORD);
    let auth = [("Authorization", auth.as_str())];
    let mut c = f.client().await.unwrap();
    // Somebody moves it in Finder. Nobody has to ask for it before that is noticed.
    f.vault().rename("/media", "/films", false).await.unwrap();
    soon("it is noticed", async || gone(&f, "media").await.is_some()).await;
    let why = gone(&f, "media").await.unwrap();
    assert!(why.contains("\"/media\" is not there any more"), "{why}");
    assert!(f.state().await.on && f.sharing.summary().notice);
    assert_eq!(f.sharing.summary().shares, 1);
    assert_eq!(gone(&f, "inbox").await, None);
    // Another folder that gets this name is another folder.
    f.vault().mkdir("/media").await.unwrap();
    let r = c.ask("PROPFIND", "/media/", &auth, b"").await.unwrap();
    assert_eq!(r.status, 410);
    assert_eq!(f.get("/inbox/note.txt").await.0, 200);
    f.vault().delete("/media").await.unwrap();

    // It is remembered, and it cannot be switched on like this.
    f.ok(json!({"do": "set", "change": {"lock_behavior": "stay_on_when_unlocked"}}))
        .await;
    f.restart().await;
    assert!(gone(&f, "media").await.is_some());
    let id = f.id_of("media").await;
    let why = f.no(json!({"do": "share_on", "id": id, "on": true})).await;
    assert!(why.contains("not there"), "{why}");
    // The person says where it is now. The password stays.
    f.share("media", "/films", "read_only").await;
    assert_eq!(gone(&f, "media").await, None);
    assert!(is(&f.get("/media/film.txt").await, FILM));

    // The same if somebody asks first.
    f.vault().delete("/films").await.unwrap();
    assert_eq!(f.get("/media/film.txt").await.0, 410);
    soon("it is noticed", async || gone(&f, "media").await.is_some()).await;
    soon("it is saved", async || {
        f.saved().shares.iter().any(|s| s.disabled_reason.is_some())
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn one_share_can_be_changed_while_others_are_used() {
    let f = Fx::shared().await;
    let auth = basic_auth("me", PASSWORD);
    let auth = [("Authorization", auth.as_str())];
    let mut c = f.client().await.unwrap();
    let r = c.ask("GET", "/inbox/note.txt", &auth, b"").await.unwrap();
    assert_eq!(r.status, 200);
    let id = f.id_of("media").await;
    f.ok(json!({"do": "share_on", "id": id, "on": false})).await;
    assert_eq!(f.get("/media/film.txt").await.0, 403);
    f.ok(json!({"do": "share_on", "id": id, "on": true})).await;
    assert!(is(&f.get("/media/film.txt").await, FILM));
    // Another password, name and folder.
    let share = json!({
        "id": id, "slug": "films", "root_path": "/media/old", "mode": "read_only",
        "username": "you", "password": "another password",
    });
    f.ok(json!({"do": "share", "share": share})).await;
    assert_eq!(f.get("/media/film.txt").await.0, 401);
    let new = basic_auth("you", "another password");
    let new = [("Authorization", new.as_str())];
    let mut d = f.client().await.unwrap();
    let r = d.ask("GET", "/films/first.txt", &new, b"");
    assert_eq!(r.await.unwrap().text(), "the first one");
    // Whoever used the other share noticed nothing.
    let r = c.ask("GET", "/inbox/note.txt", &auth, b"").await.unwrap();
    assert_eq!(r.status, 200);

    let gone = json!({"id": "gone", "slug": "x", "root_path": "/media", "username": "me"});
    assert!(
        f.no(json!({"do": "share", "share": gone}))
            .await
            .contains("not there")
    );
    f.ok(json!({"do": "remove_share", "id": id})).await;
    assert!(f.state().await.on && f.get("/films/first.txt").await.0 == 401);
    // Without any share there is nothing to do.
    let id = f.id_of("inbox").await;
    f.ok(json!({"do": "remove_share", "id": id})).await;
    assert!(!f.state().await.on && f.is_closed().await);
}

/// Finder on another Mac needs this. It is a setting like the others, and it works at once.
#[tokio::test(flavor = "multi_thread")]
async fn tls_1_2_is_off_until_the_person_allows_it() {
    let mut f = Fx::shared().await;
    let auth = basic_auth("me", PASSWORD);
    let auth = [("Authorization", auth.as_str())];
    let set = |on: bool| json!({"do": "set", "change": {"allow_tls12": on}});
    assert!(!f.state().await.allow_tls12);
    assert!(f.old_client().await.is_err());
    // The app can say why, and that it is not the certificate.
    soon("it is in the list", async || {
        f.devices(json!({})).await.items[0].seen.last_outcome == AttemptOutcome::OldTls
    })
    .await;

    let mut new = f.client().await.unwrap();
    assert_eq!(f.ok(set(true)).await["allow_tls12"], json!(true));
    let mut old = f.old_client().await.unwrap();
    for c in [&mut old, &mut new] {
        let r = c.ask("GET", "/media/film.txt", &auth, b"").await.unwrap();
        assert!(is(&(r.status, r.text()), FILM));
    }
    // Another change leaves it alone, and it is still there after a restart.
    let other = json!({"do": "set", "change": {"idle_auto_off_minutes": 30}});
    f.ok(other).await;
    assert!(f.state().await.allow_tls12 && f.saved().allow_tls12);
    f.restart().await;
    assert!(f.state().await.allow_tls12);
    f.ok(json!({"do": "turn", "on": true})).await;

    let mut old = f.old_client().await.unwrap();
    let mut new = f.client().await.unwrap();
    assert_eq!(f.ok(set(false)).await["allow_tls12"], json!(false));
    let r = old.ask("GET", "/media/film.txt", &auth, b"").await;
    assert!(r.is_err() && f.old_client().await.is_err());
    let r = new.ask("GET", "/media/film.txt", &auth, b"").await.unwrap();
    assert!(is(&(r.status, r.text()), FILM));
    assert!(!f.saved().allow_tls12);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_port_that_is_taken_is_not_used() {
    let mut f = Fx::shared().await;
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    // It listens on every address of lo0, so all of them have to be taken.
    let port = taken.local_addr().unwrap().port();
    let _others: Vec<_> = ["::1", "fe80::1%lo0"]
        .iter()
        .filter_map(|a| std::net::TcpListener::bind((*a, port)).ok())
        .collect();
    let to = |p: u16| json!({"do": "set", "change": {"port": p}});
    let why = f.no(to(port)).await;
    assert!(why.contains(&format!("uses port {port}")), "{why}");
    assert_eq!(f.state().await.port, f.port);
    assert!(is(&f.get("/media/film.txt").await, FILM));
    assert!(f.no(to(80)).await.contains("from 1024 to 65535"));
    // Also if only some of its addresses are taken: devices would come by those and not get in.
    for only in ["127.0.0.1", "::1"] {
        let taken = std::net::TcpListener::bind((only, 0)).unwrap();
        let port = taken.local_addr().unwrap().port();
        let why = f.no(to(port)).await;
        assert!(why.contains(&format!("uses port {port}")), "{only}: {why}");
        assert_eq!(f.state().await.port, f.port);
        assert!(is(&f.get("/media/film.txt").await, FILM));
    }

    // A free one is used at once, and the old one is not.
    let (old, new) = (f.port, free_port());
    f.ok(to(new)).await;
    assert!(f.is_closed().await);
    f.port = new;
    assert!(is(&f.get("/media/film.txt").await, FILM));
    assert!(port_is_free(old));

    // While it is off nobody knows. Then it does not go on.
    f.ok(json!({"do": "turn", "on": false})).await;
    f.ok(to(port)).await;
    let why = f.no(json!({"do": "turn", "on": true})).await;
    assert!(why.contains(&format!("uses port {port}")), "{why}");
    let s = f.state().await;
    assert!(!s.on && !f.saved().enabled && !f.sharing.summary().on);
}

/// If it was on before and the port is taken when the vault is opened, it waits for the port.
#[tokio::test(flavor = "multi_thread")]
async fn it_waits_for_its_port() {
    let mut f = Fx::shared().await;
    f.ok(json!({"do": "set", "change": {"lock_behavior": "stay_on_when_unlocked"}}))
        .await;
    f.sharing.locked().await;
    let taken = std::net::TcpListener::bind(f.addr()).unwrap();
    f.restart().await;
    let s = f.state().await;
    let of = |s: &SharingState, ip: &str| {
        let all = s.networks.iter().flat_map(|n| &n.addresses);
        let a = all.into_iter().find(|a| a.ip.to_string() == ip).unwrap();
        a.error.clone()
    };
    assert!(s.on);
    assert!(of(&s, "127.0.0.1").unwrap().contains("Another program"));
    assert_eq!(of(&s, "::1"), None);
    drop(taken);
    soon("it has the port", async || {
        of(&f.state().await, "127.0.0.1").is_none()
    })
    .await;
    assert!(is(&f.get("/media/film.txt").await, FILM));
}

#[tokio::test(flavor = "multi_thread")]
async fn it_follows_the_networks_of_the_mac() {
    let f = Fx::new().await;
    let a = |interface: &str, kind: Kind, ip: &str, prefix: u8| Address {
        interface: interface.into(),
        kind,
        ip: ip.parse().unwrap(),
        prefix,
        scope: 0,
    };
    // These are this Mac's own addresses under other names.
    let wifi = a("en0", Kind::Lan, "127.0.0.1", 8);
    let vpn = a("utun4", Kind::Tailscale, "::1", 128);
    let vm = a("bridge100", Kind::Virtual, "127.0.0.1", 8);
    // This one is gone by the time that it is used.
    let gone = a("en0", Kind::Lan, "192.168.7.7", 24);
    f.sharing.pretend_addresses(vec![]);
    f.share("media", "/media", "read_only").await;
    let all = json!({"bind_interfaces": [], "advertise_bonjour": true});
    f.ok(json!({"do": "set", "change": all})).await;
    f.ok(json!({"do": "allow", "address": "127.0.0.1"})).await;

    // Without any network it can be switched on. It waits.
    f.ok(json!({"do": "turn", "on": true})).await;
    assert!(f.state().await.on && f.is_closed().await);
    assert!(f.state().await.certificate.unwrap().missing.is_empty());
    assert!(f.sharing.announcer().services().is_empty());

    // Wi-Fi comes.
    f.sharing
        .pretend_addresses(vec![wifi.clone(), gone.clone()]);
    soon("it is there", async || !f.is_closed().await).await;
    assert!(is(&f.get("/media/film.txt").await, FILM));
    let s = f.state().await;
    let net = &s.networks[0];
    assert_eq!((net.interface.as_str(), net.used), ("en0", true));
    assert_eq!(net.addresses[0].network, "127.0.0.0/8");
    assert_eq!(net.addresses[1].network, "192.168.7.0/24");
    assert!(net.addresses[0].error.is_none() && net.addresses[1].error.is_some());
    // The certificate was made without this address.
    let c = s.certificate.unwrap();
    assert_eq!(c.missing, [gone.ip]);
    f.ok(json!({"do": "new_certificate"})).await;
    let new = f.state().await.certificate.unwrap();
    assert!(new.missing.is_empty() && new.fingerprint != c.fingerprint);
    assert!(!new.ends_soon && new.expires_at > new.created_at + 86_400 * 700);
    assert!(is(&f.get("/media/film.txt").await, FILM));
    // Other apps in this network find it, and only there.
    let said = f.sharing.announcer().services();
    assert_eq!(said.len(), 1);
    assert_eq!((said[0].interface.as_str(), said[0].port), ("en0", f.port));
    assert_eq!(
        (&*said[0].name, &*said[0].path),
        ("media (LockTight)", "/media/")
    );

    // A VPN and a virtual machine come. The second one is only used if the person wants that.
    f.sharing
        .pretend_addresses(vec![wifi.clone(), vpn.clone(), vm.clone()]);
    let v6: SocketAddr = (vpn.ip, f.port).into();
    soon("the VPN is there", async || {
        TcpStream::connect(v6).await.is_ok()
    })
    .await;
    let used: Vec<bool> = f.state().await.networks.iter().map(|n| n.used).collect();
    assert_eq!(used, [true, true, false]);
    assert_eq!(f.sharing.announcer().services().len(), 1);

    // Only the VPN, as the person wants it. Connections by the other network end.
    let mut c = f.client().await.unwrap();
    f.ok(json!({"do": "set", "change": {"bind_interfaces": ["utun4"]}}))
        .await;
    assert!(c.ask("GET", "/", &[], b"").await.is_err());
    assert!(f.is_closed().await && TcpStream::connect(v6).await.is_ok());
    assert!(f.sharing.announcer().services().is_empty());

    // It goes away, and comes back.
    f.sharing.pretend_addresses(vec![wifi.clone()]);
    soon("it is gone", async || TcpStream::connect(v6).await.is_err()).await;
    assert!(f.state().await.on);
    f.sharing.pretend_addresses(vec![wifi, vpn]);
    soon("it is back", async || TcpStream::connect(v6).await.is_ok()).await;
    f.sharing.locked().await;
    assert!(TcpStream::connect(v6).await.is_err());
}

/// A change is used even if it cannot be saved. The person is told, and it is saved later.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_that_cannot_be_saved_is_saved_later() {
    let f = Fx::shared().await;
    let lock = |mode: u32| {
        std::fs::set_permissions(&f.dir, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let id = f.id_of("media").await;
    lock(0o500);
    let s = f.ok(json!({"do": "share_on", "id": id, "on": false})).await;
    let why = s["unsaved"].as_str().unwrap_or_default().to_string();
    let used = f.get("/media/film.txt").await.0;
    let before = f.saved();
    lock(0o700);
    assert!(!why.is_empty(), "{s}");
    assert_eq!(used, 403, "a share is off as soon as the person says so");
    assert!(before.shares[0].enabled && f.sharing.summary().notice);
    soon("it is saved", async || !f.saved().shares[0].enabled).await;
    soon("the app hears that", async || {
        f.state().await.unsaved.is_none() && !f.sharing.summary().notice
    })
    .await;
}

/// Whether devices can change something follows the vault.
#[tokio::test(flavor = "multi_thread")]
async fn devices_write_only_if_this_mac_does() {
    let f = Fx::shared().await;
    let auth = basic_auth("me", PASSWORD);
    let auth = [("Authorization", auth.as_str())];
    let mut c = f.client().await.unwrap();
    let r = c.ask("PUT", "/inbox/new.txt", &auth, b"hello").await;
    assert_eq!(r.unwrap().status, 201);
    let read = f.vault().read_range("/inbox/new.txt", 0, 100).await;
    assert_eq!(read.unwrap().as_ref(), b"hello");
    let r = c.ask("PUT", "/media/new.txt", &auth, b"hello").await;
    assert_eq!(r.unwrap().status, 403);
    // A connection ends with an upload that was refused.
    f.sharing.set_writable(false);
    let mut c = f.client().await.unwrap();
    let r = c.ask("PUT", "/inbox/other.txt", &auth, b"hello").await;
    assert_eq!(r.unwrap().status, 403);
    assert_eq!(f.get("/inbox/note.txt").await.0, 200);
    f.sharing.set_writable(true);
    let mut c = f.client().await.unwrap();
    let r = c.ask("PUT", "/inbox/other.txt", &auth, b"hello").await;
    assert_eq!(r.unwrap().status, 201);
}

#[tokio::test(flavor = "multi_thread")]
async fn it_switches_itself_off_when_nobody_uses_it() {
    let f = Fx::shared().await;
    f.ok(json!({"do": "set", "change": {"idle_auto_off_minutes": 0}}))
        .await;
    assert_eq!(f.state().await.idle_auto_off_minutes, 0);
    f.ok(json!({"do": "turn", "on": false})).await;
    f.sharing.pretend_minute(Duration::from_millis(50));
    f.ok(json!({"do": "turn", "on": true})).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(f.state().await.on, "never");
    f.ok(json!({"do": "set", "change": {"idle_auto_off_minutes": 30}}))
        .await;
    soon("nobody uses it", async || !f.state().await.on).await;
    assert!(f.is_closed().await && !f.saved().enabled);
    let s = f.state().await;
    let why = s.notice.unwrap();
    assert!(why.contains("30 minutes"), "{why}");
    assert!(f.sharing.summary().notice && !f.sharing.summary().on);
    // It is news until the person has switched it on again.
    f.ok(json!({"do": "turn", "on": true})).await;
    assert!(f.state().await.notice.is_none() && !f.sharing.summary().notice);
}

/// The first vault gets the usual port, and other ones the next.
#[tokio::test(flavor = "multi_thread")]
async fn every_vault_has_a_port_of_its_own() {
    let f = Fx::new().await;
    f.sharing.pretend_addresses(vec![]);
    f.share("media", "/media", "read_only").await;
    f.ok(json!({"do": "set", "change": {"port": 8443}})).await;
    // Two other vaults of this Mac, one of them was shared before.
    let vaults = f.dir.parent().unwrap();
    for (name, shared) in [("one", true), ("two", false)] {
        std::fs::create_dir(vaults.join(name)).unwrap();
        if shared {
            std::fs::write(vaults.join(name).join(FILE), b"x").unwrap();
        }
    }
    f.ok(json!({"do": "turn", "on": true})).await;
    let port = f.state().await.port;
    assert!((8444..8544).contains(&port), "{port}");
    // It stays the same from now on, whatever the other vaults do.
    f.ok(json!({"do": "turn", "on": false})).await;
    std::fs::remove_dir_all(vaults.join("one")).unwrap();
    f.ok(json!({"do": "turn", "on": true})).await;
    assert_eq!(f.state().await.port, port);
}

/// Devices use the vault all the time while the person switches everything on and off.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn nothing_changes_in_the_vault_after_a_lock() {
    let f = Fx::shared().await;
    f.ok(json!({"do": "set", "change": {"lock_behavior": "stay_on_when_unlocked"}}))
        .await;
    let done = Arc::new(AtomicBool::new(false));
    let tls = tls_connector_for(&f.saved().tls.as_ref().unwrap().cert_der_b64);
    let written = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let devices: Vec<_> = (0..6)
        .map(|n| {
            let (addr, tls, done) = (f.addr(), tls.clone(), done.clone());
            let written = written.clone();
            tokio::spawn(async move {
                let auth = basic_auth("me", PASSWORD);
                let auth = [("Authorization", auth.as_str())];
                let mut round = 0;
                while !done.load(Ordering::Relaxed) {
                    let Ok(mut c) = Client::connect(addr, &tls).await else {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        continue;
                    };
                    for _ in 0..20 {
                        round += 1;
                        let path = format!("/inbox/{n}-{}.bin", round % 5);
                        let data = vec![n as u8; 30_000 + round];
                        let r = c.ask("PUT", &path, &auth, &data).await;
                        if !matches!(r, Ok(r) if r.status < 300) {
                            break;
                        }
                        written.fetch_add(1, Ordering::Relaxed);
                        let Ok(r) = c.ask("GET", &path, &auth, b"").await else {
                            break;
                        };
                        assert_eq!((r.status, r.body), (200, data));
                    }
                }
            })
        })
        .collect();
    let mut rounds = 0;
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(8) || rounds < 20 {
        // Half of the rounds end somewhere in the middle, however slow the Mac is. The others end
        // after a device has saved something.
        let before = written.load(Ordering::Relaxed);
        if rounds % 2 == 0 {
            let saved = async || written.load(Ordering::Relaxed) > before;
            soon("a device saves something", saved).await;
        }
        tokio::time::sleep(Duration::from_millis(rounds * 7 % 60)).await;
        // Something else is asked for at the same time.
        let other = {
            let sharing = f.sharing.clone();
            tokio::spawn(async move {
                let _ = ask(&sharing, json!({"do": "turn", "on": rounds % 3 != 0})).await;
                sharing.look_again().await;
            })
        };
        f.sharing.locked().await;
        let generation = f.fs.st.lock().unwrap().ov.generation();
        other.await.unwrap();
        assert!(f.is_closed().await, "round {rounds}");
        tokio::time::sleep(Duration::from_millis(30)).await;
        let now = f.fs.st.lock().unwrap().ov.generation();
        assert_eq!(generation, now, "something changed after the lock");
        assert_eq!(f.sharing.summary().clients, 0);
        f.sharing.unlocked().await;
        f.ok(json!({"do": "turn", "on": true})).await;
        rounds += 1;
    }
    done.store(true, Ordering::Relaxed);
    for d in devices {
        let end = tokio::time::timeout(Duration::from_secs(20), d).await;
        end.expect("a device was never told that its connection had ended")
            .unwrap();
    }
    f.sharing.locked().await;
    // Every file is complete.
    let v = f.vault();
    for e in v.list("/inbox").await.unwrap() {
        let Some((n, _)) = e.name.split_once('-') else {
            continue;
        };
        let path = format!("/inbox/{}", e.name);
        let data = v.read_range(&path, 0, 1 << 20).await.unwrap();
        assert_eq!(data.len() as u64, e.size);
        assert!(data.iter().all(|b| *b == n.parse::<u8>().unwrap()));
    }
    let incoming = std::fs::read_dir(VaultShare::incoming(&f.fs)).unwrap();
    assert_eq!(incoming.count(), 0);
}

/// Settings that were written by this version's first build stay readable.
#[tokio::test(flavor = "multi_thread")]
async fn settings_without_newer_fields_get_the_defaults() {
    let mut f = Fx::new().await;
    f.sharing.locked().await;
    let old: ShareConfig = serde_json::from_value(json!({"version": 1, "shares": [{
        "id": "a", "slug": "media", "root_path": "/media", "username": "me",
        "password": PASSWORD,
    }]}))
    .unwrap();
    save_encrypted_config(&f.file(), f.key.expose(), &f.id, &old).unwrap();
    f.restart().await;
    let s = f.state().await;
    assert_eq!((s.port, s.idle_auto_off_minutes, s.on), (8443, 60, false));
    assert!(s.shares[0].enabled && !s.advertise_bonjour && !s.prevent_idle_sleep);
    assert!(!s.allow_tls12);
    assert_eq!(
        serde_json::to_value(s.acl_mode).unwrap(),
        json!("allowlist")
    );
}
