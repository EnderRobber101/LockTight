use base64::Engine as _;
use locktight_share::acl::{CompiledAcl, NetworkClass, classify_ip, verify_credentials};
use locktight_share::config::{
    AclConfig, AclMode, LockBehavior, ShareConfig, ShareEntry, ShareMode, derive_sharing_key,
    load_encrypted_config, save_encrypted_config,
};
use locktight_share::fs::{MemoryShareFs, TransferKind};
use locktight_share::server::ShareServer;
use locktight_share::tls::{generate_self_signed, missing_ips};
use locktight_share::tracker::{
    AttemptOutcome, ConnectionTracker, IpFilter, IpLogQuery, IpSort,
};
use rustls::ClientConfig;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Test-only verifier that pins the exact expected self-signed certificate DER bytes.
#[derive(Debug)]
struct PinnedCertVerifier(Vec<u8>);

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref() == self.0.as_slice() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("certificate mismatch".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 must not be negotiated".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn tls_connector_for(cert_der_b64: &str) -> TlsConnector {
    let der = base64::engine::general_purpose::STANDARD
        .decode(cert_der_b64)
        .unwrap();
    let cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier(der)))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

fn basic_auth(user: &str, pass: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
    format!("Basic {encoded}")
}

/// Send one raw HTTP/1.1 request over TLS 1.3 and return `(status_code, headers_text, body)`.
async fn https_req(
    addr: SocketAddr,
    connector: &TlsConnector,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let sni = ServerName::try_from("127.0.0.1").unwrap();
    let mut tls = connector.connect(sni, tcp).await.unwrap();

    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    if !body.is_empty() || method == "PUT" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    tls.write_all(req.as_bytes()).await.unwrap();
    if !body.is_empty() {
        tls.write_all(body).await.unwrap();
    }
    tls.flush().await.unwrap();

    let mut raw = Vec::new();
    let _ = tls.read_to_end(&mut raw).await;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let resp_body = raw[split + 4..].to_vec();
    (status, head, resp_body)
}

fn share(id: &str, slug: &str, root: &str, mode: ShareMode, user: &str, pass: &str) -> ShareEntry {
    ShareEntry {
        id: id.into(),
        slug: slug.into(),
        root_path: root.into(),
        mode,
        username: user.into(),
        password: pass.into(),
        enabled: true,
        disabled_reason: None,
    }
}

#[test]
fn encrypted_config_roundtrip_tamper_and_v1_compat() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sharing.enc");
    let mk = [0x42u8; 32];
    let vault_id = [0x11u8; 16];
    let key = derive_sharing_key(&mk, &vault_id);

    // v1 compatibility: missing sharing.enc loads as clean default (sharing Off, Allowlist).
    let fresh = load_encrypted_config(&path, &key, &vault_id).unwrap();
    assert!(!fresh.enabled);
    assert_eq!(fresh.port, 8443);
    assert_eq!(fresh.acl.mode, AclMode::Allowlist);
    assert_eq!(fresh.lock_behavior, LockBehavior::ResetOff);
    assert!(!fresh.advertise_bonjour);

    let mut cfg = fresh;
    cfg.enabled = true;
    cfg.port = 9443;
    cfg.lock_behavior = LockBehavior::StayOnWhenUnlocked;
    cfg.idle_auto_off_minutes = None;
    cfg.acl.allowlist = vec!["192.168.1.42".into(), "100.64.0.0/10".into()];
    cfg.shares.push(share(
        "s1",
        "media",
        "/Media",
        ShareMode::ReadOnly,
        "tv",
        "SuperSecret-99!",
    ));

    save_encrypted_config(&path, &key, &vault_id, &cfg).unwrap();

    // Permissions must be 0600, and password must not appear anywhere in ciphertext.
    let meta = std::fs::metadata(&path).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows(15).any(|w| w == b"SuperSecret-99!"));

    // Roundtrip succeeds.
    let loaded = load_encrypted_config(&path, &key, &vault_id).unwrap();
    assert_eq!(loaded, cfg);

    // Wrong vault key or wrong vault_id (AAD) must fail decryption.
    let other_key = derive_sharing_key(&[0x99u8; 32], &vault_id);
    assert!(load_encrypted_config(&path, &other_key, &vault_id).is_err());
    assert!(load_encrypted_config(&path, &key, &[0x22u8; 16]).is_err());

    // Flipping a byte in ciphertext must fail authentication.
    let mut bad = raw.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    std::fs::write(&path, bad).unwrap();
    assert!(load_encrypted_config(&path, &key, &vault_id).is_err());

    // LockBehavior::ResetOff clears enabled on unlock; StayOnWhenUnlocked preserves it.
    let mut reset_cfg = cfg.clone();
    reset_cfg.lock_behavior = LockBehavior::ResetOff;
    reset_cfg.state_on_unlock();
    assert!(!reset_cfg.enabled);
    let mut stay_cfg = cfg.clone();
    stay_cfg.state_on_unlock();
    assert!(stay_cfg.enabled);
}

#[test]
fn network_classification_acl_and_public_ip_guard() {
    assert_eq!(classify_ip("127.0.0.1".parse().unwrap()), NetworkClass::Loopback);
    assert_eq!(classify_ip("192.168.1.42".parse().unwrap()), NetworkClass::Lan);
    assert_eq!(classify_ip("10.0.0.8".parse().unwrap()), NetworkClass::Lan);
    assert_eq!(classify_ip("100.64.0.1".parse().unwrap()), NetworkClass::Vpn);
    assert_eq!(classify_ip("100.127.255.254".parse().unwrap()), NetworkClass::Vpn);
    assert_eq!(
        classify_ip("fd7a:115c:a1e0::42".parse().unwrap()),
        NetworkClass::Vpn
    );
    assert_eq!(classify_ip("8.8.8.8".parse().unwrap()), NetworkClass::Public);
    assert_eq!(
        classify_ip("::ffff:192.168.1.42".parse().unwrap()),
        NetworkClass::Lan
    );

    // Default Allowlist mode blocks unlisted LAN & VPN IPs.
    let acl = CompiledAcl::compile(&AclConfig {
        mode: AclMode::Allowlist,
        allowlist: vec!["192.168.1.42".into(), "100.64.0.0/10".into()],
        blocklist: vec!["100.80.0.9".into()],
    })
    .unwrap();
    assert_eq!(acl.check("192.168.1.42".parse().unwrap()), locktight_share::AclDecision::Allowed);
    assert_eq!(
        acl.check("::ffff:192.168.1.42".parse().unwrap()),
        locktight_share::AclDecision::Allowed
    );
    assert_eq!(acl.check("100.80.0.5".parse().unwrap()), locktight_share::AclDecision::Allowed);
    // Explicit blocklist overrides even CIDR allowlist.
    assert_eq!(
        acl.check("100.80.0.9".parse().unwrap()),
        locktight_share::AclDecision::BlockedByBlocklist
    );
    assert_eq!(
        acl.check("192.168.1.99".parse().unwrap()),
        locktight_share::AclDecision::BlockedNotAllowlisted
    );

    // Blocklist mode allows LAN & VPN, blocks blocklist, AND still blocks public IPs!
    let bl = CompiledAcl::compile(&AclConfig {
        mode: AclMode::Blocklist,
        allowlist: vec![],
        blocklist: vec!["192.168.1.50".into()],
    })
    .unwrap();
    assert_eq!(bl.check("192.168.1.10".parse().unwrap()), locktight_share::AclDecision::Allowed);
    assert_eq!(bl.check("100.100.5.5".parse().unwrap()), locktight_share::AclDecision::Allowed);
    assert_eq!(
        bl.check("192.168.1.50".parse().unwrap()),
        locktight_share::AclDecision::BlockedByBlocklist
    );
    assert_eq!(
        bl.check("8.8.8.8".parse().unwrap()),
        locktight_share::AclDecision::BlockedPublicIp
    );

    assert!(verify_credentials("alice", "Pass-123!", "alice", "Pass-123!"));
    assert!(!verify_credentials("alice", "Pass-123", "alice", "Pass-123!"));
    assert!(!verify_credentials("bob", "Pass-123!", "alice", "Pass-123!"));
}

#[test]
fn tracker_pagination_numeric_ip_sorting_expand_and_lru_cap() {
    let tracker = ConnectionTracker::new(2_000, 50);

    // Insert 1,500 unique IPs across subnets to verify 50/page pagination and numeric sort.
    for i in 0u32..1_500 {
        let third = ((i / 250) % 250) as u8;
        let fourth = (i % 250) as u8 + 1;
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, third, fourth));
        let outcome = if i % 3 == 0 {
            AttemptOutcome::BlockedNotAllowlisted
        } else {
            AttemptOutcome::Allowed
        };
        tracker.record_at(ip, 1_700_000_000 + i64::from(i), outcome, None, None);
    }
    // Add a Tailscale VPN IP and an IPv6 address + multiple attempts on one IP.
    let vpn_ip = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9));
    let v6_ip = IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1));
    for n in 0..75 {
        tracker.record_at(
            vpn_ip,
            1_700_010_000 + n,
            AttemptOutcome::BlockedNotAllowlisted,
            Some("media".into()),
            Some("GET".into()),
        );
    }
    tracker.record_at(v6_ip, 1_700_020_000, AttemptOutcome::Allowed, None, None);

    // Page 0 sorted by LastSeenDesc should start with v6_ip, then vpn_ip.
    let p0 = tracker.query(&IpLogQuery {
        page: 0,
        page_size: 50,
        sort: IpSort::LastSeenDesc,
        filter: IpFilter::All,
        expand_ip: Some(vpn_ip),
    });
    assert_eq!(p0.total_matching, 1_502);
    assert_eq!(p0.total_pages, 31);
    assert_eq!(p0.items.len(), 50);
    assert_eq!(p0.items[0].ip, v6_ip);
    assert_eq!(p0.items[0].events, None); // Not expanded
    assert_eq!(p0.items[1].ip, vpn_ip);
    assert_eq!(p0.items[1].attempt_count, 75);
    // Expanded events are capped at 50 per IP (newest first).
    let evs = p0.items[1].events.as_ref().unwrap();
    assert_eq!(evs.len(), 50);
    assert_eq!(evs[0].timestamp, 1_700_010_074);

    // Numeric IP sorting: 100.64.0.9 comes first, then 192.168.0.1 .. 192.168.0.9 < 192.168.0.10!
    let by_ip = tracker.query(&IpLogQuery {
        page: 0,
        page_size: 50,
        sort: IpSort::IpAsc,
        filter: IpFilter::All,
        expand_ip: None,
    });
    assert_eq!(by_ip.items[0].ip, vpn_ip);
    assert_eq!(by_ip.items[1].ip, IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)));
    assert_eq!(by_ip.items[9].ip, IpAddr::V4(Ipv4Addr::new(192, 168, 0, 9)));
    assert_eq!(by_ip.items[10].ip, IpAddr::V4(Ipv4Addr::new(192, 168, 0, 10)));

    // Last page contains IPv6 at the end.
    let last_ip = tracker.query(&IpLogQuery {
        page: 30,
        page_size: 50,
        sort: IpSort::IpAsc,
        filter: IpFilter::All,
        expand_ip: None,
    });
    assert_eq!(last_ip.items.last().unwrap().ip, v6_ip);

    // Blocked filter counts accurately.
    let blocked = tracker.query(&IpLogQuery {
        filter: IpFilter::Blocked,
        ..Default::default()
    });
    assert_eq!(blocked.total_matching, 501);

    // LRU cap bounds memory cleanly.
    let small = ConnectionTracker::new(5, 10);
    for i in 1u8..=20 {
        small.record_at(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)),
            i64::from(i),
            AttemptOutcome::BlockedNotAllowlisted,
            None,
            None,
        );
    }
    let page = small.query(&IpLogQuery::default());
    assert_eq!(page.total_tracked, 5);
    assert_eq!(page.items[0].ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 20)));
}

#[test]
fn tls_self_signed_cert_and_dhcp_missing_ip_detection() {
    let lan = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
    let vpn = IpAddr::V4(Ipv4Addr::new(100, 80, 1, 5));
    let gen_cert = generate_self_signed(&["testmac.local".into()], &[lan, vpn]).unwrap();
    assert_eq!(gen_cert.stored.fingerprint_sha256.split(':').count(), 32);
    assert!(missing_ips(&gen_cert.stored, &[lan, vpn]).is_empty());

    let new_dhcp = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 77));
    assert_eq!(
        missing_ips(&gen_cert.stored, &[new_dhcp, vpn]),
        vec![new_dhcp]
    );
}

#[tokio::test]
async fn end_to_end_https_webdav_acl_scoping_dropbox_and_security() {
    let fs = Arc::new(MemoryShareFs::new());
    fs.add_file("/Secrets/tax.pdf", b"TOP SECRET");
    fs.add_file("/Media/song.mp3", b"0123456789ABCDEF");
    fs.add_symlink("/Media/escape", "/Secrets/tax.pdf");
    fs.add_file("/Media/.DS_Store", b"clutter");
    fs.add_dir("/Inbox");
    fs.add_file("/Inbox/existing.txt", b"do not overwrite");
    fs.add_dir("/Work");
    fs.add_file("/Work/notes.txt", b"hello world");

    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = ShareConfig {
        enabled: true,
        port: 8443,
        acl: AclConfig {
            mode: AclMode::Allowlist,
            allowlist: vec![], // Starts empty -> 127.0.0.1 is blocked!
            blocklist: vec![],
        },
        shares: vec![
            share("media", "media", "/Media", ShareMode::ReadOnly, "tv", "MediaPass-1!"),
            share("inbox", "inbox", "/Inbox", ShareMode::DropBox, "phone", "InboxPass-2!"),
            share("work", "work", "/Work", ShareMode::ReadWrite, "me", "WorkPass-3!"),
        ],
        ..Default::default()
    };

    let (handle, started_cfg) = ShareServer::start(
        "127.0.0.1:0".parse().unwrap(),
        cfg.clone(),
        fs.clone(),
        tmp.path().to_path_buf(),
        &["localhost".into()],
        &[],
        None,
    )
    .await
    .unwrap();
    cfg = started_cfg;
    let addr = handle.listen_addr();
    let conn = tls_connector_for(&cfg.tls.as_ref().unwrap().cert_der_b64);

    // 1. Pre-TLS Allowlist blocks 127.0.0.1 and records it for one-click onboarding.
    {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 16];
        let n = s.read(&mut buf).await.unwrap_or(0);
        assert_eq!(n, 0, "blocked client should be dropped before TLS");
    }
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let log = handle.query_ips(&IpLogQuery {
        filter: IpFilter::Blocked,
        ..Default::default()
    });
    assert_eq!(log.total_matching, 1);
    assert_eq!(log.items[0].last_outcome, AttemptOutcome::BlockedNotAllowlisted);

    // 2. Allow 127.0.0.1 live via hot-reload.
    cfg.acl.allowlist.push("127.0.0.1".into());
    handle.update_config(cfg.clone()).unwrap();

    // 3. Zero share enumeration at `/` or unknown share slug.
    let (st, _, _) = https_req(addr, &conn, "GET", "/", &[], b"").await;
    assert_eq!(st, 404);
    let (st, _, _) = https_req(addr, &conn, "PROPFIND", "/unknown/", &[], b"").await;
    assert_eq!(st, 404);

    // 4. Read-Only share: auth required, PROPFIND hides symlink & .DS_Store, Range works, writes denied.
    let (st, _, _) = https_req(addr, &conn, "PROPFIND", "/media/", &[], b"").await;
    assert_eq!(st, 401);
    let media_auth = basic_auth("tv", "MediaPass-1!");
    let (st, _, body) = https_req(
        addr,
        &conn,
        "PROPFIND",
        "/media/",
        &[("Authorization", &media_auth), ("Depth", "1")],
        b"",
    )
    .await;
    assert_eq!(st, 207);
    let xml = String::from_utf8_lossy(&body);
    assert!(xml.contains("song.mp3"), "{xml}");
    assert!(!xml.contains("escape"), "symlink must be hidden: {xml}");
    assert!(!xml.contains(".DS_Store"), "clutter must be hidden: {xml}");
    assert!(!xml.contains("tax.pdf"), "must never leak outside share");

    // Depth: infinity must be rejected.
    let (st, _, _) = https_req(
        addr,
        &conn,
        "PROPFIND",
        "/media/",
        &[("Authorization", &media_auth), ("Depth", "infinity")],
        b"",
    )
    .await;
    assert_eq!(st, 403);

    // Byte Range streaming works and logs Read activity.
    let (st, head, body) = https_req(
        addr,
        &conn,
        "GET",
        "/media/song.mp3",
        &[("Authorization", &media_auth), ("Range", "bytes=4-9")],
        b"",
    )
    .await;
    assert_eq!(st, 206);
    assert!(head.contains("bytes 4-9/16"), "{head}");
    assert_eq!(&body, b"456789");
    assert!(fs.activity_events().contains(&(TransferKind::Read, "song.mp3".into())));

    // Hostile traversal & symlink escape attempts are all rejected with 403.
    for bad_path in [
        "/media/../Secrets/tax.pdf",
        "/media/%2e%2e/Secrets/tax.pdf",
        "/media/..%2fSecrets/tax.pdf",
        "/media/escape",
    ] {
        let (st, _, _) = https_req(
            addr,
            &conn,
            "GET",
            bad_path,
            &[("Authorization", &media_auth)],
            b"",
        )
        .await;
        assert_eq!(st, 403, "expected 403 for {bad_path}");
    }

    // Read-Only share rejects PUT and DELETE.
    let (st, _, _) = https_req(
        addr,
        &conn,
        "PUT",
        "/media/new.txt",
        &[("Authorization", &media_auth)],
        b"nope",
    )
    .await;
    assert_eq!(st, 403);

    // 5. Drop-box share: allows new PUT & MKCOL, blocks overwrite, GET, PROPFIND listing, DELETE.
    let inbox_auth = basic_auth("phone", "InboxPass-2!");
    let (st, _, _) = https_req(
        addr,
        &conn,
        "PUT",
        "/inbox/photo.jpg",
        &[("Authorization", &inbox_auth)],
        b"JPEGDATA",
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(fs.read_raw("/Inbox/photo.jpg").as_deref(), Some(&b"JPEGDATA"[..]));

    // Overwriting existing file in Drop-box must fail (409).
    let (st, _, _) = https_req(
        addr,
        &conn,
        "PUT",
        "/inbox/existing.txt",
        &[("Authorization", &inbox_auth)],
        b"clobber",
    )
    .await;
    assert_eq!(st, 409);
    assert_eq!(
        fs.read_raw("/Inbox/existing.txt").as_deref(),
        Some(&b"do not overwrite"[..])
    );

    // Reading or deleting in Drop-box must fail (403).
    let (st, _, _) = https_req(
        addr,
        &conn,
        "GET",
        "/inbox/photo.jpg",
        &[("Authorization", &inbox_auth)],
        b"",
    )
    .await;
    assert_eq!(st, 403);
    let (st, _, _) = https_req(
        addr,
        &conn,
        "DELETE",
        "/inbox/photo.jpg",
        &[("Authorization", &inbox_auth)],
        b"",
    )
    .await;
    assert_eq!(st, 403);

    // 6. Read-Write share: DAV 1,2 + LOCK/UNLOCK + PUT + MOVE + cross-share MOVE blocked + clutter + 5GiB floor.
    let work_auth = basic_auth("me", "WorkPass-3!");
    let (st, head, _) = https_req(
        addr,
        &conn,
        "OPTIONS",
        "/work/",
        &[("Authorization", &work_auth)],
        b"",
    )
    .await;
    assert_eq!(st, 200);
    assert!(head.to_ascii_lowercase().contains("dav: 1, 2"), "{head}");

    // Finder clutter is accepted as a harmless no-op without entering storage.
    let (st, _, _) = https_req(
        addr,
        &conn,
        "PUT",
        "/work/.DS_Store",
        &[("Authorization", &work_auth)],
        b"junk",
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(fs.read_raw("/Work/.DS_Store"), None);

    // Cross-share MOVE must be refused (403).
    let (st, _, _) = https_req(
        addr,
        &conn,
        "MOVE",
        "/work/notes.txt",
        &[
            ("Authorization", &work_auth),
            ("Destination", "https://127.0.0.1:8443/media/stolen.txt"),
        ],
        b"",
    )
    .await;
    assert_eq!(st, 403);

    // Same-share MOVE works.
    let (st, _, _) = https_req(
        addr,
        &conn,
        "MOVE",
        "/work/notes.txt",
        &[
            ("Authorization", &work_auth),
            ("Destination", "/work/renamed.txt"),
        ],
        b"",
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(fs.read_raw("/Work/renamed.txt").as_deref(), Some(&b"hello world"[..]));

    // 5 GiB free-disk floor blocks writes when disk is low.
    fs.set_free_bytes(Some(4 * 1024 * 1024 * 1024));
    let (st, _, _) = https_req(
        addr,
        &conn,
        "PUT",
        "/work/too-full.txt",
        &[("Authorization", &work_auth)],
        b"data",
    )
    .await;
    assert_eq!(st, 507);
    fs.set_free_bytes(Some(50 * 1024 * 1024 * 1024));

    // 7. Interrupted PUT cleans up partial temp file and never publishes into ShareFs!
    {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let sni = ServerName::try_from("127.0.0.1").unwrap();
        let mut tls = conn.connect(sni, tcp).await.unwrap();
        let partial = format!(
            "PUT /work/cutoff.bin HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {work_auth}\r\nContent-Length: 10000\r\n\r\nPARTIAL"
        );
        tls.write_all(partial.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        drop(tls); // Abrupt disconnect mid-upload
    }
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    assert_eq!(fs.read_raw("/Work/cutoff.bin"), None);
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);

    // 8. Read-only vault automatically downgrades ReadWrite -> ReadOnly & disables DropBox.
    fs.set_writable(false);
    let (st, _, _) = https_req(
        addr,
        &conn,
        "PUT",
        "/work/blocked-ro.txt",
        &[("Authorization", &work_auth)],
        b"nope",
    )
    .await;
    assert_eq!(st, 403);
    let (st, _, body) = https_req(
        addr,
        &conn,
        "GET",
        "/work/renamed.txt",
        &[("Authorization", &work_auth)],
        b"",
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(&body, b"hello world");
    let (st, _, _) = https_req(
        addr,
        &conn,
        "PUT",
        "/inbox/blocked-ro.txt",
        &[("Authorization", &inbox_auth)],
        b"nope",
    )
    .await;
    assert_eq!(st, 403);
    fs.set_writable(true);

    // 9. Exact-path pinning: removing /Media auto-disables ONLY /media with a warning reason!
    fs.remove_raw("/Media");
    let (st, _, _) = https_req(
        addr,
        &conn,
        "PROPFIND",
        "/media/",
        &[("Authorization", &media_auth), ("Depth", "1")],
        b"",
    )
    .await;
    assert_eq!(st, 410);
    let updated = handle.config();
    let media = updated.find_share_by_slug("media").unwrap();
    assert!(!media.enabled);
    assert!(media.disabled_reason.as_deref().unwrap().contains("/Media"));
    // /work stays completely enabled and working!
    assert!(updated.find_share_by_slug("work").unwrap().enabled);
    let (st, _, _) = https_req(
        addr,
        &conn,
        "GET",
        "/work/renamed.txt",
        &[("Authorization", &work_auth)],
        b"",
    )
    .await;
    assert_eq!(st, 200);

    // 10. Brute-force lockout after 5 bad passwords -> 429 Too Many Requests.
    let bad_auth = basic_auth("me", "WrongPass!");
    for _ in 0..5 {
        let (st, _, _) = https_req(
            addr,
            &conn,
            "GET",
            "/work/renamed.txt",
            &[("Authorization", &bad_auth)],
            b"",
        )
        .await;
        assert_eq!(st, 401);
    }
    let (st, head, _) = https_req(
        addr,
        &conn,
        "GET",
        "/work/renamed.txt",
        &[("Authorization", &work_auth)], // Even valid creds are locked out until window clears
        b"",
    )
    .await;
    assert_eq!(st, 429);
    assert!(head.to_ascii_lowercase().contains("retry-after:"), "{head}");

    // 11. Instant kill switch stops the server cleanly.
    handle.stop();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(!handle.is_running());
    assert!(TcpStream::connect(addr).await.is_err());
}

#[tokio::test]
async fn tls12_is_rejected_and_active_client_disconnects_on_block() {
    let fs = Arc::new(MemoryShareFs::new());
    fs.add_file("/Docs/a.txt", b"alpha");
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = ShareConfig {
        enabled: true,
        acl: AclConfig {
            mode: AclMode::Allowlist,
            allowlist: vec!["127.0.0.1".into()],
            blocklist: vec![],
        },
        shares: vec![share(
            "docs",
            "docs",
            "/Docs",
            ShareMode::ReadWrite,
            "u",
            "StrongPass-1!",
        )],
        ..Default::default()
    };

    let (handle, started) = ShareServer::start(
        "127.0.0.1:0".parse().unwrap(),
        cfg.clone(),
        fs.clone(),
        tmp.path().to_path_buf(),
        &["localhost".into()],
        &[],
        None,
    )
    .await
    .unwrap();
    cfg = started;
    let addr = handle.listen_addr();
    let der = base64::engine::general_purpose::STANDARD
        .decode(&cfg.tls.as_ref().unwrap().cert_der_b64)
        .unwrap();

    // 1. TLS 1.2-only client must be rejected by our TLS 1.3-only server.
    let tls12_cfg = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier(der)))
        .with_no_client_auth();
    let tls12_conn = TlsConnector::from(Arc::new(tls12_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let sni = ServerName::try_from("127.0.0.1").unwrap();
    assert!(
        tls12_conn.connect(sni, tcp).await.is_err(),
        "TLS 1.2 handshake must fail"
    );

    // 2. WebDAV MKCOL, COPY, Overwrite: F (412), LOCK/UNLOCK, and DELETE work end to end.
    let conn = tls_connector_for(&cfg.tls.as_ref().unwrap().cert_der_b64);
    let auth = basic_auth("u", "StrongPass-1!");
    let (st, _, _) = https_req(addr, &conn, "MKCOL", "/docs/sub", &[("Authorization", &auth)], b"").await;
    assert_eq!(st, 201);
    let (st, _, _) = https_req(
        addr,
        &conn,
        "COPY",
        "/docs/a.txt",
        &[("Authorization", &auth), ("Destination", "/docs/sub/b.txt")],
        b"",
    )
    .await;
    assert_eq!(st, 201);
    assert_eq!(fs.read_raw("/Docs/sub/b.txt").as_deref(), Some(&b"alpha"[..]));
    // Overwrite: F refuses clobbering existing destination (412 Precondition Failed).
    let (st, _, _) = https_req(
        addr,
        &conn,
        "COPY",
        "/docs/a.txt",
        &[
            ("Authorization", &auth),
            ("Destination", "/docs/sub/b.txt"),
            ("Overwrite", "F"),
        ],
        b"",
    )
    .await;
    assert_eq!(st, 412);
    // Ephemeral LOCK / UNLOCK for Finder Read/Write.
    let (st, head, _) = https_req(addr, &conn, "LOCK", "/docs/a.txt", &[("Authorization", &auth)], b"").await;
    assert_eq!(st, 200);
    let lock_tok = head
        .lines()
        .find_map(|l| l.strip_prefix("lock-token: ").or_else(|| l.strip_prefix("Lock-Token: ")))
        .expect("Lock-Token header")
        .trim()
        .to_string();
    let (st, _, _) = https_req(
        addr,
        &conn,
        "UNLOCK",
        "/docs/a.txt",
        &[("Authorization", &auth), ("Lock-Token", &lock_tok)],
        b"",
    )
    .await;
    assert_eq!(st, 204);
    let (st, _, _) = https_req(addr, &conn, "DELETE", "/docs/sub/b.txt", &[("Authorization", &auth)], b"").await;
    assert_eq!(st, 204);
    assert_eq!(fs.read_raw("/Docs/sub/b.txt"), None);

    // 3. Open an active keep-alive TLS connection, then block 127.0.0.1 live -> socket severed immediately!
    let tcp = TcpStream::connect(addr).await.unwrap();
    let sni = ServerName::try_from("127.0.0.1").unwrap();
    let mut live_tls = conn.connect(sni, tcp).await.unwrap();
    let req = format!("OPTIONS /docs/ HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth}\r\nConnection: keep-alive\r\n\r\n");
    live_tls.write_all(req.as_bytes()).await.unwrap();
    live_tls.flush().await.unwrap();
    let mut resp_buf = [0u8; 512];
    let n = live_tls.read(&mut resp_buf).await.unwrap();
    assert!(n > 0);
    assert!(handle.status().active_connections >= 1);

    cfg.acl.blocklist.push("127.0.0.1".into());
    handle.update_config(cfg).unwrap();

    // Server must immediately sever the active keep-alive connection.
    let mut eof_buf = [0u8; 16];
    let r = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        live_tls.read(&mut eof_buf),
    )
    .await
    .expect("live connection should close promptly after blocking");
    assert!(matches!(r, Ok(0) | Err(_)));

    handle.stop();
}
