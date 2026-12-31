//! The certificate that LockTight writes itself, judged by programs that did not write it.

use base64::Engine as _;
use locktight_share::StoredTls;
use locktight_share::tls::{build_tls_acceptor, generate_self_signed};
use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::aws_lc_rs;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

fn made(names: &[&str], ips: &[&str]) -> (StoredTls, Vec<u8>) {
    let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
    let ips: Vec<IpAddr> = ips.iter().map(|i| i.parse().unwrap()).collect();
    let stored = generate_self_signed(&names, &ips).unwrap().stored;
    let der = base64::engine::general_purpose::STANDARD
        .decode(&stored.cert_der_b64)
        .unwrap();
    (stored, der)
}

/// What a client says that trusts this certificate, for a name and at a time.
fn judged(der: &[u8], name: &str, at: i64) -> Result<(), rustls::Error> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(der.to_vec())).unwrap();
    let v = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .unwrap();
    v.verify_server_cert(
        &CertificateDer::from(der.to_vec()),
        &[],
        &ServerName::try_from(name.to_string()).unwrap(),
        &[],
        UnixTime::since_unix_epoch(Duration::from_secs(at as u64)),
    )
    .map(drop)
}

#[test]
fn a_client_that_trusts_it_accepts_it_for_its_names_and_time_only() {
    let (stored, der) = made(
        &[
            "Test-Mac.local",
            "test-mac.local.",
            "not a name",
            "mac.tail1.ts.net",
        ],
        &["192.168.1.20", "::ffff:100.80.1.5", "fd7a:115c:a1e0::5"],
    );
    assert_eq!(
        stored.sans,
        [
            "test-mac.local",
            "mac.tail1.ts.net",
            "192.168.1.20",
            "100.80.1.5",
            "fd7a:115c:a1e0::5",
            "127.0.0.1",
            "::1"
        ]
    );
    let now = stored.created_at;
    for name in stored.sans.iter() {
        judged(&der, name, now).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    for name in [
        "other.local",
        "local",
        "192.168.1.21",
        "10.0.0.1",
        "fd7a:115c:a1e0::6",
    ] {
        assert!(judged(&der, name, now).is_err(), "{name}");
    }
    // From a day before, for slow clocks, to the day it says.
    judged(&der, "test-mac.local", now - 86_000).unwrap();
    judged(&der, "test-mac.local", stored.expires_at - 60).unwrap();
    assert!(judged(&der, "test-mac.local", now - 90_000).is_err());
    assert!(judged(&der, "test-mac.local", stored.expires_at + 60).is_err());
    // Apple's systems refuse those that are good for longer.
    assert!(stored.expires_at - (now - 86_400) <= 825 * 86_400);
    assert!(stored.expires_at - now > 800 * 86_400);
}

#[test]
fn every_certificate_is_a_new_one_and_only_its_own_key_works() {
    let (a, _) = made(&["a.local"], &[]);
    let (b, _) = made(&["a.local"], &[]);
    assert_ne!(a.fingerprint_sha256, b.fingerprint_sha256);
    assert_ne!(a.key_der_b64, b.key_der_b64);
    build_tls_acceptor(&a, false).unwrap();
    let mut mixed = a.clone();
    mixed.key_der_b64 = b.key_der_b64.clone();
    assert!(build_tls_acceptor(&mixed, false).is_err());
    // A certificate that was swapped for another does not fit the fingerprint that was shown.
    let mut swapped = a.clone();
    swapped.cert_der_b64 = b.cert_der_b64.clone();
    assert!(build_tls_acceptor(&swapped, false).is_err());
}

#[test]
fn many_addresses_fit_too() {
    // More than 127 and more than 255 bytes of them, which are written differently.
    for n in [1u8, 12, 60, 250] {
        let ips: Vec<String> = (1..=n).map(|i| format!("10.0.0.{i}")).collect();
        let ips: Vec<&str> = ips.iter().map(|s| s.as_str()).collect();
        let (stored, der) = made(&["mac.local"], &ips);
        build_tls_acceptor(&stored, false).unwrap();
        judged(&der, &format!("10.0.0.{n}"), stored.created_at).unwrap();
        assert!(judged(&der, "10.0.0.251", stored.created_at).is_err());
    }
}

/// macOS itself, with the rules of Safari and Finder, and the `openssl` that comes with it. Nothing
/// is added to a keychain, and nothing is asked on the network.
#[cfg(target_os = "macos")]
#[test]
fn macos_and_openssl_accept_it_too() {
    use std::process::Command;
    let (_, der) = made(&["test-mac.local"], &["192.168.1.20"]);
    let dir = tempfile::tempdir().unwrap();
    let pem = dir.path().join("cert.pem");
    let text = base64::engine::general_purpose::STANDARD.encode(&der);
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(64)
        .map(|l| std::str::from_utf8(l).unwrap())
        .collect();
    std::fs::write(
        &pem,
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            lines.join("\n")
        ),
    )
    .unwrap();
    let run = |program: &str, args: &[&str]| {
        let out = Command::new(program).args(args).output().unwrap();
        let said = [out.stdout, out.stderr].concat();
        (
            out.status.success(),
            String::from_utf8_lossy(&said).into_owned(),
        )
    };
    let pem = pem.to_str().unwrap();
    let apple = |name: &str| {
        run(
            "/usr/bin/security",
            &[
                "verify-cert",
                "-c",
                pem,
                "-r",
                pem,
                "-p",
                "ssl",
                "-n",
                name,
                "-L",
            ],
        )
    };
    let (ok, said) = apple("test-mac.local");
    assert!(ok, "{said}");
    let (ok, said) = apple("192.168.1.20");
    assert!(ok, "{said}");
    assert!(!apple("other-mac.local").0);

    let (ok, said) = run("/usr/bin/openssl", &["verify", "-CAfile", pem, pem]);
    assert!(ok && said.contains("OK"), "{said}");
    let (ok, said) = run("/usr/bin/openssl", &["x509", "-in", pem, "-noout", "-text"]);
    assert!(ok, "{said}");
    for part in [
        "Version: 3",
        "ecdsa-with-SHA256",
        "CN=LockTight Local Sharing",
        "CA:FALSE",
        "TLS Web Server Authentication",
        "DNS:test-mac.local, IP Address:192.168.1.20",
    ] {
        // Different versions put spaces around the `=`.
        let said = said.replace(" = ", "=");
        assert!(said.contains(part), "no {part:?} in:\n{said}");
    }
}
