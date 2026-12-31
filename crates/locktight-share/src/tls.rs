//! The server's side of TLS: this Mac's own certificate, its fingerprint, and which versions of TLS
//! a device can use.

use crate::acl::normalize_ip;
use crate::cert::{is_host_name, self_signed};
use crate::config::StoredTls;
use crate::tracker::unix_now;
use crate::{Result, ShareError};
use base64::Engine as _;
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

#[derive(Clone, Debug)]
pub struct GeneratedCert {
    pub stored: StoredTls,
}

/// Format raw SHA-256 bytes of DER certificate as uppercase colon-separated hex (`AA:BB:...`).
pub fn cert_fingerprint_sha256(cert_der: &[u8]) -> String {
    let hash = Sha256::digest(cert_der);
    hash.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Generate a fresh ECDSA P-256 self-signed certificate covering `hostnames` (e.g. `mac.local`,
/// `mac.tailnet.ts.net`) and `ips` (LAN, Tailscale, NetBird, loopback).
pub fn generate_self_signed(hostnames: &[String], ips: &[IpAddr]) -> Result<GeneratedCert> {
    let mut names: Vec<String> = Vec::new();
    for h in hostnames {
        let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
        // A name that cannot be in a certificate must not keep anyone from using the addresses.
        if is_host_name(&h) && !names.contains(&h) {
            names.push(h);
        }
    }
    // Always include localhost so local verification / tests work out of the box.
    let own = [
        IpAddr::from([127, 0, 0, 1]),
        IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]),
    ];
    let mut addresses: Vec<IpAddr> = Vec::new();
    for ip in ips.iter().chain(&own) {
        let ip = normalize_ip(*ip);
        if !addresses.contains(&ip) {
            addresses.push(ip);
        }
    }

    let now = unix_now();
    let new = self_signed(&names, &addresses, now)?;
    let b64 = base64::engine::general_purpose::STANDARD;
    let addresses = addresses.iter().map(|ip| ip.to_string());
    Ok(GeneratedCert {
        stored: StoredTls {
            cert_der_b64: b64.encode(&new.cert),
            key_der_b64: b64.encode(&*new.key),
            fingerprint_sha256: cert_fingerprint_sha256(&new.cert),
            sans: names.iter().cloned().chain(addresses).collect(),
            created_at: now,
            expires_at: new.not_after,
        },
    })
}

/// Build a `TlsAcceptor` from a stored self-signed certificate. It takes **TLS 1.3 only**, unless the
/// person allows TLS 1.2 too. rustls has nothing older, and of TLS 1.2 only the ciphers that are safe
/// today. A device that has both always gets TLS 1.3, whose key exchange is post-quantum.
pub fn build_tls_acceptor(stored: &StoredTls, allow_tls12: bool) -> Result<TlsAcceptor> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let cert_der = b64
        .decode(&stored.cert_der_b64)
        .map_err(|e| ShareError::Tls(format!("invalid stored cert base64: {e}")))?;
    let key_der = b64
        .decode(&stored.key_der_b64)
        .map_err(|e| ShareError::Tls(format!("invalid stored key base64: {e}")))?;

    let actual_fp = cert_fingerprint_sha256(&cert_der);
    if !actual_fp.eq_ignore_ascii_case(&stored.fingerprint_sha256) {
        return Err(ShareError::Tls(
            "stored TLS certificate fingerprint does not match certificate bytes".into(),
        ));
    }

    let certs = vec![CertificateDer::from(cert_der)];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));

    let versions: &[&rustls::SupportedProtocolVersion] = match allow_tls12 {
        true => &[&rustls::version::TLS13, &rustls::version::TLS12],
        false => &[&rustls::version::TLS13],
    };
    let provider = Arc::new(aws_lc_rs::default_provider());
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| ShareError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| ShareError::Tls(e.to_string()))?;

    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

/// Return any currently active LAN/VPN IPs that are missing from `stored.sans`, so the UI can
/// show a non-intrusive "Update Certificate" banner after a DHCP IP change without auto-rotating.
pub fn missing_ips(stored: &StoredTls, current_ips: &[IpAddr]) -> Vec<IpAddr> {
    let known: std::collections::HashSet<IpAddr> = stored
        .sans
        .iter()
        .filter_map(|s| s.parse::<IpAddr>().ok().map(normalize_ip))
        .collect();
    let mut missing = Vec::new();
    for ip in current_ips {
        let ip = normalize_ip(*ip);
        if !known.contains(&ip) && !missing.contains(&ip) {
            missing.push(ip);
        }
    }
    missing
}
