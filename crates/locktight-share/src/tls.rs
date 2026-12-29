//! Per-Mac self-signed TLS 1.3 certificate generation, fingerprint formatting, and `rustls`
//! server configuration.

use crate::acl::normalize_ip;
use crate::config::StoredTls;
use crate::tracker::unix_now;
use crate::{Result, ShareError};
use base64::Engine as _;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair, SanType};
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
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "LockTight Local Sharing");
    dn.push(DnType::OrganizationName, "LockTight");
    params.distinguished_name = dn;

    let mut sans = Vec::new();
    let mut seen_dns = std::collections::HashSet::new();
    for h in hostnames {
        let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() || !seen_dns.insert(h.clone()) {
            continue;
        }
        let ia5 = h
            .clone()
            .try_into()
            .map_err(|e| ShareError::Tls(format!("invalid hostname SAN '{h}': {e}")))?;
        params.subject_alt_names.push(SanType::DnsName(ia5));
        sans.push(h);
    }

    let mut seen_ips = std::collections::HashSet::new();
    // Always include localhost so local verification / tests work out of the box.
    for ip in ips
        .iter()
        .copied()
        .chain([IpAddr::from([127, 0, 0, 1]), IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1])])
    {
        let ip = normalize_ip(ip);
        if seen_ips.insert(ip) {
            params.subject_alt_names.push(SanType::IpAddress(ip));
            sans.push(ip.to_string());
        }
    }

    let key_pair = KeyPair::generate().map_err(|e| ShareError::Tls(e.to_string()))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| ShareError::Tls(e.to_string()))?;

    let cert_der = cert.der().to_vec();
    let key_der = key_pair.serialize_der();
    let fingerprint = cert_fingerprint_sha256(&cert_der);
    let b64 = base64::engine::general_purpose::STANDARD;

    Ok(GeneratedCert {
        stored: StoredTls {
            cert_der_b64: b64.encode(&cert_der),
            key_der_b64: b64.encode(&key_der),
            fingerprint_sha256: fingerprint,
            sans,
            created_at: unix_now(),
        },
    })
}

/// Build a **TLS 1.3-only** `TlsAcceptor` from a stored self-signed certificate.
pub fn build_tls_acceptor(stored: &StoredTls) -> Result<TlsAcceptor> {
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

    let provider = Arc::new(aws_lc_rs::default_provider());
    let server_cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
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
