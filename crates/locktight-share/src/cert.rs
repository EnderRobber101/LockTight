//! The self-signed certificate of this Mac.
//!
//! One kind of certificate is all that is needed: an ECDSA P-256 key, a few names and addresses,
//! and the marks that say "this is a server". So it is written here, with the encryption library
//! that LockTight has anyway, instead of with one more library that can make every kind.
//!
//! What Apple's systems want of it (<https://support.apple.com/en-us/103769>): names in the
//! "subject alternative name" part, the server mark, and an end within 825 days. It is no
//! authority: whoever trusts it trusts this one server, and nothing that its key could sign.

use crate::dates::civil;
use crate::{Result, ShareError};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use sha2::{Digest, Sha256};
use std::net::IpAddr;
use zeroize::Zeroizing;

/// It is good from a day ago, for devices whose clock is slow, and for this long.
const BEFORE: i64 = 86_400;
const DAYS: i64 = 820;

pub struct NewCert {
    /// X.509, DER.
    pub cert: Vec<u8>,
    /// PKCS #8, DER.
    pub key: Zeroizing<Vec<u8>>,
    /// The last second it is good for.
    pub not_after: i64,
}

// The names of things in a certificate, as they are written in DER.
const ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const ORGANIZATION: &[u8] = &[0x55, 0x04, 0x0a];
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 0x0e];
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

const BOOLEAN: u8 = 0x01;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
const UTF8_STRING: u8 = 0x0c;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
/// `[n]` around something, and `[n]` in the place of a tag.
const AROUND: u8 = 0xa0;
const INSTEAD: u8 = 0x80;

/// One element: its tag, its length, its contents.
fn el(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match contents.len() {
        n @ 0..=127 => out.push(n as u8),
        n => {
            let n = n.to_be_bytes();
            let n = &n[n.iter().position(|b| *b != 0).unwrap_or(0)..];
            out.push(0x80 | n.len() as u8);
            out.extend_from_slice(n);
        }
    }
    out.extend_from_slice(contents);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    el(SEQUENCE, &parts.concat())
}

fn bits(bytes: &[u8]) -> Vec<u8> {
    el(BIT_STRING, &[&[0], bytes].concat())
}

/// Dates before 2050 have two digits for the year (RFC 5280, 4.1.2.5).
fn time(unix_secs: i64) -> Vec<u8> {
    let c = civil(unix_secs);
    let rest = format!(
        "{:02}{:02}{:02}{:02}{:02}Z",
        c.month, c.day, c.hour, c.minute, c.second
    );
    match c.year {
        1950..=2049 => el(
            UTC_TIME,
            format!("{:02}{rest}", c.year.rem_euclid(100)).as_bytes(),
        ),
        y => el(GENERALIZED_TIME, format!("{y:04}{rest}").as_bytes()),
    }
}

fn extension(id: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let mut parts = vec![el(OID, id)];
    if critical {
        parts.push(el(BOOLEAN, &[0xff]));
    }
    parts.push(el(OCTET_STRING, value));
    seq(&parts)
}

/// Whether `name` can be in a certificate: letters, digits and hyphens, with dots between them.
pub(crate) fn is_host_name(name: &str) -> bool {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    name.len() <= 253 && name.split('.').all(label)
}

/// Make a new key and a certificate for it that is good for these names and addresses.
pub fn self_signed(names: &[String], ips: &[IpAddr], now: i64) -> Result<NewCert> {
    let failed = |what: &str| ShareError::Tls(format!("{what} failed"));
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING)
        .map_err(|_| failed("making a key"))?;
    let public = key.public_key().as_ref();
    let (not_before, not_after) = (now - BEFORE, now + (DAYS - 1) * 86_400);

    let mut serial = [0u8; 16];
    getrandom::fill(&mut serial).map_err(|e| ShareError::Crypto(e.to_string()))?;
    // A positive number without a zero in front.
    serial[0] = serial[0] & 0x7f | 0x40;

    let algorithm = seq(&[el(OID, ECDSA_WITH_SHA256)]);
    let named = |id: &[u8], text: &str| {
        let pair = seq(&[el(OID, id), el(UTF8_STRING, text.as_bytes())]);
        el(SET, &pair)
    };
    let whose = seq(&[
        named(ORGANIZATION, "LockTight"),
        named(COMMON_NAME, "LockTight Local Sharing"),
    ]);
    let mut known_as = Vec::new();
    for n in names {
        known_as.push(el(INSTEAD | 2, n.as_bytes()));
    }
    for ip in ips {
        known_as.push(match ip {
            IpAddr::V4(a) => el(INSTEAD | 7, &a.octets()),
            IpAddr::V6(a) => el(INSTEAD | 7, &a.octets()),
        });
    }
    let extensions = seq(&[
        // Not an authority. (There is no "key usage" part on purpose. With one, programs that use
        // OpenSSL do not see that the certificate is signed with its own key, and cannot be told to
        // trust it.)
        extension(BASIC_CONSTRAINTS, true, &seq(&[])),
        extension(EXT_KEY_USAGE, false, &seq(&[el(OID, SERVER_AUTH)])),
        extension(SUBJECT_ALT_NAME, false, &seq(&known_as)),
        extension(
            SUBJECT_KEY_ID,
            false,
            &el(OCTET_STRING, &Sha256::digest(public)[..20]),
        ),
    ]);
    let body = seq(&[
        el(AROUND, &el(INTEGER, &[2])), // the third version
        el(INTEGER, &serial),
        algorithm.clone(),
        whose.clone(),
        seq(&[time(not_before), time(not_after)]),
        whose,
        seq(&[
            seq(&[el(OID, EC_PUBLIC_KEY), el(OID, PRIME256V1)]),
            bits(public),
        ]),
        el(AROUND | 3, &extensions),
    ]);
    let signature = key
        .sign(&SystemRandom::new(), &body)
        .map_err(|_| failed("signing the certificate"))?;
    let cert = seq(&[body, algorithm, bits(signature.as_ref())]);
    let key = key.to_pkcs8v1().map_err(|_| failed("saving the key"))?;
    Ok(NewCert {
        cert,
        key: Zeroizing::new(key.as_ref().to_vec()),
        not_after,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_and_times_are_written_as_der_wants_them() {
        assert_eq!(el(INTEGER, &[2]), [2, 1, 2]);
        assert_eq!(el(SEQUENCE, &[]), [0x30, 0]);
        assert_eq!(el(OCTET_STRING, &[0; 127])[..2], [4, 127]);
        assert_eq!(el(OCTET_STRING, &[0; 128])[..3], [4, 0x81, 128]);
        assert_eq!(el(OCTET_STRING, &[0; 256])[..4], [4, 0x82, 1, 0]);
        assert_eq!(
            el(OCTET_STRING, &[0; 70_000])[..5],
            [4, 0x83, 1, 0x11, 0x70]
        );
        assert_eq!(time(1_798_761_599), el(UTC_TIME, b"261231235959Z"));
        assert_eq!(time(2_524_607_999), el(UTC_TIME, b"491231235959Z"));
        assert_eq!(
            time(2_524_608_000),
            el(GENERALIZED_TIME, b"20500101000000Z")
        );
    }

    #[test]
    fn only_real_host_names_get_in() {
        for good in ["my-mac.local", "a", "mac.tail1234.ts.net", "1mac.local"] {
            assert!(is_host_name(good), "{good}");
        }
        let long = "a".repeat(64);
        for bad in [
            "",
            ".",
            "a..b",
            "-a.local",
            "a-.local",
            "my mac.local",
            "müller.local",
            "a/b",
            "*.local",
            "a\0b",
            &long,
        ] {
            assert!(!is_host_name(bad), "{bad}");
        }
    }
}
