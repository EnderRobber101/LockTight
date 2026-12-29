//! Network classification, IP/CIDR Allowlist & Blocklist enforcement, public-IP guard,
//! constant-time credential verification, and per-IP brute-force rate limiting.

use crate::config::{AclConfig, AclMode};
use crate::{Result, ShareError};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkClass {
    Loopback,
    Lan,
    /// RFC 6598 CGNAT (`100.64.0.0/10`, used by Tailscale & NetBird) or Tailscale IPv6 ULA (`fd7a:115c:a1e0::/48`).
    Vpn,
    Ipv6Local,
    Public,
}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:192.168.1.5`) back to IPv4 so ACL rules and
/// sorting behave identically on dual-stack sockets.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

pub fn classify_ip(ip: IpAddr) -> NetworkClass {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

fn classify_v4(ip: Ipv4Addr) -> NetworkClass {
    if ip.is_loopback() {
        return NetworkClass::Loopback;
    }
    let [a, b, _, _] = ip.octets();
    // RFC 6598 CGNAT: 100.64.0.0/10 (Tailscale & NetBird)
    if a == 100 && (64..=127).contains(&b) {
        return NetworkClass::Vpn;
    }
    // RFC 1918 private LAN + RFC 3927 link-local
    if ip.is_private() || ip.is_link_local() {
        return NetworkClass::Lan;
    }
    NetworkClass::Public
}

fn classify_v6(ip: Ipv6Addr) -> NetworkClass {
    if ip.is_loopback() {
        return NetworkClass::Loopback;
    }
    let segs = ip.segments();
    // Tailscale IPv6 ULA prefix: fd7a:115c:a1e0::/48
    if segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0 {
        return NetworkClass::Vpn;
    }
    // Link-local fe80::/10 or ULA fc00::/7
    if (segs[0] & 0xffc0) == 0xfe80 || (segs[0] & 0xfe00) == 0xfc00 {
        return NetworkClass::Ipv6Local;
    }
    NetworkClass::Public
}

/// Parse either an exact IP (`"192.168.1.42"`) or a CIDR range (`"100.64.0.0/10"`).
pub fn parse_ip_or_cidr(s: &str) -> Result<IpNet> {
    let trimmed = s.trim();
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(net);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(IpNet::from(normalize_ip(ip)));
    }
    Err(ShareError::Invalid(format!(
        "'{s}' is not a valid IP address or CIDR subnet"
    )))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclDecision {
    Allowed,
    BlockedNotAllowlisted,
    BlockedByBlocklist,
    BlockedPublicIp,
}

#[derive(Clone, Debug)]
pub struct CompiledAcl {
    mode: AclMode,
    allow: Vec<IpNet>,
    block: Vec<IpNet>,
}

impl CompiledAcl {
    pub fn compile(cfg: &AclConfig) -> Result<Self> {
        let mut allow = Vec::with_capacity(cfg.allowlist.len());
        for r in &cfg.allowlist {
            allow.push(parse_ip_or_cidr(r)?);
        }
        let mut block = Vec::with_capacity(cfg.blocklist.len());
        for r in &cfg.blocklist {
            block.push(parse_ip_or_cidr(r)?);
        }
        Ok(CompiledAcl {
            mode: cfg.mode,
            allow,
            block,
        })
    }

    pub fn check(&self, raw_ip: IpAddr) -> AclDecision {
        let ip = normalize_ip(raw_ip);
        // Explicit blocklist always wins if present (e.g. instant Block button).
        if self.block.iter().any(|n| n.contains(&ip)) {
            return AclDecision::BlockedByBlocklist;
        }
        let in_allow = self.allow.iter().any(|n| n.contains(&ip));
        match self.mode {
            AclMode::Allowlist => {
                if in_allow {
                    AclDecision::Allowed
                } else {
                    AclDecision::BlockedNotAllowlisted
                }
            }
            AclMode::Blocklist => {
                if classify_ip(ip) == NetworkClass::Public && !in_allow {
                    AclDecision::BlockedPublicIp
                } else {
                    AclDecision::Allowed
                }
            }
        }
    }
}

/// Constant-time credential verification (hashes both sides with SHA-256 so length differences
/// never leak via early return).
pub fn verify_credentials(
    given_user: &str,
    given_pass: &str,
    want_user: &str,
    want_pass: &str,
) -> bool {
    let hu_a = Sha256::digest(given_user.as_bytes());
    let hu_b = Sha256::digest(want_user.as_bytes());
    let hp_a = Sha256::digest(given_pass.as_bytes());
    let hp_b = Sha256::digest(want_pass.as_bytes());
    ct_eq(&hu_a, &hu_b) & ct_eq(&hp_a, &hp_b)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Per-IP brute-force protection for HTTP Basic authentication.
pub struct AuthLimiter {
    max_failures: u32,
    window: Duration,
    lockout: Duration,
    state: Mutex<HashMap<IpAddr, FailRecord>>,
}

struct FailRecord {
    count: u32,
    window_start: Instant,
    locked_until: Option<Instant>,
}

impl Default for AuthLimiter {
    fn default() -> Self {
        Self::new(5, Duration::from_secs(300), Duration::from_secs(300))
    }
}

impl AuthLimiter {
    pub fn new(max_failures: u32, window: Duration, lockout: Duration) -> Self {
        AuthLimiter {
            max_failures,
            window,
            lockout,
            state: Mutex::default(),
        }
    }

    /// Returns `Some(remaining)` if `ip` is currently locked out.
    pub fn check_locked(&self, raw_ip: IpAddr) -> Option<Duration> {
        let ip = normalize_ip(raw_ip);
        let mut map = self.state.lock().unwrap();
        let now = Instant::now();
        if let Some(rec) = map.get(&ip)
            && let Some(until) = rec.locked_until
        {
            if until > now {
                return Some(until.duration_since(now));
            }
            map.remove(&ip);
        }
        None
    }

    /// Record a failed auth attempt. Returns `true` if this attempt triggered a lockout.
    pub fn record_failure(&self, raw_ip: IpAddr) -> bool {
        let ip = normalize_ip(raw_ip);
        let mut map = self.state.lock().unwrap();
        let now = Instant::now();
        // Bound map growth under distributed scanning.
        if map.len() >= crate::MAX_TRACKED_IPS && !map.contains_key(&ip) {
            map.retain(|_, r| {
                r.locked_until.is_some_and(|u| u > now)
                    || now.duration_since(r.window_start) < self.window
            });
            if map.len() >= crate::MAX_TRACKED_IPS
                && let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, r)| r.window_start)
                    .map(|(k, _)| *k)
            {
                map.remove(&oldest);
            }
        }
        let rec = map.entry(ip).or_insert(FailRecord {
            count: 0,
            window_start: now,
            locked_until: None,
        });
        if now.duration_since(rec.window_start) >= self.window {
            rec.count = 0;
            rec.window_start = now;
            rec.locked_until = None;
        }
        rec.count += 1;
        if rec.count >= self.max_failures {
            rec.locked_until = Some(now + self.lockout);
            true
        } else {
            false
        }
    }

    pub fn clear(&self, raw_ip: IpAddr) {
        let ip = normalize_ip(raw_ip);
        self.state.lock().unwrap().remove(&ip);
    }

    pub fn clear_all(&self) {
        self.state.lock().unwrap().clear();
    }
}
