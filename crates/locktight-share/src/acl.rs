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

/// A rule that lets devices in, as people write it: one address, or a network. A network that is
/// so big that it could only mean strangers is refused.
pub fn rule_to_allow(s: &str) -> Result<String> {
    let net = parse_ip_or_cidr(s)?.trunc();
    let [first, last] = [net.network(), net.broadcast()].map(classify_ip);
    let own = first == last && first != NetworkClass::Public;
    let enough = if net.addr().is_ipv4() { 16 } else { 48 };
    if !own && net.prefix_len() < enough {
        return Err(ShareError::Invalid(format!(
            "'{}' would let in strangers from the internet. Use the network of your own devices, \
             such as 192.168.1.0/24",
            s.trim()
        )));
    }
    Ok(rule_text(net))
}

/// The same rule is always written in the same way.
pub fn rule_text(net: IpNet) -> String {
    let net = net.trunc();
    match net.prefix_len() == net.max_prefix_len() {
        true => net.addr().to_string(),
        false => net.to_string(),
    }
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

/// Slows down whoever guesses passwords.
///
/// - Five wrong logins for one share, or ten for any shares, lock an address out for five minutes.
///   A right login forgives only the wrong ones for the same share. Otherwise a device that knows
///   the password of one share could go on guessing that of another one.
/// - A hundred wrong logins from all addresses together: then only addresses that have logged in
///   before are listened to, until it is quiet again. In a home network one computer can take as
///   many addresses as it likes.
pub struct AuthLimiter {
    limits: Limits,
    state: Mutex<Fails>,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub per_share: u32,
    pub per_ip: u32,
    pub everyone: u32,
    /// Wrong logins are counted for this long.
    pub window: Duration,
    pub lockout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            per_share: 5,
            per_ip: 10,
            everyone: 100,
            window: Duration::from_secs(300),
            lockout: Duration::from_secs(300),
        }
    }
}

#[derive(Default)]
struct Fails {
    by_ip: HashMap<IpAddr, IpFails>,
    everyone: Count,
}

#[derive(Default)]
struct IpFails {
    /// By the id of the share. Names that are no share are counted together, under "".
    shares: HashMap<String, Count>,
    any: Count,
    locked_until: Option<Instant>,
    /// Has logged in to something since sharing was turned on.
    known: bool,
}

/// Wrong logins since the first one in this window.
#[derive(Clone, Copy, Default)]
struct Count {
    n: u32,
    since: Option<Instant>,
}

impl Count {
    fn add(&mut self, now: Instant, window: Duration) -> u32 {
        if self.left(now, window).is_none() {
            *self = Count {
                n: 0,
                since: Some(now),
            };
        }
        self.n += 1;
        self.n
    }

    /// How long this window still lasts.
    fn left(&self, now: Instant, window: Duration) -> Option<Duration> {
        let end = self.since? + window;
        (end > now).then(|| end - now)
    }
}

impl Default for AuthLimiter {
    fn default() -> Self {
        Self::new(Limits::default())
    }
}

impl AuthLimiter {
    pub fn new(limits: Limits) -> Self {
        AuthLimiter {
            limits,
            state: Mutex::default(),
        }
    }

    /// Returns `Some(remaining)` if `ip` is currently locked out.
    pub fn check_locked(&self, raw_ip: IpAddr) -> Option<Duration> {
        self.locked_at(raw_ip, Instant::now())
    }

    pub fn locked_at(&self, raw_ip: IpAddr, now: Instant) -> Option<Duration> {
        let ip = normalize_ip(raw_ip);
        let mut g = self.state.lock().unwrap();
        let (all, limits) = (g.everyone, self.limits);
        let entry = g.by_ip.get_mut(&ip);
        let known = entry.as_ref().is_some_and(|e| e.known);
        if let Some(e) = entry
            && let Some(until) = e.locked_until
        {
            if until > now {
                return Some(until - now);
            }
            // Everything from before the lockout is forgiven with it.
            e.locked_until = None;
            e.shares.clear();
            e.any = Count::default();
        }
        if !known && all.n >= limits.everyone {
            return all.left(now, limits.window);
        }
        None
    }

    /// Record a failed auth attempt. Returns `true` if this attempt triggered a lockout.
    pub fn record_failure(&self, raw_ip: IpAddr, share: &str) -> bool {
        self.failed_at(raw_ip, share, Instant::now())
    }

    pub fn failed_at(&self, raw_ip: IpAddr, share: &str, now: Instant) -> bool {
        let ip = normalize_ip(raw_ip);
        let mut g = self.state.lock().unwrap();
        let limits = self.limits;
        g.everyone.add(now, limits.window);
        g.make_room(ip, now, limits.window);
        let e = g.by_ip.entry(ip).or_default();
        let any = e.any.add(now, limits.window);
        let here = e
            .shares
            .entry(share.to_string())
            .or_default()
            .add(now, limits.window);
        let locked = here >= limits.per_share || any >= limits.per_ip;
        if locked {
            e.locked_until = Some(now + limits.lockout);
        }
        locked
    }

    /// A right login.
    pub fn record_success(&self, raw_ip: IpAddr, share: &str) {
        let ip = normalize_ip(raw_ip);
        let mut g = self.state.lock().unwrap();
        g.make_room(ip, Instant::now(), self.limits.window);
        let e = g.by_ip.entry(ip).or_default();
        e.known = true;
        if let Some(c) = e.shares.remove(share) {
            e.any.n = e.any.n.saturating_sub(c.n);
        }
    }

    /// Let this address try again at once.
    pub fn clear(&self, raw_ip: IpAddr) {
        let ip = normalize_ip(raw_ip);
        self.state.lock().unwrap().by_ip.remove(&ip);
    }

    pub fn clear_all(&self) {
        *self.state.lock().unwrap() = Fails::default();
    }
}

impl Fails {
    /// The list has an end, also when a whole network of addresses tries.
    fn make_room(&mut self, incoming: IpAddr, now: Instant, window: Duration) {
        if self.by_ip.len() < crate::MAX_TRACKED_IPS || self.by_ip.contains_key(&incoming) {
            return;
        }
        self.by_ip.retain(|_, e| {
            e.known || e.locked_until.is_some_and(|u| u > now) || e.any.left(now, window).is_some()
        });
        if self.by_ip.len() >= crate::MAX_TRACKED_IPS
            && let Some(oldest) = self
                .by_ip
                .iter()
                .min_by_key(|(_, e)| (e.known, e.locked_until, e.any.since))
                .map(|(ip, _)| *ip)
        {
            self.by_ip.remove(&oldest);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n))
    }

    #[test]
    fn only_strangers_in_great_numbers_are_kept_out_of_the_allowlist() {
        for (rule, want) in [
            ("192.168.1.42", "192.168.1.42"),
            (" 192.168.1.42/24 ", "192.168.1.0/24"),
            ("10.0.0.0/8", "10.0.0.0/8"),
            ("172.16.0.0/12", "172.16.0.0/12"),
            ("100.64.0.0/10", "100.64.0.0/10"),
            ("fd00::/8", "fd00::/8"),
            ("fe80::/10", "fe80::/10"),
            ("::ffff:10.1.2.3", "10.1.2.3"),
            ("93.184.216.34", "93.184.216.34"),
            ("93.184.0.0/16", "93.184.0.0/16"),
            ("2001:db8:1::/48", "2001:db8:1::/48"),
        ] {
            assert_eq!(rule_to_allow(rule).unwrap(), want);
        }
        for rule in [
            "0.0.0.0/0",
            "::/0",
            "10.0.0.0/7",
            "93.0.0.0/8",
            "128.0.0.0/1",
            "2000::/3",
            "nobody",
            "10.1.2.3/33",
            "",
        ] {
            assert!(rule_to_allow(rule).is_err(), "{rule}");
        }
    }

    #[test]
    fn one_password_does_not_help_to_guess_another() {
        let l = AuthLimiter::default();
        let t = Instant::now();
        // It knows the password of "media" and guesses the one of "vault" in between.
        for n in 1..=4 {
            assert!(!l.failed_at(ip(1), "vault", t));
            l.record_success(ip(1), "media");
            assert_eq!(l.locked_at(ip(1), t), None, "after {n}");
        }
        assert!(l.failed_at(ip(1), "vault", t));
        assert!(l.locked_at(ip(1), t).is_some());
        // Others are not touched by it.
        assert_eq!(l.locked_at(ip(2), t), None);
        // It ends after five minutes, and then the count starts anew.
        let later = t + Duration::from_secs(301);
        assert_eq!(l.locked_at(ip(1), later), None);
        assert!(!l.failed_at(ip(1), "vault", later));
    }

    #[test]
    fn a_typo_is_forgiven_by_the_right_password() {
        let l = AuthLimiter::default();
        for _ in 0..20 {
            for _ in 0..4 {
                assert!(!l.record_failure(ip(1), "media"));
            }
            l.record_success(ip(1), "media");
        }
        assert_eq!(l.check_locked(ip(1)), None);
    }

    #[test]
    fn going_from_share_to_share_ends_too() {
        let l = AuthLimiter::default();
        let tries = (0..100)
            .take_while(|n| !l.record_failure(ip(1), &format!("share{n}")))
            .count();
        assert_eq!(tries, 9);
    }

    #[test]
    fn many_addresses_together_are_stopped_but_known_devices_go_on() {
        let l = AuthLimiter::default();
        let t = Instant::now();
        l.record_success(ip(1), "media");
        for n in 0..99 {
            l.failed_at(ip(100 + n), "media", t);
            assert_eq!(l.locked_at(ip(5000), t), None);
        }
        l.failed_at(ip(300), "media", t);
        assert!(l.locked_at(ip(5000), t).is_some());
        assert_eq!(l.locked_at(ip(1), t), None);
        assert_eq!(l.locked_at(ip(5000), t + Duration::from_secs(301)), None);
    }

    #[test]
    fn the_list_of_addresses_has_an_end() {
        let l = AuthLimiter::new(Limits {
            everyone: u32::MAX,
            ..Limits::default()
        });
        let t = Instant::now();
        l.record_success(ip(0), "media");
        for n in 1..crate::MAX_TRACKED_IPS as u32 + 500 {
            l.failed_at(ip(n), "media", t + Duration::from_millis(n.into()));
        }
        let g = l.state.lock().unwrap();
        assert_eq!(g.by_ip.len(), crate::MAX_TRACKED_IPS);
        assert!(g.by_ip.contains_key(&ip(0)) && !g.by_ip.contains_key(&ip(1)));
    }
}
