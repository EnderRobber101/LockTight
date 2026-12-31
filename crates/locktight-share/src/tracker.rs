//! Scalable, bounded-memory per-IP connection and attempt tracker with pagination and
//! true numeric IP/subnet sorting.

use crate::acl::{NetworkClass, classify_ip, normalize_ip};
use crate::{DEFAULT_PAGE_SIZE, MAX_EVENTS_PER_IP, MAX_TRACKED_IPS};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptOutcome {
    Connected,
    Allowed,
    BlockedNotAllowlisted,
    BlockedByBlocklist,
    BlockedPublicIp,
    AuthFailed,
    RateLimited,
    /// It was let in, but there was no encrypted connection. Most often the device did not accept
    /// the certificate.
    TlsFailed,
    /// The same, because all that the device has is an encryption that is too old for this server.
    OldTls,
    /// It had too many connections open at once.
    TooManyConnections,
}

impl AttemptOutcome {
    pub fn is_wrong_login(self) -> bool {
        matches!(self, Self::AuthFailed | Self::RateLimited)
    }

    pub fn is_blocked(self) -> bool {
        matches!(
            self,
            Self::BlockedNotAllowlisted
                | Self::BlockedByBlocklist
                | Self::BlockedPublicIp
                | Self::AuthFailed
                | Self::RateLimited
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptEvent {
    pub timestamp: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_slug: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    pub outcome: AttemptOutcome,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpSort {
    #[default]
    LastSeenDesc,
    LastSeenAsc,
    /// Numeric IP / subnet order (IPv4 sorted by 32-bit value, then IPv6 by 128-bit value).
    IpAsc,
    IpDesc,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpFilter {
    #[default]
    All,
    Active,
    Blocked,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IpLogQuery {
    #[serde(default)]
    pub page: usize,
    #[serde(default = "default_page_size")]
    pub page_size: usize,
    #[serde(default)]
    pub sort: IpSort,
    #[serde(default)]
    pub filter: IpFilter,
    /// Optional IP whose detailed `recent_events` should be included in the response.
    #[serde(default)]
    pub expand_ip: Option<IpAddr>,
}

fn default_page_size() -> usize {
    DEFAULT_PAGE_SIZE
}

impl Default for IpLogQuery {
    fn default() -> Self {
        IpLogQuery {
            page: 0,
            page_size: DEFAULT_PAGE_SIZE,
            sort: IpSort::LastSeenDesc,
            filter: IpFilter::All,
            expand_ip: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpSummary {
    pub ip: IpAddr,
    pub network: NetworkClass,
    pub active_connections: u32,
    pub attempt_count: u64,
    pub last_seen: i64,
    pub last_outcome: AttemptOutcome,
    /// Populated only when `expand_ip == Some(ip)` so collapsed pages stay lightweight.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events: Option<Vec<AttemptEvent>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpLogPage {
    pub page: usize,
    pub page_size: usize,
    pub total_matching: usize,
    pub total_pages: usize,
    pub total_tracked: usize,
    pub active_clients: usize,
    pub items: Vec<IpSummary>,
}

struct IpRecord {
    ip: IpAddr,
    network: NetworkClass,
    active_connections: u32,
    attempt_count: u64,
    last_seen: i64,
    /// Monotonic sequence for deterministic tie-breaking on identical timestamps.
    seq: u64,
    last_outcome: AttemptOutcome,
    events: VecDeque<AttemptEvent>,
}

struct Inner {
    records: HashMap<IpAddr, IpRecord>,
    seq: u64,
    max_ips: usize,
    max_events: usize,
}

/// Thread-safe bounded tracker for live clients and connection attempts.
#[derive(Clone)]
pub struct ConnectionTracker {
    inner: Arc<Mutex<Inner>>,
}

impl Default for ConnectionTracker {
    fn default() -> Self {
        Self::new(MAX_TRACKED_IPS, MAX_EVENTS_PER_IP)
    }
}

impl ConnectionTracker {
    pub fn new(max_ips: usize, max_events: usize) -> Self {
        ConnectionTracker {
            inner: Arc::new(Mutex::new(Inner {
                records: HashMap::new(),
                seq: 0,
                max_ips: max_ips.max(1),
                max_events: max_events.max(1),
            })),
        }
    }

    /// Record a connection or HTTP request attempt from `raw_ip`.
    pub fn record(
        &self,
        raw_ip: IpAddr,
        outcome: AttemptOutcome,
        share_slug: Option<String>,
        method: Option<String>,
    ) {
        self.record_at(raw_ip, unix_now(), outcome, share_slug, method);
    }

    /// Record with an explicit Unix timestamp (useful for deterministic tests).
    pub fn record_at(
        &self,
        raw_ip: IpAddr,
        timestamp: i64,
        outcome: AttemptOutcome,
        share_slug: Option<String>,
        method: Option<String>,
    ) {
        let ip = normalize_ip(raw_ip);
        let mut g = self.inner.lock().unwrap();
        evict_if_full(&mut g, ip);
        g.seq += 1;
        let seq = g.seq;
        let max_events = g.max_events;
        let rec = g.records.entry(ip).or_insert_with(|| IpRecord {
            ip,
            network: classify_ip(ip),
            active_connections: 0,
            attempt_count: 0,
            last_seen: timestamp,
            seq,
            last_outcome: outcome,
            events: VecDeque::new(),
        });
        rec.attempt_count = rec.attempt_count.saturating_add(1);
        rec.last_seen = rec.last_seen.max(timestamp);
        rec.seq = seq;
        rec.last_outcome = outcome;
        if rec.events.len() >= max_events {
            rec.events.pop_front();
        }
        rec.events.push_back(AttemptEvent {
            timestamp,
            share_slug,
            method,
            outcome,
        });
    }

    /// Register an active TCP/TLS connection for `raw_ip`. Dropping the returned guard decrements
    /// the active counter automatically.
    pub fn enter_connection(&self, raw_ip: IpAddr) -> ConnectionGuard {
        let ip = normalize_ip(raw_ip);
        let now = unix_now();
        let mut g = self.inner.lock().unwrap();
        evict_if_full(&mut g, ip);
        g.seq += 1;
        let seq = g.seq;
        let rec = g.records.entry(ip).or_insert_with(|| IpRecord {
            ip,
            network: classify_ip(ip),
            active_connections: 0,
            attempt_count: 0,
            last_seen: now,
            seq,
            last_outcome: AttemptOutcome::Connected,
            events: VecDeque::new(),
        });
        rec.active_connections = rec.active_connections.saturating_add(1);
        rec.last_seen = rec.last_seen.max(now);
        rec.seq = seq;
        ConnectionGuard {
            tracker: self.clone(),
            ip,
        }
    }

    /// Clear inactive historical records (retains currently connected clients with reset counts).
    pub fn clear_log(&self) {
        let mut g = self.inner.lock().unwrap();
        g.records.retain(|_, r| r.active_connections > 0);
        for r in g.records.values_mut() {
            r.events.clear();
            r.attempt_count = 0;
        }
    }

    pub fn active_connection_count(&self) -> u32 {
        let g = self.inner.lock().unwrap();
        g.records.values().map(|r| r.active_connections).sum()
    }

    /// How many devices are connected. (One can have several connections.)
    pub fn active_clients(&self) -> usize {
        let g = self.inner.lock().unwrap();
        g.records
            .values()
            .filter(|r| r.active_connections > 0)
            .count()
    }

    /// How many devices were turned away since `since`, only because nobody has allowed them yet.
    pub fn waiting(&self, since: i64, allowed: impl Fn(IpAddr) -> bool) -> usize {
        let g = self.inner.lock().unwrap();
        g.records
            .values()
            .filter(|r| {
                r.last_seen >= since
                    && r.last_outcome == AttemptOutcome::BlockedNotAllowlisted
                    && !allowed(r.ip)
            })
            .count()
    }

    /// Return one paginated slice of tracked IPs, sorted and filtered in Rust so UI stays snappy
    /// even with thousands of tracked IPs.
    pub fn query(&self, q: &IpLogQuery) -> IpLogPage {
        self.query_with(q, None)
    }

    /// `allowed`: what the rules say about an address now. Without them, a device counts as blocked
    /// if it was blocked the last time.
    pub fn query_with(
        &self,
        q: &IpLogQuery,
        allowed: Option<&dyn Fn(IpAddr) -> bool>,
    ) -> IpLogPage {
        let page_size = q.page_size.clamp(1, 200);
        let expand = q.expand_ip.map(normalize_ip);
        let g = self.inner.lock().unwrap();
        let total_tracked = g.records.len();
        let active_clients = g
            .records
            .values()
            .filter(|r| r.active_connections > 0)
            .count();

        let mut matching: Vec<&IpRecord> = g
            .records
            .values()
            .filter(|r| match q.filter {
                IpFilter::All => true,
                IpFilter::Active => r.active_connections > 0,
                IpFilter::Blocked => match (allowed, r.last_outcome) {
                    (Some(allowed), o) if !o.is_wrong_login() => !allowed(r.ip),
                    (_, o) => o.is_blocked(),
                },
            })
            .collect();

        match q.sort {
            IpSort::LastSeenDesc => matching.sort_by(|a, b| {
                b.last_seen
                    .cmp(&a.last_seen)
                    .then_with(|| b.seq.cmp(&a.seq))
            }),
            IpSort::LastSeenAsc => matching.sort_by(|a, b| {
                a.last_seen
                    .cmp(&b.last_seen)
                    .then_with(|| a.seq.cmp(&b.seq))
            }),
            IpSort::IpAsc => matching.sort_by_key(|a| numeric_ip_key(a.ip)),
            IpSort::IpDesc => matching.sort_by_key(|a| std::cmp::Reverse(numeric_ip_key(a.ip))),
        }

        let total_matching = matching.len();
        let total_pages = if total_matching == 0 {
            1
        } else {
            total_matching.div_ceil(page_size)
        };
        let page = q.page.min(total_pages - 1);
        let start = page * page_size;
        let end = (start + page_size).min(total_matching);

        let items = matching[start..end]
            .iter()
            .map(|r| IpSummary {
                ip: r.ip,
                network: r.network,
                active_connections: r.active_connections,
                attempt_count: r.attempt_count,
                last_seen: r.last_seen,
                last_outcome: r.last_outcome,
                events: if expand == Some(r.ip) {
                    // Most recent first when expanded
                    Some(r.events.iter().rev().cloned().collect())
                } else {
                    None
                },
            })
            .collect();

        IpLogPage {
            page,
            page_size,
            total_matching,
            total_pages,
            total_tracked,
            active_clients,
            items,
        }
    }
}

pub struct ConnectionGuard {
    tracker: ConnectionTracker,
    ip: IpAddr,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let mut g = self.tracker.inner.lock().unwrap();
        if let Some(rec) = g.records.get_mut(&self.ip) {
            rec.active_connections = rec.active_connections.saturating_sub(1);
        }
    }
}

/// Numeric ordering key: IPv4 grouped before IPv6, sorted numerically by octets/subnet so
/// `192.168.1.9` sorts strictly before `192.168.1.10`.
pub fn numeric_ip_key(ip: IpAddr) -> (u8, u128) {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => (0, u32::from(v4) as u128),
        IpAddr::V6(v6) => (1, u128::from(v6)),
    }
}

fn evict_if_full(g: &mut Inner, incoming: IpAddr) {
    if g.records.len() < g.max_ips || g.records.contains_key(&incoming) {
        return;
    }
    // Prefer evicting the oldest inactive IP; only evict an active one if literally all are active.
    let victim = g
        .records
        .iter()
        .filter(|(_, r)| r.active_connections == 0)
        .min_by_key(|(_, r)| (r.last_seen, r.seq))
        .or_else(|| g.records.iter().min_by_key(|(_, r)| (r.last_seen, r.seq)))
        .map(|(ip, _)| *ip);
    if let Some(ip) = victim {
        g.records.remove(&ip);
    }
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
