//! Who may connect, and every connection there is.
//!
//! Both are behind one lock. Whoever is let in is on the list before the rules can change, so a
//! change always finds everyone it concerns. And a connection stays cut: it does not matter what it
//! was doing at that moment.

use crate::acl::{AclDecision, CompiledAcl, normalize_ip};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;

/// Enough for a phone that shows a folder of pictures, and few enough that nobody can use up the
/// files that this process may have open.
pub const MAX_CONNECTIONS_PER_IP: usize = 24;
pub const MAX_CONNECTIONS: usize = 96;

#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    Stopped,
    Rules(AclDecision),
    Busy,
}

pub struct Gate {
    inner: Mutex<Inner>,
    /// How many connections there are.
    open: watch::Sender<usize>,
}

struct Inner {
    acl: CompiledAcl,
    stopped: bool,
    next: u64,
    open: HashMap<u64, Open>,
}

struct Open {
    ip: IpAddr,
    /// The address of this Mac that it came to.
    through: SocketAddr,
    /// The shares it has asked for.
    shares: Vec<String>,
    tls12: bool,
    cut: watch::Sender<bool>,
}

/// One connection. It is off the list when this is dropped.
pub struct Conn {
    gate: Arc<Gate>,
    pub id: u64,
    pub ip: IpAddr,
    cut: watch::Receiver<bool>,
}

impl Conn {
    /// Waits until somebody cuts this connection.
    pub async fn cut(&self) {
        let _ = self.cut.clone().wait_for(|cut| *cut).await;
    }
}

impl Drop for Conn {
    fn drop(&mut self) {
        let mut g = self.gate.inner.lock().unwrap();
        g.open.remove(&self.id);
        self.gate.open.send_replace(g.open.len());
    }
}

impl Gate {
    pub fn new(acl: CompiledAcl) -> Arc<Gate> {
        Arc::new(Gate {
            inner: Mutex::new(Inner {
                acl,
                stopped: false,
                next: 0,
                open: HashMap::new(),
            }),
            open: watch::Sender::new(0),
        })
    }

    pub fn enter(self: &Arc<Self>, ip: IpAddr, through: SocketAddr) -> Result<Conn, Refused> {
        let ip = normalize_ip(ip);
        let mut g = self.inner.lock().unwrap();
        if g.stopped {
            return Err(Refused::Stopped);
        }
        match g.acl.check(ip) {
            AclDecision::Allowed => {}
            no => return Err(Refused::Rules(no)),
        }
        let same = g.open.values().filter(|o| o.ip == ip).count();
        if same >= MAX_CONNECTIONS_PER_IP || g.open.len() >= MAX_CONNECTIONS {
            return Err(Refused::Busy);
        }
        g.next += 1;
        let (id, (cut, seen)) = (g.next, watch::channel(false));
        g.open.insert(
            id,
            Open {
                ip,
                through,
                shares: Vec::new(),
                tls12: false,
                cut,
            },
        );
        self.open.send_replace(g.open.len());
        Ok(Conn {
            gate: self.clone(),
            id,
            ip,
            cut: seen,
        })
    }

    /// Connection `id` asks for a share. It will be cut when that share changes.
    pub fn uses(&self, id: u64, share_id: &str) {
        let mut g = self.inner.lock().unwrap();
        if let Some(o) = g.open.get_mut(&id)
            && !o.shares.iter().any(|s| s == share_id)
        {
            o.shares.push(share_id.to_string());
        }
    }

    /// Connection `id` has TLS 1.2. It will be cut when that is not allowed any more.
    pub fn uses_tls12(&self, id: u64) {
        let mut g = self.inner.lock().unwrap();
        if let Some(o) = g.open.get_mut(&id) {
            o.tls12 = true;
        }
    }

    /// New rules. Cuts every address that is not allowed any more, and everyone who uses one of
    /// these shares.
    pub fn change(&self, acl: CompiledAcl, changed_shares: &[String]) {
        let mut g = self.inner.lock().unwrap();
        for o in g.open.values() {
            if acl.check(o.ip) != AclDecision::Allowed
                || o.shares.iter().any(|s| changed_shares.contains(s))
            {
                o.cut.send_replace(true);
            }
        }
        g.acl = acl;
    }

    pub fn cut_ip(&self, ip: IpAddr) {
        let ip = normalize_ip(ip);
        self.cut_where(|o| o.ip == ip);
    }

    pub fn cut_through(&self, through: SocketAddr) {
        self.cut_where(|o| o.through == through);
    }

    pub fn cut_tls12(&self) {
        self.cut_where(|o| o.tls12);
    }

    pub fn cut_all(&self) {
        self.cut_where(|_| true);
    }

    fn cut_where(&self, which: impl Fn(&Open) -> bool) {
        let g = self.inner.lock().unwrap();
        for o in g.open.values().filter(|o| which(o)) {
            o.cut.send_replace(true);
        }
    }

    /// Nobody gets in any more, and everyone who is in is out.
    pub fn stop(&self) {
        self.inner.lock().unwrap().stopped = true;
        self.cut_all();
    }

    pub fn is_stopped(&self) -> bool {
        self.inner.lock().unwrap().stopped
    }

    /// Waits until the last connection has ended. Returns whether it did in this time.
    pub async fn empty(&self, at_most: Duration) -> bool {
        let mut open = self.open.subscribe();
        tokio::time::timeout(at_most, open.wait_for(|n| *n == 0))
            .await
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AclConfig, AclMode};

    fn acl(allow: &[&str], block: &[&str]) -> CompiledAcl {
        let list = |l: &[&str]| l.iter().map(|s| s.to_string()).collect();
        CompiledAcl::compile(&AclConfig {
            mode: AclMode::Allowlist,
            allowlist: list(allow),
            blocklist: list(block),
        })
        .unwrap()
    }

    fn is_cut(c: &Conn) -> bool {
        *c.cut.borrow()
    }

    #[test]
    fn a_change_cuts_exactly_those_it_concerns() {
        let here: SocketAddr = "10.0.0.1:8443".parse().unwrap();
        let there: SocketAddr = "100.64.0.1:8443".parse().unwrap();
        let gate = Gate::new(acl(&["10.0.0.0/8"], &[]));
        let enter = |ip: &str, to| gate.enter(ip.parse().unwrap(), to);
        assert_eq!(
            enter("8.8.8.8", here).err(),
            Some(Refused::Rules(AclDecision::BlockedNotAllowlisted))
        );
        let a = enter("10.0.0.2", here).unwrap();
        let b = enter("::ffff:10.0.0.3", here).unwrap();
        let c = enter("10.0.0.3", there).unwrap();
        gate.uses(a.id, "media");
        gate.uses(b.id, "media");
        gate.uses(b.id, "vault");

        gate.change(acl(&["10.0.0.0/8"], &[]), &["vault".into()]);
        assert_eq!([&a, &b, &c].map(is_cut), [false, true, false]);
        gate.cut_through(there);
        assert_eq!([&a, &b, &c].map(is_cut), [false, true, true]);
        gate.change(acl(&["10.0.0.0/8"], &["10.0.0.2"]), &[]);
        assert!(is_cut(&a));
        assert!(enter("10.0.0.2", here).is_err());

        let d = enter("10.0.0.9", here).unwrap();
        gate.stop();
        assert!(is_cut(&d));
        assert_eq!(enter("10.0.0.9", here).err(), Some(Refused::Stopped));
    }

    #[tokio::test]
    async fn being_cut_is_noticed_later_too_and_the_end_can_be_waited_for() {
        let here: SocketAddr = "10.0.0.1:8443".parse().unwrap();
        let gate = Gate::new(acl(&["10.0.0.0/8"], &[]));
        let a = gate.enter("10.0.0.2".parse().unwrap(), here).unwrap();
        // Nobody waits at this moment.
        gate.cut_ip("10.0.0.2".parse().unwrap());
        let short = Duration::from_millis(200);
        tokio::time::timeout(short, a.cut()).await.unwrap();
        tokio::time::timeout(short, a.cut()).await.unwrap();
        assert!(!gate.empty(Duration::from_millis(20)).await);
        drop(a);
        assert!(gate.empty(short).await);
    }

    #[test]
    fn there_is_a_limit_for_each_address_and_for_all_together() {
        let here: SocketAddr = "10.0.0.1:8443".parse().unwrap();
        let gate = Gate::new(acl(&["10.0.0.0/8"], &[]));
        let mut all = Vec::new();
        for ip in 0..=255u8 {
            for _ in 0..MAX_CONNECTIONS_PER_IP + 2 {
                all.extend(gate.enter(IpAddr::from([10, 0, 1, ip]), here));
            }
        }
        assert_eq!(all.len(), MAX_CONNECTIONS);
        let first = all.iter().filter(|c| c.ip == all[0].ip).count();
        assert_eq!(first, MAX_CONNECTIONS_PER_IP);
        drop(all);
        assert!(gate.enter(IpAddr::from([10, 0, 1, 0]), here).is_ok());
    }
}
