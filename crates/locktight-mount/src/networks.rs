//! The addresses by which other devices can reach this Mac: in the local network and in private
//! ones (Tailscale, NetBird and others). An address that the internet can reach is never one of
//! them.

use locktight_share::acl::{parse_ip_or_cidr, rule_text};
use locktight_share::{NetworkClass, classify_ip, normalize_ip};
use serde::{Deserialize, Serialize};
use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

/// What kind of network an address belongs to. The first ones are the most useful ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Wi-Fi, Ethernet and the like.
    Lan,
    Tailscale,
    Netbird,
    /// Another private network.
    Vpn,
    /// Virtual machines and containers on this Mac, or Internet Sharing.
    Virtual,
    /// Only this Mac itself.
    ThisMac,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Address {
    /// macOS's name for the connection, such as `en0`.
    pub interface: String,
    pub kind: Kind,
    pub ip: IpAddr,
    /// How many of the first bits all addresses of this network have in common.
    pub prefix: u8,
    /// A link-local IPv6 address is only complete with the number of its connection.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub scope: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl Address {
    pub fn at(&self, port: u16) -> SocketAddr {
        match self.ip {
            IpAddr::V4(_) => SocketAddr::new(self.ip, port),
            IpAddr::V6(ip) => SocketAddrV6::new(ip, port, 0, self.scope).into(),
        }
    }

    /// The network that it is in, as a rule for the list of allowed devices.
    pub fn network(&self) -> String {
        let net = match (self.kind, self.ip) {
            // Every device has an address of its own there, and no network around it.
            (Kind::Tailscale, IpAddr::V4(_)) => "100.64.0.0/10".into(),
            (Kind::Tailscale, IpAddr::V6(_)) => "fd7a:115c:a1e0::/48".into(),
            (_, ip) => format!("{ip}/{}", self.prefix),
        };
        parse_ip_or_cidr(&net).map(rule_text).unwrap_or_default()
    }

    /// It is the same on every network, so it cannot be typed into another device.
    pub fn is_link_local(&self) -> bool {
        matches!(self.ip, IpAddr::V6(ip) if ip.is_unicast_link_local())
    }
}

/// One address as macOS lists it.
#[derive(Clone, Debug)]
struct Raw {
    name: String,
    up: bool,
    tunnel: bool,
    loopback: bool,
    ip: IpAddr,
    prefix: u8,
    scope: u32,
}

/// What this Mac has now.
pub fn addresses() -> io::Result<Vec<Address>> {
    Ok(usable(&list()?))
}

/// Connections that only macOS itself uses, such as the one for AirDrop.
const SYSTEM: [&str; 9] = [
    "awdl", "llw", "nan", "anpi", "ap", "gif", "stf", "pktap", "vmenet",
];

fn usable(all: &[Raw]) -> Vec<Address> {
    let mut out: Vec<Address> = Vec::new();
    for a in all {
        let family = a.name.trim_end_matches(|c: char| c.is_ascii_digit());
        if !a.up || SYSTEM.contains(&family) {
            continue;
        }
        let class = classify_ip(a.ip);
        let link_local = matches!(a.ip, IpAddr::V6(ip) if ip.is_unicast_link_local());
        // Tunnels have such an address too, also the ones that macOS makes for its own services.
        if class == NetworkClass::Public || a.tunnel && link_local {
            continue;
        }
        // Internet providers give these addresses to their customers as well, and then strangers
        // are in the same network.
        if class == NetworkClass::Vpn && !a.tunnel {
            continue;
        }
        let kind = match family {
            _ if a.loopback => Kind::ThisMac,
            _ if a.tunnel => tunnel_kind(all, &a.name),
            // ZeroTier.
            "feth" => Kind::Vpn,
            "bridge" if a.name.len() > "bridge".len() + 1 => Kind::Virtual,
            "vmnet" | "vnic" | "vboxnet" => Kind::Virtual,
            _ => Kind::Lan,
        };
        out.push(Address {
            interface: a.name.clone(),
            kind,
            ip: normalize_ip(a.ip),
            prefix: a.prefix,
            scope: if link_local { a.scope } else { 0 },
        });
    }
    // IPv4 first: that is what people can type.
    out.sort_by_key(|a| {
        (
            a.kind,
            by_number(&a.interface),
            a.ip.is_ipv6(),
            a.is_link_local(),
        )
    });
    out.dedup_by_key(|a| (a.interface.clone(), a.ip));
    out
}

/// `en7` comes before `en10`.
fn by_number(interface: &str) -> (String, u32) {
    let family = interface.trim_end_matches(|c: char| c.is_ascii_digit());
    let number = interface[family.len()..].parse().unwrap_or(0);
    (family.to_string(), number)
}

fn tunnel_kind(all: &[Raw], name: &str) -> Kind {
    let tailscale =
        |a: &Raw| a.name == name && a.ip.is_ipv6() && classify_ip(a.ip) == NetworkClass::Vpn;
    if all.iter().any(tailscale) {
        Kind::Tailscale
    } else if name == "utun100" || name.starts_with("wt") {
        // What NetBird calls its connection, unless it was told to use another name.
        Kind::Netbird
    } else {
        Kind::Vpn
    }
}

/// The addresses that sharing uses. `only`: names of connections; without any it is every one that
/// other devices can come in by.
pub fn chosen<'a>(all: &'a [Address], only: &[String]) -> Vec<&'a Address> {
    let wanted = |a: &&Address| match only {
        [] => !matches!(a.kind, Kind::Virtual | Kind::ThisMac),
        _ => only.contains(&a.interface),
    };
    all.iter().filter(wanted).collect()
}

fn list() -> io::Result<Vec<Raw>> {
    let mut first: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: fills in a list that is freed below.
    if unsafe { libc::getifaddrs(&mut first) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = Vec::new();
    let mut at = first;
    while !at.is_null() {
        // SAFETY: an entry of the list, which is not changed while it is read.
        let a = unsafe { &*at };
        at = a.ifa_next;
        // SAFETY: both are null or addresses that belong to the list.
        let (ip, mask) = unsafe { (address(a.ifa_addr), address(a.ifa_netmask)) };
        let Some((ip, scope)) = ip else {
            continue;
        };
        let has = |flag: i32| a.ifa_flags & flag as u32 != 0;
        out.push(Raw {
            // SAFETY: a name that ends with NUL.
            name: (unsafe { CStr::from_ptr(a.ifa_name) })
                .to_string_lossy()
                .into(),
            up: has(libc::IFF_UP) && has(libc::IFF_RUNNING),
            tunnel: has(libc::IFF_POINTOPOINT),
            loopback: has(libc::IFF_LOOPBACK),
            ip,
            prefix: match mask {
                Some((IpAddr::V4(m), _)) => u32::from(m).leading_ones() as u8,
                Some((IpAddr::V6(m), _)) => u128::from(m).leading_ones() as u8,
                None if ip.is_ipv4() => 32,
                None => 128,
            },
            scope,
        });
    }
    // SAFETY: the list from above, which nothing refers to any more.
    unsafe { libc::freeifaddrs(first) };
    Ok(out)
}

/// The address, and which connection it belongs to if it is link-local.
///
/// # Safety
/// `a` is null or a socket address of the size that its family has.
unsafe fn address(a: *const libc::sockaddr) -> Option<(IpAddr, u32)> {
    if a.is_null() {
        return None;
    }
    // SAFETY: the caller says so. A netmask can be shorter than its struct, and then it says that.
    unsafe {
        let len = usize::from((*a).sa_len);
        match i32::from((*a).sa_family) {
            libc::AF_INET => {
                let mut whole: libc::sockaddr_in = std::mem::zeroed();
                let n = len.min(size_of_val(&whole));
                std::ptr::copy_nonoverlapping(a.cast::<u8>(), (&raw mut whole).cast(), n);
                Some((
                    Ipv4Addr::from(u32::from_be(whole.sin_addr.s_addr)).into(),
                    0,
                ))
            }
            libc::AF_INET6 => {
                let mut whole: libc::sockaddr_in6 = std::mem::zeroed();
                let n = len.min(size_of_val(&whole));
                std::ptr::copy_nonoverlapping(a.cast::<u8>(), (&raw mut whole).cast(), n);
                let mut ip = whole.sin6_addr.s6_addr;
                let mut scope = whole.sin6_scope_id;
                // Inside macOS the number of the connection is a part of the address itself.
                if ip[0] == 0xfe && ip[1] & 0xc0 == 0x80 {
                    let inside = u32::from(u16::from_be_bytes([ip[2], ip[3]]));
                    (ip[2], ip[3]) = (0, 0);
                    scope = if scope == 0 { inside } else { scope };
                }
                Some((Ipv6Addr::from(ip).into(), scope))
            }
            _ => None,
        }
    }
}

/// The name by which other devices in the local network find this Mac, such as `my-mac.local`.
pub fn host_name() -> Option<String> {
    let name = sys::local_host_name()?;
    (!name.is_empty()).then(|| format!("{name}.local"))
}

mod sys {
    use std::ffi::{CStr, c_char, c_void};

    #[link(name = "SystemConfiguration", kind = "framework")]
    unsafe extern "C" {
        fn SCDynamicStoreCopyLocalHostName(store: *const c_void) -> *const c_void;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringGetCString(s: *const c_void, to: *mut c_char, len: isize, encoding: u32) -> u8;
        fn CFRelease(o: *const c_void);
    }

    pub fn local_host_name() -> Option<String> {
        const UTF8: u32 = 0x0800_0100;
        let mut buf = [0 as c_char; 256];
        // SAFETY: the string is released once. The buffer is as long as it says, and ends with NUL
        // if the call succeeded.
        unsafe {
            let s = SCDynamicStoreCopyLocalHostName(std::ptr::null());
            if s.is_null() {
                return None;
            }
            let ok = CFStringGetCString(s, buf.as_mut_ptr(), buf.len() as isize, UTF8);
            CFRelease(s);
            (ok != 0).then(|| CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(name: &str, ip: &str) -> Raw {
        Raw {
            name: name.into(),
            up: true,
            tunnel: name.starts_with("utun") || name.starts_with("wt"),
            loopback: name == "lo0",
            ip: ip.parse().unwrap(),
            prefix: 24,
            scope: if ip.starts_with("fe80") { 7 } else { 0 },
        }
    }

    fn found(all: &[Raw]) -> Vec<(String, Kind, String)> {
        let one = |a: Address| (a.interface, a.kind, a.ip.to_string());
        usable(all).into_iter().map(one).collect()
    }

    fn a(name: &str, kind: Kind, ip: &str) -> (String, Kind, String) {
        (name.into(), kind, ip.into())
    }

    #[test]
    fn only_local_and_private_networks_are_used() {
        // As on a Mac with Wi-Fi, a cable, containers and NetBird.
        let mac = [
            raw("lo0", "127.0.0.1"),
            raw("lo0", "::1"),
            raw("lo0", "fe80::1"),
            raw("en0", "fe80::1:1"),
            raw("en0", "fd12:3456:789a::12"),
            raw("en0", "192.168.1.20"),
            raw("awdl0", "fe80::3:1"),
            raw("llw0", "fe80::3:1"),
            raw("nan0", "fe80::4:1"),
            raw("bridge100", "192.168.64.1"),
            raw("utun0", "fe80::5:1"),
            raw("utun100", "100.80.2.9"),
            raw("utun100", "fe80::6:1"),
            raw("en7", "2001:db8::10"),
            raw("en7", "192.168.2.5"),
            raw("en7", "fe80::2:1"),
        ];
        let want = [
            a("en0", Kind::Lan, "192.168.1.20"),
            a("en0", Kind::Lan, "fd12:3456:789a::12"),
            a("en0", Kind::Lan, "fe80::1:1"),
            a("en7", Kind::Lan, "192.168.2.5"),
            a("en7", Kind::Lan, "fe80::2:1"),
            a("utun100", Kind::Netbird, "100.80.2.9"),
            a("bridge100", Kind::Virtual, "192.168.64.1"),
            a("lo0", Kind::ThisMac, "127.0.0.1"),
            a("lo0", Kind::ThisMac, "::1"),
            a("lo0", Kind::ThisMac, "fe80::1"),
        ];
        assert_eq!(found(&mac), want);

        // Without a choice: what other devices can come in by.
        let all = usable(&mac);
        let of = |only: &[&str]| -> Vec<String> {
            let only: Vec<String> = only.iter().map(|s| s.to_string()).collect();
            let used = chosen(&all, &only).into_iter();
            used.map(|a| a.at(8443).to_string()).collect()
        };
        assert_eq!(
            of(&[]),
            [
                "192.168.1.20:8443",
                "[fd12:3456:789a::12]:8443",
                "[fe80::1:1%7]:8443",
                "192.168.2.5:8443",
                "[fe80::2:1%7]:8443",
                "100.80.2.9:8443",
            ]
        );
        assert_eq!(of(&["utun100"]), ["100.80.2.9:8443"]);
        assert_eq!(of(&["bridge100"]), ["192.168.64.1:8443"]);
        // What is chosen may not be there now.
        assert_eq!(of(&["en9"]), Vec::<String>::new());
    }

    #[test]
    fn other_private_networks_are_told_apart() {
        let all = [
            raw("utun4", "100.70.12.5"),
            raw("utun4", "fd7a:115c:a1e0::5"),
            raw("utun5", "10.8.0.2"),
            raw("wt0", "100.90.1.1"),
            raw("feth2417", "10.144.17.5"),
            raw("en10", "192.168.1.4"),
            raw("en9", "169.254.10.1"),
        ];
        let want = [
            a("en9", Kind::Lan, "169.254.10.1"),
            a("en10", Kind::Lan, "192.168.1.4"),
            a("utun4", Kind::Tailscale, "100.70.12.5"),
            a("utun4", Kind::Tailscale, "fd7a:115c:a1e0::5"),
            a("wt0", Kind::Netbird, "100.90.1.1"),
            a("feth2417", Kind::Vpn, "10.144.17.5"),
            a("utun5", Kind::Vpn, "10.8.0.2"),
        ];
        assert_eq!(found(&all), want);
    }

    #[test]
    fn a_network_can_be_allowed_as_a_whole() {
        let mut all = [
            raw("en0", "192.168.1.20"),
            raw("en0", "fd12:3456:789a:1::12"),
            raw("utun4", "100.70.12.5"),
            raw("utun4", "fd7a:115c:a1e0::5"),
            raw("wt0", "100.90.1.1"),
            raw("utun5", "10.8.0.2"),
        ];
        for (n, prefix) in [24, 64, 32, 128, 16, 32].into_iter().enumerate() {
            all[n].prefix = prefix;
        }
        let rules: Vec<_> = usable(&all).iter().map(Address::network).collect();
        let want = [
            "192.168.1.0/24",
            "fd12:3456:789a:1::/64",
            // macOS says that these two have a network with nobody else in it.
            "100.64.0.0/10",
            "fd7a:115c:a1e0::/48",
            "100.90.0.0/16",
            // Nobody can tell what else is there.
            "10.8.0.2",
        ];
        assert_eq!(rules, want);
        for r in &rules {
            assert_eq!(locktight_share::acl::rule_to_allow(r).unwrap(), *r);
        }
    }

    #[test]
    fn an_address_of_an_internet_provider_is_not_private() {
        // The same range as Tailscale's, but strangers are in this network.
        assert_eq!(found(&[raw("en0", "100.64.7.7")]), []);
        assert_eq!(found(&[raw("en0", "93.184.216.34")]), []);
        let mut off = raw("en0", "192.168.1.4");
        off.up = false;
        assert_eq!(found(&[off]), []);
    }

    #[test]
    fn this_mac_has_its_own_address() {
        let all = addresses().unwrap();
        let own = all.iter().find(|a| a.ip == IpAddr::from([127, 0, 0, 1]));
        let own = own.unwrap();
        assert_eq!((own.interface.as_str(), own.kind), ("lo0", Kind::ThisMac));
        assert_eq!(own.prefix, 8);
        for a in &all {
            assert_ne!(classify_ip(a.ip), NetworkClass::Public);
            assert_eq!(a.scope != 0, a.is_link_local(), "{a:?}");
        }
        // Each of them can be used: this only takes the port and gives it back.
        for a in all.iter().filter(|a| a.kind == Kind::ThisMac) {
            std::net::TcpListener::bind(a.at(0)).unwrap();
        }
    }

    #[test]
    fn the_mac_has_a_name() {
        if let Some(n) = host_name() {
            assert!(n.ends_with(".local") && n.len() > 6, "{n}");
        }
    }
}
