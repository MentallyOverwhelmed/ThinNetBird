//! Network monitor: the underlay default route and the addresses that carry it.
//!
//! Replica of `client/internal/networkmonitor`: it reads the underlay default
//! next hop of each family (with the mark of the control plane, so an exit node
//! does not hide the physical default), records the addresses of the default
//! interfaces and classifies how they moved. The client renegotiates instead of
//! tearing the tunnel down.
//!
//! ThinNetBird starts it only when `-N`/`--network-monitor` is on: the official
//! enables it by default on Windows and macOS, and leaves it off on Linux and
//! FreeBSD, which is the platform this client runs on.

use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::Duration;

use crate::firewall::FW_MARK;
use crate::thread::Stop;

/// The debounce of the official monitor (`debounceTime`).
pub const DEBOUNCE: Duration = Duration::from_secs(2);
/// How often the snapshot is compared for a change.
const POLL: Duration = Duration::from_millis(1000);

/// The default next hop of one address family: the interface and its gateway.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Nexthop {
    pub ifindex: u32,
    pub ifname: String,
    /// The gateway, or `None` for an on-link default.
    pub gateway: Option<IpAddr>,
}

/// The underlay snapshot: the default next hop of each family and the unicast
/// addresses of the default interfaces.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct NextHops {
    pub v4: Option<Nexthop>,
    pub v6: Option<Nexthop>,
    /// The addresses of the default interfaces, sorted, without link-local ones.
    pub addrs: Vec<IpAddr>,
}

impl NextHops {
    /// Whether the snapshot has a default route in any family.
    pub fn has_default(&self) -> bool {
        self.v4.is_some() || self.v6.is_some()
    }
}

/// How the underlay default route moved (`ChangeKind` of the official monitor).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum ChangeKind {
    /// The default next hops are the same as before, as after a route flap.
    None,
    /// The interface and gateway stayed, but the addresses changed.
    Address,
    /// The same interface, another gateway.
    Gateway,
    /// The default route moved to another interface.
    Interface,
    /// No default route is left at all.
    Offline,
    /// The system woke up from sleep during the change.
    Wake,
    /// The underlay could not be read after the event.
    Unknown,
}

impl ChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeKind::None => "none",
            ChangeKind::Address => "address",
            ChangeKind::Gateway => "gateway",
            ChangeKind::Interface => "interface",
            ChangeKind::Offline => "offline",
            ChangeKind::Wake => "wake",
            ChangeKind::Unknown => "unknown",
        }
    }
}

/// One debounced underlay change.
#[derive(Clone, Debug)]
pub struct Change {
    pub kind: ChangeKind,
    pub before: NextHops,
    pub after: NextHops,
}

/// The name of an interface by index.
fn ifname(index: u32) -> String {
    // `libc::c_char` and not `i8`: on ARM and aarch64 the C `char` is
    // unsigned, so the buffer has to be `*mut u8` there to match the
    // signature of `if_indextoname`.
    let mut buf = [0 as libc::c_char; libc::IF_NAMESIZE];
    let p = unsafe { libc::if_indextoname(index, buf.as_mut_ptr()) };
    if p.is_null() {
        return String::new();
    }
    unsafe { std::ffi::CStr::from_ptr(p) }
        .to_string_lossy()
        .into_owned()
}

/// The default next hop of one family, resolved the way the control plane sees
/// it (with `FW_MARK`), or `None` when the family has no default route.
fn next_hop(family: u8, probe: &[u8], v4: bool) -> io::Result<Option<Nexthop>> {
    let (index, gw) = match crate::netlink::default_next_hop(family, probe, FW_MARK)? {
        Some(v) => v,
        None => return Ok(None),
    };
    let gateway = gw.and_then(|b| match (v4, b.len()) {
        (true, 4) => Some(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))),
        (false, 16) => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&b);
            Some(IpAddr::V6(Ipv6Addr::from(a)))
        }
        _ => None,
    });
    Ok(Some(Nexthop {
        ifindex: index,
        ifname: ifname(index),
        gateway,
    }))
}

/// An IPv4-mapped IPv6 address as its IPv4 form, the way the official unmaps.
fn unmap(ip: Ipv6Addr) -> IpAddr {
    match ip.to_ipv4() {
        Some(v4) => IpAddr::V4(v4),
        None => IpAddr::V6(ip),
    }
}

fn is_link_local(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_link_local(),
        IpAddr::V6(a) => a.segments()[0] & 0xffc0 == 0xfe80,
    }
}

/// The unicast addresses of the default interfaces, sorted and without
/// link-local ones (`defaultInterfaceAddrs`).
fn default_addrs(v4: &Option<Nexthop>, v6: &Option<Nexthop>) -> Vec<IpAddr> {
    let mut names: Vec<String> = Vec::new();
    for n in [v4, v6].into_iter().flatten() {
        if !names.contains(&n.ifname) {
            names.push(n.ifname.clone());
        }
    }
    let mut set = BTreeSet::new();
    for (name, ip) in crate::ice::interface_addresses() {
        if !names.contains(&name) {
            continue;
        }
        let ip = match ip {
            IpAddr::V6(a) => unmap(a),
            other => other,
        };
        if ip.is_loopback() || is_link_local(&ip) {
            continue;
        }
        set.insert(ip);
    }
    set.into_iter().collect()
}

/// Reads the current underlay snapshot.
pub fn read_snapshot() -> io::Result<NextHops> {
    let v4 = next_hop(libc::AF_INET as u8, &[0, 0, 0, 1], true)?;
    // `::2`: any address that only the default route covers, as the official
    // uses (`netip.AddrFrom16([16]byte{15: 2})`).
    let v6 = next_hop(
        libc::AF_INET6 as u8,
        &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        false,
    )?;
    let addrs = default_addrs(&v4, &v6);
    Ok(NextHops { v4, v6, addrs })
}

/// Reports the strongest change across both families; an address change counts
/// only when the next hops did not move (`classify`).
pub fn classify(before: &NextHops, after: &NextHops) -> ChangeKind {
    let kind = classify_family(&before.v4, &after.v4).max(classify_family(&before.v6, &after.v6));
    if kind == ChangeKind::None && before.addrs != after.addrs {
        return ChangeKind::Address;
    }
    kind
}

/// Classifies a change, reporting a snapshot without any default route as
/// `Offline` (`kindOf`).
pub fn kind_of(before: &NextHops, after: &NextHops) -> ChangeKind {
    if !after.has_default() {
        return ChangeKind::Offline;
    }
    classify(before, after)
}

fn classify_family(before: &Option<Nexthop>, after: &Option<Nexthop>) -> ChangeKind {
    match (before, after) {
        (None, None) => ChangeKind::None,
        (Some(_), None) | (None, Some(_)) => ChangeKind::Interface,
        (Some(b), Some(a)) => {
            if b.ifindex != a.ifindex {
                ChangeKind::Interface
            } else if b.gateway != a.gateway {
                ChangeKind::Gateway
            } else {
                ChangeKind::None
            }
        }
    }
}

/// Starts the monitor thread and returns the channel of the changes it finds.
///
/// The thread exits when `stop` is tripped (the client is going down).
pub fn spawn(stop: Arc<Stop>) -> Receiver<Change> {
    let (tx, rx) = mpsc::channel();
    crate::thread::spawn_named("tnb-netmon", move || {
        let baseline = read_snapshot().unwrap_or_default();
        if crate::debug::on("NETMON") {
            eprintln!("netmon: baseline v4={:?} v6={:?}", baseline.v4, baseline.v6);
        }
        monitor_loop(baseline, &tx, &stop);
    });
    rx
}

fn monitor_loop(mut baseline: NextHops, tx: &Sender<Change>, stop: &Stop) {
    loop {
        stop.sleep(POLL);
        if stop.tripped() {
            return;
        }
        // A failed lookup says nothing about the network: it is reported as
        // `Unknown` and the baseline stays.
        let after = match read_snapshot() {
            Ok(s) => s,
            Err(_) => {
                if tx
                    .send(Change {
                        kind: ChangeKind::Unknown,
                        before: baseline.clone(),
                        after: baseline.clone(),
                    })
                    .is_err()
                {
                    return;
                }
                continue;
            }
        };
        if crate::debug::on("NETMON") {
            eprintln!(
                "netmon: poll v4={:?} v6={:?} addrs={:?} kind={:?}",
                after.v4,
                after.v6,
                after.addrs,
                kind_of(&baseline, &after)
            );
        }
        if kind_of(&baseline, &after) == ChangeKind::None {
            baseline = after;
            continue;
        }

        // Debounce: wait for the change to settle, then classify again.
        stop.sleep(DEBOUNCE);
        let settled = read_snapshot().unwrap_or(after);
        let kind = kind_of(&baseline, &settled);
        if kind == ChangeKind::None {
            baseline = settled;
            continue;
        }
        if tx
            .send(Change {
                kind,
                before: baseline.clone(),
                after: settled.clone(),
            })
            .is_err()
        {
            return;
        }
        // An offline spell keeps the baseline: the next change is measured
        // against the network before the loss.
        if kind != ChangeKind::Offline {
            baseline = settled;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nh(index: u32, name: &str, gw: &str) -> Option<Nexthop> {
        Some(Nexthop {
            ifindex: index,
            ifname: name.to_string(),
            gateway: gw.parse().ok(),
        })
    }

    #[test]
    fn the_monitor_ends_with_the_client() {
        let stop = Stop::new();
        let changes = spawn(stop.clone());
        stop.trip();
        let end = changes.recv_timeout(Duration::from_secs(5));
        assert!(matches!(end, Err(mpsc::RecvTimeoutError::Disconnected)));
    }

    #[test]
    fn no_default_is_offline() {
        let before = NextHops {
            v4: nh(2, "eth0", "192.168.1.1"),
            ..Default::default()
        };
        let after = NextHops::default();
        assert_eq!(kind_of(&before, &after), ChangeKind::Offline);
    }

    #[test]
    fn another_interface_is_an_interface_change() {
        let before = NextHops {
            v4: nh(2, "wlan0", "192.168.1.1"),
            ..Default::default()
        };
        let after = NextHops {
            v4: nh(3, "eth0", "10.0.0.1"),
            ..Default::default()
        };
        assert_eq!(classify(&before, &after), ChangeKind::Interface);
    }

    #[test]
    fn the_same_interface_with_another_gateway_is_a_gateway_change() {
        let before = NextHops {
            v4: nh(2, "wlan0", "192.168.1.1"),
            ..Default::default()
        };
        let after = NextHops {
            v4: nh(2, "wlan0", "192.168.1.254"),
            ..Default::default()
        };
        assert_eq!(classify(&before, &after), ChangeKind::Gateway);
    }

    #[test]
    fn the_same_next_hops_with_another_address_is_an_address_change() {
        let mut before = NextHops {
            v4: nh(2, "wlan0", "192.168.1.1"),
            ..Default::default()
        };
        let mut after = before.clone();
        before.addrs = vec!["192.168.1.10".parse().unwrap()];
        after.addrs = vec!["192.168.1.20".parse().unwrap()];
        assert_eq!(classify(&before, &after), ChangeKind::Address);
    }

    #[test]
    fn a_route_flap_with_the_same_next_hops_is_none() {
        let before = NextHops {
            v4: nh(2, "wlan0", "192.168.1.1"),
            v6: nh(2, "wlan0", "fe80::1"),
            ..Default::default()
        };
        assert_eq!(classify(&before, &before.clone()), ChangeKind::None);
    }

    #[test]
    fn the_strongest_family_wins() {
        // IPv4 keeps the same gateway, IPv6 moves to another interface.
        let before = NextHops {
            v4: nh(2, "wlan0", "192.168.1.1"),
            v6: nh(2, "wlan0", "fe80::1"),
            ..Default::default()
        };
        let after = NextHops {
            v4: nh(2, "wlan0", "192.168.1.254"),
            v6: nh(3, "eth0", "fe80::2"),
            ..Default::default()
        };
        assert_eq!(classify(&before, &after), ChangeKind::Interface);
    }
}
