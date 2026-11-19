//! Routing and firewall of the client.
//!
//! The official client installs the routes of the network map and manages
//! the firewall rules of the peers. The exit node is a peer that routes
//! every address, so the default route points to it.

use std::io::Write;
use std::net::Ipv4Addr;
use crate::proc::{Command, Stdio};

/// The routes of the network map: the network and the peer that routes it.
pub type Routes = Vec<(String, String)>;

/// The table where the routes of the exit node go.
///
/// The default route of the host can not be replaced by the exit node: the
/// traffic of the client itself (the STUN requests, the signal messages and
/// the encrypted packets of the tunnel) has to leave the host directly. The
/// official client puts the exit node in a table of its own and reaches it
/// with a rule that skips the traffic marked by the client.
pub const ROUTE_TABLE: u32 = 220;

/// The mark of the traffic that does not go through the tunnel.
///
/// The packets that the kernel sends through the interface carry it, and
/// the traffic of the client itself carries it too, so the rule that points
/// to the table of the exit node does not catch them.
pub const FW_MARK: u32 = 0x1bd00;

/// The priority of the rule that points to the table of the exit node.
///
/// It goes before the rules of the other clients of the host, so the exit
/// node of this client is the first one that is tried.
pub const RULE_PRIORITY: u32 = 106;

/// The peer that acts as an exit node, if any.
///
/// The management server marks it with the route `0.0.0.0/0`. Every peer
/// that routes the network is a candidate, so the one that is connected
/// first is used: the others may be behind a NAT that does not forward
/// the traffic.
pub fn exit_node_peer<'a>(
    routes: &'a Routes,
    connected: &std::collections::HashSet<String>,
) -> Option<&'a str> {
    routes
        .iter()
        .filter(|(network, _)| network == "0.0.0.0/0")
        .find(|(_, peer)| connected.contains(peer))
        .or_else(|| {
            routes
                .iter()
                .find(|(network, _)| network == "0.0.0.0/0")
        })
        .map(|(_, peer)| peer.as_str())
}

/// Installs a route through the tunnel.
///
/// The gateway is the overlay address of the peer that routes the network.
pub fn add_route(
    iface: &str,
    network: &str,
    gateway: Ipv4Addr,
    metric: u32,
) -> Result<(), String> {
    let (addr, prefix) = match network.split_once('/') {
        Some((a, p)) => (a.to_string(), p.parse::<u8>().unwrap_or(32)),
        None => (network.to_string(), 32),
    };
    let addr: Ipv4Addr = addr
        .parse()
        .map_err(|_| format!("route: invalid address {}", network))?;
    // The route is added with the "ip route add" command, which needs the
    // privileges the client already has.
    let out = Command::new("ip")
        .args([
            "route",
            "replace",
            &format!("{}/{}", addr, prefix),
            "dev",
            iface,
            "via",
            &gateway.to_string(),
        ])
        .args(["metric", &metric.to_string()])
        .stdout(Stdio::Null)
        .stderr(Stdio::Piped)
        .output()
        .map_err(|e| format!("route: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "route {} via {}: {}",
            network,
            gateway,
            String::from_utf8_lossy(&out.stderr).trim_ascii()
        ));
    }
    Ok(())
}

/// Adds the route of a single address of the network.
///
/// The kernel installs the routes of the allowed IPs of the peers, but only
/// when there is no more specific route already. When another client of the
/// same network is running in the host, the /16 of the network is taken and
/// the peers would be reached through the wrong interface, so the routes of
/// the peers are added explicitly.
pub fn add_host_route(iface: &str, addr: Ipv4Addr) -> Result<(), String> {
    let out = Command::new("ip")
        .args([
            "route",
            "replace",
            &format!("{}/32", addr),
            "dev",
            iface,
            "scope",
            "link",
        ])
        .stdout(Stdio::Null)
        .stderr(Stdio::Piped)
        .output()
        .map_err(|e| format!("route: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "route {}: {}",
            addr,
            String::from_utf8_lossy(&out.stderr).trim_ascii()
        ));
    }
    Ok(())
}

/// Adds a route to a table of its own.
pub fn add_route_to_table(
    iface: &str,
    network: &str,
    gateway: Ipv4Addr,
    metric: u32,
    table: u32,
) -> Result<(), String> {
    let out = Command::new("ip")
        .args([
            "route",
            "replace",
            network,
            "dev",
            iface,
            "via",
            &gateway.to_string(),
            "metric",
            &metric.to_string(),
            "table",
            &table.to_string(),
        ])
        .stdout(Stdio::Null)
        .stderr(Stdio::Piped)
        .output()
        .map_err(|e| format!("route: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "route {} table {}: {}",
            network,
            table,
            String::from_utf8_lossy(&out.stderr).trim_ascii()
        ));
    }
    Ok(())
}

/// Adds the rule that sends the traffic to the table of the exit node.
///
/// The traffic marked by the client skips the rule, so it leaves the host
/// directly. The rule is sent through netlink directly: busybox `ip`
/// (alpine, openwrt) cannot express the inverted match.
pub fn add_rule(mark: u32, table: u32, priority: u32) -> Result<(), String> {
    crate::netlink::add_policy_rule(mark, table, priority).map_err(|e| format!("rule: {}", e))
}

/// Removes the rule that points to the table of the exit node.
pub fn remove_rule(mark: u32, table: u32, priority: u32) {
    let _ = crate::netlink::del_policy_rule(mark, table, priority);
}

/// Removes the routes of a table.
pub fn flush_table(table: u32) {
    let _ = Command::new("ip")
        .args(["route", "flush", "table", &table.to_string()])
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
        .status();
}

/// Removes the routes of the interface.
pub fn flush_routes(iface: &str) {
    let _ = Command::new("ip")
        .args(["route", "flush", "dev", iface])
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
        .status();
}

/// The rules of the firewall of a peer.
pub struct FirewallRule {
    /// The direction: "in" or "out".
    pub direction: String,
    /// The protocol: "tcp", "udp" or "any".
    pub protocol: String,
    /// The port, when the rule has one.
    pub port: String,
    /// The action: "accept" or "drop".
    pub action: String,
    /// The source address, when the rule has one.
    pub source: String,
    /// The destination address, when the rule has one.
    pub destination: String,
}

/// Installs the firewall rules of the peers with nftables.
///
/// The rules go in their own table, so they can be removed at once when the
/// client goes down.
pub fn apply_firewall(rules: &[FirewallRule], iface: &str) -> Result<(), String> {
    let mut script = String::new();
    script.push_str("table inet thinnetbird {\n");
    for r in rules {
        let direction = match r.direction.as_str() {
            "in" => format!("iifname \"{}\"", iface),
            _ => format!("oifname \"{}\"", iface),
        };
        let protocol = match r.protocol.as_str() {
            "tcp" => "tcp",
            "udp" => "udp",
            _ => "",
        };
        let port = if r.port.is_empty() {
            String::new()
        } else {
            format!(" dport {}", r.port)
        };
        let source = if r.source.is_empty() {
            String::new()
        } else {
            format!(" ip saddr {}", r.source)
        };
        let destination = if r.destination.is_empty() {
            String::new()
        } else {
            format!(" ip daddr {}", r.destination)
        };
        let action = if r.action == "drop" { "drop" } else { "accept" };
        let proto = if r.protocol == "any" {
            String::new()
        } else {
            r.protocol.clone()
        };
        script.push_str(&format!(
            "  chain forward {{ {}{}{}{} {} {} }}\n",
            direction, source, destination, if proto.is_empty() { String::new() } else { format!(" {}", proto) }, port, action
        ));
    }
    script.push_str("}\n");

    // Try nftables first.
    if Command::new("nft").arg("--version").stdout(Stdio::Null).stderr(Stdio::Null).status().is_ok() {
        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::Piped)
            .stdout(Stdio::Null)
            .stderr(Stdio::Piped)
            .spawn()
            .map_err(|e| format!("firewall: {}", e))?;
        if let Some(stdin) = child.stdin.as_mut() {
            let _ = stdin.write_all(script.as_bytes());
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("firewall: {}", e))?;
        if !out.status.success() {
            return Err(format!(
                "firewall: {}",
                String::from_utf8_lossy(&out.stderr).trim_ascii()
            ));
        }
        return Ok(());
    }

    // Fall back to iptables.
    //
    // The rules live in a chain of the client's own.  Flushing the built-in
    // FORWARD chain deletes the router's jumps (`-j forwarding_rule`,
    // `-j forward`) and, because its policy is DROP, that leaves the whole LAN
    // without internet while the router itself keeps working.
    if Command::new("iptables").arg("--version").stdout(Stdio::Null).stderr(Stdio::Null).status().is_ok() {
        let _ = Command::new("iptables").args(["-N", CHAIN]).status();
        let _ = Command::new("iptables").args(["-F", CHAIN]).status();
        let present = Command::new("iptables")
            .args(["-C", "FORWARD", "-j", CHAIN])
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !present {
            let _ = Command::new("iptables")
                .args(["-I", "FORWARD", "1", "-j", CHAIN])
                .status();
        }
        for r in rules {
            let mut args: Vec<&str> = Vec::new();
            args.push("-A");
            args.push(CHAIN);
            let iface_match = match r.direction.as_str() {
                "in" => "-i",
                _ => "-o",
            };
            args.push(iface_match);
            args.push(iface);
            if !r.protocol.is_empty() && r.protocol != "any" {
                args.push("-p");
                args.push(&r.protocol);
            }
            if !r.source.is_empty() {
                args.push("-s");
                args.push(&r.source);
            }
            if !r.destination.is_empty() {
                args.push("-d");
                args.push(&r.destination);
            }
            if !r.port.is_empty() {
                args.push("--dport");
                args.push(&r.port);
            }
            let target = if r.action == "drop" { "DROP" } else { "ACCEPT" };
            args.push("-j");
            args.push(target);
            let _ = Command::new("iptables").args(&args).status();
        }
        return Ok(());
    }

    // Neither is available: skip with a warning.
    eprintln!("firewall: neither nft nor iptables is available, skipping");
    Ok(())
}

/// The chain that holds the rules of the tunnel in the iptables fallback.
pub const CHAIN: &str = "TNB_FORWARD";

/// Removes the firewall rules of the client.
///
/// Only what the client created itself.  A blanket `iptables -F FORWARD` was
/// here, and on a router it is destructive: measured on the AX12, one client
/// disconnect left the **whole LAN without internet**, because that flush
/// removed the vendor's jumps (`-j forwarding_rule`, `-j forward`) from
/// FORWARD, whose policy is DROP, and the router's own traffic kept working.
/// The ACCEPT rules of the tunnel interface are left alone on purpose: they
/// name an interface that no longer exists once the client stops.
pub fn flush_firewall() {
    if Command::new("nft").arg("--version").stdout(Stdio::Null).stderr(Stdio::Null).status().is_ok() {
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", "thinnetbird"])
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .status();
    }
    if Command::new("iptables").arg("--version").stdout(Stdio::Null).stderr(Stdio::Null).status().is_ok() {
        let _ = Command::new("iptables")
            .args(["-D", "FORWARD", "-j", CHAIN])
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .status();
        let _ = Command::new("iptables")
            .args(["-F", CHAIN])
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .status();
        let _ = Command::new("iptables")
            .args(["-X", CHAIN])
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .status();
    }
}

/// Installs an IPv6 route through the tunnel.
pub fn add_route6(
    iface: &str,
    network: &str,
    gateway: std::net::Ipv6Addr,
    metric: u32,
) -> Result<(), String> {
    let out = Command::new("ip")
        .args([
            "-6",
            "route",
            "replace",
            network,
            "dev",
            iface,
            "via",
            &gateway.to_string(),
        ])
        .args(["metric", &metric.to_string()])
        .stdout(Stdio::Null)
        .stderr(Stdio::Piped)
        .output()
        .map_err(|e| format!("route6: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "route6 {} via {}: {}",
            network,
            gateway,
            String::from_utf8_lossy(&out.stderr).trim_ascii()
        ));
    }
    Ok(())
}

/// Adds the IPv6 host route of a single address of the network.
pub fn add_host_route6(iface: &str, addr: std::net::Ipv6Addr) -> Result<(), String> {
    let out = Command::new("ip")
        .args([
            "-6",
            "route",
            "replace",
            &format!("{}/128", addr),
            "dev",
            iface,
            "scope",
            "link",
        ])
        .stdout(Stdio::Null)
        .stderr(Stdio::Piped)
        .output()
        .map_err(|e| format!("route6: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "route6 {}: {}",
            addr,
            String::from_utf8_lossy(&out.stderr).trim_ascii()
        ));
    }
    Ok(())
}
