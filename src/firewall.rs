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

/// The ID of the routing table of the tunnel (`NetbirdVPNTableID`).
///
/// The default route of the host can not be replaced by the one of the tunnel:
/// the traffic of the client itself (the STUN requests, the signal messages and
/// the encrypted packets of the tunnel) has to leave the host directly. The
/// official client puts the routes of the tunnel in a table of its own and
/// reaches it with a rule that skips the traffic marked by the client.
pub const ROUTE_TABLE: u32 = 0x1BD0; // 7120, the official NetbirdVPNTableID

/// The name of the table, for `/etc/iproute2/rt_tables`.
pub const ROUTE_TABLE_NAME: &str = "netbird";

/// The file that maps the names of the routing tables to their ids.
const RT_TABLES: &str = "/etc/iproute2/rt_tables";

/// The mark of the traffic that does not go through the tunnel.
///
/// The packets that the kernel sends through the interface carry it, and
/// the traffic of the client itself carries it too, so the rule that points
/// to the table of the tunnel does not catch them.
pub const FW_MARK: u32 = 0x1bd00;

/// The priority of the rules that give `main` precedence.
///
/// They suppress the default route of `main` (`suppress_prefixlength 0`), so a
/// specific route of the host (the LAN, the subnets) is used before the table
/// of the tunnel, and everything else falls through to it.
pub const RULE_PRIORITY_MAIN: u32 = 105;

/// The priority of the rules that point to the table of the tunnel.
///
/// They go before the rules of the other clients of the host, so the tunnel of
/// this client is the first one that is tried.
pub const RULE_PRIORITY: u32 = 110;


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

/// Adds a route of the network map to the table of the tunnel.
///
/// The route goes through the interface of the tunnel without a gateway: the
/// kernel picks the peer among the allowed IPs. This is how the official
/// client installs every route of the network (`AddVPNRoute`): the routes of
/// the subnets and the default route of the exit node live in the table of the
/// tunnel, and the rules of `setup_routing` send the traffic there.
pub fn add_vpn_route(iface: &str, network: &str, family6: bool) -> Result<(), String> {
    let table = ROUTE_TABLE.to_string();
    let mut args: Vec<&str> = Vec::new();
    if family6 {
        args.push("-6");
    }
    args.push("route");
    args.push("replace");
    args.push(network);
    args.push("dev");
    args.push(iface);
    args.push("table");
    args.push(&table);
    let out = Command::new("ip")
        .args(&args)
        .stdout(Stdio::Null)
        .stderr(Stdio::Piped)
        .output()
        .map_err(|e| format!("route: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "route {} table {}: {}",
            network,
            ROUTE_TABLE,
            String::from_utf8_lossy(&out.stderr).trim_ascii()
        ));
    }
    Ok(())
}

/// Removes a route of the network from the table of the tunnel.
///
/// The counterpart of `add_vpn_route`, used when the map changes the chosen
/// exit node and the default route of the old one has to go away.
pub fn del_vpn_route(iface: &str, network: &str, family6: bool) -> Result<(), String> {
    let table = ROUTE_TABLE.to_string();
    let mut args: Vec<&str> = Vec::new();
    if family6 {
        args.push("-6");
    }
    args.push("route");
    args.push("del");
    args.push(network);
    args.push("dev");
    args.push(iface);
    args.push("table");
    args.push(&table);
    let out = Command::new("ip")
        .args(&args)
        .stdout(Stdio::Null)
        .stderr(Stdio::Piped)
        .output()
        .map_err(|e| format!("route: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "route {} table {}: {}",
            network,
            ROUTE_TABLE,
            String::from_utf8_lossy(&out.stderr).trim_ascii()
        ));
    }
    Ok(())
}

/// Blackholes the IPv6 traffic when the peer has no address of the overlay.
///
/// The official client installs `unreachable ::/0` in the table of the tunnel
/// when it gets the default IPv4 route and the interface has no IPv6, so the
/// IPv6 traffic does not leave the host without the tunnel.
pub fn add_unreachable_v6() -> Result<(), String> {
    let table = ROUTE_TABLE.to_string();
    let out = Command::new("ip")
        .args(["-6", "route", "replace", "unreachable", "::/0", "table", &table])
        .stdout(Stdio::Null)
        .stderr(Stdio::Piped)
        .output()
        .map_err(|e| format!("route: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "unreachable ::/0 table {}: {}",
            ROUTE_TABLE,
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

/// Builds a rule that gives the specific routes of `main` precedence.
fn main_rule(family: u8) -> crate::netlink::Rule {
    crate::netlink::Rule {
        family,
        table: crate::netlink::RT_TABLE_MAIN,
        priority: RULE_PRIORITY_MAIN,
        fwmark: None,
        suppress_prefixlen: Some(0),
        invert: false,
    }
}

/// Builds the rule that sends the unmarked traffic to the table of the tunnel.
fn vpn_rule(family: u8) -> crate::netlink::Rule {
    crate::netlink::Rule {
        family,
        table: ROUTE_TABLE,
        priority: RULE_PRIORITY,
        fwmark: Some(FW_MARK),
        suppress_prefixlen: None,
        invert: true,
    }
}

/// Installs the routing of the tunnel, as the official client does.
///
/// Four rules, one per address family and kind: the two of `main` give the
/// specific routes of the host precedence over the tunnel, and the two of the
/// tunnel send the rest to it, skipping the traffic that carries the mark of
/// the client. The name of the table is added to `rt_tables` (so `ip rule`
/// prints it instead of the number) and the sysctls that the marked traffic
/// needs are set.
pub fn setup_routing(iface: &str) {
    for family in [crate::netlink::AF_INET_RULE, crate::netlink::AF_INET6_RULE] {
        if let Err(e) = crate::netlink::add_rule(&main_rule(family)) {
            eprintln!("  routing: rule of main: {}", e);
        }
        if let Err(e) = crate::netlink::add_rule(&vpn_rule(family)) {
            eprintln!("  routing: rule of the tunnel: {}", e);
        }
    }
    add_table_name();
    setup_sysctls(iface);
}

/// Removes the routes and the rules of the tunnel and restores the sysctls.
pub fn cleanup_routing() {
    for family in [crate::netlink::AF_INET_RULE, crate::netlink::AF_INET6_RULE] {
        let _ = crate::netlink::del_rule(&vpn_rule(family));
        let _ = crate::netlink::del_rule(&main_rule(family));
    }
    flush_table(ROUTE_TABLE);
    restore_sysctls();
}

/// Adds `7120 netbird` to `/etc/iproute2/rt_tables` when it is missing.
fn add_table_name() {
    let content = match std::fs::read_to_string(RT_TABLES) {
        Ok(c) => c,
        Err(_) => return,
    };
    let id = ROUTE_TABLE.to_string();
    for line in content.lines() {
        if line.split_whitespace().next() == Some(id.as_str()) {
            // The id is already taken. With our name it is fine; with another
            // one the routes would be printed after it, and the official
            // client refuses to continue.
            return;
        }
    }
    if let Ok(mut file) = std::fs::OpenOptions::new().append(true).open(RT_TABLES) {
        let _ = file.write_all(format!("\n{}\t{}\n", ROUTE_TABLE, ROUTE_TABLE_NAME).as_bytes());
    }
}

/// The sysctls that were changed, with their previous value, to restore them
/// when the client stops.
static SAVED_SYSCTLS: std::sync::Mutex<Vec<(String, i32)>> = std::sync::Mutex::new(Vec::new());

/// Reads the value of a sysctl.
fn sysctl_get(key: &str) -> Option<i32> {
    let path = format!("/proc/sys/{}", key.replace('.', "/"));
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Writes the value of a sysctl.
fn sysctl_write(key: &str, value: i32) {
    let path = format!("/proc/sys/{}", key.replace('.', "/"));
    let _ = std::fs::write(path, value.to_string());
}

/// Sets a sysctl and remembers its previous value.
///
/// With `only_if_one`, the value is only changed when it is exactly 1: the
/// loose reverse path filter (`rp_filter 2`) replaces the strict mode but not a
/// disabled one (0).
fn sysctl_remember(saved: &mut Vec<(String, i32)>, key: &str, value: i32, only_if_one: bool) {
    let current = match sysctl_get(key) {
        Some(v) => v,
        None => return,
    };
    saved.push((key.to_string(), current));
    if current == value || (only_if_one && current != 1) {
        return;
    }
    sysctl_write(key, value);
}

/// Sets the sysctls that the marked traffic of the tunnel needs.
///
/// The mark of the packets has to validate the reverse path filter, or the
/// answers of the peers are dropped.
fn setup_sysctls(iface: &str) {
    let mut saved: Vec<(String, i32)> = Vec::new();
    sysctl_remember(&mut saved, "net.ipv4.conf.all.src_valid_mark", 1, false);
    sysctl_remember(&mut saved, "net.ipv4.conf.all.rp_filter", 2, true);
    if let Ok(entries) = std::fs::read_dir("/proc/sys/net/ipv4/conf") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            // The loopback and the interface of the tunnel are left alone.
            if name == "lo" || name == iface {
                continue;
            }
            sysctl_remember(
                &mut saved,
                &format!("net.ipv4.conf.{}.rp_filter", name),
                2,
                true,
            );
        }
    }
    if let Ok(mut guard) = SAVED_SYSCTLS.lock() {
        *guard = saved;
    }
}

/// Restores the sysctls that `setup_sysctls` changed.
fn restore_sysctls() {
    let saved = match SAVED_SYSCTLS.lock() {
        Ok(mut guard) => std::mem::take(&mut *guard),
        Err(_) => return,
    };
    restore_saved_sysctls(&saved);
}

/// The sysctls that this process changed, with their previous value.
///
/// Read after the tunnel is up, to write the record that the next start uses
/// to undo a dirty shutdown.
pub fn saved_sysctls() -> Vec<(String, i32)> {
    match SAVED_SYSCTLS.lock() {
        Ok(guard) => guard.clone(),
        Err(_) => Vec::new(),
    }
}

/// Restores a recorded set of sysctls.
///
/// `restore_sysctls` calls it with the list of this process; the start of the
/// client calls it with the list of a previous run, read from the host-state
/// record.
pub fn restore_saved_sysctls(saved: &[(String, i32)]) {
    for (key, value) in saved {
        sysctl_write(key, *value);
    }
}

/// Removes the routes of a table, in both address families.
pub fn flush_table(table: u32) {
    let t = table.to_string();
    let _ = Command::new("ip")
        .args(["route", "flush", "table", &t])
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
        .status();
    let _ = Command::new("ip")
        .args(["-6", "route", "flush", "table", &t])
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
        .status();
}

/// Removes the routes of the interface, in both address families.
pub fn flush_routes(iface: &str) {
    let _ = Command::new("ip")
        .args(["route", "flush", "dev", iface])
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
        .status();
    let _ = Command::new("ip")
        .args(["-6", "route", "flush", "dev", iface])
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
        .status();
}

/// The rules of the firewall of a peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallRule {
    /// The direction: "in" or "out".
    pub direction: String,
    /// The protocol: "tcp", "udp", "icmp" or "any".
    pub protocol: String,
    /// The port or the range (`1000-2000`), when the rule has one.
    pub port: String,
    /// The action: "accept" or "drop".
    pub action: String,
    /// The addresses of the peers that the rule names, all of one family.
    /// Without any the rule is for every peer.
    pub peers: Vec<String>,
    /// The destination address, when the rule has one.
    pub destination: String,
}

impl FirewallRule {
    /// The family of the addresses of the rule: IPv6 or IPv4, if it has any.
    fn is_v6(&self) -> Option<bool> {
        self.peers
            .first()
            .or(Some(&self.destination).filter(|d| !d.is_empty()))
            .map(|a| a.contains(':'))
    }
}

/// The rules of the two chains of the client.
pub struct FirewallRules {
    /// The traffic that the host forwards from or to the tunnel. What no rule
    /// names is left to the host.
    pub forward: Vec<FirewallRule>,
    /// The traffic of the tunnel that ends in the host. What no rule accepts
    /// is dropped.
    pub input: Vec<FirewallRule>,
}

/// The rules of a chain without repetitions, the ones that drop first.
fn ordered(rules: &[FirewallRule]) -> Vec<&FirewallRule> {
    let mut unique = unique_rules(rules);
    unique.sort_by_key(|r| r.action != "drop");
    unique
}

/// The match and the verdict of a rule in the syntax of nftables.
fn nft_rule(r: &FirewallRule) -> String {
    let mut out = String::new();
    let family = if r.is_v6() == Some(true) { "ip6" } else { "ip" };
    match r.peers.len() {
        0 => {}
        1 => out.push_str(&format!("{} saddr {} ", family, r.peers[0])),
        _ => out.push_str(&format!("{} saddr {{ {} }} ", family, r.peers.join(", "))),
    }
    if !r.destination.is_empty() {
        out.push_str(&format!("{} daddr {} ", family, r.destination));
    }
    // The protocols go by number: nft looks the names up in `/etc/protocols`,
    // which a small system may not have.
    match (r.protocol.as_str(), r.port.as_str()) {
        ("tcp", "") => out.push_str("meta l4proto 6 "),
        ("udp", "") => out.push_str("meta l4proto 17 "),
        ("tcp" | "udp", port) => out.push_str(&format!("{} dport {} ", r.protocol, port)),
        ("icmp", _) => match r.is_v6() {
            Some(true) => out.push_str("meta l4proto 58 "),
            Some(false) => out.push_str("meta l4proto 1 "),
            None => out.push_str("meta l4proto { 1, 58 } "),
        },
        _ => {}
    }
    out.push_str(if r.action == "drop" { "drop" } else { "accept" });
    out
}

/// The nftables script of the table of the client.
///
/// The table is replaced in the same transaction, so there is no moment
/// without rules between two maps.
fn nft_script(rules: &FirewallRules, iface: &str) -> String {
    let mut script = String::from(
        "table inet thinnetbird\ndelete table inet thinnetbird\ntable inet thinnetbird {\n",
    );
    // Base chains: the hook and the priority make the kernel consult them, as
    // the official client does.
    script.push_str("  chain forward {\n");
    script.push_str("    type filter hook forward priority filter; policy accept;\n");
    script.push_str(&format!(
        "    iifname \"{}\" ct state established,related accept\n",
        iface
    ));
    for r in ordered(&rules.forward) {
        let side = if r.direction == "in" { "iifname" } else { "oifname" };
        script.push_str(&format!("    {} \"{}\" {}\n", side, iface, nft_rule(r)));
    }
    script.push_str("  }\n  chain input {\n");
    script.push_str("    type filter hook input priority filter; policy accept;\n");
    script.push_str(&format!("    iifname != \"{}\" accept\n", iface));
    script.push_str("    ct state established,related accept\n");
    for r in ordered(&rules.input) {
        script.push_str(&format!("    {}\n", nft_rule(r)));
    }
    script.push_str("    drop\n  }\n}\n");
    script
}

/// The match of a rule in the syntax of iptables.
fn iptables_match(r: &FirewallRule, v6: bool) -> String {
    let mut out = String::new();
    if !r.peers.is_empty() {
        out.push_str(&format!(" -s {}", r.peers.join(",")));
    }
    if !r.destination.is_empty() {
        out.push_str(&format!(" -d {}", r.destination));
    }
    match r.protocol.as_str() {
        "tcp" | "udp" => {
            out.push_str(&format!(" -p {}", r.protocol));
            if !r.port.is_empty() {
                out.push_str(&format!(" --dport {}", r.port.replace('-', ":")));
            }
        }
        "icmp" => out.push_str(if v6 { " -p ipv6-icmp" } else { " -p icmp" }),
        _ => {}
    }
    out
}

/// The script of `iptables-restore`, or of `ip6tables-restore`, that fills the
/// chains of the client in one step.
///
/// What the input chain accepts goes back to the INPUT of the host, so the
/// rules of the host still apply to it. The IPv6 forwarding is only narrowed,
/// never opened.
fn iptables_script(rules: &FirewallRules, iface: &str, v6: bool) -> String {
    let mut script = format!("*filter\n:{} - [0:0]\n:{} - [0:0]\n", CHAIN, INPUT_CHAIN);
    let established = "-m conntrack --ctstate ESTABLISHED,RELATED";
    script.push_str(&format!("-A {} -i {} {} -j ACCEPT\n", CHAIN, iface, established));
    for r in ordered(&rules.forward) {
        let drop = r.action == "drop";
        if r.is_v6().unwrap_or(v6) != v6 || (v6 && !drop) {
            continue;
        }
        script.push_str(&format!(
            "-A {} {} {}{} -j {}\n",
            CHAIN,
            if r.direction == "in" { "-i" } else { "-o" },
            iface,
            iptables_match(r, v6),
            if drop { "DROP" } else { "ACCEPT" }
        ));
    }
    script.push_str(&format!("-A {} ! -i {} -j RETURN\n", INPUT_CHAIN, iface));
    script.push_str(&format!("-A {} {} -j RETURN\n", INPUT_CHAIN, established));
    for r in ordered(&rules.input) {
        if r.is_v6().unwrap_or(v6) != v6 {
            continue;
        }
        script.push_str(&format!(
            "-A {}{} -j {}\n",
            INPUT_CHAIN,
            iptables_match(r, v6),
            if r.action == "drop" { "DROP" } else { "RETURN" }
        ));
    }
    script.push_str(&format!("-A {} -j DROP\nCOMMIT\n", INPUT_CHAIN));
    script
}

/// Installs the firewall rules of the peers.
///
/// The rules go in a table of their own (or in chains of their own with
/// iptables), so they can be removed at once when the client goes down. They
/// name the interface, which does not have to exist yet: they are applied
/// before it comes up.
pub fn apply_firewall(rules: &FirewallRules, iface: &str) -> Result<(), String> {
    let mut failure = String::from("neither nft nor iptables is available");
    if nft_available() {
        match run_nft_script(&nft_script(rules, iface)) {
            Ok(()) => return Ok(()),
            Err(e) => failure = e,
        }
    }
    if iptables_available() {
        apply_iptables("iptables", rules, iface, false)?;
        // Without IPv6 in the kernel there is nothing to filter.
        if std::path::Path::new("/proc/net/if_inet6").exists() {
            apply_iptables("ip6tables", rules, iface, true)?;
        }
        return Ok(());
    }
    Err(failure)
}

/// Fills the chains of the client and hooks them into the ones of the host.
///
/// The rules live in chains of the client's own.  Flushing the built-in
/// FORWARD chain deletes the router's jumps (`-j forwarding_rule`,
/// `-j forward`) and, because its policy is DROP, that leaves the whole LAN
/// without internet while the router itself keeps working.
fn apply_iptables(tool: &str, rules: &FirewallRules, iface: &str, v6: bool) -> Result<(), String> {
    restore_iptables(tool, &iptables_script(rules, iface, v6))?;
    for (hook, chain) in HOOKS {
        hook_iptables(tool, "filter", hook, chain)?;
    }
    Ok(())
}

/// Fills the chains that a script of `iptables-restore` names, in one step for
/// each table.
fn restore_iptables(tool: &str, script: &str) -> Result<(), String> {
    let restore = format!("{}-restore", tool);
    // The old versions do not know `-w`.
    run_script(&restore, &["-w", "-n"], script).or_else(|_| run_script(&restore, &["-n"], script))
}

/// Makes a chain of the host jump to one of the client, before its own rules.
fn hook_iptables(tool: &str, table: &str, hook: &str, chain: &str) -> Result<(), String> {
    if !run_quiet(tool, &["-w", "-t", table, "-C", hook, "-j", chain])
        && !run_quiet(tool, &["-w", "-t", table, "-I", hook, "1", "-j", chain])
    {
        return Err(format!("{}: could not hook {} into {}", tool, chain, hook));
    }
    Ok(())
}

/// Runs a command without its output and tells whether it succeeded.
fn run_quiet(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn unique_rules(rules: &[FirewallRule]) -> Vec<&FirewallRule> {
    let mut unique = Vec::new();
    for r in rules {
        if !unique.contains(&r) {
            unique.push(r);
        }
    }
    unique
}

/// The chain that holds the forwarding rules in the iptables fallback.
pub const CHAIN: &str = "TNB_FORWARD";

/// The chain that holds the input rules in the iptables fallback.
const INPUT_CHAIN: &str = "TNB_INPUT";

/// The chains of the host and the ones of the client that they jump to.
const HOOKS: [(&str, &str); 2] = [("FORWARD", CHAIN), ("INPUT", INPUT_CHAIN)];

/// Removes the firewall rules of the client.
///
/// Only what the client created itself.  A blanket `iptables -F FORWARD` was
/// here, and on a router it is destructive: measured on the AX12, one client
/// disconnect left the **whole LAN without internet**, because that flush
/// removed the vendor's jumps (`-j forwarding_rule`, `-j forward`) from
/// FORWARD, whose policy is DROP, and the router's own traffic kept working.
pub fn flush_firewall() {
    if nft_available() {
        run_quiet("nft", &["delete", "table", "inet", "thinnetbird"]);
    }
    for tool in ["iptables", "ip6tables"] {
        for (hook, chain) in HOOKS {
            run_quiet(tool, &["-w", "-D", hook, "-j", chain]);
            run_quiet(tool, &["-w", "-F", chain]);
            run_quiet(tool, &["-w", "-X", chain]);
        }
    }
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

/// The nftables table of the redirect of the port 53 of the DNS.
pub const DNS_NAT_TABLE: &str = "thinnetbird_dns";

/// The iptables chain of the redirect of the port 53 of the DNS.
pub const DNS_NAT_CHAIN: &str = "TNB_DNS_OUTPUT";

/// The port that the DNS of the system uses and that is redirected.
const DNS_PORT: u16 = 53;

/// Redirects the traffic of the port 53 of an address to the port of the
/// resolver of the client, in UDP and TCP.
///
/// The `resolv.conf` and the managers of the system always point to the
/// port 53, so a resolver that listens in another port is only reachable
/// through this rule. The official client does the same (`AddOutputDNAT`,
/// called from `service_listener.go` when the port is not 53).
pub fn add_output_dnat(local: Ipv4Addr, port: u16) -> Result<(), String> {
    let addr = local.to_string();
    let target = format!("{}:{}", local, port);
    let script = format!(
        "table ip {} {{\n  chain output {{\n    type nat hook output priority -100;\n    \
         ip daddr {} udp dport {} dnat to {}\n    ip daddr {} tcp dport {} dnat to {}\n  \
         }}\n}}\n",
        DNS_NAT_TABLE, addr, DNS_PORT, target, addr, DNS_PORT, target
    );

    // The nftables table is deleted first: a second run (an update of the
    // map, a restart) has to work and must not pile up rules.
    if nft_available() {
        let _ = Command::new("nft")
            .args(["delete", "table", "ip", DNS_NAT_TABLE])
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .status();
        return run_nft_script(&script).map_err(|e| format!("dns dnat: {}", e));
    }

    if iptables_available() {
        let _ = Command::new("iptables")
            .args(["-w", "-t", "nat", "-N", DNS_NAT_CHAIN])
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .status();
        let _ = Command::new("iptables")
            .args(["-w", "-t", "nat", "-F", DNS_NAT_CHAIN])
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .status();
        let jumped = Command::new("iptables")
            .args(["-w", "-t", "nat", "-C", "OUTPUT", "-j", DNS_NAT_CHAIN])
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !jumped {
            let _ = Command::new("iptables")
                .args(["-w", "-t", "nat", "-I", "OUTPUT", "1", "-j", DNS_NAT_CHAIN])
                .stdout(Stdio::Null)
                .stderr(Stdio::Null)
                .status();
        }
        for proto in ["udp", "tcp"] {
            let dport = DNS_PORT.to_string();
            let _ = Command::new("iptables")
                .args([
                    "-w", "-t", "nat", "-A", DNS_NAT_CHAIN, "-p", proto, "--dport", dport.as_str(),
                    "-d", addr.as_str(), "-j", "DNAT", "--to-destination", target.as_str(),
                ])
                .stdout(Stdio::Null)
                .stderr(Stdio::Null)
                .status();
        }
        return Ok(());
    }

    Err("neither nft nor iptables is available for the dnat of the DNS".to_string())
}

/// Removes the redirect of the port 53 of the DNS.
pub fn remove_output_dnat() -> Result<(), String> {
    if nft_available() {
        let _ = Command::new("nft")
            .args(["delete", "table", "ip", DNS_NAT_TABLE])
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .status();
    }
    if iptables_available() {
        let _ = Command::new("iptables")
            .args(["-w", "-t", "nat", "-D", "OUTPUT", "-j", DNS_NAT_CHAIN])
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .status();
        let _ = Command::new("iptables")
            .args(["-w", "-t", "nat", "-F", DNS_NAT_CHAIN])
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .status();
        let _ = Command::new("iptables")
            .args(["-w", "-t", "nat", "-X", DNS_NAT_CHAIN])
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .status();
    }
    Ok(())
}

/// Whether `nft` is in the system.
fn nft_available() -> bool {
    Command::new("nft")
        .arg("--version")
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
        .status()
        .is_ok()
}

/// Whether `iptables` is in the system.
fn iptables_available() -> bool {
    Command::new("iptables")
        .arg("--version")
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
        .status()
        .is_ok()
}

// ---------------------------------------------------------------------------
// Router role (server routes): forwarding, masquerade and route ACLs.
//
// A route whose `Peer` is our own public key is a network that we route for
// the other peers: the client has to enable the forwarding of the kernel,
// masquerade the traffic (when the route asks for it) and filter the
// forwarded traffic with the rules of the route. This mirrors the
// `server.Router` of the official client (`client/internal/routemanager/server`
// and `client/firewall/nftables/routing_linux.go`).
// ---------------------------------------------------------------------------

/// The mark of a connection that the routing peer masquerades.
pub const FW_MARK_MASQUERADE: u32 = 0x1bd21;

/// The mark of the answer of a masqueraded connection.
pub const FW_MARK_MASQUERADE_RETURN: u32 = 0x1bd22;

/// The nftables table of the routing peer (NAT and route ACLs).
pub const ROUTER_TABLE: &str = "thinnetbird_router";

/// The iptables chain of the ACLs of the routed networks.
const ROUTER_CHAIN: &str = "TNB_ROUTER";

/// The iptables chain that marks the connections to masquerade.
const ROUTER_MARK_CHAIN: &str = "TNB_ROUTER_MARK";

/// The iptables chain of the masquerade of the routed traffic.
const ROUTER_NAT_CHAIN: &str = "TNB_ROUTER_NAT";

/// The iptables chain of the redirect to the forwarder of the DNS.
const ROUTER_DNS_CHAIN: &str = "TNB_ROUTER_DNS";

/// The tables and the chains of the host that jump to the NAT of the routes.
const ROUTER_NAT_HOOKS: [(&str, &str, &str); 3] = [
    ("mangle", "PREROUTING", ROUTER_MARK_CHAIN),
    ("nat", "POSTROUTING", ROUTER_NAT_CHAIN),
    ("nat", "PREROUTING", ROUTER_DNS_CHAIN),
];

/// The routing that is applied with iptables, if any.
static IPTABLES_ROUTER: std::sync::Mutex<Option<IptablesRouter>> = std::sync::Mutex::new(None);

/// A network that this peer routes for the tunnel.
#[derive(Clone)]
pub struct RouterPair {
    /// The overlay side: `0.0.0.0/0` or `::/0`.
    pub source: String,
    /// The routed network (`10.36.21.0/24`, ...).
    pub destination: String,
    /// Whether the traffic is masqueraded, so the hosts behind do not have to
    /// know the overlay.
    pub masquerade: bool,
    /// The domains of a route defined by name instead of by a network
    /// (`route.Domains`). The destination is then the nft set of the addresses
    /// the domains resolve to, not the placeholder network of the route, the
    /// way the official builds a `DomainSet` (`routeToRouterPair` in
    /// `routemanager/server/server.go`).
    pub domains: Vec<String>,
}

/// A rule of the firewall of a routed network.
#[derive(Clone)]
pub struct RouteAcl {
    /// The source ranges of the routing peers.
    pub sources: Vec<String>,
    /// The routed destination.
    pub destination: String,
    /// The protocol: "tcp", "udp" or "any".
    pub protocol: String,
    /// The destination ports, when the rule has them.
    pub ports: Vec<String>,
    /// The action: "accept" or "drop".
    pub action: String,
    /// The domains of a dynamic (DNS) rule. The destination is then the nft set
    /// of the addresses the domains resolve to, the way the official builds a
    /// `DomainSet` (`determineDestination` in `acl/manager.go`) instead of the
    /// broad prefix of the whole family.
    pub domains: Vec<String>,
}

/// The name of the nft set that holds the addresses a route's domains resolve
/// to, derived from a hash of the domains the way the official names its
/// `DomainSet` (`firewall/manager/set.go::NewDomainSet`). The same list gives
/// the same name, so the pair (the NAT) and the rules (the ACLs) of one route
/// share the set.
pub fn domain_set_name(domains: &[String]) -> String {
    let mut sorted: Vec<String> = domains
        .iter()
        .map(|d| d.trim_end_matches('.').to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    sorted.sort();
    sorted.dedup();
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for d in &sorted {
        for b in d.as_bytes() {
            hash ^= *b as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("nb-{:016x}", hash)
}

/// The name of the nft set of the addresses of one family of the domains.
fn domain_set_of(domains: &[String], v6: bool) -> String {
    format!("{}{}", domain_set_name(domains), if v6 { "_v6" } else { "_v4" })
}

/// Returns the default prefix of the family of a network.
pub fn default_prefix(network: &str) -> &'static str {
    if network.contains(':') {
        "::/0"
    } else {
        "0.0.0.0/0"
    }
}

/// The sysctls of the forwarding that were changed, with their old value.
static SAVED_FORWARDING: std::sync::Mutex<Vec<(String, i32)>> =
    std::sync::Mutex::new(Vec::new());

/// Enables the forwarding of the kernel for the routed networks.
///
/// `family6` adds the IPv6 forwarding: `accept_ra` is raised to 2 first, so
/// the routes learned by router advertisement are not lost when the
/// forwarding goes on (the official does the same,
/// `v6forwarding_linux.go`). The original values are kept to restore them.
pub fn enable_ip_forwarding(family6: bool) {
    {
        let guard = match SAVED_FORWARDING.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        if !guard.is_empty() {
            // Already enabled by a previous map.
            return;
        }
    }
    let mut saved: Vec<(String, i32)> = Vec::new();
    sysctl_remember(&mut saved, "net.ipv4.ip_forward", 1, false);
    if family6 {
        // accept_ra = 2 means "accept the router advertisements even when the
        // forwarding is on". It is set before enabling the forwarding.
        if let Ok(entries) = std::fs::read_dir("/proc/sys/net/ipv6/conf") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name == "lo" || name == "all" || name == "default" {
                    continue;
                }
                sysctl_remember(
                    &mut saved,
                    &format!("net.ipv6.conf.{}.accept_ra", name),
                    2,
                    false,
                );
            }
        }
        sysctl_remember(&mut saved, "net.ipv6.conf.all.forwarding", 1, false);
    }
    if let Ok(mut guard) = SAVED_FORWARDING.lock() {
        *guard = saved;
    }
}

/// Restores the forwarding sysctls that `enable_ip_forwarding` changed.
pub fn disable_ip_forwarding() {
    let saved = match SAVED_FORWARDING.lock() {
        Ok(mut guard) => std::mem::take(&mut *guard),
        Err(_) => return,
    };
    restore_forwarding(&saved);
}

/// The forwarding sysctls that this process changed, with their previous value.
///
/// Read after the tunnel is up, to write the record that the next start uses to
/// undo a dirty shutdown.
pub fn saved_forwarding() -> Vec<(String, i32)> {
    match SAVED_FORWARDING.lock() {
        Ok(guard) => guard.clone(),
        Err(_) => Vec::new(),
    }
}

/// Restores a recorded set of forwarding sysctls, for a previous run.
pub fn restore_forwarding(saved: &[(String, i32)]) {
    for (key, value) in saved {
        sysctl_write(key, *value);
    }
}

/// The marking rules of the masquerade of one routed network.
///
/// The official marks the new connections in a **filter** chain at the mangle
/// priority of the prerouting (`routing_linux.go:97-150`) and masquerades the
/// marked ones in the postrouting (`routing_linux.go:181-247`). The mark
/// survives from the prerouting to the postrouting, and conntrack takes care
/// of the established connections, so only new connections are marked: the
/// traffic that enters through the tunnel towards the routed network gets the
/// forward mark, and the traffic of the hosts behind it that goes back to the
/// tunnel gets the return mark.
fn nat_rule_expressions(pair: &RouterPair, iface: &str) -> String {
    let mut script = String::new();
    // A route of domains: the destination is the set of the addresses the
    // domains resolve to, in both families (a name may resolve to a v6
    // address). The v4 half is `0.0.0.0/0` and the v6 half `::/0`, as the
    // official's `ToV6NatPair` does with a `DomainSet` destination.
    if !pair.domains.is_empty() {
        let v4 = domain_set_of(&pair.domains, false);
        let v6 = domain_set_of(&pair.domains, true);
        script.push_str(&format!(
            "    iifname \"{}\" ct state new ip daddr @{} meta mark set {:#x}\n",
            iface, v4, FW_MARK_MASQUERADE
        ));
        script.push_str(&format!(
            "    iifname \"{}\" ct state new ip6 daddr @{} meta mark set {:#x}\n",
            iface, v6, FW_MARK_MASQUERADE
        ));
        script.push_str(&format!(
            "    iifname != \"{}\" ct state new ip daddr @{} meta mark set {:#x}\n",
            iface, v4, FW_MARK_MASQUERADE_RETURN
        ));
        script.push_str(&format!(
            "    iifname != \"{}\" ct state new ip6 daddr @{} meta mark set {:#x}\n",
            iface, v6, FW_MARK_MASQUERADE_RETURN
        ));
        return script;
    }
    let family = if pair.destination.contains(':') { "ip6" } else { "ip" };
    let src = &pair.source;
    let dst = &pair.destination;
    script.push_str(&format!(
        "    iifname \"{}\" ct state new {} saddr {} {} daddr {} meta mark set {:#x}\n",
        iface, family, src, family, dst, FW_MARK_MASQUERADE
    ));
    script.push_str(&format!(
        "    iifname != \"{}\" ct state new {} saddr {} {} daddr {} meta mark set {:#x}\n",
        iface, family, dst, family, src, FW_MARK_MASQUERADE_RETURN
    ));
    script
}

/// The rule of one route ACL.
///
/// The ACLs live in the chain of the routed forwarding (`netbird-rt-fwd` in
/// the official), which is reached only for the traffic that enters through
/// the tunnel, so the interface is not repeated in the rule. The source is the
/// range of the routing peers, the destination the routed network, and the
/// protocol and the ports are optional. The action is the final verdict.
fn route_acl_rule(acl: &RouteAcl) -> String {
    // A dynamic rule has no destination prefix: its destination is the set of
    // the addresses the domains resolve to, in the family of the sources of the
    // rule (the management sends one rule per family, with the sources of the
    // peers of one family).
    let dynamic = !acl.domains.is_empty();
    let family = if dynamic {
        if acl.sources.first().map(|s| s.contains(':')).unwrap_or(false) {
            "ip6"
        } else {
            "ip"
        }
    } else if acl.destination.contains(':') {
        "ip6"
    } else {
        "ip"
    };
    let mut rule = String::new();
    match acl.sources.len() {
        0 => {}
        1 => rule.push_str(&format!(" {} saddr {}", family, acl.sources[0])),
        _ => rule.push_str(&format!(" {} saddr {{ {} }}", family, acl.sources.join(", "))),
    }
    if dynamic {
        let set = domain_set_of(&acl.domains, family == "ip6");
        rule.push_str(&format!(" {} daddr @{}", family, set));
    } else if !acl.destination.is_empty() {
        rule.push_str(&format!(" {} daddr {}", family, acl.destination));
    }
    // The protocol and the ports: an empty protocol means "any", and the ports
    // only exist for TCP and UDP (the official converts them to a set). The
    // protocols go by number, as in `nft_rule`.
    match (acl.protocol.as_str(), acl.ports.as_slice()) {
        ("tcp", []) => rule.push_str(" meta l4proto 6"),
        ("udp", []) => rule.push_str(" meta l4proto 17"),
        ("tcp" | "udp", [port]) => rule.push_str(&format!(" {} dport {}", acl.protocol, port)),
        ("tcp" | "udp", ports) => {
            rule.push_str(&format!(" {} dport {{ {} }}", acl.protocol, ports.join(", ")))
        }
        ("icmp", _) if family == "ip6" => rule.push_str(" meta l4proto 58"),
        ("icmp", _) => rule.push_str(" meta l4proto 1"),
        _ => {}
    }
    let action = if acl.action == "drop" { "drop" } else { "accept" };
    format!("    {} {}\n", rule.trim_start(), action)
}

/// The routing of the networks that this peer serves, for iptables.
///
/// iptables has no sets of its own, so the addresses of the domains are kept
/// here and written into the rules.
struct IptablesRouter {
    pairs: Vec<RouterPair>,
    acls: Vec<RouteAcl>,
    iface: String,
    /// The address of the forwarder of the DNS, when it runs.
    forwarder: Option<String>,
    /// The addresses of the domains, by the name of their set.
    resolved: std::collections::HashMap<String, Vec<std::net::IpAddr>>,
}

impl IptablesRouter {
    /// Records the addresses of a set and tells whether they changed.
    fn set_resolved(&mut self, name: &str, addrs: &[std::net::IpAddr]) -> bool {
        if self.resolved.get(name).map(Vec::as_slice) == Some(addrs) {
            return false;
        }
        self.resolved.insert(name.to_string(), addrs.to_vec());
        true
    }

    /// The destinations of one family, or `None` when there are none.
    fn destinations(&self, network: &str, domains: &[String], v6: bool) -> Option<String> {
        if domains.is_empty() {
            return (network.contains(':') == v6).then(|| network.to_string());
        }
        let addrs: Vec<String> = self
            .resolved
            .get(&domain_set_name(domains))?
            .iter()
            .filter(|a| a.is_ipv6() == v6)
            .map(|a| a.to_string())
            .collect();
        (!addrs.is_empty()).then(|| addrs.join(","))
    }

    /// The rules of one route ACL.
    fn acl_rules(&self, acl: &RouteAcl, v6: bool) -> String {
        let sources: Vec<&str> = acl
            .sources
            .iter()
            .map(String::as_str)
            .filter(|s| s.contains(':') == v6)
            .collect();
        let destination = self.destinations(&acl.destination, &acl.domains, v6);
        let (false, Some(destination)) = (sources.is_empty(), destination) else {
            return String::new();
        };
        let protocol = match acl.protocol.as_str() {
            "tcp" => " -p tcp",
            "udp" => " -p udp",
            "icmp" if v6 => " -p ipv6-icmp",
            "icmp" => " -p icmp",
            _ => "",
        };
        let mut ports = vec![String::new()];
        if matches!(acl.protocol.as_str(), "tcp" | "udp") && !acl.ports.is_empty() {
            ports = acl
                .ports
                .iter()
                .map(|p| format!(" --dport {}", p.replace('-', ":")))
                .collect();
        }
        let verdict = if acl.action == "drop" { "DROP" } else { "ACCEPT" };
        ports
            .iter()
            .map(|port| {
                format!(
                    "-A {} -s {} -d {}{}{} -j {}\n",
                    ROUTER_CHAIN,
                    sources.join(","),
                    destination,
                    protocol,
                    port,
                    verdict
                )
            })
            .collect()
    }

    /// The script of the chain that decides what the tunnel may reach.
    ///
    /// The order is the one of the nftables chain: the established flows, the
    /// hairpin, the ACLs that drop, the ACLs that accept, and the rest is
    /// dropped. The answers to the tunnel are accepted too, as the FORWARD of a
    /// router often drops by default.
    fn filter_script(&self, v6: bool) -> String {
        let (chain, iface) = (ROUTER_CHAIN, &self.iface);
        let established = "-m conntrack --ctstate ESTABLISHED,RELATED";
        let mut script = format!(
            "*filter\n:{chain} - [0:0]\n\
             -A {chain} ! -i {iface} -o {iface} {established} -j ACCEPT\n\
             -A {chain} ! -i {iface} -j RETURN\n\
             -A {chain} {established} -j ACCEPT\n\
             -A {chain} -o {iface} -j DROP\n"
        );
        for acl in self.acls.iter().filter(|a| a.action == "drop") {
            script.push_str(&self.acl_rules(acl, v6));
        }
        for acl in self.acls.iter().filter(|a| a.action != "drop") {
            script.push_str(&self.acl_rules(acl, v6));
        }
        script.push_str(&format!("-A {chain} -j DROP\nCOMMIT\n"));
        script
    }

    /// The script of the chains of the masquerade and of the forwarder.
    fn nat_script(&self, v6: bool) -> String {
        let iface = &self.iface;
        let mut script = format!("*mangle\n:{} - [0:0]\n", ROUTER_MARK_CHAIN);
        let new = "-m conntrack --ctstate NEW";
        for pair in self.pairs.iter().filter(|p| p.masquerade) {
            let Some(network) = self.destinations(&pair.destination, &pair.domains, v6) else {
                continue;
            };
            let overlay = if v6 { "::/0" } else { "0.0.0.0/0" };
            script.push_str(&format!(
                "-A {} -i {} {} -s {} -d {} -j MARK --set-mark {:#x}\n",
                ROUTER_MARK_CHAIN, iface, new, overlay, network, FW_MARK_MASQUERADE
            ));
            script.push_str(&format!(
                "-A {} ! -i {} {} -s {} -d {} -j MARK --set-mark {:#x}\n",
                ROUTER_MARK_CHAIN, iface, new, network, overlay, FW_MARK_MASQUERADE_RETURN
            ));
        }
        script.push_str(&format!(
            "COMMIT\n*nat\n:{} - [0:0]\n:{} - [0:0]\n",
            ROUTER_NAT_CHAIN, ROUTER_DNS_CHAIN
        ));
        script.push_str(&format!(
            "-A {} ! -o lo -m mark --mark {:#x} -j MASQUERADE\n",
            ROUTER_NAT_CHAIN, FW_MARK_MASQUERADE
        ));
        script.push_str(&format!(
            "-A {} -o {} -m mark --mark {:#x} -j MASQUERADE\n",
            ROUTER_NAT_CHAIN, iface, FW_MARK_MASQUERADE_RETURN
        ));
        if let Some(local) = self.forwarder.as_ref().filter(|_| !v6) {
            for protocol in ["udp", "tcp"] {
                script.push_str(&format!(
                    "-A {} -i {} -d {} -p {} --dport {} -j DNAT --to-destination {}:{}\n",
                    ROUTER_DNS_CHAIN,
                    iface,
                    local,
                    protocol,
                    crate::dns::FORWARDER_CLIENT_PORT,
                    local,
                    crate::dns::forwarder_server_port()
                ));
            }
        }
        script.push_str("COMMIT\n");
        script
    }

    /// Fills the chains and hooks them into the ones of the host. The filter
    /// goes first, so nothing is forwarded that it does not allow.
    fn apply(&self) -> Result<(), String> {
        self.apply_family("iptables", false)?;
        if std::path::Path::new("/proc/net/if_inet6").exists() {
            self.apply_family("ip6tables", true)?;
        }
        Ok(())
    }

    fn apply_family(&self, tool: &str, v6: bool) -> Result<(), String> {
        restore_iptables(tool, &self.filter_script(v6))?;
        hook_iptables(tool, "filter", "FORWARD", ROUTER_CHAIN)?;
        let nat = restore_iptables(tool, &self.nat_script(v6)).and_then(|()| {
            ROUTER_NAT_HOOKS
                .iter()
                .try_for_each(|(table, hook, chain)| hook_iptables(tool, table, hook, chain))
        });
        match nat {
            // Many kernels have no NAT for IPv6: the routes work without it.
            Err(e) if v6 => {
                if self.pairs.iter().any(|p| p.masquerade && p.destination.contains(':')) {
                    eprintln!("  router: no masquerade for IPv6: {}", e);
                }
                Ok(())
            }
            other => other,
        }
    }
}

/// Removes the chains of the routing with iptables.
fn remove_iptables_router() {
    for tool in ["iptables", "ip6tables"] {
        for (table, hook, chain) in
            ROUTER_NAT_HOOKS.into_iter().chain([("filter", "FORWARD", ROUTER_CHAIN)])
        {
            run_quiet(tool, &["-w", "-t", table, "-D", hook, "-j", chain]);
            run_quiet(tool, &["-w", "-t", table, "-F", chain]);
            run_quiet(tool, &["-w", "-t", table, "-X", chain]);
        }
    }
}

/// Applies the routing of the networks that this peer serves.
///
/// It enables the forwarding, installs the masquerade of the routes that ask
/// for it and the ACLs of the routed networks, all in a table of its own so it
/// can be removed at once. The shape mirrors the official firewall: a mangle
/// tables marks, a nat postrouting masquerades, a chain of routed forwarding
/// holds the ACLs and is reached from a forward filter that drops whatever the
/// tunnel sends and the ACLs do not accept. The table is rebuilt on every call,
/// so an update of the map replaces the previous state.
pub fn apply_router(
    pairs: &[RouterPair],
    acls: &[RouteAcl],
    iface: &str,
    family6: bool,
    forwarder: Option<&str>,
) -> Result<(), String> {
    let mut result = Err("neither nft nor iptables is available for the router".to_string());
    if nft_available() {
        result = run_nft_script(&router_script(pairs, acls, iface, family6, forwarder));
        if result.is_ok() {
            let had_iptables = IPTABLES_ROUTER
                .lock()
                .map(|mut current| current.take().is_some())
                .unwrap_or(false);
            if had_iptables {
                remove_iptables_router();
            }
        }
    }
    if result.is_err() && iptables_available() {
        let mut current = IPTABLES_ROUTER.lock().map_err(|e| e.to_string())?;
        let router = IptablesRouter {
            pairs: pairs.to_vec(),
            acls: acls.to_vec(),
            iface: iface.to_string(),
            forwarder: forwarder.map(str::to_string),
            resolved: current.take().map(|r| r.resolved).unwrap_or_default(),
        };
        result = router.apply();
        if result.is_ok() {
            *current = Some(router);
            drop(current);
            remove_nft_router();
        } else {
            remove_iptables_router();
        }
    }
    // The networks are only opened once their rules are in place.
    match &result {
        Ok(()) if !pairs.is_empty() => enable_ip_forwarding(family6),
        Ok(()) => {}
        Err(_) => disable_ip_forwarding(),
    }
    result
}

/// The nftables script of the table of the routing peer, which is replaced in
/// the same transaction.
fn router_script(
    pairs: &[RouterPair],
    acls: &[RouteAcl],
    iface: &str,
    family6: bool,
    forwarder: Option<&str>,
) -> String {
    let masq: Vec<&RouterPair> = pairs.iter().filter(|p| p.masquerade).collect();
    let mut script = String::new();
    script.push_str(&format!(
        "table inet {0}\ndelete table inet {0}\ntable inet {0} {{\n",
        ROUTER_TABLE
    ));

    // The sets of the addresses that the domains of the routes resolve to: the
    // forwarder fills them as it answers, and the NAT and the ACLs of the
    // domains point at them, the way the official names and fills a
    // `DomainSet`. One set per family, because a name may resolve to both.
    let mut domain_sets: Vec<String> = Vec::new();
    for pair in pairs {
        if !pair.domains.is_empty() {
            let name = domain_set_name(&pair.domains);
            if !domain_sets.contains(&name) {
                domain_sets.push(name);
            }
        }
    }
    for acl in acls {
        if !acl.domains.is_empty() {
            let name = domain_set_name(&acl.domains);
            if !domain_sets.contains(&name) {
                domain_sets.push(name);
            }
        }
    }
    for name in &domain_sets {
        script.push_str(&format!(
            "  set {}_v4 {{\n    type ipv4_addr\n    flags interval\n  }}\n",
            name
        ));
        if family6 {
            script.push_str(&format!(
                "  set {}_v6 {{\n    type ipv6_addr\n    flags interval\n  }}\n",
                name
            ));
        }
    }

    // The redirect of the DNS of the routed domains: the peers send their
    // queries to the overlay address of this peer at the port that the clients
    // use, and the firewall moves them to the port the forwarder listens on.
    // The official keeps the two in different ports so the client and the
    // server side of the feature never collide (`AddInboundDNAT`).
    if let Some(local) = forwarder {
        let server_port = crate::dns::forwarder_server_port();
        script.push_str("  chain rt_redirect {\n    type nat hook prerouting priority dstnat; policy accept;\n");
        script.push_str(&format!(
            "    iifname \"{}\" ip daddr {} udp dport {} dnat to {}:{}\n",
            iface, local, crate::dns::FORWARDER_CLIENT_PORT, local, server_port
        ));
        script.push_str(&format!(
            "    iifname \"{}\" ip daddr {} tcp dport {} dnat to {}:{}\n",
            iface, local, crate::dns::FORWARDER_CLIENT_PORT, local, server_port
        ));
        script.push_str("  }\n");
        // The forwarder port is accepted on the input of the host, the way the
        // official opens it (`allowDNSFirewall`): the DNATed query terminates
        // in the host, not in the forwarding of the routes.
        script.push_str("  chain rt_in {\n    type filter hook input priority filter; policy accept;\n");
        script.push_str(&format!("    udp dport {} accept\n", server_port));
        script.push_str(&format!("    tcp dport {} accept\n", server_port));
        script.push_str("  }\n");
    }

    // The marking of the connections that have to be masqueraded: a filter
    // chain at the mangle priority of the prerouting, before the nat chains.
    if !masq.is_empty() {
        script.push_str("  chain mangle_prerouting {\n    type filter hook prerouting priority mangle; policy accept;\n");
        for pair in &masq {
            script.push_str(&nat_rule_expressions(pair, iface));
        }
        script.push_str("  }\n");
        // The masquerade of the marked connections, in a nat chain at the
        // source-nat priority of the postrouting.
        script.push_str("  chain routing_nat {\n    type nat hook postrouting priority 99; policy accept;\n");
        script.push_str(&format!(
            "    meta mark {:#x} oifname != \"lo\" masquerade\n",
            FW_MARK_MASQUERADE
        ));
        script.push_str(&format!(
            "    meta mark {:#x} oifname \"{}\" masquerade\n",
            FW_MARK_MASQUERADE_RETURN, iface
        ));
        script.push_str("  }\n");
    }

    // The chain of the routed forwarding: the answer of an established flow is
    // accepted first, then the hairpin (traffic that would leave through the
    // tunnel it arrived on) is dropped, and then the ACLs of the routes decide.
    // A dropped packet never creates an established flow, so the accepted
    // traffic skips the hairpin check.
    script.push_str("  chain rt_fwd {\n");
    script.push_str("    ct state established,related accept\n");
    script.push_str(&format!(
        "    iifname \"{}\" oifname \"{}\" drop\n",
        iface, iface
    ));
    for acl in acls.iter().filter(|a| a.action == "drop") {
        script.push_str(&route_acl_rule(acl));
    }
    for acl in acls.iter().filter(|a| a.action != "drop") {
        script.push_str(&route_acl_rule(acl));
    }
    script.push_str("  }\n");

    // The forward filter: the traffic of the tunnel goes through the chain of
    // the routes, and whatever it does not accept is dropped. The traffic of
    // the other interfaces is left to the policy of the host.
    script.push_str("  chain forward {\n    type filter hook forward priority filter; policy accept;\n");
    script.push_str(&format!(
        "    iifname \"{}\" jump rt_fwd\n",
        iface
    ));
    script.push_str(&format!("    iifname \"{}\" drop\n", iface));
    script.push_str("  }\n");

    script.push_str("}\n");

    script
}

/// Removes the nftables table of the router, when present.
fn remove_nft_router() {
    if nft_available() {
        let _ = Command::new("nft")
            .args(["delete", "table", "inet", ROUTER_TABLE])
            .stdout(Stdio::Null)
            .stderr(Stdio::Null)
            .status();
    }
}

/// Removes the routing of the routed networks and restores the forwarding.
pub fn teardown_router() {
    remove_nft_router();
    if let Ok(mut current) = IPTABLES_ROUTER.lock() {
        *current = None;
        remove_iptables_router();
    }
    disable_ip_forwarding();
}

/// Fills the set of the addresses that the domains of a route resolve to.
///
/// The counterpart of `UpdateSet` in the official forwarder
/// (`firewall/nftables/ipset_linux.go`): the forwarder calls it with the
/// addresses it resolved, and the NAT pair and the ACLs of the route read the
/// set. The set is rewritten whole, so a name that resolves again does not leave
/// stale addresses behind when the table is rebuilt, and both families are
/// written so a name that resolves to both is whole.
pub fn update_domain_set(name: &str, addrs: &[std::net::IpAddr]) {
    if let Ok(mut current) = IPTABLES_ROUTER.lock() {
        if let Some(router) = current.as_mut() {
            if router.set_resolved(name, addrs) {
                if let Err(e) = router.apply() {
                    eprintln!("  router: {}", e);
                }
            }
            return;
        }
    }
    if !nft_available() {
        return;
    }
    let v4: Vec<String> = addrs
        .iter()
        .filter(|a| a.is_ipv4())
        .map(|a| a.to_string())
        .collect();
    let v6: Vec<String> = addrs
        .iter()
        .filter(|a| a.is_ipv6())
        .map(|a| a.to_string())
        .collect();
    for (suffix, list) in [("_v4", &v4), ("_v6", &v6)] {
        // A family whose set is not there is not an error: the v6 set only
        // exists when the overlay speaks v6.
        let mut script = String::new();
        script.push_str(&format!("flush set inet {} {}{}\n", ROUTER_TABLE, name, suffix));
        if !list.is_empty() {
            script.push_str(&format!(
                "add element inet {} {}{} {{ {} }}\n",
                ROUTER_TABLE,
                name,
                suffix,
                list.join(", ")
            ));
        }
        let _ = run_nft_script(&script);
    }
}

/// Runs a script of nftables from the standard input.
fn run_nft_script(script: &str) -> Result<(), String> {
    run_script("nft", &["-f", "-"], script)
}

/// Runs a command that reads a script from the standard input.
fn run_script(program: &str, args: &[&str], script: &str) -> Result<(), String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::Piped)
        .stdout(Stdio::Null)
        .stderr(Stdio::Piped)
        .spawn()
        .map_err(|e| format!("{}: {}", program, e))?;
    if let Some(stdin) = child.stdin.as_mut() {
        let _ = stdin.write_all(script.as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| format!("{}: {}", program, e))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim_ascii().to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iptables_router(domains: &[&str]) -> IptablesRouter {
        let domains: Vec<String> = domains.iter().map(|d| d.to_string()).collect();
        let acl = |action: &str, ports: &[&str]| RouteAcl {
            sources: vec!["100.64.0.2/32".into(), "100.64.0.3/32".into()],
            destination: if domains.is_empty() { "10.9.0.0/24".into() } else { String::new() },
            protocol: "tcp".into(),
            ports: ports.iter().map(|p| p.to_string()).collect(),
            action: action.into(),
            domains: domains.clone(),
        };
        IptablesRouter {
            pairs: vec![RouterPair {
                source: "0.0.0.0/0".into(),
                destination: "10.9.0.0/24".into(),
                masquerade: true,
                domains: domains.clone(),
            }],
            acls: vec![acl("accept", &["80", "1000-2000"]), acl("drop", &["22"])],
            iface: "nb0".into(),
            forwarder: None,
            resolved: Default::default(),
        }
    }

    /// Without ports a rule is for every port of its protocol.
    #[test]
    fn the_route_rules_name_the_protocol_with_and_without_ports() {
        let rule = |protocol: &str, ports: &[&str], v6: bool| {
            let (source, destination) =
                if v6 { ("fd00::2/128", "fd01::/64") } else { ("100.64.0.2/32", "10.9.0.0/24") };
            let text = route_acl_rule(&RouteAcl {
                sources: vec![source.into()],
                destination: destination.into(),
                protocol: protocol.into(),
                ports: ports.iter().map(|p| p.to_string()).collect(),
                action: "accept".into(),
                domains: Vec::new(),
            });
            text.trim().split_once(&format!("daddr {} ", destination)).unwrap().1.to_string()
        };
        assert_eq!(rule("tcp", &[], false), "meta l4proto 6 accept");
        assert_eq!(rule("udp", &[], true), "meta l4proto 17 accept");
        assert_eq!(rule("tcp", &["80"], false), "tcp dport 80 accept");
        assert_eq!(rule("udp", &["53", "1000-2000"], false), "udp dport { 53, 1000-2000 } accept");
        assert_eq!(rule("icmp", &[], false), "meta l4proto 1 accept");
        assert_eq!(rule("icmp", &[], true), "meta l4proto 58 accept");
        assert_eq!(rule("", &[], false), "accept");
    }

    #[test]
    fn a_routed_network_is_filtered_and_masqueraded_with_iptables() {
        let router = iptables_router(&[]);
        let filter = router.filter_script(false);
        let rules: Vec<&str> = filter.lines().skip(6).collect();
        assert_eq!(
            rules,
            [
                "-A TNB_ROUTER -s 100.64.0.2/32,100.64.0.3/32 -d 10.9.0.0/24 -p tcp --dport 22 -j DROP",
                "-A TNB_ROUTER -s 100.64.0.2/32,100.64.0.3/32 -d 10.9.0.0/24 -p tcp --dport 80 -j ACCEPT",
                "-A TNB_ROUTER -s 100.64.0.2/32,100.64.0.3/32 -d 10.9.0.0/24 -p tcp --dport 1000:2000 -j ACCEPT",
                "-A TNB_ROUTER -j DROP",
                "COMMIT",
            ]
        );
        let nat = router.nat_script(false);
        assert!(nat.contains(
            "-A TNB_ROUTER_MARK -i nb0 -m conntrack --ctstate NEW -s 0.0.0.0/0 -d 10.9.0.0/24 -j MARK --set-mark 0x1bd21\n"
        ));
        assert!(nat.contains("-A TNB_ROUTER_NAT ! -o lo -m mark --mark 0x1bd21 -j MASQUERADE\n"));
        // The rules of IPv4 have no place in the chains of IPv6.
        assert_eq!(router.filter_script(true).lines().skip(6).next(), Some("-A TNB_ROUTER -j DROP"));
        assert!(!router.nat_script(true).contains("10.9.0.0"));
    }

    #[test]
    fn a_routed_domain_is_open_once_it_is_resolved_with_iptables() {
        let mut router = iptables_router(&["example.org"]);
        assert!(!router.filter_script(false).contains("-s 100.64"));
        router.resolved.insert(
            domain_set_name(&["example.org".to_string()]),
            vec!["192.0.2.7".parse().unwrap(), "2001:db8::7".parse().unwrap()],
        );
        assert!(router.filter_script(false).contains("-d 192.0.2.7 -p tcp --dport 80 -j ACCEPT\n"));
        assert!(router.nat_script(false).contains("-d 192.0.2.7 -j MARK"));
        assert!(router.nat_script(true).contains("-d 2001:db8::7 -j MARK"));
    }

    #[test]
    fn an_unchanged_domain_set_is_not_applied_again() {
        let mut router = iptables_router(&[]);
        let one: std::net::IpAddr = "192.0.2.7".parse().unwrap();
        let two: std::net::IpAddr = "192.0.2.8".parse().unwrap();
        assert!(router.set_resolved("nb-test", &[one]));
        assert!(!router.set_resolved("nb-test", &[one]));
        assert!(router.set_resolved("nb-test", &[one, two]));
        assert!(router.resolved["nb-test"].contains(&two));
    }

    #[test]
    fn the_table_of_the_router_is_replaced_in_one_step() {
        let script = router_script(&[], &[], "nb0", false, None);
        assert!(script.starts_with(
            "table inet thinnetbird_router\ndelete table inet thinnetbird_router\ntable inet thinnetbird_router {\n"
        ));
    }

    fn allow_all() -> FirewallRule {
        FirewallRule {
            direction: "in".to_string(),
            protocol: "any".to_string(),
            port: String::new(),
            action: "accept".to_string(),
            peers: Vec::new(),
            destination: String::new(),
        }
    }

    fn rules_of_a_host() -> FirewallRules {
        let mut web = allow_all();
        web.protocol = "tcp".to_string();
        web.port = "80".to_string();
        web.peers = vec!["100.64.0.1".to_string(), "100.64.0.2".to_string()];
        let mut ping = allow_all();
        ping.protocol = "icmp".to_string();
        ping.peers = vec!["fd00::1".to_string()];
        let mut deny = web.clone();
        deny.action = "drop".to_string();
        deny.port = "1000-2000".to_string();
        FirewallRules { forward: Vec::new(), input: vec![web, ping, deny] }
    }

    fn lines_from<'a>(script: &'a str, start: &str) -> Vec<&'a str> {
        script.lines().map(|l| l.trim_ascii()).skip_while(|l| *l != start).collect()
    }

    #[test]
    fn nft_input_accepts_the_peers_of_the_rules_and_drops_the_rest() {
        let script = nft_script(&rules_of_a_host(), "wt0");
        assert_eq!(
            lines_from(&script, "chain input {")[2..],
            [
                "iifname != \"wt0\" accept",
                "ct state established,related accept",
                "ip saddr { 100.64.0.1, 100.64.0.2 } tcp dport 1000-2000 drop",
                "ip saddr { 100.64.0.1, 100.64.0.2 } tcp dport 80 accept",
                "ip6 saddr fd00::1 meta l4proto 58 accept",
                "drop",
                "}",
                "}",
            ]
        );
    }

    #[test]
    fn iptables_input_is_split_by_family_and_ends_in_a_drop() {
        let rules = rules_of_a_host();
        let established =
            "-A TNB_INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN";
        let v4 = iptables_script(&rules, "wt0", false);
        assert_eq!(
            lines_from(&v4, "-A TNB_INPUT ! -i wt0 -j RETURN")[1..],
            [
                established,
                "-A TNB_INPUT -s 100.64.0.1,100.64.0.2 -p tcp --dport 1000:2000 -j DROP",
                "-A TNB_INPUT -s 100.64.0.1,100.64.0.2 -p tcp --dport 80 -j RETURN",
                "-A TNB_INPUT -j DROP",
                "COMMIT",
            ]
        );
        let v6 = iptables_script(&rules, "wt0", true);
        assert_eq!(
            lines_from(&v6, "-A TNB_INPUT ! -i wt0 -j RETURN")[1..],
            [
                established,
                "-A TNB_INPUT -s fd00::1 -p ipv6-icmp -j RETURN",
                "-A TNB_INPUT -j DROP",
                "COMMIT",
            ]
        );
    }

    #[test]
    fn nft_icmp_without_an_address_family_matches_ipv4_and_ipv6() {
        let mut ping = allow_all();
        ping.protocol = "icmp".to_string();
        ping.action = "drop".to_string();
        assert_eq!(nft_rule(&ping), "meta l4proto { 1, 58 } drop");
        ping.peers = vec!["100.64.0.1".to_string()];
        assert_eq!(nft_rule(&ping), "ip saddr 100.64.0.1 meta l4proto 1 drop");
        ping.peers = vec!["fd00::1".to_string()];
        assert_eq!(nft_rule(&ping), "ip6 saddr fd00::1 meta l4proto 58 drop");
    }

    #[test]
    fn duplicate_rules_are_collapsed() {
        let rules = vec![allow_all(), allow_all(), allow_all()];
        let unique = unique_rules(&rules);
        assert_eq!(unique.len(), 1);
    }

    #[test]
    fn distinct_rules_are_kept() {
        let mut drop_rule = allow_all();
        drop_rule.action = "drop".to_string();
        let rules = vec![allow_all(), drop_rule];
        let unique = unique_rules(&rules);
        assert_eq!(unique.len(), 2);
    }
}
