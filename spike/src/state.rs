//! Persistent state of the client.
//!
//! The official client runs a daemon and the command line talks to it
//! through a unix socket. A state file keeps the same information with a
//! fraction of the code, and it is what the `status` command reads when
//! the tunnel is up in another process.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// Default location of the state file.
pub const DEFAULT_PATH: &str = "/var/lib/netbird/state.conf";

/// The state of the client.
#[derive(Default, Clone, Debug)]
pub struct State {
    /// Interface of the tunnel.
    pub interface: String,
    /// Management server the client is enrolled in.
    pub management_url: String,
    /// Overlay address of this peer.
    pub overlay_ip: String,
    /// Overlay address of this peer (IPv6).
    pub overlay_ip6: String,
    /// Fully qualified domain name of this peer.
    pub fqdn: String,
    /// Public key of this peer.
    pub public_key: String,
    /// MTU of the interface.
    pub mtu: u16,
    /// WireGuard listen port.
    pub wg_port: u16,
    /// DNS servers of the network.
    pub dns_servers: Vec<String>,
    /// Relay servers of the network.
    pub relay_servers: Vec<String>,
    /// STUN servers of the network.
    pub stun_servers: Vec<String>,
    /// Signal server of the network.
    pub signal_server: String,
    /// Routes of the network map: network and the peer that routes it.
    pub routes: Vec<(String, String)>,
    /// Peers: name, overlay addresses, connection type and state.
    pub peers: Vec<PeerState>,
    /// Whether the client is connected.
    pub connected: bool,
    /// Whether the SSH server is enabled.
    pub ssh_enabled: bool,
    /// Whether the client acts as an exit node.
    pub exit_node: bool,
    /// Whether the firewall is managed by the client.
    pub firewall: bool,
    /// Whether the routes are accepted.
    pub routing: bool,
    /// Whether the port forwarding is enabled.
    pub port_forwarding: bool,
    /// Whether the relay is used.
    pub relay: bool,
    /// The log level of the daemon.
    pub log_level: String,
    /// Whether the CPU profiling is running.
    pub cpu_profile: bool,
    /// Whether the sync response is kept in memory.
    pub persistence: bool,
    /// The networks the user selected.
    pub selected_networks: Vec<String>,
    /// The networks of the map, for the `networks` command.
    pub networks: Vec<NetworkEntry>,
    /// The profiles of the client.
    pub profiles: Vec<String>,
    /// The service options.
    pub service_disable_networks: bool,
    pub service_disable_profiles: bool,
    pub service_disable_update_settings: bool,
    pub service_enable_capture: bool,
    pub service_json_socket: String,
}

/// The state of a peer.
#[derive(Default, Clone, Debug)]
pub struct PeerState {
    /// Name of the peer.
    pub name: String,
    /// Overlay addresses of the peer.
    pub ips: Vec<String>,
    /// Connection type: P2P or Relayed.
    pub connection: String,
    /// Whether the peer is reachable.
    pub connected: bool,
    /// Round trip time in milliseconds.
    pub latency_ms: u64,
}

/// One network of the map, for the `networks` command.
///
/// The official daemon answers `ListNetworks` with the routes it holds; here
/// the client writes them to the state file and the command reads them, so a
/// `networks list` of another process sees the same list.
#[derive(Default, Clone, Debug)]
pub struct NetworkEntry {
    /// The NetID of the route: the identifier of `select`/`deselect`.
    pub id: String,
    /// The network: a CIDR, or two CIDRs for a merged v4/v6 exit pair.
    pub network: String,
    /// The domains of a route defined by domains.
    pub domains: Vec<String>,
    /// The addresses the domains resolved to, with their domain.
    pub resolved: Vec<(String, Vec<String>)>,
    /// Whether the route is selected. Recomputed from the selector file when
    /// it is listed; kept here so the state file is self-describing.
    pub selected: bool,
    /// Whether the entry is the v6 half of an exit pair: it is not listed.
    pub hidden: bool,
}

impl State {
    /// Path of the state file.
    pub fn path(config: Option<&str>) -> PathBuf {
        match config {
            Some(p) => PathBuf::from(p),
            None => PathBuf::from(DEFAULT_PATH),
        }
    }

    /// Reads the state from a file.
    pub fn load(path: &Path) -> Option<State> {
        let mut text = String::new();
        std::fs::File::open(path)
            .ok()?
            .read_to_string(&mut text)
            .ok()?;
        Some(State::parse(&text))
    }

    /// Parses the `key=value` format of the state file.
    pub fn parse(text: &str) -> State {
        let mut map: BTreeMap<String, String> = BTreeMap::new();
        for line in text.lines() {
            let line = line.trim_ascii();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                map.insert(k.to_string(), v.to_string());
            }
        }
        let get = |k: &str| map.get(k).cloned().unwrap_or_default();
        let list = |k: &str| -> Vec<String> {
            let v = get(k);
            if v.is_empty() {
                Vec::new()
            } else {
                v.split(',').map(|s| s.to_string()).collect()
            }
        };
        let routes = list("routes")
            .into_iter()
            .filter_map(|r| {
                let mut it = r.splitn(2, '@');
                let net = it.next()?.to_string();
                let peer = it.next().unwrap_or("").to_string();
                Some((net, peer))
            })
            .collect();
        let peers = list("peers")
            .into_iter()
            .filter_map(|p| {
                let mut it = p.split('|');
                let name = it.next()?.to_string();
                let ips = it.next().unwrap_or("").to_string();
                let connection = it.next().unwrap_or("").to_string();
                let connected = it.next().unwrap_or("false") == "true";
                let latency = it.next().unwrap_or("0").parse().unwrap_or(0);
                Some(PeerState {
                    name,
                    ips: if ips.is_empty() {
                        Vec::new()
                    } else {
                        ips.split(',').map(|s| s.to_string()).collect()
                    },
                    connection,
                    connected,
                    latency_ms: latency,
                })
            })
            .collect();
        State {
            interface: get("interface"),
            management_url: get("management_url"),
            overlay_ip: get("overlay_ip"),
            overlay_ip6: get("overlay_ip6"),
            fqdn: get("fqdn"),
            public_key: get("public_key"),
            mtu: get("mtu").parse().unwrap_or(0),
            wg_port: get("wg_port").parse().unwrap_or(0),
            dns_servers: list("dns_servers"),
            relay_servers: list("relay_servers"),
            stun_servers: list("stun_servers"),
            signal_server: get("signal_server"),
            routes,
            peers,
            connected: get("connected") == "true",
            ssh_enabled: get("ssh_enabled") == "true",
            exit_node: get("exit_node") == "true",
            firewall: get("firewall") == "true",
            routing: get("routing") == "true",
            port_forwarding: get("port_forwarding") == "true",
            relay: get("relay") == "true",
            log_level: get("log_level"),
            cpu_profile: get("cpu_profile") == "true",
            persistence: get("persistence") == "true",
            selected_networks: list("selected_networks"),
            networks: parse_networks(&get("networks")),
            profiles: list("profiles"),
            service_disable_networks: get("service_disable_networks") == "true",
            service_disable_profiles: get("service_disable_profiles") == "true",
            service_disable_update_settings: get("service_disable_update_settings") == "true",
            service_enable_capture: get("service_enable_capture") == "true",
            service_json_socket: get("service_json_socket"),
        }
    }

    /// Serializes the state in the `key=value` format.
    pub fn serialize(&self) -> String {
        let mut out = String::new();
        out.push_str("# ThinNetBird state\n");
        let mut put = |k: &str, v: &str| {
            out.push_str(k);
            out.push('=');
            out.push_str(v);
            out.push('\n');
        };
        put("interface", &self.interface);
        put("management_url", &self.management_url);
        put("overlay_ip", &self.overlay_ip);
        put("overlay_ip6", &self.overlay_ip6);
        put("fqdn", &self.fqdn);
        put("public_key", &self.public_key);
        put("mtu", &self.mtu.to_string());
        put("wg_port", &self.wg_port.to_string());
        put("dns_servers", &self.dns_servers.join(","));
        put("relay_servers", &self.relay_servers.join(","));
        put("stun_servers", &self.stun_servers.join(","));
        put("signal_server", &self.signal_server);
        put("routes", &self.join_routes());
        put("peers", &self.join_peers());
        put("connected", if self.connected { "true" } else { "false" });
        put("ssh_enabled", if self.ssh_enabled { "true" } else { "false" });
        put("exit_node", if self.exit_node { "true" } else { "false" });
        put("firewall", if self.firewall { "true" } else { "false" });
        put("routing", if self.routing { "true" } else { "false" });
        put(
            "port_forwarding",
            if self.port_forwarding { "true" } else { "false" },
        );
        put("relay", if self.relay { "true" } else { "false" });
        put("log_level", &self.log_level);
        put("cpu_profile", if self.cpu_profile { "true" } else { "false" });
        put("persistence", if self.persistence { "true" } else { "false" });
        put("selected_networks", &self.selected_networks.join(","));
        put("networks", &self.join_networks());
        put("profiles", &self.profiles.join(","));
        put("service_disable_networks", if self.service_disable_networks { "true" } else { "false" });
        put("service_disable_profiles", if self.service_disable_profiles { "true" } else { "false" });
        put("service_disable_update_settings", if self.service_disable_update_settings { "true" } else { "false" });
        put("service_enable_capture", if self.service_enable_capture { "true" } else { "false" });
        put("service_json_socket", &self.service_json_socket);
        out
    }

    fn join_routes(&self) -> String {
        self.routes
            .iter()
            .map(|(net, peer)| format!("{}@{}", net, peer))
            .collect::<Vec<_>>()
            .join(",")
    }

    fn join_peers(&self) -> String {
        self.peers
            .iter()
            .map(|p| {
                format!(
                    "{}|{}|{}|{}|{}",
                    p.name,
                    p.ips.join(","),
                    p.connection,
                    p.connected,
                    p.latency_ms
                )
            })
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Encodes the networks of the map in one value of the state file.
    ///
    /// The fields of an entry are separated by `|`, the entries by `;`; the
    /// domains by a space and the resolved addresses by `~` between domains
    /// and `,` between the addresses of one domain.
    fn join_networks(&self) -> String {
        self.networks
            .iter()
            .map(|n| {
                let resolved: Vec<String> = n
                    .resolved
                    .iter()
                    .map(|(d, ips)| format!("{}={}", d, ips.join(",")))
                    .collect();
                format!(
                    "{}|{}|{}|{}|{}|{}",
                    n.id,
                    n.network,
                    n.domains.join(" "),
                    resolved.join("~"),
                    n.selected,
                    n.hidden
                )
            })
            .collect::<Vec<_>>()
            .join(";")
    }

    /// Writes the state to a file, creating the directory if needed.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            private_dir(dir)?;
        }
        std::fs::write(path, self.serialize())
    }

    /// Removes the state file.
    pub fn remove(path: &Path) {
        let _ = std::fs::remove_file(path);
    }
}

/// Parses the networks encoded by `join_networks`.
fn parse_networks(value: &str) -> Vec<NetworkEntry> {
    if value.is_empty() {
        return Vec::new();
    }
    value
        .split(';')
        .filter_map(|entry| {
            let mut it = entry.splitn(6, '|');
            let id = it.next()?.to_string();
            let network = it.next().unwrap_or("").to_string();
            let domains: Vec<String> = it
                .next()
                .unwrap_or("")
                .split_whitespace()
                .map(|s| s.to_string())
                .collect();
            let resolved: Vec<(String, Vec<String>)> = it
                .next()
                .unwrap_or("")
                .split('~')
                .filter(|s| !s.is_empty())
                .map(|part| {
                    let mut kv = part.splitn(2, '=');
                    let domain = kv.next().unwrap_or("").to_string();
                    let ips: Vec<String> = kv
                        .next()
                        .unwrap_or("")
                        .split(',')
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string())
                        .collect();
                    (domain, ips)
                })
                .collect();
            let selected = it.next().unwrap_or("false") == "true";
            let hidden = it.next().unwrap_or("false") == "true";
            Some(NetworkEntry {
                id,
                network,
                domains,
                resolved,
                selected,
                hidden,
            })
        })
        .collect()
}

/// Path of the file that holds the private key of the peer.
///
/// The key lives apart from the state file: the state is removed when the
/// client goes down, but the key has to survive it, so the next `up` logs
/// in again behind the same peer without a new setup key.
pub fn key_path(state_path: &Path) -> PathBuf {
    let dir = state_path.parent().unwrap_or(Path::new("."));
    dir.join("peer.key")
}

/// Creates a directory for the state with owner-only permissions.
fn private_dir(dir: &Path) -> std::io::Result<()> {
    if dir.as_os_str().is_empty() || dir.exists() {
        return Ok(());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)
}

/// Writes the private key of the peer, with the permissions of a secret.
pub fn save_key(state_path: &Path, key: &str) -> std::io::Result<()> {
    let path = key_path(state_path);
    if let Some(dir) = path.parent() {
        private_dir(dir)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(key.as_bytes())?;
    Ok(())
}

/// Reads the private key of the peer, when it was saved before.
pub fn load_key(state_path: &Path) -> Option<String> {
    std::fs::read_to_string(key_path(state_path))
        .ok()
        .map(|t| t.trim_ascii().to_string())
        .filter(|t| !t.is_empty())
}

/// Removes the private key of the peer: the peer is no longer registered.
pub fn remove_key(state_path: &Path) {
    let _ = std::fs::remove_file(key_path(state_path));
}

/// Path of the record of what a run changed on the host.
///
/// The status file is removed on a clean stop, so it cannot describe the host
/// changes of a run that died: this file is written when the tunnel comes up
/// and removed only after the cleanup it describes has run. It is the
/// counterpart of the state journal of the official client
/// (`client/internal/statemanager`), which the next start uses to undo a dirty
/// shutdown.
pub fn host_path(state_path: &Path) -> PathBuf {
    let dir = state_path.parent().unwrap_or(Path::new("."));
    dir.join("host-state.conf")
}

/// What a run changed on the host, so the next start can undo it after a crash.
///
/// The official keeps a journal with the same purpose (`PerformCleanup` of the
/// `statemanager`): the sysctls it changed and the tables, routes and rules it
/// created. What the official leaves to separate state types, this record
/// keeps in one place.
#[derive(Default, Clone, Debug)]
pub struct HostState {
    /// Interface of the tunnel.
    pub interface: String,
    /// The sysctls that were changed, with their previous value.
    pub sysctls: Vec<(String, i32)>,
    /// Whether the firewall table of the client was created.
    pub firewall: bool,
    /// Whether the routing of the served networks was created.
    pub router: bool,
    /// Whether the routing rules and the table of the tunnel were created.
    pub routing: bool,
    /// The DNS of the host, when this run took it over.
    pub dns: Option<DnsState>,
}

/// What a run changed in the DNS of the host.
///
/// The manager that owns the DNS is enough to undo the change: the per-link
/// managers revert the link of the tunnel and the plain file is put back from
/// the backup `ResolvConf::setup` left next to it. The official keeps the same
/// fields in its `dns_state` (`client/internal/dns/unclean_shutdown_unix.go`).
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct DnsState {
    /// The manager that owns the DNS of the host.
    pub manager: String,
    /// The interface of the tunnel, for the per-link managers.
    pub iface: String,
    /// The path of the plain `resolv.conf`, for the file manager.
    pub path: String,
}

impl HostState {
    /// Serializes the record in the `key=value` format of the state file.
    pub fn serialize(&self) -> String {
        let mut out = String::new();
        out.push_str("# ThinNetBird host state: what this run changed\n");
        out.push_str(&format!("interface={}\n", self.interface));
        let sysctls: Vec<String> = self
            .sysctls
            .iter()
            .map(|(k, v)| format!("{}:{}", k, v))
            .collect();
        out.push_str(&format!("sysctls={}\n", sysctls.join(",")));
        out.push_str(&format!("firewall={}\n", self.firewall));
        out.push_str(&format!("router={}\n", self.router));
        out.push_str(&format!("routing={}\n", self.routing));
        if let Some(dns) = &self.dns {
            out.push_str(&format!("dns-manager={}\n", dns.manager));
            out.push_str(&format!("dns-iface={}\n", dns.iface));
            out.push_str(&format!("dns-path={}\n", dns.path));
        }
        out
    }

    /// Parses the `key=value` record.
    pub fn parse(text: &str) -> HostState {
        let mut map: BTreeMap<String, String> = BTreeMap::new();
        for line in text.lines() {
            let line = line.trim_ascii();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                map.insert(k.to_string(), v.to_string());
            }
        }
        let get = |k: &str| map.get(k).cloned().unwrap_or_default();
        let raw = get("sysctls");
        let sysctls = if raw.is_empty() {
            Vec::new()
        } else {
            raw.split(',')
                .filter_map(|e| {
                    let (k, v) = e.split_once(':')?;
                    Some((k.to_string(), v.parse().ok()?))
                })
                .collect()
        };
        let dns_manager = get("dns-manager");
        let dns = if dns_manager.is_empty() {
            None
        } else {
            Some(DnsState {
                manager: dns_manager,
                iface: get("dns-iface"),
                path: get("dns-path"),
            })
        };
        HostState {
            interface: get("interface"),
            sysctls,
            firewall: get("firewall") == "true",
            router: get("router") == "true",
            routing: get("routing") == "true",
            dns,
        }
    }

    /// Writes the record next to the state file.
    pub fn save(&self, state_path: &Path) -> std::io::Result<()> {
        let path = host_path(state_path);
        if let Some(dir) = path.parent() {
            private_dir(dir)?;
        }
        std::fs::write(&path, self.serialize())
    }

    /// Reads the record that a previous run left behind, when there is one.
    pub fn load(state_path: &Path) -> Option<HostState> {
        let mut text = String::new();
        std::fs::File::open(host_path(state_path))
            .ok()?
            .read_to_string(&mut text)
            .ok()?;
        Some(HostState::parse(&text))
    }

    /// Removes the record, once the cleanup it describes has run.
    pub fn remove(state_path: &Path) {
        let _ = std::fs::remove_file(host_path(state_path));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_state_round_trips_through_the_text() {
        let host = HostState {
            interface: "thinwg0".to_string(),
            sysctls: vec![
                ("net.ipv4.ip_forward".to_string(), 0),
                ("net.ipv6.conf.all.forwarding".to_string(), 1),
            ],
            firewall: true,
            router: true,
            routing: false,
            dns: None,
        };
        let text = host.serialize();
        let back = HostState::parse(&text);
        assert_eq!(back.interface, "thinwg0");
        assert_eq!(back.sysctls, host.sysctls);
        assert!(back.firewall);
        assert!(back.router);
        assert!(!back.routing);
        assert!(back.dns.is_none());
    }

    #[test]
    fn host_state_survives_a_save_and_a_load() {
        let dir = std::env::temp_dir().join("tnb-host-state-test");
        let _ = std::fs::create_dir_all(&dir);
        let state_path = dir.join("state.conf");
        let host = HostState {
            interface: "thinwg1".to_string(),
            sysctls: vec![("net.ipv4.ip_forward".to_string(), 1)],
            firewall: false,
            router: false,
            routing: true,
            dns: None,
        };
        host.save(&state_path).expect("the record is written");
        let back = HostState::load(&state_path).expect("the record is read");
        assert_eq!(back.interface, "thinwg1");
        assert_eq!(back.sysctls, host.sysctls);
        assert!(back.routing);
        HostState::remove(&state_path);
        assert!(HostState::load(&state_path).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_state_parses_an_empty_record() {
        let host = HostState::parse("# nothing\n");
        assert!(host.interface.is_empty());
        assert!(host.sysctls.is_empty());
        assert!(!host.firewall);
        assert!(!host.router);
        assert!(!host.routing);
    }

    #[test]
    fn host_state_round_trips_the_dns_journal() {
        let host = HostState {
            dns: Some(DnsState {
                manager: "file".to_string(),
                iface: "thinwg0".to_string(),
                path: "/etc/resolv.conf".to_string(),
            }),
            ..Default::default()
        };
        let back = HostState::parse(&host.serialize());
        assert_eq!(back.dns, host.dns);
    }

    #[cfg(unix)]
    #[test]
    fn private_key_is_written_with_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("tnb-key-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state_path = dir.join("state.conf");
        State::default().save(&state_path).unwrap();
        save_key(&state_path, "secret").unwrap();
        let key = key_path(&state_path);
        assert_eq!(std::fs::read_to_string(&key).unwrap(), "secret");
        assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
