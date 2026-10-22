//! Persistent state of the client.
//!
//! The official client runs a daemon and the command line talks to it
//! through a unix socket. A state file keeps the same information with a
//! fraction of the code, and it is what the `status` command reads when
//! the tunnel is up in another process.

use std::collections::BTreeMap;
use std::io::Read;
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

    /// Writes the state to a file, creating the directory if needed.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, self.serialize())
    }

    /// Removes the state file.
    pub fn remove(path: &Path) {
        let _ = std::fs::remove_file(path);
    }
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

/// Writes the private key of the peer, with the permissions of a secret.
pub fn save_key(state_path: &Path, key: &str) -> std::io::Result<()> {
    let path = key_path(state_path);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(&path, key)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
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
