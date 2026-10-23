//! The commands of the client.
//!
//! The official client is a daemon with a command line that talks to it
//! through a unix socket. Here the client runs in the foreground and keeps
//! its state in a file, and the same tree of commands is available.

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::state::{PeerState, State};

/// The parsed command line.
pub struct Cli {
    /// The command: the first positional argument.
    pub command: String,
    /// The sub command, when the command has one.
    pub subcommand: String,
    /// The second level of sub commands.
    pub subsubcommand: String,
    /// The positional arguments after the command.
    pub args: Vec<String>,
    /// The flags.
    pub flags: BTreeMap<String, String>,
}

impl Cli {
    /// Parses the arguments of the process.
    pub fn parse(argv: &[String]) -> Cli {
        let mut flags: BTreeMap<String, String> = BTreeMap::new();
        let mut positional: Vec<String> = Vec::new();
        let mut i = 0;
        let mut only_positional = false;
        while i < argv.len() {
            let a = &argv[i];
            if only_positional {
                positional.push(a.clone());
                i += 1;
                continue;
            }
            if a == "--" {
                only_positional = true;
                i += 1;
                continue;
            }
            if let Some(rest) = a.strip_prefix("--") {
                if let Some((k, v)) = rest.split_once('=') {
                    flags.insert(k.to_string(), v.to_string());
                    i += 1;
                    continue;
                }
                if i + 1 < argv.len() && !argv[i + 1].starts_with('-') {
                    flags.insert(rest.to_string(), argv[i + 1].clone());
                    i += 2;
                    continue;
                }
                flags.insert(rest.to_string(), "true".to_string());
                i += 1;
                continue;
            }
            if a.len() > 1 && a.starts_with('-') {
                let short = &a[1..];
                let (k, v) = match short.split_once('=') {
                    Some((k, v)) => (k.to_string(), v.to_string()),
                    None => (short.to_string(), String::new()),
                };
                let mut v = v;
                if v.is_empty() && i + 1 < argv.len() && !argv[i + 1].starts_with('-') {
                    v = argv[i + 1].clone();
                    i += 2;
                } else {
                    i += 1;
                }
                // The short names are the ones of the official client.
                let name = match k.as_str() {
                    "m" => "management-url",
                    "k" => "setup-key",
                    "n" => "hostname",
                    "l" => "log-level",
                    "s" => "service",
                    "L" => "local-port-forwarding",
                    _ => k.as_str(),
                };
                flags.insert(name.to_string(), v);
                continue;
            }
            positional.push(a.clone());
            i += 1;
        }
        let command = positional.first().cloned().unwrap_or_default();
        let subcommand = positional.get(1).cloned().unwrap_or_default();
        let subsubcommand = positional.get(2).cloned().unwrap_or_default();
        Cli {
            command,
            subcommand,
            subsubcommand,
            args: positional.into_iter().skip(1).collect(),
            flags,
        }
    }

    /// Returns the value of a flag.
    pub fn flag(&self, name: &str) -> Option<&str> {
        self.flags.get(name).map(|s| s.as_str())
    }

    /// Returns the value of a flag, or a default.
    pub fn flag_or(&self, name: &str, default: &str) -> String {
        self.flag(name).unwrap_or(default).to_string()
    }

    /// Whether a flag is present and not "false".
    pub fn has(&self, name: &str) -> bool {
        match self.flags.get(name) {
            Some(v) => v != "false" && !v.is_empty(),
            None => false,
        }
    }

    /// The path of the state file.
    pub fn state_path(&self) -> PathBuf {
        let from_env = std::env::var("NB_CONFIG").ok();
        let from_profile = self.flag("profile").map(|p| format!("/var/lib/netbird/{}.json", p));
        State::path(self.flag("config").or(from_env.as_deref()).or(from_profile.as_deref()))
    }
}

/// The global help.
pub fn usage() {
    println!(
        "Usage:
  thinnetbird [command]

Available Commands:
  completion  Generate the autocompletion script for the specified shell
  debug       Debugging commands
  deregister  Deregister from the NetBird management service and delete this peer
  down        Disconnect from the NetBird network
  expose      Expose a local port via the NetBird reverse proxy
  help        Help about any command
  login       Log in to the NetBird network
  networks    Manage connections to NetBird Networks and Resources
  profile     Manage NetBird client profiles
  service     Manage the NetBird daemon service
  ssh         Connect to a NetBird peer via SSH
  state       Manage daemon state
  status      Display NetBird client status
  up          Connect to the NetBird network
  version     Print the NetBird's client application version

Flags:
      --admin-url string         Admin Panel URL (default \"https://app.netbird.io:443\")
      --anonymize                anonymize the public addresses in the logs
      --anonymize-level string   anonymization level: \"default\" or \"strict\"
      --config string             Overrides the default state file location (default \"{}\")
      --daemon-addr string       Daemon service address to serve the CLI requests
  -n, --hostname string          Sets a custom hostname for the device
      --log-file string           sets the log paths written to simultaneously
  -l, --log-level string         sets the log level (default \"info\")
  -m, --management-url string    Management Service URL (default \"https://api.netbird.io:443\")
      --preshared-key string     Sets the WireGuard PreSharedKey property
  -s, --service string          NetBird system service name (default \"netbird\")
  -k, --setup-key string        Setup key obtained from the Management Service Dashboard
      --setup-key-file string    Path to a file with the setup key

Use \"thinnetbird [command] --help\" for more information about a command.",
        crate::state::DEFAULT_PATH
    );
}

/// The help of the `up` command.
pub fn usage_up() {
    println!(
        "Connect to the NetBird network using the provided setup key. This command
brings up the WireGuard interface, connects to the management server and
establishes peer-to-peer connections with the other peers in the network.

Usage:
  thinnetbird up [flags]

Flags:
      --allow-server-ssh                    Allow the SSH server on the peer
      --block-inbound                       Block inbound connections
      --block-lan-access                    Block access to the local networks when
                                            acting as a router or exit node
      --disable-auto-connect                Disables the auto-connect feature
      --disable-client-routes               Disable the client routes
      --disable-dns                         Disable the DNS configuration
      --userspace                           Run the tunnel in userspace, over a TUN device
                                          (for the devices without the WireGuard module)
      --disable-firewall                    Disable the firewall configuration
      --disable-ipv6                        Disable the IPv6 overlay
      --disable-server-routes               Disable the server routes
      --disable-ssh-auth                    Disable the SSH authentication
      --dns-resolver-address string         Custom address for the local DNS resolver
      --dns-router-interval duration        DNS route update interval (default 1m0s)
      --enable-ssh-local-port-forwarding     Enable the local port forwarding for SSH
      --enable-ssh-remote-port-forwarding    Enable the remote port forwarding for SSH
      --enable-ssh-root                     Enable the root login for the SSH server
      --enable-ssh-sftp                     Enable the SFTP subsystem for the SSH server
      --exit-node                           Act as an exit node
      --external-ip-map strings             Sets the external IP maps
      --extra-dns-labels strings            Sets the DNS labels
      --extra-iface-blacklist strings       Extra list of interfaces to ignore
  -F, --foreground-mode                     run in the foreground (default)
      --interface-name string               WireGuard interface name (default \"thinwg0\")
      --mtu uint16                          MTU of the WireGuard interface (default 1280)
      --no-browser                          do not open the browser for the SSO login
      --port-forwarding                     Enable the port forwarding
      --qr                                  show the QR code for the SSO login URL
      --relay                               Enable the relay
      --routing                             Accept the routes of the network map
      --ssh                                 Enable the SSH server
      --sync                                Sync with the management server and exit
      --wireguard-port uint16               WireGuard interface listening port (default 51820)"
    );
}

/// The help of the `status` command.
pub fn usage_status() {
    println!(
        "Display the current status of the NetBird client, including the
connection status, the peer information and the network details.

Usage:
  thinnetbird status [flags]

Flags:
  -C, --check string                       run a health check and exit with code 0 on
                                            success, 1 on failure (live|ready|startup)
  -d, --detail                             display the detailed status information
  -T, --filter-by-connection-type string   filters the detailed output by connection type
  -I, --filter-by-ips strings              filters the detailed output by a list of IPs
  -N, --filter-by-names strings            filters the detailed output by peer names
  -S, --filter-by-status string            filters the detailed output by connection status
  -4, --ipv4                               display only the NetBird IPv4 of this peer
  -6, --ipv6                               display only the NetBird IPv6 of this peer
  -j, --json                               display the detailed status information in json
  -y, --yaml                               display the detailed status information in yaml"
    );
}

/// The help of the `debug` command.
pub fn usage_debug() {
    println!(
        "Commands for debugging and logging within the NetBird daemon.

Usage:
  thinnetbird debug [command]

Available Commands:
  bundle      Create a debug bundle
  capture     Capture the packets on the WireGuard interface
  config      Dump the effective configuration
  cpu         Profile the daemon's CPU usage
  for         Run the debug logs for a specified duration and create a debug bundle
  log         Manage the logging for the NetBird daemon
  persistence Set the sync response memory persistence
  trace       Trace a packet through the firewall"
    );
}

/// The help of the `debug cpu` command.
pub fn usage_debug_cpu() {
    println!(
        "Starts and stops the CPU profiling in the running daemon.

Usage:
  thinnetbird debug cpu [command]

Available Commands:
  start       Start the CPU profiling in the daemon
  stop        Stop the CPU profiling in the daemon"
    );
}

/// The help of the `debug log` command.
pub fn usage_debug_log() {
    println!(
        "Manage the logging of the NetBird daemon.

Usage:
  thinnetbird debug log [flags]

Flags:
  -f, --flush     Flush the log buffer
  -l, --log-level string   sets the log level (default \"info\")"
    );
}

/// The help of the `debug capture` command.
pub fn usage_debug_capture() {
    println!(
        "Captures the packets that flow through the WireGuard interface.

Usage:
  thinnetbird debug capture [flags]

Flags:
      --output string    writes the capture to a file
  -p, --pcap           writes the capture in the pcap format
      --pcap             writes the capture in the pcap format"
    );
}

/// The help of the `networks` command.
pub fn usage_networks() {
    println!(
        "Commands to list, select or deselect networks.

Usage:
  thinnetbird networks [command]

Aliases:
  networks, routes

Available Commands:
  deselect    Deselect networks
  list         List networks
  select       Select a network"
    );
}

/// The help of the `state` command.
pub fn usage_state() {
    println!(
        "Provides the commands to manage and inspect the NetBird daemon state.

Usage:
  thinnetbird state [command]

Available Commands:
  clean       Clean the stored states
  delete      Delete the stored states
  list        List all the stored states"
    );
}

/// The help of the `service` command.
pub fn usage_service() {
    println!(
        "Manage the NetBird daemon service.

Usage:
  thinnetbird service [command]

Available Commands:
  install      Install the NetBird service
  reconfigure  Reconfigures the NetBird service with the new settings
  reset-params Remove the saved service install parameters
  restart      Restarts the NetBird service
  run          Runs NetBird as a service
  start        Starts the NetBird service
  status       Shows the NetBird service status
  stop         Stops the NetBird service
  uninstall    Uninstalls the NetBird service from the system

Flags:
      --disable-networks        Disables the network selection
      --disable-profiles        Disables the profiles feature
      --disable-update-settings Disables the update settings feature
      --enable-capture           Enables the packet capture
      --enable-json-socket      Enables the HTTP/JSON API socket
      --json-socket string      HTTP/JSON API socket address"
    );
}

/// The help of the `profile` command.
pub fn usage_profile() {
    println!(
        "Commands to list, add, remove and switch profiles. Profiles allow
maintaining different accounts in one client application.

Usage:
  thinnetbird profile [command]

Available Commands:
  add         Add a new profile
  list        List all the profiles
  remove      Remove a profile
  rename      Renames an existing profile
  select      Select a profile"
    );
}

/// The help of the `expose` command.
pub fn usage_expose() {
    println!(
        "Expose a local port via the NetBird reverse proxy.

Usage:
  thinnetbird expose <port> [flags]

Examples:
  thinnetbird expose --with-password safe-pass 8080
  thinnetbird expose --protocol tcp 5432
  thinnetbird expose --protocol tcp --with-external-port 5433 5432

Flags:
      --protocol string             Protocol to use: http, https, tcp, udp or tls
      --with-custom-domain string   Custom domain for the exposed service
      --with-external-port uint16   Public-facing external port on the proxy cluster
      --with-password string        Password for the exposed service"
    );
}

/// The help of the `ssh` command.
pub fn usage_ssh() {
    println!(
        "Connect to a NetBird peer via SSH.

Usage:
  thinnetbird ssh <peer> [flags]

Flags:
  -i, --identity string       Path to the SSH private key file
      --known-hosts string    Path to the known_hosts file
  -p, --port int              Port of the SSH server (default 22)
  -L, --local-port-forwarding string   Local port forwarding, e.g. 8080:localhost:80"
    );
}

/// The help of the `completion` command.
pub fn usage_completion() {
    println!(
        "Generate the autocompletion script for the specified shell.

Usage:
  thinnetbird completion [bash|zsh|fish|powershell]"
    );
}

/// The help of the `deregister` command.
pub fn usage_deregister() {
    println!(
        "This command deregisters the current peer from the NetBird management
service and removes all the associated configuration. Use it with caution,
as it removes the peer from the network.

Usage:
  thinnetbird deregister [flags]

Aliases:
  deregister, logout"
    );
}

/// The help of the `login` command.
pub fn usage_login() {
    println!(
        "Log in to the NetBird network using a setup key.

Usage:
  thinnetbird login [flags]

Flags:
      --no-browser   do not open the browser for the SSO login
      --profile      profile name to use for the login
      --qr           show the QR code for the SSO login URL"
    );
}

/// Prints the state of the client in the format of the official client.
pub fn print_status(state: &State, detail: bool) {
    println!("Peers count: {}", state.peers.len());
    println!();

    if detail {
        println!("Details:");
        println!("  Interface:      {}", state.interface);
        println!("  Management:    {}", state.management_url);
        println!("  Signal:        {}", state.signal_server);
        println!("  NetBird IP:    {}", state.overlay_ip);
        if !state.overlay_ip6.is_empty() {
            println!("  NetBird IPv6:  {}", state.overlay_ip6);
        }
        println!("  FQDN:          {}", state.fqdn);
        println!("  Public key:    {}", state.public_key);
        println!("  MTU:           {}", state.mtu);
        println!("  WireGuard port:{}", state.wg_port);
        println!(
            "  State:         {}",
            if state.connected { "Connected" } else { "Disconnected" }
        );
        println!("  DNS servers:   {}", state.dns_servers.join(", "));
        println!("  Relay servers: {}", state.relay_servers.join(", "));
        println!("  STUN servers:  {}", state.stun_servers.join(", "));
        println!(
            "  SSH server:    {}",
            if state.ssh_enabled { "enabled" } else { "disabled" }
        );
        println!(
            "  Exit node:     {}",
            if state.exit_node { "enabled" } else { "disabled" }
        );
        println!(
            "  Firewall:      {}",
            if state.firewall { "managed" } else { "unmanaged" }
        );
        println!(
            "  Routing:       {}",
            if state.routing { "enabled" } else { "disabled" }
        );
        println!(
            "  Port forward:  {}",
            if state.port_forwarding { "enabled" } else { "disabled" }
        );
        println!(
            "  Relay:         {}",
            if state.relay { "enabled" } else { "disabled" }
        );
        println!();
    }

    println!(
        "{} {} {} {}",
        "Peer Name", "IP(s)", "Connection", "Status"
    );
    for p in &state.peers {
        let ips = p.ips.join(", ");
        println!(
            "{} {} {} {}",
            p.name,
            ips,
            if p.connection.is_empty() { "N/A" } else { &p.connection },
            if p.connected { "Connected" } else { "Idle" }
        );
    }
}

/// Prints the state in JSON.
pub fn print_status_json(state: &State) {
    println!("{{");
    println!("  \"interface\": \"{}\",", state.interface);
    println!("  \"management_url\": \"{}\",", state.management_url);
    println!("  \"netbird_ip\": \"{}\",", state.overlay_ip);
    println!("  \"netbird_ipv6\": \"{}\",", state.overlay_ip6);
    println!("  \"fqdn\": \"{}\",", state.fqdn);
    println!("  \"public_key\": \"{}\",", state.public_key);
    println!("  \"mtu\": {},", state.mtu);
    println!("  \"wg_port\": {},", state.wg_port);
    println!(
        "  \"state\": \"{}\",",
        if state.connected { "Connected" } else { "Disconnected" }
    );
    println!("  \"dns_servers\": [{}],", json_list(&state.dns_servers));
    println!("  \"relay_servers\": [{}],", json_list(&state.relay_servers));
    println!("  \"stun_servers\": [{}],", json_list(&state.stun_servers));
    println!("  \"ssh_enabled\": {},", state.ssh_enabled);
    println!("  \"exit_node\": {},", state.exit_node);
    println!("  \"firewall\": {},", state.firewall);
    println!("  \"routing\": {},", state.routing);
    println!("  \"port_forwarding\": {},", state.port_forwarding);
    println!("  \"relay\": {},", state.relay);
    println!("  \"peers\": [");
    for (i, p) in state.peers.iter().enumerate() {
        println!("    {{");
        println!("      \"fqdn\": \"{}\",", p.name);
        println!("      \"ips\": [{}],", json_list(&p.ips));
        println!("      \"connection_type\": \"{}\",", p.connection);
        println!(
            "      \"status\": \"{}\",",
            if p.connected { "Connected" } else { "Idle" }
        );
        println!("      \"latency_ms\": {}", p.latency_ms);
        print!("    }}");
        if i + 1 < state.peers.len() {
            println!(",");
        } else {
            println!();
        }
    }
    println!("  ]");
    println!("}}");
}

/// Prints the state in YAML.
pub fn print_status_yaml(state: &State) {
    println!("interface: {}", state.interface);
    println!("management_url: {}", state.management_url);
    println!("netbird_ip: {}", state.overlay_ip);
    println!("netbird_ipv6: {}", state.overlay_ip6);
    println!("fqdn: {}", state.fqdn);
    println!("public_key: {}", state.public_key);
    println!("mtu: {}", state.mtu);
    println!("wg_port: {}", state.wg_port);
    println!(
        "state: {}",
        if state.connected { "Connected" } else { "Disconnected" }
    );
    println!("dns_servers:");
    for d in &state.dns_servers {
        println!("  - {}", d);
    }
    println!("relay_servers:");
    for d in &state.relay_servers {
        println!("  - {}", d);
    }
    println!("peers:");
    for p in &state.peers {
        println!("  - fqdn: {}", p.name);
        println!("    ips:");
        for ip in &p.ips {
            println!("      - {}", ip);
        }
        println!("    connection_type: {}", p.connection);
        println!(
            "    status: {}",
            if p.connected { "Connected" } else { "Idle" }
        );
        println!("    latency_ms: {}", p.latency_ms);
    }
}

/// Prints the peers of the state as a table.
pub fn print_peers(state: &State) {
    println!(
        "{} {} {} {}",
        "Peer Name", "IP(s)", "Connection", "Status"
    );
    for p in &state.peers {
        println!(
            "{} {} {} {}",
            p.name,
            p.ips.join(", "),
            if p.connection.is_empty() { "N/A" } else { &p.connection },
            if p.connected { "Connected" } else { "Idle" }
        );
    }
}

fn json_list(items: &[String]) -> String {
    items
        .iter()
        .map(|i| format!("\"{}\"", i))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Builds the peer states of a network map.
pub fn peer_states(
    peers: &[crate::client::PeerInfo],
    connected: &std::collections::HashMap<String, std::net::SocketAddr>,
) -> Vec<PeerState> {
    peers
        .iter()
        .map(|p| {
            // The allowed IPs carry the prefix: only the address is shown.
            let ips: Vec<String> = p
                .allowed_ips
                .iter()
                .filter_map(|a| a.split('/').next().map(|s| s.to_string()))
                .filter(|a| a.contains(':') || a.parse::<std::net::Ipv4Addr>().is_ok())
                .collect();
            PeerState {
                name: p.fqdn.clone(),
                ips,
                connection: if connected.contains_key(&p.wg_pubkey) {
                    "P2P".to_string()
                } else {
                    "N/A".to_string()
                },
                connected: connected.contains_key(&p.wg_pubkey),
                latency_ms: 0,
            }
        })
        .collect()
}
