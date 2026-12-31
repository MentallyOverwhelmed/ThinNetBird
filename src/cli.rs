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

/// The commands of the official client tree.
const KNOWN_COMMANDS: &[&str] = &[
    "completion",
    "debug",
    "deregister",
    "down",
    "expose",
    "forward",
    "help",
    "kubernetes",
    "login",
    "logout",
    "networks",
    "routes",
    "peers",
    "posture",
    "profile",
    "selftest",
    "service",
    "ssh",
    "state",
    "status",
    "up",
    "version",
];

/// The flags of the root command, valid in every command.
const GLOBAL_FLAGS: &[&str] = &[
    "anonymize",
    "anonymize-level",
    "config",
    "daemon-addr",
    "help",
    "hostname",
    "log-file",
    "log-level",
    "management-url",
    "preshared-key",
    "service",
    "setup-key",
    "setup-key-file",
];

/// The flags of `up`, as the official client defines them.
const UP_FLAGS: &[&str] = &[
    "allow-remote-jobs",
    "allow-server-ssh",
    "block-inbound",
    "block-lan-access",
    "disable-auto-connect",
    "disable-client-routes",
    "disable-dns",
    "disable-firewall",
    "disable-ipv6",
    "disable-server-routes",
    "dns-resolver-address",
    "dns-router-interval",
    "enable-lazy-connection",
    "enable-local-metrics",
    "external-ip-map",
    "extra-dns-labels",
    "extra-iface-blacklist",
    "foreground-mode",
    "interface-name",
    "local-metrics-address",
    "mtu",
    "network-monitor",
    "no-browser",
    "profile",
    "qr",
    "wireguard-port",
];

/// The flags of `status`.
const STATUS_FLAGS: &[&str] = &[
    "check",
    "detail",
    "filter-by-connection-type",
    "filter-by-ips",
    "filter-by-names",
    "filter-by-status",
    "ipv4",
    "ipv6",
    "json",
    "table",
    "yaml",
];

/// The flags of `login`.
const LOGIN_FLAGS: &[&str] = &["extend", "no-browser", "profile", "qr"];

/// The flags of `deregister` and its alias `logout`.
const DEREGISTER_FLAGS: &[&str] = &["profile"];

/// The flags of `expose`.
const EXPOSE_FLAGS: &[&str] = &[
    "protocol",
    "with-custom-domain",
    "with-external-port",
    "with-name-prefix",
    "with-password",
    "with-pin",
    "with-user-groups",
];

/// The flags of `networks` and its alias `routes` (the command itself has
/// none; `select` has its own, below).
const NETWORKS_FLAGS: &[&str] = &[];

/// The flag only `networks select` accepts.
const NETWORKS_SELECT_FLAGS: &[&str] = &["append"];

/// The flag only `state clean` and `state delete` accept.
const STATE_CLEAN_FLAGS: &[&str] = &["all"];

/// The flags of `service`. The official client accepts them on every
/// subcommand of the tree, so they are not scoped here.
const SERVICE_FLAGS: &[&str] = &[
    "allow-group",
    "disable-networks",
    "disable-profiles",
    "disable-update-settings",
    "enable-capture",
    "enable-json-socket",
    "json-socket",
    "service-env",
];

/// The flags of `profile` (the command itself has none; `claim` and `list`
/// have their own, below).
const PROFILE_FLAGS: &[&str] = &[];

/// The flag only `profile claim` accepts.
const PROFILE_CLAIM_FLAGS: &[&str] = &["owner"];

/// The flags only `profile list` accepts.
const PROFILE_LIST_FLAGS: &[&str] = &["show-id", "show-owner"];

/// The flags of `ssh`.
const SSH_FLAGS: &[&str] = &[
    "L",
    "R",
    "identity",
    "known-hosts",
    "login",
    "no-browser",
    "no-cache",
    "port",
    "strict-host-key-checking",
    "tty",
    "user",
];

/// The flags of `debug bundle`.
const DEBUG_BUNDLE_FLAGS: &[&str] = &[
    "log-file-count",
    "system-info",
    "upload-bundle",
    "upload-bundle-insecure",
    "upload-bundle-url",
];

/// The flags of `debug for`.
const DEBUG_FOR_FLAGS: &[&str] = &[
    "capture",
    "log-file-count",
    "no-updown",
    "system-info",
    "upload-bundle",
    "upload-bundle-insecure",
    "upload-bundle-url",
];

/// The flags of `debug capture`.
const DEBUG_CAPTURE_FLAGS: &[&str] =
    &["ascii", "duration", "output", "pcap", "snap-len", "verbose"];

/// The flags of `debug trace`.
const DEBUG_TRACE_FLAGS: &[&str] = &[
    "ack",
    "dport",
    "fin",
    "icmp-code",
    "icmp-type",
    "protocol",
    "psh",
    "rst",
    "sport",
    "syn",
    "urg",
];

/// The flag of the `completion` shells (`bash`, `fish`, `powershell`, `zsh`).
const COMPLETION_SHELL_FLAGS: &[&str] = &["no-descriptions"];

/// The flag only `kubernetes write-kubeconfig` accepts.
const KUBERNETES_WRITE_FLAGS: &[&str] = &["kubeconfig"];

/// The flags only `ssh sftp` accepts, on top of the `ssh` ones.
const SSH_SFTP_FLAGS: &[&str] = &["gid", "groups", "uid", "working-dir"];

/// The flags only `ssh exec` accepts, on top of the `ssh` ones.
const SSH_EXEC_FLAGS: &[&str] = &[
    "cmd",
    "gid",
    "groups",
    "no-login-shell",
    "pty",
    "shell",
    "uid",
    "working-dir",
];

/// The flags of the official client that this client cannot honor and that
/// would change semantics, privacy or security if silently ignored. They are
/// refused instead of accepted with a warning.
const UNSUPPORTED_FLAGS: &[&str] = &[
    "allow-remote-jobs",
    "anonymize",
    "anonymize-level",
    "disable-auto-connect",
    "dns-resolver-address",
    "dns-router-interval",
    "enable-local-metrics",
    "external-ip-map",
    "extra-dns-labels",
    "extra-iface-blacklist",
    "local-metrics-address",
    "log-file",
    "log-level",
    "with-custom-domain",
    "with-external-port",
    "with-name-prefix",
];

/// Harmless display-only filters that this client accepts with a warning: they
/// only change which status rows would be shown, never behavior or privacy.
const DISPLAY_FLAGS_WITHOUT_EFFECT: &[&str] = &[
    "filter-by-connection-type",
    "filter-by-ips",
    "filter-by-names",
    "filter-by-status",
];

/// The flags that protect an exposed port and that this client does not have.
const EXPOSE_PROTECTION_FLAGS: &[&str] = &["with-password", "with-pin", "with-user-groups"];

/// The flags a command defines on top of the global ones.
fn command_flags(command: &str) -> &'static [&'static str] {
    match command {
        "up" => UP_FLAGS,
        "status" => STATUS_FLAGS,
        "login" => LOGIN_FLAGS,
        "deregister" | "logout" => DEREGISTER_FLAGS,
        "expose" => EXPOSE_FLAGS,
        "networks" | "routes" => NETWORKS_FLAGS,
        "service" => SERVICE_FLAGS,
        "profile" => PROFILE_FLAGS,
        "ssh" => SSH_FLAGS,
        _ => &[],
    }
}

/// The flags a subcommand adds on top of the command ones. The official
/// client binds them to the subcommand through cobra, so `state clean --all`
/// is accepted and `state list --all` is not.
fn subcommand_flags(command: &str, subcommand: &str) -> &'static [&'static str] {
    match (command, subcommand) {
        ("state", "clean") | ("state", "delete") => STATE_CLEAN_FLAGS,
        ("networks" | "routes", "select") => NETWORKS_SELECT_FLAGS,
        ("profile", "claim") => PROFILE_CLAIM_FLAGS,
        ("profile", "list") => PROFILE_LIST_FLAGS,
        ("debug", "bundle") => DEBUG_BUNDLE_FLAGS,
        ("debug", "for") => DEBUG_FOR_FLAGS,
        ("debug", "capture") => DEBUG_CAPTURE_FLAGS,
        ("debug", "trace") => DEBUG_TRACE_FLAGS,
        ("completion", "bash" | "fish" | "powershell" | "zsh") => COMPLETION_SHELL_FLAGS,
        ("kubernetes", "write-kubeconfig") => KUBERNETES_WRITE_FLAGS,
        ("ssh", "sftp") => SSH_SFTP_FLAGS,
        ("ssh", "exec") => SSH_EXEC_FLAGS,
        _ => &[],
    }
}

/// Whether a flag is part of the surface of a command: the global flags, the
/// internal extras of ThinNetBird, or the flags of the command and of the
/// subcommand it was given.
fn is_known_flag(command: &str, subcommand: &str, name: &str) -> bool {
    GLOBAL_FLAGS.contains(&name)
        || command_flags(command).contains(&name)
        || subcommand_flags(command, subcommand).contains(&name)
}

/// Maps a short flag of a command to its long name, the way cobra binds them.
///
/// The same letter means different things in different commands (`-N` is the
/// network monitor in `up` and the name filter in `status`), and the official
/// client binds them per command, so the command has to be known first.
fn short_flag_name(command: &str, short: &str) -> Option<&'static str> {
    // The global flags of the root command, valid everywhere.
    match short {
        "A" => return Some("anonymize"),
        "c" => return Some("config"),
        "h" => return Some("help"),
        "n" => return Some("hostname"),
        "l" => return Some("log-level"),
        "m" => return Some("management-url"),
        "s" => return Some("service"),
        "k" => return Some("setup-key"),
        _ => {}
    }
    match command {
        "up" => match short {
            "F" => Some("foreground-mode"),
            "N" => Some("network-monitor"),
            _ => None,
        },
        "status" => match short {
            "C" => Some("check"),
            "d" => Some("detail"),
            "T" => Some("filter-by-connection-type"),
            "I" => Some("filter-by-ips"),
            "N" => Some("filter-by-names"),
            "S" => Some("filter-by-status"),
            "4" => Some("ipv4"),
            "6" => Some("ipv6"),
            "j" => Some("json"),
            "t" => Some("table"),
            "y" => Some("yaml"),
            _ => None,
        },
        "ssh" => match short {
            "i" => Some("identity"),
            "L" => Some("L"),
            "R" => Some("R"),
            "o" => Some("known-hosts"),
            "p" => Some("port"),
            "t" => Some("tty"),
            "u" => Some("user"),
            _ => None,
        },
        "debug" => match short {
            "d" => Some("duration"),
            "o" => Some("output"),
            "v" => Some("verbose"),
            "C" => Some("log-file-count"),
            "S" => Some("system-info"),
            "U" => Some("upload-bundle"),
            "p" => Some("protocol"),
            _ => None,
        },
        "state" => match short {
            "a" => Some("all"),
            _ => None,
        },
        "networks" | "routes" => match short {
            "a" => Some("append"),
            _ => None,
        },
        _ => None,
    }
}

impl Cli {
    /// Parses the arguments of the process.
    ///
    /// The parser is strict, the way cobra is: a flag that the command does
    /// not define, or a command the tree does not have, is refused with an
    /// `Error:` line on stderr and exit status 1. The positional arguments
    /// after the command are kept as they are, because commands such as
    /// `status` or `expose` accept them and ignore what they do not need.
    pub fn parse(argv: &[String]) -> Cli {
        // The flags are read before they are validated: the short names of
        // cobra depend on the command, and the command is not known until the
        // positional arguments are read. Every flag is kept as it was written
        // (name, value, one or two dashes) until the command is known.
        let mut raw_flags: Vec<(String, String, bool)> = Vec::new();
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
                    raw_flags.push((k.to_string(), v.to_string(), true));
                    i += 1;
                    continue;
                }
                if i + 1 < argv.len() && !argv[i + 1].starts_with('-') {
                    raw_flags.push((rest.to_string(), argv[i + 1].clone(), true));
                    i += 2;
                    continue;
                }
                raw_flags.push((rest.to_string(), "true".to_string(), true));
                i += 1;
                continue;
            }
            if a.len() > 1 && a.starts_with('-') {
                let short = &a[1..];
                let (k, mut v) = match short.split_once('=') {
                    Some((k, v)) => (k.to_string(), v.to_string()),
                    None => (short.to_string(), String::new()),
                };
                if v.is_empty() && i + 1 < argv.len() && !argv[i + 1].starts_with('-') {
                    v = argv[i + 1].clone();
                    i += 2;
                } else {
                    // A short flag with no value is a switch, the same the
                    // long form gets when it is written without one.
                    if v.is_empty() {
                        v = "true".to_string();
                    }
                    i += 1;
                }
                raw_flags.push((k, v, false));
                continue;
            }
            positional.push(a.clone());
            i += 1;
        }

        // The command is the first positional argument: the flags of the
        // command are only known once it is named.
        let command = positional.first().cloned().unwrap_or_default();
        let subcommand = positional.get(1).cloned().unwrap_or_default();
        let subsubcommand = positional.get(2).cloned().unwrap_or_default();

        // A command that the tree does not have is refused, the way the
        // official client does.
        if !command.is_empty() && !KNOWN_COMMANDS.contains(&command.as_str()) {
            eprintln!("Error: unknown command \"{}\" for \"thinnetbird\"", command);
            std::process::exit(1);
        }

        // Every flag goes through the catalog of the command and of its
        // subcommand. A flag that is not defined is refused with the name it
        // was written with, the way cobra reports it (a long flag by name, a
        // short one as an unknown shorthand).
        let mut flags: BTreeMap<String, String> = BTreeMap::new();
        for (raw, value, is_long) in raw_flags {
            let name = if is_long {
                raw.clone()
            } else {
                match short_flag_name(&command, &raw) {
                    Some(n) => n.to_string(),
                    None => raw.clone(),
                }
            };
            if !is_known_flag(&command, &subcommand, &name) {
                if is_long {
                    eprintln!("Error: unknown flag: --{}", raw);
                } else {
                    // cobra reports the first unknown shorthand of the group.
                    let c = raw.chars().next().unwrap_or('-');
                    eprintln!("Error: unknown shorthand flag: '{}' in -{}", c, raw);
                }
                std::process::exit(1);
            }
            flags.insert(name, value);
        }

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

    /// The given flags that this client cannot honor and must refuse.
    pub fn unsupported(&self) -> Vec<&'static str> {
        given(self, UNSUPPORTED_FLAGS)
    }

    /// The given display-only flags that warn and have no effect.
    pub fn without_effect(&self) -> Vec<&'static str> {
        given(self, DISPLAY_FLAGS_WITHOUT_EFFECT)
    }

    /// The given flags that ask for a protection the port would not have.
    pub fn missing_protection(&self) -> Vec<&'static str> {
        given(self, EXPOSE_PROTECTION_FLAGS)
    }

    /// The path of the state file.
    pub fn state_path(&self) -> PathBuf {
        let from_env = std::env::var("NB_CONFIG").ok();
        let from_profile = self
            .flag("profile")
            .map(|p| format!("/var/lib/netbird/{}.json", p));
        State::path(
            self.flag("config")
                .or(from_env.as_deref())
                .or(from_profile.as_deref()),
        )
    }
}

/// The flags of a list that were given and not switched off.
fn given(c: &Cli, list: &[&'static str]) -> Vec<&'static str> {
    list.iter().copied().filter(|f| c.has(f)).collect()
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
  expose      Not supported: no NetBird reverse proxy; exits with an error
  forward     Forward a local TCP port on 127.0.0.1 (not exposed to peers)
  help        Help about any command
  kubernetes  Kubernetes cluster commands.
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
  -A, --anonymize                anonymize public IP addresses, MAC addresses, and non-netbird.io domains in logs and status output; private, CGNAT, and link-local IP ranges are kept (see --anonymize-level strict)
      --anonymize-level string   anonymization level: \"default\" or \"strict\"; strict also anonymizes private, CGNAT, and link-local IP ranges, peer names, and WireGuard public keys. Setting this flag implies --anonymize
  -c, --config string            Overrides the default state file location (default \"{}\")
      --daemon-addr string       Daemon service address to serve CLI requests [unix|npipe]://[path|name]. tcp://host:port is deprecated: it carries no caller identity, so the daemon refuses every request on it (default \"unix:///var/run/netbird.sock\")
  -h, --help                     help for thinnetbird
  -n, --hostname string          Sets a custom hostname for the device
      --log-file console         sets NetBird log paths written to simultaneously. If console is specified the log will be output to stdout. If `syslog` is specified the log will be sent to syslog daemon. You can pass the flag multiple times or separate entries by `,` character (default [/var/log/netbird/client.log])
  -l, --log-level string         sets NetBird log level (default \"info\")
  -m, --management-url string    Management Service URL [http|https]://[host]:[port] (default \"https://api.netbird.io:443\")
      --preshared-key string     Sets WireGuard PreSharedKey property. If set, then only peers that have the same key can communicate.
  -s, --service string           Netbird system service name (default \"netbird\")
  -k, --setup-key string         Setup key obtained from the Management Service Dashboard (used to register peer)
      --setup-key-file string    The path to a setup key obtained from the Management Service Dashboard (used to register peer) This is ignored if the setup-key flag is provided.

Use \"thinnetbird [command] --help\" for more information about a command.",
        crate::state::DEFAULT_PATH
    );
}

/// The help of the `up` command.
pub fn usage_up() {
    println!(
        "Connect to the NetBird network using the provided setup key or SSO auth. This command will bring up the WireGuard interface, connect to the management server, and establish peer-to-peer connections with other peers in the network if required.

Usage:
  thinnetbird up [flags]

Flags:
      --allow-remote-jobs                   Allow the management server to run remote jobs (e.g. debug bundles) on this peer
      --allow-server-ssh                    Let the management service enable the SSH server on this peer
      --block-inbound                       Block inbound connections. If enabled, the client will not allow any inbound connections to the local machine nor routed networks.
                                            This overrides any policies received from the management service.
      --block-lan-access                    Block access to local networks (LAN) when using this peer as a router or exit node
  -c, --config string                       (DEPRECATED) NetBird config file location.
      --disable-auto-connect                Disables auto-connect feature. If enabled, then the client won't connect automatically when the service starts.
      --disable-client-routes               Disable client routes. If enabled, the client won't process client routes received from the management service.
      --disable-dns                         Disable DNS. If enabled, the client won't configure DNS settings.
      --disable-firewall                    Disable firewall configuration. If enabled, the client won't modify firewall rules.
      --disable-ipv6                        Disable IPv6 overlay. If enabled, the client won't request or use an IPv6 overlay address.
      --disable-server-routes               Disable server routes. If enabled, the client won't act as a router for server routes received from the management service.
      --dns-resolver-address string         Sets a custom address for NetBird's local DNS resolver. If set, the agent won't attempt to discover the best ip and port to listen on. An empty string \"\" clears the previous configuration. E.g. --dns-resolver-address 127.0.0.1:5053 or --dns-resolver-address \"\"
      --dns-router-interval duration        DNS route update interval (default 1m0s)
      --enable-local-metrics                Enables a local Prometheus /metrics endpoint exposing connection state (peers, latency, P2P vs relay).
      --external-ip-map strings             Sets external IPs maps between local addresses and interfaces.You can specify a comma-separated list with a single IP and IP/IP or IP/Interface Name. An empty string \"\" clears the previous configuration. E.g. --external-ip-map 12.34.56.78/10.0.0.1 or --external-ip-map 12.34.56.200,12.34.56.78/10.0.0.1,12.34.56.80/eth1 or --external-ip-map \"\"
      --extra-dns-labels strings            Sets DNS labelsYou can specify a comma-separated list of up to 32 labels. An empty string \"\" clears the previous configuration. E.g. --extra-dns-labels vpc1 or --extra-dns-labels vpc1,mgmt1 or --extra-dns-labels \"\"
      --extra-iface-blacklist strings       Extra list of default interfaces to ignore for listening
  -F, --foreground-mode                     start service in foreground
  -h, --help                                help for up
      --interface-name string               WireGuard interface name (default \"thinwg0\")
      --local-metrics-address string        Listen address of the local Prometheus /metrics endpoint. (default \"127.0.0.1:9191\")
      --mtu uint16                          Set MTU (Maximum Transmission Unit) for the WireGuard interface (default 1280)
  -N, --network-monitor                     Manage network monitoring. Defaults to true on Windows and macOS, false on Linux and FreeBSD. E.g. --network-monitor=false to disable or --network-monitor=true to enable.
      --no-browser                          do not open the browser for the SSO login
      --profile string                      profile name to use for the login. If not specified, the last used profile will be used.
      --qr                                  show QR code for the SSO login URL (useful for headless machines without browser access)
      --wireguard-port uint16               WireGuard interface listening port (default 51820)"
    );
}

/// The help of the `status` command.
pub fn usage_status() {
    println!(
        "Display the current status of the NetBird client, including connection status, peer information, and network details.

Usage:
  thinnetbird status [flags]

Flags:
  -C, --check string                       run a health check and exit with code 0 on success, 1 on failure (live|ready|startup)
  -d, --detail                             display detailed status information in human-readable format
  -T, --filter-by-connection-type string   filters the detailed output by connection type (P2P|Relayed), e.g., --filter-by-connection-type P2P
  -I, --filter-by-ips strings              filters the detailed output by a list of one or more IPs (v4 or v6), e.g., --filter-by-ips 100.64.0.100,fd00::1
  -N, --filter-by-names strings            filters the detailed output by a list of one or more peer FQDN or hostnames, e.g., --filter-by-names peer-a,peer-b.netbird.cloud
  -S, --filter-by-status string            filters the detailed output by connection status(idle|connecting|connected), e.g., --filter-by-status connected
  -h, --help                               help for status
  -4, --ipv4                               display only NetBird IPv4 of this peer, e.g., --ipv4 will output 100.64.0.33
  -6, --ipv6                               display only NetBird IPv6 of this peer
  -j, --json                               display detailed status information in json format
  -t, --table                              display peers in a table, supports the --filter-by-* flags
  -y, --yaml                               display detailed status information in yaml format"
    );
}

/// The help of the `down` command.
pub fn usage_down() {
    println!(
        "Disconnect the NetBird client from the network and management service. This will terminate all active connections with the remote peers.

Usage:
  thinnetbird down [flags]

Flags:
  -h, --help   help for down"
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
  capture     Capture packets on the WireGuard interface
  config      Dump the effective configuration
  cpu         Profile the daemon's CPU usage
  for         Run debug logs for a specified duration and create a debug bundle
  log         Manage logging for the NetBird daemon
  persistence Set sync response memory persistence
  trace       Trace a packet through the firewall

Flags:
  -h, --help   help for debug"
    );
}

/// The help of the `debug cpu` command.
pub fn usage_debug_cpu() {
    println!(
        "Starts and stops CPU profiling in the running daemon without restarting it.
The profile is included in the next debug bundle as cpu.prof.

Profiling is not time limited: it keeps running, and keeps costing CPU, until
\"thinnetbird debug cpu stop\" is run.

Usage:
  thinnetbird debug cpu [command]

Available Commands:
  start       Start CPU profiling in the daemon
  stop        Stop CPU profiling in the daemon

Flags:
  -h, --help   help for cpu"
    );
}

/// The help of the `debug log` command.
pub fn usage_debug_log() {
    println!(
        "Commands to manage logging settings for the NetBird daemon, including ICE, gRPC, and general log levels.

Usage:
  thinnetbird debug log [command]

Available Commands:
  level       Set the logging level for this session

Flags:
  -h, --help   help for log"
    );
}

/// The help of the `debug capture` command.
pub fn usage_debug_capture() {
    println!(
        "Captures decrypted packets flowing through the WireGuard interface.

Default output is human-readable text. Use --pcap or --output for pcap binary.
Requires --enable-capture to be set at service install or reconfigure time.

Examples:
  thinnetbird debug capture
  thinnetbird debug capture host 100.64.0.1 and port 443
  thinnetbird debug capture tcp
  thinnetbird debug capture icmp
  thinnetbird debug capture src host 10.0.0.1 and dst port 80
  thinnetbird debug capture -o capture.pcap
  thinnetbird debug capture --pcap | tshark -r -
  thinnetbird debug capture --pcap | tcpdump -r - -n

Usage:
  thinnetbird debug capture [flags]

Flags:
      --ascii               Print payload as ASCII after each packet (useful for HTTP)
  -d, --duration duration   Capture duration (0 = until interrupted)
  -h, --help                help for capture
  -o, --output string       Write pcap to file instead of stdout
      --pcap                Force pcap binary output (default when --output is set)
      --snap-len uint32     Max bytes per packet (0 = full)
  -v, --verbose             Show seq/ack, TTL, window, total length"
    );
}

/// The help of the `networks` command.
pub fn usage_networks() {
    println!(
        "Commands to list, select, or deselect networks. Replaces the \"routes\" command.

Usage:
  thinnetbird networks [command]

Aliases:
  networks, routes

Available Commands:
  deselect    Deselect networks
  list        List networks
  select      Select network

Flags:
  -h, --help   help for networks"
    );
}

/// The help of the `state` command.
pub fn usage_state() {
    println!(
        "Provides commands for managing and inspecting the NetBird daemon state.

Usage:
  thinnetbird state [command]

Available Commands:
  clean       Clean stored states
  delete      Delete stored states
  list        List all stored states

Flags:
  -h, --help   help for state"
    );
}

/// The help of the `service` command.
pub fn usage_service() {
    println!(
        "Manage the NetBird daemon service

Usage:
  thinnetbird service [command]

Available Commands:
  install      Install NetBird service
  reconfigure  reconfigures NetBird service with new settings
  reset-params Remove saved service install parameters
  restart      restarts NetBird service
  run          runs NetBird as service
  start        starts NetBird service
  status       shows NetBird service status
  stop         stops NetBird service
  uninstall    uninstalls NetBird service from system

Flags:
      --allow-group strings       Restricts the daemon control socket and the JSON socket to the given group. Accounts outside it cannot connect at all, so nothing the daemon exposes is reachable from them. On Windows the daemon's own account, LocalSystem and elevated administrators keep access regardless. Takes a group name, or a numeric GID on Unix and a SID on Windows; Unix accepts a single group, Windows a comma-separated list of groups or accounts. Names are resolved when the service is installed, LDAP, SSSD and Active Directory groups included. To persist, use: thinnetbird service install --allow-group <group>
      --disable-networks          Disables network selection. If enabled, the client will not allow listing, selecting, or deselecting networks. To persist, use: thinnetbird service install --disable-networks
      --disable-profiles          Disables profiles feature. If enabled, the client will not be able to change or edit any profile. To persist this setting, use: thinnetbird service install --disable-profiles
      --disable-update-settings   Disables update settings feature. If enabled, the client will not be able to change or edit any settings. To persist this setting, use: thinnetbird service install --disable-update-settings
      --enable-capture            Enables packet capture via 'thinnetbird debug capture'. To persist, use: thinnetbird service install --enable-capture
      --enable-json-socket        Enables the HTTP/JSON API socket served by grpc-gateway. To persist, use: thinnetbird service install --enable-json-socket
  -h, --help                      help for service
      --json-socket string        HTTP/JSON API socket address unix://path. tcp://host:port is deprecated: it carries no caller identity, so the daemon refuses every request on it. Requires --enable-json-socket to serve. To persist, use: thinnetbird service install --enable-json-socket --json-socket (default \"unix:///var/run/netbird-http.sock\")"
    );
}

/// The help of the `profile` command.
pub fn usage_profile() {
    println!(
        "Commands to list, add, remove, and switch profiles. Profiles allow you to maintain different accounts in one client app.

Usage:
  thinnetbird profile [command]

Available Commands:
  add         Add a new profile
  claim       Record an owner on a profile
  list        List all profiles
  remove      Remove a profile
  rename      Renames an existing profile
  select      Select a profile

Flags:
  -h, --help   help for profile"
    );
}

/// The help of the refused `expose` command.
pub fn usage_expose() {
    println!(
        "This command is not supported: ThinNetBird has no NetBird reverse proxy
or ingress API, so it cannot publish a port to other peers. `expose` exits
with an error and never binds a local port.

For a loopback-only local forward, use:
  thinnetbird forward <local_port>:<remote_host>:<remote_port>

Usage:
  thinnetbird expose [flags]

Flags:
  -h, --help   help for expose"
    );
}

/// The help of the `forward` command.
pub fn usage_forward() {
    println!(
        "Forward a local TCP port on 127.0.0.1 to a remote host through the
normal routing table (for example a NetBird peer address while `up` runs).
The listener is loopback-only and is NOT published or exposed to NetBird peers.

Usage:
  thinnetbird forward <local_port>:<remote_host>:<remote_port> [flags]

Examples:
  thinnetbird forward 8080:100.64.0.5:80

Flags:
  -h, --help   help for forward"
    );
}

/// The help of the `ssh` command.
pub fn usage_ssh() {
    println!(
        "Usage of ssh-flags:
  -c string
    \tNetbird config file location
  -config string
    \tNetbird config file location
  -i string
    \tPath to SSH private key file
  -identity string
    \tPath to SSH private key file
  -known-hosts string
    \tPath to known_hosts file
  -l string
    \tsets Netbird log level (default \"info\")
  -log-level string
    \tsets Netbird log level (default \"info\")
  -login string
    \tSSH username (alias for --user)
  -no-browser
    \tdo not open the browser for SSO login
  -no-cache
    \tSkip cached JWT token and force fresh authentication
  -o string
    \tPath to known_hosts file
  -p int
    \tSSH port (default 22)
  -port int
    \tSSH port (default 22)
  -strict-host-key-checking
    \tEnable strict host key checking (default true)
  -t\tForce pseudo-terminal allocation
  -tty
    \tForce pseudo-terminal allocation
  -u string
    \tSSH username
  -user string
    \tSSH username
Connect to a NetBird peer using SSH with support for port forwarding.

Port Forwarding:
  -L [bind_address:]port:host:hostport   Local port forwarding
  -L [bind_address:]port:/path/to/socket Local port forwarding to Unix socket
  -R [bind_address:]port:host:hostport   Remote port forwarding
  -R [bind_address:]port:/path/to/socket Remote port forwarding to Unix socket

SSH Options:
  -p, --port int                       Remote SSH port (default 22)
  -u, --user string                    SSH username
      --login string                   SSH username (alias for --user)
  -t, --tty                            Force pseudo-terminal allocation
      --strict-host-key-checking       Enable strict host key checking (default: true)
  -o, --known-hosts string             Path to known_hosts file

Examples:
  thinnetbird ssh peer-hostname
  thinnetbird ssh root@peer-hostname
  thinnetbird ssh --login root peer-hostname
  thinnetbird ssh peer-hostname ls -la
  thinnetbird ssh peer-hostname whoami
  thinnetbird ssh -t peer-hostname tmux                  # Force PTY for tmux/screen
  thinnetbird ssh -t peer-hostname sudo -i               # Force PTY for interactive sudo
  thinnetbird ssh -L 8080:localhost:80 peer-hostname     # Local port forwarding
  thinnetbird ssh -R 9090:localhost:3000 peer-hostname   # Remote port forwarding
  thinnetbird ssh -L \"*:8080:localhost:80\" peer-hostname # Bind to all interfaces
  thinnetbird ssh -L 8080:/tmp/socket peer-hostname      # Unix socket forwarding

Usage:
  thinnetbird ssh [flags] [user@]host [command]

Aliases:
  ssh, ssh

Flags:
  -L, --L stringArray              Local port forwarding [bind_address:]port:host:hostport
  -R, --R stringArray              Remote port forwarding [bind_address:]port:host:hostport
  -h, --help                       help for ssh
  -o, --known-hosts string         Path to known_hosts file (default: ~/.ssh/known_hosts)
      --login string               SSH username (alias for --user)
      --no-browser                 do not open the browser for SSO login
      --no-cache                   Skip cached JWT token and force fresh authentication
  -p, --port int                   Remote SSH port (default 22)
      --strict-host-key-checking   Enable strict host key checking (default: true) (default true)
  -t, --tty                        Force pseudo-terminal allocation
  -u, --user string                SSH username"
    );
}

/// The help of the `completion` command.
pub fn usage_completion() {
    println!(
        "Generate the autocompletion script for thinnetbird for the specified shell.
See each sub-command's help for details on how to use the generated script.

Usage:
  thinnetbird completion [command]

Available Commands:
  bash        Generate the autocompletion script for bash
  fish        Generate the autocompletion script for fish
  powershell  Generate the autocompletion script for powershell
  zsh         Generate the autocompletion script for zsh

Flags:
  -h, --help   help for completion"
    );
}

/// The help of the `kubernetes` command.
pub fn usage_kubernetes() {
    println!(
        "Kubernetes cluster commands.

Usage:
  thinnetbird kubernetes [command]

Available Commands:
  list             List Kubernetes clusters.
  write-kubeconfig Write kubeconfig for a Kubernetes cluster.

Flags:
  -h, --help   help for kubernetes"
    );
}

/// The help of the `posture` command (hidden in the official client: the
/// daemon invokes it to run posture checks). ThinNetBird keeps the surface so
/// the flag set matches the official one, and prints the help.
pub fn usage_posture() {
    println!(
        "Posture helpers invoked by the NetBird daemon

Usage:
  thinnetbird posture [command]

Available Commands:
  cert-proof  Print the certificate proof of a posture check

Flags:
  -h, --help   help for posture"
    );
}

/// The help of the `version` command.
pub fn usage_version() {
    println!(
        "Print the NetBird's client application version

Usage:
  thinnetbird version [flags]

Flags:
  -h, --help   help for version"
    );
}

/// The help of the `deregister` command.
pub fn usage_deregister() {
    println!(
        "This command removes the local state and private key of this peer. It does not delete the peer on the management server; remove it from the dashboard to revoke it there.

Usage:
  thinnetbird deregister [flags]

Aliases:
  deregister, logout

Flags:
  -h, --help             help for deregister
      --profile string   profile name to use for the login. If not specified, the last used profile will be used."
    );
}

/// The help of the `login` command.
pub fn usage_login() {
    println!(
        "Log in to the NetBird network using a setup key or SSO

Usage:
  thinnetbird login [flags]

Flags:
  -c, --config string    (DEPRECATED) Netbird config file location
      --extend           refresh the SSO session expiry without tearing down the tunnel (requires an active connection)
  -h, --help             help for login
      --no-browser       do not open the browser for SSO login
      --profile string   profile name to use for the login. If not specified, the last used profile will be used.
      --qr               show QR code for the SSO login URL (useful for headless machines without browser access)"
    );
}

/// Prints the state of the client in the format of the official client.
pub fn print_status(state: &State, detail: bool) {
    println!("Peers count: {}", state.peers.len());
    if state.userspace {
        println!("Interface type: Userspace (the WireGuard of the kernel is not usable)");
    }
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
            if state.connected {
                "Connected"
            } else {
                "Disconnected"
            }
        );
        println!("  DNS servers:   {}", state.dns_servers.join(", "));
        println!("  Relay servers: {}", state.relay_servers.join(", "));
        println!("  STUN servers:  {}", state.stun_servers.join(", "));
        println!(
            "  SSH server:    {}",
            if state.ssh_enabled {
                "enabled"
            } else {
                "disabled"
            }
        );
        println!(
            "  Exit node:     {}",
            if state.exit_node {
                "enabled"
            } else {
                "disabled"
            }
        );
        println!(
            "  Firewall:      {}",
            if state.firewall {
                "managed"
            } else {
                "unmanaged"
            }
        );
        println!(
            "  Routing:       {}",
            if state.routing { "enabled" } else { "disabled" }
        );
        println!(
            "  Port forward:  {}",
            if state.port_forwarding {
                "enabled"
            } else {
                "disabled"
            }
        );
        println!(
            "  Relay:         {}",
            if state.relay { "enabled" } else { "disabled" }
        );
        println!();
    }

    println!("{} {} {} {}", "Peer Name", "IP(s)", "Connection", "Status");
    for p in &state.peers {
        let ips = p.ips.join(", ");
        println!(
            "{} {} {} {}",
            p.name,
            ips,
            if p.connection.is_empty() {
                "N/A"
            } else {
                &p.connection
            },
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
        if state.connected {
            "Connected"
        } else {
            "Disconnected"
        }
    );
    println!("  \"dns_servers\": [{}],", json_list(&state.dns_servers));
    println!(
        "  \"relay_servers\": [{}],",
        json_list(&state.relay_servers)
    );
    println!("  \"stun_servers\": [{}],", json_list(&state.stun_servers));
    println!("  \"userspace\": {},", state.userspace);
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
    println!("userspace: {}", state.userspace);
    println!(
        "state: {}",
        if state.connected {
            "Connected"
        } else {
            "Disconnected"
        }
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
    println!("{} {} {} {}", "Peer Name", "IP(s)", "Connection", "Status");
    for p in &state.peers {
        println!(
            "{} {} {} {}",
            p.name,
            p.ips.join(", "),
            if p.connection.is_empty() {
                "N/A"
            } else {
                &p.connection
            },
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
    relayed: &std::collections::HashSet<String>,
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
            let (connection, connected) = if connected.contains_key(&p.wg_pubkey) {
                ("P2P", true)
            } else if relayed.contains(&p.wg_pubkey) {
                ("Relayed", true)
            } else {
                ("N/A", false)
            };
            PeerState {
                name: p.fqdn.clone(),
                ips,
                connection: connection.to_string(),
                connected,
                latency_ms: 0,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(line: &str) -> Cli {
        let argv: Vec<String> = line.split(' ').map(str::to_string).collect();
        Cli::parse(&argv)
    }

    #[test]
    fn semantic_flags_are_refused_not_warned() {
        let c =
            parse("up --external-ip-map 192.0.2.1 --allow-remote-jobs=false -l debug --mtu 1280");
        assert_eq!(c.unsupported(), ["external-ip-map", "log-level"]);
        assert!(c.without_effect().is_empty());
        assert_eq!(parse("up --anonymize").unsupported(), ["anonymize"]);
        assert_eq!(
            parse("up --disable-auto-connect").unsupported(),
            ["disable-auto-connect"]
        );
        assert_eq!(
            parse("up --extra-iface-blacklist eth0").unsupported(),
            ["extra-iface-blacklist"]
        );
        assert!(parse("up --foreground-mode").unsupported().is_empty());
    }

    #[test]
    fn display_filters_still_only_warn() {
        let c = parse("status --filter-by-status connected --filter-by-ips 100.64.0.1");
        assert_eq!(c.without_effect(), ["filter-by-ips", "filter-by-status"]);
        assert!(c.unsupported().is_empty());
    }

    #[test]
    fn expose_flags_are_refused() {
        assert_eq!(
            parse("expose 80 --with-custom-domain app.example.com").unsupported(),
            ["with-custom-domain"]
        );
        assert_eq!(
            parse("expose 80 --with-external-port 443").unsupported(),
            ["with-external-port"]
        );
        assert_eq!(
            parse("expose 80 --with-name-prefix app").unsupported(),
            ["with-name-prefix"]
        );
    }

    #[test]
    fn a_protection_that_is_missing_is_noticed() {
        assert_eq!(
            parse("expose 80 --with-pin 123456").missing_protection(),
            ["with-pin"]
        );
        assert!(parse("expose 80").missing_protection().is_empty());
    }
}
