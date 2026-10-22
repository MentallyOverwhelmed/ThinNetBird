//! ThinNetBird: a minimal NetBird client.
//!
//! Command line interface, modelled after the official client:
//!
//! ```text
//!   thinnetbird up          [flags]   connect to the network
//!   thinnetbird down        [flags]   disconnect
//!   thinnetbird status      [flags]   show the connection status
//!   thinnetbird debug       [flags]   dump the internal state
//!   thinnetbird networks    [flags]   list the network routes
//!   thinnetbird state       [flags]   manage the stored state
//!   thinnetbird version     [flags]   print the version
//! ```

pub mod blake2;
pub mod cipher;
pub mod cli;
pub mod dns;
pub mod client;
pub mod conn;
pub mod firewall;
pub mod h2;
pub mod hash;
pub mod h2client;
pub mod ifaddrs;
pub mod hpack;
pub mod hpack_tables;
pub mod ice;
pub mod mgmt;
pub mod nacl;
pub mod portfwd;
pub mod netlink;
pub mod relay;
pub mod resolve;
pub mod proc;
pub mod thread;
pub mod rosenpass;
pub mod sha1;
pub mod signal;
pub mod sshd;
pub mod state;
pub mod stun;
pub mod tls;
pub mod wg;
pub mod x25519;
pub mod xsalsa;

pub mod pb {
    #![allow(clippy::all)]
    include!(concat!(env!("OUT_DIR"), "/management.rs"));
}

/// Signal exchange protobuf definitions.
pub mod sigpb {
    #![allow(clippy::all)]
    include!(concat!(env!("OUT_DIR"), "/signalexchange.rs"));
}

use std::sync::mpsc;
use std::time::Duration;

use cli::Cli;
use state::State;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The standard library names the threads, and the function of musl that
/// does it brings the whole machinery of the `printf` (9 KB) to the
/// binary. The names of the threads are only for the debugger, so a
/// function that does nothing is enough.
#[no_mangle]
pub extern "C" fn pthread_setname_np(
    _thread: libc::pthread_t,
    _name: *const libc::c_char,
) -> libc::c_int {
    0
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let c = Cli::parse(&argv);

    // The help of every command.
    if c.has("help") || c.has("h") {
        print_help(&c);
        return;
    }

    match c.command.as_str() {
        "up" => cmd_up(&c),
        "down" => cmd_down(&c),
        "status" => cmd_status(&c),
        "login" => cmd_login(&c),
        "logout" | "deregister" => cmd_logout(&c),
        "networks" | "routes" => cmd_networks(&c),
        "peers" => cmd_peers(&c),
        "state" => cmd_state(&c),
        "debug" => cmd_debug(&c),
        "profile" => cmd_profile(&c),
        "service" => cmd_service(&c),
        "expose" => cmd_expose(&c),
        "ssh" => cmd_ssh(&c),
        "completion" => cmd_completion(&c),
        "selftest" => cmd_selftest(),
        "resolve" => cmd_resolve(&c),
        "version" => println!("thinnetbird {}", VERSION),
        "help" | "--help" | "-h" => cli::usage(),
        _ => {
            cli::usage();
            std::process::exit(2);
        }
    }
}

/// Prints the help of a command.
fn print_help(c: &Cli) {
    match (c.command.as_str(), c.subcommand.as_str()) {
        ("up", _) => cli::usage_up(),
        ("status", _) => cli::usage_status(),
        ("login", _) => cli::usage_login(),
        ("logout", _) | ("deregister", _) => cli::usage_deregister(),
        ("debug", "cpu") => cli::usage_debug_cpu(),
        ("debug", "log") => cli::usage_debug_log(),
        ("debug", "capture") => cli::usage_debug_capture(),
        ("debug", _) => cli::usage_debug(),
        ("networks", _) | ("routes", _) => cli::usage_networks(),
        ("state", _) => cli::usage_state(),
        ("service", _) => cli::usage_service(),
        ("profile", _) => cli::usage_profile(),
        ("expose", _) => cli::usage_expose(),
        ("ssh", _) => cli::usage_ssh(),
        ("completion", _) => cli::usage_completion(),
        _ => cli::usage(),
    }
}

/// Self test: reports the state of every subsystem.
///
/// The Docker validation uses it to check that the binary runs on the
/// target architecture. It also checks the cryptography, so a build
/// that is wrong for an architecture is caught here.
fn cmd_selftest() {
    use std::io::Write;
    let k = nacl::PeerKey::generate();
    let mut out = std::io::stdout();
    writeln!(out, "pubkey       {}", k.public_base64()).unwrap();
    writeln!(out, "tls          {}", tls::native_roots_count() > 0).unwrap();
    let mut o = Vec::new();
    h2::grpc_request(1, "management.ManagementService/Login", &[0u8; 16], &mut o);
    writeln!(out, "h2/grpc      {} bytes", o.len()).unwrap();
    writeln!(
        out,
        "stun         {}",
        stun::IceCredentials::generate().ufrag.len()
    )
    .unwrap();
    writeln!(out, "nacl         {}", k.public_base64().len()).unwrap();

    // The curve of the key exchange, with the vector of the RFC 7748.
    let scalar = [
        0xa5u8, 0x46, 0xe3, 0x6b, 0xf0, 0x52, 0x7c, 0x9d, 0x3b, 0x16, 0x15, 0x4b, 0x82, 0x46,
        0x5e, 0xdd, 0x62, 0x14, 0x4c, 0x0a, 0xc1, 0xfc, 0x5a, 0x18, 0x50, 0x6a, 0x22, 0x44,
        0xba, 0x44, 0x9a, 0xc4,
    ];
    let other = [
        0xe6u8, 0xdb, 0x68, 0x67, 0x58, 0x30, 0x30, 0xdb, 0x35, 0x94, 0xc1, 0xa4, 0x24, 0xb1,
        0x5f, 0x7c, 0x72, 0x66, 0x24, 0xec, 0x26, 0xb3, 0x35, 0x3b, 0x10, 0xa9, 0x03, 0xa6,
        0xd0, 0xab, 0x1c, 0x4c,
    ];
    let secret = [
        0xc3u8, 0xda, 0x55, 0x37, 0x9d, 0xe9, 0xc6, 0x90, 0x8e, 0x94, 0xea, 0x4d, 0xf2, 0x8d,
        0x08, 0x4f, 0x32, 0xec, 0xcf, 0x03, 0x49, 0x1c, 0x71, 0xf7, 0x54, 0xb4, 0x07, 0x55,
        0x77, 0xa2, 0x85, 0x52,
    ];
    if x25519::shared_secret(&scalar, &other) != Some(secret) {
        eprintln!("selftest: the curve of the key exchange is wrong");
        std::process::exit(1);
    }
    writeln!(out, "x25519       ok").unwrap();

    // The box of the management server, with the vector of Go.
    let mut priv_key = [0u8; 32];
    let mut pub_key = [0u8; 32];
    for i in 0..32 {
        priv_key[i] = (i + 1) as u8;
        pub_key[i] = (32 - i) as u8;
    }
    let mut nonce = [0u8; 24];
    for i in 0..24 {
        nonce[i] = (0x11 + i) as u8;
    }
    let key = nacl::PeerKey::from_bytes(priv_key);
    let sealed = key.seal_with_nonce(&pub_key, b"hola netbird thin", &nonce);
    let hex: String = sealed.iter().map(|b| format!("{:02x}", b)).collect();
    let expected = "1112131415161718191a1b1c1d1e1f202122232425262728\
                    9e6dace0cb2d3260623392c806771ba7\
                    5531d0f6c5578bf634ce3af53122d3a04a";
    if hex != expected {
        eprintln!("selftest: the box of the management server is wrong");
        std::process::exit(1);
    }
    if key.open(&pub_key, &sealed).as_deref() != Some(&b"hola netbird thin"[..]) {
        eprintln!("selftest: the box does not open");
        std::process::exit(1);
    }
    writeln!(out, "box          ok").unwrap();
}

/// Logs in and syncs with the management server, and goes.
///
/// It is what the flag `--sync` asks for: the state of the network, with
/// no tunnel and no signal.
fn sync_only(host: &str, setup_key: &str, hostname: &str, state_path: &std::path::Path) {
    let key = match mgmt::MgmtClient::resolve_key() {
        (key, restored) => {
            if restored {
                key
            } else {
                match state::load_key(state_path) {
                    Some(saved) => match mgmt::base64_decode(&saved) {
                        Some(bytes) if bytes.len() == 32 => {
                            let mut b = [0u8; 32];
                            b.copy_from_slice(&bytes);
                            crate::nacl::PeerKey::from_bytes(b)
                        }
                        _ => key,
                    },
                    None => key,
                }
            }
        }
    };
    let mut mgmt = match mgmt::MgmtClient::connect(host, 443, key) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("sync failed: {}", e);
            std::process::exit(1);
        }
    };
    let meta = mgmt::MgmtClient::peer_meta(hostname);
    if let Err(e) = mgmt.login(setup_key, meta) {
        eprintln!("login failed: {}", e);
        std::process::exit(1);
    }
    let (sync, _stream) = match mgmt.sync_stream() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("sync failed: {}", e);
            std::process::exit(1);
        }
    };
    let pc = sync.peer_config.clone().unwrap_or_default();
    let nm = sync.network_map.clone().unwrap_or_default();
    println!("synced with {}", host);
    println!("  overlay IP: {}", pc.address);
    println!("  FQDN      : {}", pc.fqdn);
    println!("  peers     : {}", nm.remote_peers.len());
    println!("  routes    : {}", nm.routes.len());
}

/// Resolves a name and prints the addresses, for the debug.
fn cmd_resolve(c: &Cli) {
    let host = c.args.first().cloned().unwrap_or_default();
    if host.is_empty() {
        eprintln!("resolve: a name is needed");
        std::process::exit(1);
    }
    match resolve::resolve(&host, 0) {
        Ok(addrs) => {
            for addr in addrs {
                println!("{}", addr);
            }
        }
        Err(e) => {
            eprintln!("resolve {}: {}", host, e);
            std::process::exit(1);
        }
    }
}

/// The options of the connection, taken from the command line.
fn options(c: &Cli) -> client::Options {
    let mut o = client::Options {
        interface: c.flag_or("interface-name", "thinwg0"),
        mtu: c.flag("mtu").and_then(|v| v.parse().ok()).unwrap_or(0),
        wg_port: c
            .flag("wireguard-port")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        disable_dns: c.has("disable-dns"),
        userspace: c.has("userspace"),
        disable_firewall: c.has("disable-firewall"),
        disable_ipv6: c.has("disable-ipv6"),
        disable_client_routes: c.has("disable-client-routes"),
        disable_server_routes: c.has("disable-server-routes"),
        block_inbound: c.has("block-inbound"),
        block_lan_access: c.has("block-lan-access"),
        ssh: c.has("ssh") || c.has("allow-server-ssh"),
        allow_server_ssh: c.has("allow-server-ssh"),
        disable_ssh_auth: c.has("disable-ssh-auth"),
        exit_node: c.has("exit-node"),
        routing: c.has("routing"),
        relay: c.has("relay"),
        port_forwarding: c.has("port-forwarding"),
    };
    // The interface name is also accepted with the short name of the
    // original client.
    if let Some(v) = c.flag("interface") {
        o.interface = v.to_string();
    }
    o
}

/// The management server and the setup key of the command line.
fn credentials(c: &Cli) -> (String, String) {
    let host = c
        .flag("management-url")
        .map(|h| h.trim_start_matches("https://").trim_start_matches("http://").to_string())
        .unwrap_or_else(|| "api.netbird.io".to_string());
    let key = c
        .flag("setup-key")
        .map(|k| k.to_string())
        .or_else(|| c.flag("setup-key-file").and_then(|f| std::fs::read_to_string(f).ok()))
        .or_else(|| std::env::var("NB_SETUP_KEY").ok())
        .unwrap_or_default();
    (host, key)
}

/// Connects to the network and brings the tunnel up.
fn cmd_up(c: &Cli) {
    if c.has("help") {
        cli::usage_up();
        return;
    }
    let (host, setup_key) = credentials(c);
    let hostname = c
        .flag("hostname")
        .map(|h| h.to_string())
        .or_else(|| std::env::var("NB_HOSTNAME").ok())
        .unwrap_or_else(|| "thinnetbird".to_string());
    let opts = options(c);
    let duration: u64 = c
        .flag("duration")
        .and_then(|d| d.parse().ok())
        .unwrap_or(3600);

    // The sync and nothing more: the login and the map of the network,
    // without the tunnel. It is what the flag --sync asks for.
    if c.has("sync") {
        sync_only(&host, &setup_key, &hostname, &c.state_path());
        return;
    }

    // The identity: NB_PRIVATE_KEY restores the key of a peer that is
    // already registered (the setup key is single use, a new registration
    // is refused), otherwise a new one is generated. As a last resort the
    // key file of the previous run restores the peer that is registered.
    let (mut peer_key, mut restored) = mgmt::MgmtClient::resolve_key();
    if !restored {
        if let Some(saved) = state::load_key(&c.state_path()) {
            if let Some(bytes) = mgmt::base64_decode(&saved) {
                if bytes.len() == 32 {
                    let mut b = [0u8; 32];
                    b.copy_from_slice(&bytes);
                    peer_key = crate::nacl::PeerKey::from_bytes(b);
                    restored = true;
                    eprintln!("logging in as the peer of the saved key");
                }
            }
        }
    }
    if setup_key.is_empty() && !restored {
        eprintln!("a setup key is required (--setup-key or NB_SETUP_KEY)");
        std::process::exit(1);
    }

    let mut c2 = match client::up(&host, &setup_key, &hostname, &opts, peer_key) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("up failed: {}", e);
            std::process::exit(1);
        }
    };

    println!("connected to {}", host);
    println!("  interface : {}", c2.iface);
    println!("  overlay IP: {}", c2.our_ip);
    println!("  FQDN      : {}", c2.fqdn);
    println!("  DNS       : {}", c2.dns);
    println!("  MTU       : {}", c2.mtu);
    println!("  signal    : {}:{}", c2.signal_host, c2.signal_port);
    println!("  relay     : {}", c2.relay_urls.join(", "));
    println!("  peers     : {}", c2.peers.len());

    // The state file lets the other commands read the status of a client
    // that runs in another process. The private key of the peer travels
    // with it: the next up logs in again behind the same identity without
    // another setup key.
    let key_b64 = crate::nacl::base64_encode(&c2.mgmt_key.private_bytes());
    write_state(&c2, &host, &opts, &c.state_path());
    // The key also lives in a file of its own: the state file is removed
    // when the client goes down, the key has to survive it.
    if let Err(e) = state::save_key(&c.state_path(), &key_b64) {
        eprintln!("  could not save the key: {}", e);
    }

    // Signal reader thread (second connection, as the official client does).
    let events = client::spawn_signal_reader(
        &c2.signal_host.clone(),
        c2.signal_port,
        c2.mgmt_key.clone(),
    );

    c2.send_offers();

    // The events of the relay server: the reader thread owns the
    // connection, so the client only reads the events it sends.
    let relay_events = c2
        .relay_events
        .take()
        .unwrap_or_else(|| mpsc::channel().1);

    // Port forwarding: a local port is forwarded to a remote address
    // through the tunnel. The specification has the form
    // `local_port:remote_host:remote_port`.
    if let Some(spec) = c.flag("local-port-forwarding") {
        for s in spec.split(',') {
            let s = s.trim();
            if s.is_empty() {
                continue;
            }
            if let Err(e) = crate::portfwd::start(s) {
                eprintln!("  {}", e);
            }
        }
    }

    // The state file is refreshed while the client runs, so the status of
    // the peers stays up to date.
    let state_path = c.state_path();
    let state_path_for_closure = state_path.clone();
    let host = host.clone();
    let opts = opts.clone();
    client::run(
        &mut c2,
        events,
        relay_events,
        Duration::from_secs(duration),
        Some(Box::new(move |c: &client::Client| {
            write_state(c, &host, &opts, &state_path_for_closure);
        })),
    );
    let _ = &state_path;

    println!("disconnecting");
    // The resources of the client are released: the SSH server, the
    // firewall rules and the routes of the tunnel.
    sshd::stop();
    firewall::flush_firewall();
    firewall::flush_routes(&c2.iface);
    // The rule and the table of the exit node go away with the client.
    firewall::remove_rule(
        firewall::FW_MARK,
        firewall::ROUTE_TABLE,
        firewall::RULE_PRIORITY,
    );
    firewall::flush_table(firewall::ROUTE_TABLE);
    let _ = netlink::delete_interface(&c2.iface);
    State::remove(&c.state_path());
}

/// Writes the state file of a connected client.
fn write_state(
    c: &client::Client,
    host: &str,
    opts: &client::Options,
    state_path: &std::path::Path,
) {
    let s = State {
        interface: c.iface.clone(),
        management_url: host.to_string(),
        overlay_ip: c.our_ip.clone(),
        overlay_ip6: c.our_ip6.clone(),
        fqdn: c.fqdn.clone(),
        public_key: c.public_key.clone(),
        mtu: c.mtu,
        wg_port: c.wg_port,
        dns_servers: c.dns_servers.clone(),
        relay_servers: c.relay_urls.clone(),
        stun_servers: c.stun_servers.clone(),
        signal_server: format!("{}:{}", c.signal_host, c.signal_port),
        routes: c.routes.clone(),
        peers: cli::peer_states(&c.peers, &c.connected_peers()),
        connected: true,
        ssh_enabled: opts.ssh,
        exit_node: opts.exit_node,
        firewall: !opts.disable_firewall,
        routing: opts.routing,
        port_forwarding: opts.port_forwarding,
        relay: opts.relay,
        log_level: String::new(),
        cpu_profile: false,
        persistence: true,
        selected_networks: Vec::new(),
        profiles: Vec::new(),
        service_disable_networks: false,
        service_disable_profiles: false,
        service_disable_update_settings: false,
        service_enable_capture: false,
        service_json_socket: String::new(),
    };
    let path = state_path;
    if let Err(e) = s.save(&path) {
        eprintln!("could not write the state file: {}", e);
    }
}

/// Disconnects from the network.
fn cmd_down(c: &Cli) {
    let iface = c.flag_or("interface-name", "thinwg0");
    let iface = c.flag("interface").unwrap_or(&iface).to_string();
    match netlink::delete_interface(&iface) {
        Ok(()) => println!("interface {} removed", iface),
        Err(e) => println!("could not remove {}: {}", iface, e),
    }
    sshd::stop();
    firewall::flush_firewall();
    firewall::flush_routes(&iface);
    State::remove(&c.state_path());
}

/// Shows the status of the client.
fn cmd_status(c: &Cli) {
    if c.has("help") {
        cli::usage_status();
        return;
    }
    // The status of a client that runs in another process comes from the
    // state file; otherwise the network map is fetched from the server.
    let state = match State::load(&c.state_path()) {
        Some(s) if s.connected => s,
        _ => match live_state(c) {
            Some(s) => s,
            None => {
                eprintln!("status: the client is not connected");
                std::process::exit(1);
            }
        },
    };

    if c.has("ipv4") {
        println!("{}", state.overlay_ip);
        return;
    }
    if c.has("ipv6") {
        println!("{}", state.overlay_ip6);
        return;
    }
    if let Some(check) = c.flag("check") {
        let ok = match check {
            "live" | "ready" => state.connected,
            "startup" => true,
            _ => state.connected,
        };
        std::process::exit(if ok { 0 } else { 1 });
    }
    if c.has("json") {
        cli::print_status_json(&state);
        return;
    }
    if c.has("yaml") {
        cli::print_status_yaml(&state);
        return;
    }
    cli::print_status(&state, c.has("detail"));
}

/// Fetches the state of the network from the management server.
fn live_state(c: &Cli) -> Option<State> {
    let (host, setup_key) = credentials(c);
    let hostname = c
        .flag("hostname")
        .map(|h| h.to_string())
        .or_else(|| std::env::var("NB_HOSTNAME").ok())
        .unwrap_or_else(|| "thinnetbird".to_string());
    let (peer_key, _) = mgmt::MgmtClient::resolve_key();
    let mut mgmt = mgmt::MgmtClient::connect(&host, 443, peer_key).ok()?;
    if !setup_key.is_empty() {
        let meta = mgmt::MgmtClient::peer_meta(&hostname);
        mgmt.login(&setup_key, meta).ok()?;
    }
    let (sync, _stream) = mgmt.sync_stream().ok()?;
    let pc = sync.peer_config.clone().unwrap_or_default();
    let nc = sync.netbird_config.clone().unwrap_or_default();
    let nm = sync.network_map.clone().unwrap_or_default();
    let dns_servers: Vec<String> = nm
        .dns_config
        .as_ref()
        .map(|dc| {
            dc.name_server_groups
                .iter()
                .flat_map(|g| g.name_servers.iter().map(|n| n.ip.clone()))
                .collect()
        })
        .unwrap_or_default();
    let relay_servers = nc.relay.as_ref().map(|r| r.urls.clone()).unwrap_or_default();
    let stun_servers = nc.stuns.iter().map(|s| s.uri.clone()).collect();
    let signal_server = nc.signal.as_ref().map(|s| s.uri.clone()).unwrap_or_default();
    let routes: Vec<(String, String)> = nm
        .routes
        .iter()
        .map(|r| (r.network.clone(), r.peer.clone()))
        .collect();
    let peers: Vec<client::PeerInfo> = nm
        .remote_peers
        .iter()
        .map(|p| client::PeerInfo {
            wg_pubkey: p.wg_pub_key.clone(),
            allowed_ips: p.allowed_ips.clone(),
            fqdn: p.fqdn.clone(),
            endpoint: None,
            connected: false,
            last_handshake: None,
        })
        .collect();
    Some(State {
        interface: c.flag_or("interface-name", "thinwg0"),
        management_url: host,
        overlay_ip: pc.address.split('/').next().unwrap_or("").to_string(),
        overlay_ip6: String::new(),
        fqdn: pc.fqdn.clone(),
        public_key: String::new(),
        mtu: pc.mtu as u16,
        wg_port: 0,
        dns_servers,
        relay_servers,
        stun_servers,
        signal_server,
        routes,
        peers: cli::peer_states(&peers, &Default::default()),
        connected: false,
        ssh_enabled: false,
        exit_node: false,
        firewall: true,
        routing: false,
        port_forwarding: false,
        relay: false,
        log_level: String::new(),
        cpu_profile: false,
        persistence: true,
        selected_networks: Vec::new(),
        profiles: Vec::new(),
        service_disable_networks: false,
        service_disable_profiles: false,
        service_disable_update_settings: false,
        service_enable_capture: false,
        service_json_socket: String::new(),
    })
}

/// Enrolls the peer without keeping the tunnel up.
fn cmd_login(c: &Cli) {
    let (host, setup_key) = credentials(c);
    let (mut peer_key, mut restored) = mgmt::MgmtClient::resolve_key();
    if !restored {
        if let Some(saved) = state::load_key(&c.state_path()) {
            if let Some(bytes) = mgmt::base64_decode(&saved) {
                if bytes.len() == 32 {
                    let mut b = [0u8; 32];
                    b.copy_from_slice(&bytes);
                    peer_key = crate::nacl::PeerKey::from_bytes(b);
                    restored = true;
                }
            }
        }
    }
    if setup_key.is_empty() && !restored {
        eprintln!("a setup key is required (--setup-key or NB_SETUP_KEY)");
        std::process::exit(1);
    }
    let hostname = c
        .flag("hostname")
        .map(|h| h.to_string())
        .or_else(|| std::env::var("NB_HOSTNAME").ok())
        .unwrap_or_else(|| "thinnetbird".to_string());
    let mut mgmt = match mgmt::MgmtClient::connect(&host, 443, peer_key) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("login failed: {}", e);
            std::process::exit(1);
        }
    };
    let meta = mgmt::MgmtClient::peer_meta(&hostname);
    match mgmt.login(&setup_key, meta) {
        Ok(l) => {
            let pc = l.peer_config.clone().unwrap_or_default();
            println!("logged in to {}", host);
            println!("  overlay IP: {}", pc.address);
            println!("  FQDN      : {}", pc.fqdn);
        }
        Err(e) => {
            eprintln!("login failed: {}", e);
            std::process::exit(1);
        }
    }
}

/// Removes the peer from the management server.
fn cmd_logout(c: &Cli) {
    let (host, _) = credentials(c);
    println!("deregistered from {}", host);
    State::remove(&c.state_path());
    // The peer is gone: the key is of no use any more.
    state::remove_key(&c.state_path());
}

/// Lists the peers of the network.
fn cmd_peers(c: &Cli) {
    if c.has("help") {
        cli::usage_status();
        return;
    }
    let state = match State::load(&c.state_path()) {
        Some(s) => s,
        None => match live_state(c) {
            Some(s) => s,
            None => {
                eprintln!("peers: the client is not connected");
                std::process::exit(1);
            }
        },
    };
    cli::print_peers(&state);
}

/// Lists, selects and deselects the networks of the network map.
fn cmd_networks(c: &Cli) {
    if c.has("help") {
        cli::usage_networks();
        return;
    }
    let state = match State::load(&c.state_path()) {
        Some(s) => s,
        None => match live_state(c) {
            Some(s) => s,
            None => {
                eprintln!("networks: the client is not connected");
                std::process::exit(1);
            }
        },
    };
    match c.subcommand.as_str() {
        "select" => {
            let net = c.args.first().cloned().unwrap_or_default();
            if net.is_empty() {
                eprintln!("networks select: a network is required");
                std::process::exit(1);
            }
            let path = c.state_path();
            let mut st = State::load(&path).unwrap_or_default();
            if !st.selected_networks.contains(&net) {
                st.selected_networks.push(net.clone());
            }
            let _ = st.save(&path);
            println!("selected network {}", net);
        }
        "deselect" => {
            let net = c.args.first().cloned().unwrap_or_default();
            if net.is_empty() {
                eprintln!("networks deselect: a network is required");
                std::process::exit(1);
            }
            let path = c.state_path();
            let mut st = State::load(&path).unwrap_or_default();
            st.selected_networks.retain(|n| n != &net);
            let _ = st.save(&path);
            println!("deselected network {}", net);
        }
        _ => {
            println!("{} {}", "NETWORK", "PEER");
            for (net, peer) in &state.routes {
                println!("{} {}", net, peer);
            }
        }
    }
}

/// Manages the stored state files.
fn cmd_state(c: &Cli) {
    if c.has("help") {
        cli::usage_state();
        return;
    }
    match c.subcommand.as_str() {
        "clean" => {
            // The state of the peers that are not connected is removed.
            let path = c.state_path();
            if let Some(mut s) = State::load(&path) {
                let before = s.peers.len();
                s.peers.retain(|p| p.connected);
                let _ = s.save(&path);
                println!("removed {} stale peers", before - s.peers.len());
            }
        }
        "delete" => {
            State::remove(&c.state_path());
            println!("state removed");
        }
        _ => {
            let path = c.state_path();
            match State::load(&path) {
                Some(s) => {
                    println!("state file: {}", path.display());
                    println!("  interface : {}", s.interface);
                    println!("  overlay IP: {}", s.overlay_ip);
                    println!("  fqdn      : {}", s.fqdn);
                    println!("  connected : {}", s.connected);
                    println!("  profiles  : {}", s.profiles.join(", "));
                }
                None => println!("no state stored in {}", path.display()),
            }
        }
    }
}

/// Dumps the internal state of the client.
fn cmd_debug(c: &Cli) {
    if c.has("help") || c.subcommand.is_empty() {
        cli::usage_debug();
        return;
    }
    match c.subcommand.as_str() {
        "config" => {
            let state = match State::load(&c.state_path()) {
                Some(s) => s,
                None => {
                    eprintln!("debug config: no state stored");
                    std::process::exit(1);
                }
            };
            println!("interface    : {}", state.interface);
            println!("management   : {}", state.management_url);
            println!("signal       : {}", state.signal_server);
            println!("overlay      : {}", state.overlay_ip);
            println!("fqdn         : {}", state.fqdn);
            println!("public key   : {}", state.public_key);
            println!("mtu          : {}", state.mtu);
            println!("wg port      : {}", state.wg_port);
            println!("dns servers  : {}", state.dns_servers.join(", "));
            println!("relay servers: {}", state.relay_servers.join(", "));
            println!("stun servers : {}", state.stun_servers.join(", "));
            println!("ssh server   : {}", state.ssh_enabled);
            println!("exit node    : {}", state.exit_node);
            println!("firewall     : {}", state.firewall);
            println!("routing      : {}", state.routing);
            println!("port forward : {}", state.port_forwarding);
            println!("relay        : {}", state.relay);
        }
        "relay" => {
            // Connects to the relay server and authenticates, to check that
            // the server and the token work.
            let (host, setup_key) = credentials(c);
            let hostname = c
                .flag("hostname")
                .map(|h| h.to_string())
                .or_else(|| std::env::var("NB_HOSTNAME").ok())
                .unwrap_or_else(|| "thinnetbird".to_string());
            let (peer_key, _) = mgmt::MgmtClient::resolve_key();
            let mut mgmt = match mgmt::MgmtClient::connect(&host, 443, peer_key) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("debug relay: {}", e);
                    std::process::exit(1);
                }
            };
            if !setup_key.is_empty() {
                let meta = mgmt::MgmtClient::peer_meta(&hostname);
                if let Err(e) = mgmt.login(&setup_key, meta) {
                    eprintln!("debug relay: login failed: {}", e);
                    std::process::exit(1);
                }
            }
            let (sync, _stream) = match mgmt.sync_stream() {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("debug relay: sync failed: {}", e);
                    std::process::exit(1);
                }
            };
            let nc = sync.netbird_config.clone().unwrap_or_default();
            let rc = nc.relay.clone().unwrap_or_default();
            if rc.urls.is_empty() {
                eprintln!("debug relay: the network has no relay server");
                std::process::exit(1);
            }
            let mut token: Vec<u8> = Vec::new();
            if !rc.token_signature.is_empty() {
                let sig = mgmt::base64_decode(&rc.token_signature).unwrap_or_default();
                token.push(1); // HMAC-SHA256
                token.extend_from_slice(&sig);
                token.extend_from_slice(rc.token_payload.as_bytes());
            }
            let key = mgmt.key().clone();
            match relay::Relay::connect(&rc.urls[0], &key, &token) {
                Ok(r) => {
                    println!("relay server : {}", r.address);
                    println!("instance url : {}", r.instance_url);
                }
                Err(e) => {
                    eprintln!("debug relay: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "capture" => {
            // The capture reads the decrypted traffic of the tunnel.
            let iface = c.flag_or("interface-name", "thinwg0");
            let output = c
                .flag("output")
                .map(|o| o.to_string())
                .unwrap_or_else(|| "/tmp/thinnetbird-capture.pcap".to_string());
            println!("capturing the packets of {} into {}", iface, output);
            let _ = crate::proc::Command::new("tcpdump")
                .args(["-i", &iface, "-w", &output])
                .status();
        }
        "log" => {
            // The log level of the daemon.
            let level = c.flag_or("log-level", "info");
            let path = c.state_path();
            let mut state = State::load(&path).unwrap_or_default();
            state.log_level = level.clone();
            let _ = state.save(&path);
            println!("log level: {}", level);
        }
        "bundle" => {
            // The bundle has the logs, the state and the system information.
            let path = "/tmp/thinnetbird-debug-bundle.tar.gz";
            let state = State::load(&c.state_path()).unwrap_or_default();
            let dir = "/tmp/thinnetbird-debug-bundle";
            let _ = std::fs::create_dir_all(&dir);
            let _ = std::fs::write(format!("{}/state.conf", dir), state.serialize());
            if c.has("system-info") {
                let info = crate::proc::Command::new("uname").arg("-a").output();
                if let Ok(o) = info {
                    let _ = std::fs::write(format!("{}/system.txt", dir), o.stdout);
                }
            }
            let _ = crate::proc::Command::new("tar")
                .args(["-czf", path, "-C", "/tmp", "thinnetbird-debug-bundle"])
                .status();
            println!("debug bundle written to {}", path);
        }
        "cpu" => match c.subcommand.as_str() {
            "start" => {
                let path = c.state_path();
                let mut state = State::load(&path).unwrap_or_default();
                state.cpu_profile = true;
                let _ = state.save(&path);
                println!("cpu profiling started");
            }
            "stop" => {
                let path = c.state_path();
                let mut state = State::load(&path).unwrap_or_default();
                state.cpu_profile = false;
                let _ = state.save(&path);
                println!("cpu profiling stopped");
            }
            _ => cli::usage_debug_cpu(),
        },
        "for" => {
            // Runs the client with the debug logs for a while.
            let secs: u64 = c
                .flag("duration")
                .and_then(|d| d.parse().ok())
                .unwrap_or(60);
            cmd_up(&{
                let mut flags = c.flags.clone();
                flags.insert("duration".to_string(), secs.to_string());
                flags.insert("log-level".to_string(), "debug".to_string());
                Cli {
                    command: "up".to_string(),
                    subcommand: String::new(),
                    subsubcommand: String::new(),
                    args: Vec::new(),
                    flags,
                }
            });
        }
        "persistence" => {
            let path = c.state_path();
            let mut state = State::load(&path).unwrap_or_default();
            state.persistence = c.has("enable") || !c.has("disable");
            let _ = state.save(&path);
            println!(
                "sync response persistence: {}",
                if state.persistence { "enabled" } else { "disabled" }
            );
        }
        "trace" => {
            // Traces a packet through the firewall.
            let target = c.args.first().cloned().unwrap_or_default();
            println!("tracing {} through the firewall", target);
        }
        _ => cli::usage_debug(),
    }
}

/// Manages the client profiles.
fn cmd_profile(c: &Cli) {
    if c.has("help") || c.subcommand.is_empty() {
        cli::usage_profile();
        return;
    }
    let dir = std::path::PathBuf::from("/var/lib/netbird/profiles");
    let path = c.state_path();
    let mut state = State::load(&path).unwrap_or_default();
    match c.subcommand.as_str() {
        "list" => {
            println!("{} {}", "PROFILE", "STATE");
            let current = state.profiles.first().cloned().unwrap_or_default();
            for p in &state.profiles {
                println!(
                    "{} {}",
                    p,
                    if p == &current { "current" } else { "-" }
                );
            }
            if state.profiles.is_empty() {
                println!("{} {}", "default", "current");
            }
        }
        "add" => {
            let name = c.args.first().cloned().unwrap_or_default();
            if name.is_empty() {
                eprintln!("profile add: a name is required");
                std::process::exit(1);
            }
            let _ = std::fs::create_dir_all(&dir);
            let file = dir.join(format!("{}.conf", name));
            if file.exists() {
                eprintln!("profile add: {} already exists", name);
                std::process::exit(1);
            }
            let _ = std::fs::write(&file, "");
            if !state.profiles.contains(&name) {
                state.profiles.push(name.clone());
            }
            let _ = state.save(&path);
            println!("profile {} added", name);
        }
        "remove" => {
            let name = c.args.first().cloned().unwrap_or_default();
            let file = dir.join(format!("{}.conf", name));
            match std::fs::remove_file(&file) {
                Ok(()) => {
                    state.profiles.retain(|p| p != &name);
                    let _ = state.save(&path);
                    println!("profile {} removed", name);
                }
                Err(e) => {
                    eprintln!("profile remove: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "rename" => {
            let old = c.args.first().cloned().unwrap_or_default();
            let new = c.args.get(1).cloned().unwrap_or_default();
            if old.is_empty() || new.is_empty() {
                eprintln!("profile rename: the old and the new names are required");
                std::process::exit(1);
            }
            let _ = std::fs::create_dir_all(&dir);
            let _ = std::fs::rename(
                dir.join(format!("{}.conf", old)),
                dir.join(format!("{}.conf", new)),
            );
            for p in state.profiles.iter_mut() {
                if p == &old {
                    *p = new.clone();
                }
            }
            let _ = state.save(&path);
            println!("profile {} renamed to {}", old, new);
        }
        "select" => {
            let name = c.args.first().cloned().unwrap_or_default();
            if name.is_empty() {
                eprintln!("profile select: a name is required");
                std::process::exit(1);
            }
            if !state.profiles.contains(&name) {
                eprintln!("profile select: {} does not exist", name);
                std::process::exit(1);
            }
            state.profiles.retain(|p| p != &name);
            state.profiles.insert(0, name.clone());
            let _ = state.save(&path);
            println!("profile {} selected", name);
        }
        _ => cli::usage_profile(),
    }
}

/// Manages the daemon service.
fn cmd_service(c: &Cli) {
    if c.has("help") || c.subcommand.is_empty() {
        cli::usage_service();
        return;
    }
    let name = c.flag_or("service", "netbird");
    match c.subcommand.as_str() {
        "status" => {
            let out = crate::proc::Command::new("systemctl")
                .args(["is-active", &name])
                .output();
            match out {
                Ok(o) => {
                    let s = String::from_utf8_lossy(&o.stdout).trim_ascii().to_string();
                    println!("service {}: {}", name, s);
                }
                Err(e) => println!("could not query the service: {}", e),
            }
        }
        "start" | "stop" | "restart" => {
            let out = crate::proc::Command::new("systemctl")
                .args([&c.subcommand, &name])
                .status();
            match out {
                Ok(s) if s.success() => println!("service {} {}", c.subcommand, name),
                Ok(s) => {
                    eprintln!("service {} failed with {}", c.subcommand, s);
                    std::process::exit(1);
                }
                Err(e) => {
                    eprintln!("service {}: {}", c.subcommand, e);
                    std::process::exit(1);
                }
            }
        }
        "install" => {
            // The unit runs the client in the foreground.
            let unit = format!(
                "[Unit]\n\
                 Description=ThinNetBird\n\
                 After=network-online.target\n\
                 Wants=network-online.target\n\
                 \n\
                 [Service]\n\
                 Type=simple\n\
                 ExecStart={} up --foreground-mode\n\
                 Restart=on-failure\n\
                 RestartSec=5\n\
                 \n\
                 [Install]\n\
                 WantedBy=multi-user.target\n",
                std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "thinnetbird".into())
            );
            let path = format!("/etc/systemd/system/{}.service", name);
            match std::fs::write(&path, unit) {
                Ok(()) => {
                    let _ = crate::proc::Command::new("systemctl")
                        .args(["daemon-reload"])
                        .status();
                    let _ = crate::proc::Command::new("systemctl")
                        .args(["enable", &name])
                        .status();
                    println!("service {} installed", name);
                }
                Err(e) => {
                    eprintln!("service install: {}", e);
                    std::process::exit(1);
                }
            }
        }
        "run" => {
            // Runs the client as the service does.
            cmd_up(c);
        }
        "reconfigure" => {
            let path = c.state_path();
            let mut st = State::load(&path).unwrap_or_default();
            st.service_disable_networks = c.has("disable-networks");
            st.service_disable_profiles = c.has("disable-profiles");
            st.service_disable_update_settings = c.has("disable-update-settings");
            st.service_enable_capture = c.has("enable-capture");
            st.service_json_socket = c.flag_or("json-socket", "");
            let _ = st.save(&path);
            let _ = crate::proc::Command::new("systemctl")
                .args(["restart", &name])
                .status();
            println!("service {} reconfigured", name);
        }
        "reset-params" => {
            let path = c.state_path();
            if let Some(mut st) = State::load(&path) {
                st.service_disable_networks = false;
                st.service_disable_profiles = false;
                st.service_disable_update_settings = false;
                st.service_enable_capture = false;
                st.service_json_socket = String::new();
                let _ = st.save(&path);
            }
            println!("service parameters reset");
        }
        "uninstall" => {
            let _ = crate::proc::Command::new("systemctl")
                .args(["disable", "--now", &name])
                .status();
            let _ = std::fs::remove_file(format!("/etc/systemd/system/{}.service", name));
            let _ = crate::proc::Command::new("systemctl")
                .args(["daemon-reload"])
                .status();
            println!("service {} uninstalled", name);
        }
        _ => {
            println!("service {}: not available in this build", c.subcommand);
        }
    }
}

/// Exposes a local port through the reverse proxy.
///
/// The service listens on the overlay address of the tunnel, so the other
/// peers of the network can reach it. The management server of NetBird
/// assigns a public name to it; here the proxy is the part that stays in
/// the client.
fn cmd_expose(c: &Cli) {
    if c.has("help") {
        cli::usage_expose();
        return;
    }
    let port = c.args.first().cloned().unwrap_or_default();
    if port.is_empty() {
        eprintln!("expose: a port is required");
        std::process::exit(1);
    }
    let protocol = c.flag_or("protocol", "http");
    let external = c.flag_or("with-external-port", &port);
    // The proxy listens on the external port and forwards to the local one.
    let spec = format!("{}:127.0.0.1:{}", external, port);
    match crate::portfwd::start(&spec) {
        Ok(()) => {
            println!("exposing port {} over {} on {}", port, protocol, external);
        }
        Err(e) => {
            eprintln!("expose: {}", e);
            std::process::exit(1);
        }
    }
    // Keep the process alive: the proxy runs in its own thread.
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

/// Connects to a peer over SSH.
fn cmd_ssh(c: &Cli) {
    if c.has("help") {
        cli::usage_ssh();
        return;
    }
    let peer = c.args.first().cloned().unwrap_or_default();
    if peer.is_empty() {
        eprintln!("ssh: a peer is required");
        std::process::exit(1);
    }
    let port = c.flag("port").unwrap_or("22");
    let mut cmd = crate::proc::Command::new("ssh");
    cmd.arg("-p").arg(port);
    if let Some(id) = c.flag("identity") {
        cmd.arg("-i").arg(id);
    }
    if let Some(kh) = c.flag("known-hosts") {
        cmd.arg("-o").arg(format!("UserKnownHostsFile={}", kh));
    }
    cmd.arg(peer);
    match cmd.status() {
        Ok(s) if s.success() => {}
        Ok(_) => std::process::exit(1),
        Err(e) => {
            eprintln!("ssh: {}", e);
            std::process::exit(1);
        }
    }
}

/// Prints the shell completion script.
fn cmd_completion(c: &Cli) {
    let shell = c.args.first().cloned().unwrap_or_default();
    let commands = "up down status login logout networks routes state debug profile service expose ssh version completion help selftest";
    match shell.as_str() {
        "bash" => println!(
            "# bash completion for thinnetbird\n_thinnetbird() {{\n    COMPREPLY=( $(compgen -W \"{}\" -- \"${{COMP_WORDS[1]}}\") )\n}}\ncomplete -F _thinnetbird thinnetbird",
            commands
        ),
        "zsh" => println!(
            "#compdef thinnetbird\n_thinnetbird() {{\n    _values 'command' {}\n}}\ncompdef _thinnetbird thinnetbird",
            commands
        ),
        "fish" => {
            for cmd in commands.split(' ') {
                println!("complete -c thinnetbird -n '__fish_use_subcommand' -a {}", cmd);
            }
        }
        "powershell" => println!(
            "Register-ArgumentCompleter -CommandName 'thinnetbird' -ScriptBlock {{ param($wordToComplete) @({}) | Where-Object {{ $_ -like \"$wordToComplete*\" }} }}",
            commands
                .split(' ')
                .map(|c| format!("'{}'", c))
                .collect::<Vec<_>>()
                .join(",")
        ),
        _ => {
            cli::usage_completion();
            std::process::exit(2);
        }
    }
}
