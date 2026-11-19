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

// --------------------------------------------------------------- allocator ---
// Counts every byte the client asks for and gives back, so a leak (asked and
// never returned) can be told apart from allocator retention (returned but not
// released to the OS).  A reporter thread prints the net figure every 30 s.
mod counting_alloc {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub static ALLOCED: AtomicUsize = AtomicUsize::new(0);
    pub static FREED: AtomicUsize = AtomicUsize::new(0);

    pub struct Counting;

    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            ALLOCED.fetch_add(l.size(), Ordering::Relaxed);
            System.alloc(l)
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            FREED.fetch_add(l.size(), Ordering::Relaxed);
            System.dealloc(p, l)
        }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
            ALLOCED.fetch_add(new, Ordering::Relaxed);
            FREED.fetch_add(l.size(), Ordering::Relaxed);
            System.realloc(p, l, new)
        }
        unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
            ALLOCED.fetch_add(l.size(), Ordering::Relaxed);
            System.alloc_zeroed(l)
        }
    }

    #[global_allocator]
    pub static A: Counting = Counting;

    pub fn report() {
        let a = ALLOCED.load(Ordering::Relaxed) as i64;
        let f = FREED.load(Ordering::Relaxed) as i64;
        eprintln!("alloc: net {} B  (asked {} B, returned {} B)", a - f, a, f);
    }

    /// Bytes the process is holding right now (asked minus returned).
    pub fn net() -> i64 {
        ALLOCED.load(Ordering::Relaxed) as i64 - FREED.load(Ordering::Relaxed) as i64
    }
}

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
pub mod oauth;
pub mod portfwd;
pub mod socks;
pub mod netlink;
pub mod relay;
pub mod resolve;
pub mod proc;
pub mod thread;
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
    // A program that writes to a closed pipe, `thinnetbird status | head` for
    // instance, has to end the way any other command does.  Rust ignores
    // SIGPIPE, so the write fails and the panic that follows aborts the
    // process; restoring the default action avoids that.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }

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
        "logout" | "deregister" => cmd_logout(&c),
        "peers" => cmd_peers(&c),
        "expose" => cmd_expose(&c),
        "selftest" => cmd_selftest(),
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
        ("logout", _) | ("deregister", _) => cli::usage_deregister(),
        ("expose", _) => cli::usage_expose(),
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
    if let Err(e) = mgmt.login(setup_key, "", meta) {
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
    let nm = sync.network_map.clone().unwrap_or_default();
    let pc = nm.peer_config.clone().unwrap_or_default();
    println!("synced with {}", host);
    println!("  overlay IP: {}", pc.address);
    println!("  FQDN      : {}", pc.fqdn);
    println!("  peers     : {}", nm.remote_peers.len());
    println!("  routes    : {}", nm.routes.len());
}

/// Resolves a name and prints the addresses, for the debug.
fn options(c: &Cli) -> client::Options {
    let mut o = client::Options {
        tun_fd: None,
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
        lazy_connection: c.has("lazy-connection") || c.has("lazy-connections"),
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
    // The default action of SIGTERM ends the process on the spot, leaving the
    // interface, its routes and the firewall chain of the client behind.  The
    // handler only records the request: the loop of the client sees it within
    // 100 ms and runs the same cleanup it runs when it ends by itself.
    unsafe {
        libc::signal(libc::SIGTERM, on_stop_signal as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_stop_signal as libc::sighandler_t);
    }
    let (host, setup_key) = credentials(c);
    let hostname = c
        .flag("hostname")
        .map(|h| h.to_string())
        .or_else(|| std::env::var("NB_HOSTNAME").ok())
        .unwrap_or_else(|| "thinnetbird".to_string());
    let opts = options(c);
    // Default: no limit.  See the note where `run_for` is built.
    let duration: u64 = c
        .flag("duration")
        .and_then(|d| d.parse().ok())
        .unwrap_or(0);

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
        eprintln!("no setup key: trying the device authorization flow");
    }

    // The key is never rotated.  On the management server a peer IS its public
    // key, so generating a new one on reconnect registers a new peer and leaves
    // the old one behind as a dead entry (measured on the AX12: one stale peer
    // per boot).  The saved identity is kept until the peer is removed from the
    // network, and the backoff keeps a failing endpoint from being hammered
    // (the client used to retry every 5 s with no limit).
    let mut failures: u32 = 0;
    // How many times this process has reconnected.  Each one leaves threads of
    // the previous session behind, so after a few the process is replaced.
    let mut reconnects: u32 = 0;
    loop {
        if failures > 0 {
            let wait = std::cmp::min(60, 5 * u64::from(failures));
            eprintln!("reconnecting in {}s", wait);
            std::thread::sleep(std::time::Duration::from_secs(wait));
        }
        let mut c2 = match client::up(
            &host,
            &setup_key,
            &hostname,
            &opts,
            peer_key.clone(),
            restored,
        ) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("up failed: {}", e);
                failures = failures.saturating_add(1);
                continue;
            }
        };
        failures = 0;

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

        // Lazy connections: do not send offers to the peers at startup.
        if !c2.options.lazy_connection {
            c2.send_offers();
        }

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

        // SOCKS5 proxy: a local proxy that forwards through the tunnel.
        if let Some(port) = c.flag("socks") {
            if let Ok(p) = port.parse::<u16>() {
                if let Err(e) = crate::socks::start(p) {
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
        // Kept out of the closure: with --disable-firewall the client must not
        // touch the router's firewall at all, not even to clean up after itself.
        let disable_firewall = opts.disable_firewall;
        // Alongside the client, a line every 30 s with the net bytes the
        // process is holding, so a leak shows up in the log as a rising figure
        // instead of an inference from VmRSS.  It is started once for the whole
        // process: this code is inside the reconnection loop, and a thread that
        // lives for ever must not be created again on every reconnect.
        {
            static ONCE: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            if !ONCE.swap(true, std::sync::atomic::Ordering::SeqCst) {
                crate::thread::spawn_named("tnb-report", || loop {
                    std::thread::sleep(std::time::Duration::from_secs(30));
                    crate::counting_alloc::report();
                });
            }
        }
        // How long this session is kept before it is torn down and rebuilt.
        //
        // Zero, the default, means "until it fails".  It used to be 3600 s,
        // which meant a healthy tunnel was dismantled once an hour: measured
        // on the router, that removes thinwg0 and its routes (a hole of a few
        // seconds for every host of the LAN) and leaves the threads of the old
        // session behind (6 threads before the first one, 8 after).  A real
        // failure still ends the session, and after three of them the process
        // exits so the supervisor starts a clean one.
        let run_for = if duration == 0 {
            None
        } else {
            Some(Duration::from_secs(duration))
        };
        client::run(
            &mut c2,
            events,
            relay_events,
            run_for,
            Some(Box::new(move |c: &client::Client| {
                write_state(c, &host, &opts, &state_path_for_closure);
            })),
        );
        let _ = &state_path;

        println!("disconnecting");
        // The resources of the client are released: the SSH server, the
        // firewall rules and the routes of the tunnel.
        sshd::stop();
        if !disable_firewall {
            firewall::flush_firewall();
        }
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

        // A stop was asked for: the resources are released above and the
        // process ends here instead of reconnecting.
        if STOP.load(std::sync::atomic::Ordering::Relaxed) {
            println!("stopped");
            return;
        }

        // Reconnect after a failure or a closed stream.
        //
        // Each reconnection leaves behind the threads of the previous session
        // (the sockets belong to the TLS library, so they are not closed with
        // the client), and every one of them costs its stack: measured on the
        // router, +3 threads and ~0.5 MB of RSS per reconnect.  After a few the
        // process is replaced instead, and stage2 starts a clean one within a
        // minute.
        reconnects += 1;
        if reconnects >= 3 {
            eprintln!("too many reconnections, exiting for the supervisor to restart a clean client");
            std::process::exit(0);
        }
        std::thread::sleep(std::time::Duration::from_secs(5));
    }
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
        mgmt.login(&setup_key, "", meta).ok()?;
    }
    let (sync, _stream) = mgmt.sync_stream().ok()?;
    let nc = sync.netbird_config.clone().unwrap_or_default();
    let nm = sync.network_map.clone().unwrap_or_default();
    let pc = nm.peer_config.clone().unwrap_or_default();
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


/// Set when the client has to stop: a termination signal, or the Android side
/// asking the service to go away.
///
/// The loop of the client reads it every 100 ms, so the cleanup that follows it
/// runs on the same path for a signal and for a normal end.
pub static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Marks the request to stop from a signal.
///
/// A signal handler may only do what is async-signal-safe: storing into a
/// lock-free atomic is, and the work is left to the loop of the client.
extern "C" fn on_stop_signal(_: libc::c_int) {
    STOP.store(true, std::sync::atomic::Ordering::Relaxed);
}
