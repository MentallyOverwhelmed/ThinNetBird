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

// A build without some of the parts does not use all that they share.
#![cfg_attr(
    not(all(
        feature = "userspace-wg",
        feature = "rosenpass",
        feature = "ssh",
        feature = "socks",
        feature = "portfwd",
        feature = "oauth",
        feature = "dns",
        feature = "netmon"
    )),
    allow(dead_code, unused_variables, unused_imports)
)]

pub mod blake2;
pub mod blake2b;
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
#[cfg(feature = "dns")]
pub mod dns;
#[cfg(not(feature = "dns"))]
pub use without::dns;
pub mod client;
pub mod conn;
pub mod debug;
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
#[cfg(feature = "oauth")]
pub mod oauth;
#[cfg(not(feature = "oauth"))]
pub use without::oauth;
#[cfg(feature = "portfwd")]
pub mod portfwd;
#[cfg(not(feature = "portfwd"))]
pub use without::portfwd;
#[cfg(feature = "socks")]
pub mod socks;
#[cfg(not(feature = "socks"))]
pub use without::socks;
pub mod netlink;
#[cfg(feature = "netmon")]
pub mod netmon;
#[cfg(not(feature = "netmon"))]
pub use without::netmon;
pub mod random;
pub mod relay;
pub mod resolve;
#[cfg(feature = "rosenpass")]
pub mod rosenpass;
#[cfg(not(feature = "rosenpass"))]
pub use without::rosenpass;
pub mod proc;
pub mod selector;
pub mod servers;
pub mod thread;
pub mod sha1;
pub mod signal;
#[cfg(feature = "ssh")]
pub mod sshd;
#[cfg(not(feature = "ssh"))]
pub use without::sshd;
pub mod state;
pub mod stun;
pub mod tls;
pub mod wg;
pub mod without;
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

use std::time::Duration;
use std::time::Instant;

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
    if argv.first().map(|s| s.as_str()) == Some("ssh-auth") {
        sshd::ssh_auth_main(&argv[1..]);
        return;
    }
    let c = Cli::parse(&argv);

    // Short-lived commands restore the default SIGPIPE so `thinnetbird
    // status | head` exits quietly. The daemon and `forward` (which keeps
    // proxy connections open) keep Rust's ignored SIGPIPE: a closed peer must
    // surface as EPIPE, not kill the process and skip cleanup.
    if c.has("help") || c.has("h") || !matches!(c.command.as_str(), "up" | "forward") {
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
    }

    // The help of every command.
    if c.has("help") || c.has("h") {
        print_help(&c);
        return;
    }

    if let Some(part) = missing_part(&c, |name| std::env::var_os(name).is_some()) {
        eprintln!("Error: this build has no {}", part);
        std::process::exit(1);
    }

    match check_flags(&c) {
        Ok(warnings) => {
            for flag in warnings {
                eprintln!("Warning: --{} has no effect in this client", flag);
            }
        }
        Err(message) => {
            eprintln!("{}", message);
            std::process::exit(1);
        }
    }
    match c.command.as_str() {
        "up" => cmd_up(&c),
        "down" => cmd_down(&c),
        "status" => cmd_status(&c),
        "logout" | "deregister" => cmd_logout(&c),
        "peers" => cmd_peers(&c),
        "expose" => cmd_expose(&c),
        "forward" => cmd_forward(&c),
        "networks" | "routes" => cmd_networks(&c),
        "selftest" => cmd_selftest(),
        "version" => println!("thinnetbird {}", VERSION),
        "help" => cli::usage(),
        // No command, or a command ThinNetBird does not run yet: its help,
        // with success (a command without a Run prints its help in cobra).
        // An unknown command never reaches here: `Cli::parse` refuses it.
        _ => print_help(&c),
    }
}

/// Checks the flags that cannot be honored: unsupported flags fail, while only
/// harmless display filters are returned as warnings.
fn check_flags(c: &Cli) -> Result<Vec<&'static str>, String> {
    if let Some(flag) = c.unsupported().first() {
        return Err(format!(
            "Error: --{} is not supported in this client: it would have no effect",
            flag
        ));
    }
    if let Some(flag) = c.missing_protection().first() {
        return Err(format!(
            "Error: --{} is not supported: the port would be open without it",
            flag
        ));
    }
    Ok(c.without_effect())
}

/// The part that the command line or the environment asks for and that this
/// build does not have, by the name of its feature.
fn missing_part(c: &Cli, env: impl Fn(&str) -> bool) -> Option<&'static str> {
    let up = c.command == "up";
    let asked = [
        (
            cfg!(feature = "rosenpass"),
            up && (c.has("enable-rosenpass") || c.has("rosenpass-permissive")),
            "rosenpass",
        ),
        (cfg!(feature = "ssh"), up && c.has("allow-server-ssh"), "ssh"),
        (cfg!(feature = "netmon"), up && c.has("network-monitor"), "netmon"),
        (cfg!(feature = "socks"), up && env("NB_SOCKS5_LISTENER_PORT"), "socks"),
        (
            cfg!(feature = "portfwd"),
            c.command == "forward" || (up && env("TNB_PORT_FORWARD")),
            "portfwd",
        ),
    ];
    asked
        .into_iter()
        .find(|(built, asked, _)| *asked && !built)
        .map(|(_, _, name)| name)
}

/// Prints the help of a command.
fn print_help(c: &Cli) {
    match (c.command.as_str(), c.subcommand.as_str()) {
        ("up", _) => cli::usage_up(),
        ("down", _) => cli::usage_down(),
        ("status", _) => cli::usage_status(),
        ("peers", _) => cli::usage_status(),
        ("login", _) => cli::usage_login(),
        ("logout", _) | ("deregister", _) => cli::usage_deregister(),
        ("expose", _) => cli::usage_expose(),
        ("forward", _) => cli::usage_forward(),
        ("networks", _) | ("routes", _) => cli::usage_networks(),
        ("posture", _) => cli::usage_posture(),
        ("debug", "cpu") => cli::usage_debug_cpu(),
        ("debug", "log") => cli::usage_debug_log(),
        ("debug", "capture") => cli::usage_debug_capture(),
        ("debug", _) => cli::usage_debug(),
        ("state", _) => cli::usage_state(),
        ("service", _) => cli::usage_service(),
        ("profile", _) => cli::usage_profile(),
        ("ssh", _) => cli::usage_ssh(),
        ("completion", _) => cli::usage_completion(),
        ("kubernetes", _) => cli::usage_kubernetes(),
        ("version", _) => cli::usage_version(),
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
/// It is what the `TNB_SYNC` variable asks for: the state of the network, with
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
    let mut mgmt = match mgmt::MgmtClient::connect(host, key) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("sync failed: {}", e);
            std::process::exit(1);
        }
    };
    let meta = mgmt::MgmtClient::peer_meta(hostname);
    if let Err(e) = mgmt.login(setup_key, "", meta.clone()) {
        eprintln!("login failed: {}", e);
        std::process::exit(1);
    }
    let (sync, _stream) = match mgmt.sync_stream(&meta) {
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
    let o = client::Options {
        tun_fd: None,
        interface: c.flag_or("interface-name", "thinwg0"),
        mtu: c.flag("mtu").and_then(|v| v.parse().ok()).unwrap_or(0),
        wg_port: c
            .flag("wireguard-port")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0),
        disable_dns: c.has("disable-dns") || !cfg!(feature = "dns"),
        disable_firewall: c.has("disable-firewall"),
        disable_ipv6: c.has("disable-ipv6"),
        disable_client_routes: c.has("disable-client-routes"),
        disable_server_routes: c.has("disable-server-routes"),
        block_inbound: c.has("block-inbound"),
        block_lan_access: c.has("block-lan-access"),
        lazy_connection: c.has("enable-lazy-connection"),
        allow_server_ssh: c.has("allow-server-ssh"),
        // The official enables the network monitor by default on Windows and
        // macOS only (`profilemanager`); on Linux it is off unless `-N` or
        // `--network-monitor=true` asks for it.
        network_monitor: c
            .flag("network-monitor")
            .map(|v| v != "false")
            .unwrap_or(false),
        preshared_key: parse_preshared_key(c.flag("preshared-key")),
        enable_rosenpass: c.has("enable-rosenpass"),
        rosenpass_permissive: c.has("rosenpass-permissive"),
        state_path: c.state_path(),
    };
    o
}

/// Parses the `--preshared-key` of the account: a base64 WireGuard key of
/// 32 bytes. An invalid key is fatal, the way the official client refuses to
/// connect with one (`wgtypes.ParseKey`).
fn parse_preshared_key(v: Option<&str>) -> Option<[u8; 32]> {
    let v = v?;
    if v.is_empty() {
        return None;
    }
    match crate::mgmt::base64_decode(v) {
        Some(bytes) if bytes.len() == 32 => {
            let mut key = [0u8; 32];
            key.copy_from_slice(&bytes);
            Some(key)
        }
        _ => {
            eprintln!("Error: invalid preshared key: a 32-byte base64 key is expected");
            std::process::exit(1);
        }
    }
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
        .or_else(|| c.flag("setup-key-file").and_then(read_setup_key))
        .or_else(|| std::env::var("NB_SETUP_KEY").ok())
        .unwrap_or_default();
    (host, key)
}

/// Reads the setup key of a file, without the newline that editors add.
fn read_setup_key(path: &str) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(key) => Some(key.trim().to_string()),
        Err(e) => {
            eprintln!("setup key file {}: {}", path, e);
            None
        }
    }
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
        libc::signal(libc::SIGTERM, on_stop_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_stop_signal as *const () as libc::sighandler_t);
    }
    let _running = match state::mark_running(&c.state_path()) {
        Ok(mark) => Some(mark),
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
            eprintln!("another client is already running on this state");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("could not mark the client as running, `down` will not stop it: {}", e);
            None
        }
    };
    servers::load(&c.state_path());
    let (host, mut setup_key) = credentials(c);
    let hostname = c
        .flag("hostname")
        .map(|h| h.to_string())
        .or_else(|| std::env::var("NB_HOSTNAME").ok())
        .unwrap_or_else(|| "thinnetbird".to_string());
    let opts = options(c);
    // Default: no limit.  See the note where `run_for` is built. This is a
    // test hook of ThinNetBird, not a flag of the official client, so it is
    // read from the environment.
    let duration: u64 = std::env::var("TNB_DURATION")
        .ok()
        .and_then(|d| d.parse().ok())
        .unwrap_or(0);

    // The sync and nothing more: the login and the map of the network,
    // without the tunnel. A debug hook of ThinNetBird, read from the
    // environment.
    if std::env::var("TNB_SYNC").is_ok() {
        sync_only(&host, &setup_key, &hostname, &c.state_path());
        return;
    }

    // A run that died without restoring the host is undone here, before the
    // tunnel of this one is built (`RestoreResidualState` of the official).
    cleanup_residual(&c.state_path());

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
        if !cfg!(feature = "oauth") {
            eprintln!("Error: a setup key is needed: this build has no oauth");
            std::process::exit(1);
        }
        eprintln!("no setup key: trying the device authorization flow");
    }
    if !cfg!(feature = "dns") && !c.has("disable-dns") {
        eprintln!("dns: this build has no dns, the names of the network are not resolved");
    }

    // The key is never rotated.  On the management server a peer IS its public
    // key, so generating a new one on reconnect registers a new peer and leaves
    // the old one behind as a dead entry (measured on the AX12: one stale peer
    // per boot).  The saved identity is kept until the peer is removed from the
    // network, and the backoff keeps a failing endpoint from being hammered
    // (the client used to retry every 5 s with no limit).
    //
    // The retry never gives up: the official client reconnects for months
    // (`MaxElapsedTime`), and a temporary failure of the management endpoint
    // must not leave the host without its tunnel for ever.
    let mut failures: u32 = 0;
    let mut reconnects: u32 = 0;
    loop {
        if failures > 0 {
            let wait = client::top_reconnect_delay(failures);
            eprintln!("reconnecting in {} ms", wait.as_millis());
            sleep_unless(&STOP, wait);
        }
        if STOP.load(std::sync::atomic::Ordering::Relaxed) {
            release_host(&opts, &c.state_path());
            println!("stopped");
            return;
        }
        let (mut c2, mut joined) = match client::up(
            &host,
            &setup_key,
            &hostname,
            &opts,
            peer_key.clone(),
            restored,
        ) {
            Ok((c, j)) => (c, j),
            Err(e) if e == client::NO_KERNEL_WIREGUARD => {
                release_host(&opts, &c.state_path());
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
            Err(e) => {
                eprintln!("up failed: {}", e);
                failures = failures.saturating_add(1);
                continue;
            }
        };
        failures = 0;
        // The peer is registered now: the next reconnect uses its saved key
        // and does not run the device authorization flow again. The setup key
        // has done its work: with it a peer that is deleted in the dashboard
        // would register itself again.
        restored = true;
        setup_key.clear();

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
        // The record of what this run changed on the host, so a run that dies
        // without cleaning up is undone by the next one
        // (`RestoreResidualState` of the official client).
        save_host_state(&c2, &c.state_path());

        // Signal reader thread (second connection, as the official client does).
        // The probe sender is the writer of the main signal client: the
        // watchdog of the reader sends a heartbeat to itself, which the server
        // routes back to exercise the receive path.
        let (events, signal_joined) = client::spawn_signal_reader(
            &c2.signal_host.clone(),
            c2.signal_port,
            c2.mgmt_key.clone(),
            c2.signal.sender(),
            c2.control.clone(),
            c2.stop.clone(),
        );
        joined.push(signal_joined);

        // Lazy connections: do not send offers to the peers at startup.
        if !c2.options.lazy_connection {
            c2.send_offers();
        }

        // Both proxies go on listening when the tunnel is built again.
        static PROXIES: std::sync::Once = std::sync::Once::new();
        PROXIES.call_once(start_proxies);

        // The state file is refreshed while the client runs, so the status of
        // the peers stays up to date.
        let state_path = c.state_path();
        let state_path_for_closure = state_path.clone();
        let host = host.clone();
        let opts = opts.clone();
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
        // The network monitor, when asked for: it watches the underlay default
        // route and lets the client renegotiate instead of tearing the tunnel
        // down. It is off on Linux unless `-N` enables it.
        let netmon_events = if opts.network_monitor {
            Some(netmon::spawn(c2.stop.clone()))
        } else {
            None
        };
        client::run(
            &mut c2,
            events,
            netmon_events,
            run_for,
            Some(Box::new(move |c: &client::Client| {
                write_state(c, &host, &opts, &state_path_for_closure);
                // The record of the host changes is refreshed as the map
                // changes (a peer that starts serving routes), the way the
                // official persists its state every ten seconds.
                save_host_state(c, &state_path_for_closure);
            })),
        );
        let _ = &state_path;

        println!("disconnecting");
        // The resources of the client are released: the firewall rules and
        // the routes of the tunnel.
        // The DNS of the data plane is restored **before** the interface goes
        // down, the order of the official teardown (`stopDNSForwarder` +
        // `stopDNSServer` of `stopLocked`), so no lookup is sent to a resolver
        // that is already gone.
        crate::sshd::stop();
        c2.stop_dataplane_dns();
        release_host(&c2.options, &c.state_path());

        // A stop was asked for: the resources are released above and the
        // process ends here instead of reconnecting.
        if STOP.load(std::sync::atomic::Ordering::Relaxed) {
            println!("stopped");
            return;
        }

        // The threads of this session are given the bound of the official
        // client to end before the tunnel is rebuilt (`waitWithContext` over
        // `calculateShutdownTimeout`): the readers stop when their channel is
        // dropped, and a reader sleeping in its backoff is waited for here
        // instead of being left behind.
        let peer_count = c2.peers.len();
        // Dropping the client trips the cancellation flag of the session, so a
        // reader that is sleeping in its backoff wakes and ends instead of
        // holding the teardown for the whole delay (`e.cancel()` of the
        // official `Stop`, run before `stopLocked`).
        drop(c2);
        // One deadline for every thread, the way `waitWithContext` waits on the
        // whole `shutdownWg` (`calculateShutdownTimeout` of the official), and
        // not one per thread.
        let deadline = Instant::now() + shutdown_timeout(peer_count);
        for token in &joined {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if !token.wait_timeout(remaining) {
                eprintln!("shutdown timeout: a thread of the session is still running");
                break;
            }
        }

        // Reconnect after a failure or a closed stream.
        //
        // The streams (management and signal) reconnect in place, so a
        // reconnection here means the data plane failed and has to be rebuilt.
        // The rebuild cancels the reader threads of the old session and waits
        // for them with the bound above; a reader blocked in a kernel read of a
        // socket of the TLS library is not interruptible from here, so a
        // session that is torn down mid-read can still hold one thread until
        // the socket times out. The official client never gives up either, so
        // this one keeps trying with its backoff instead of exiting.
        reconnects += 1;
        eprintln!("reconnection {}: rebuilding the tunnel", reconnects);
        sleep_unless(&STOP, std::time::Duration::from_secs(5));
    }
}

/// Sleeps for `d`, or less when a stop is asked for.
fn sleep_unless(stop: &std::sync::atomic::AtomicBool, d: Duration) {
    let end = Instant::now() + d;
    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return;
        }
        std::thread::sleep(left.min(Duration::from_millis(100)));
    }
}

/// Undoes what the client changed on the host: the firewall, the routes, the
/// interface and the records of them.
fn release_host(opts: &client::Options, state_path: &std::path::Path) {
    // The networks that this peer served for the others go first: the
    // masquerade, the route ACLs and the forwarding.
    firewall::teardown_router();
    firewall::flush_routes(&opts.interface);
    // The rules, the table and the sysctls of the tunnel go away with the
    // client.
    firewall::cleanup_routing();
    let _ = netlink::delete_interface(&opts.interface);
    // The firewall is the last to go: it filters as long as there is an
    // interface. With --disable-firewall the client must not touch the
    // router's firewall at all, not even to clean up after itself.
    if !opts.disable_firewall {
        firewall::flush_firewall();
    }
    State::remove(state_path);
    // The host is clean again: the record of its changes is dropped with the
    // other resources.
    state::HostState::remove(state_path);
}

/// The bound of the teardown of a session (`calculateShutdownTimeout` of the
/// official client): ten seconds plus a tenth of a second per peer, capped at
/// thirty seconds.
fn shutdown_timeout(peers: usize) -> Duration {
    let per_peer = Duration::from_millis(100 * peers as u64);
    (Duration::from_secs(10) + per_peer).min(Duration::from_secs(30))
}

/// Writes the record of what this run changed on the host.
///
/// The record is read by the next start to undo a dirty shutdown: the sysctls
/// this run changed (the routing and the forwarding ones) and the tables,
/// routes and rules it created.
fn save_host_state(c: &client::Client, state_path: &std::path::Path) {
    let mut sysctls = firewall::saved_sysctls();
    sysctls.extend(firewall::saved_forwarding());
    let dns = c.resolv_conf.as_ref().map(|r| {
        let (manager, iface, path) = r.journal();
        state::DnsState {
            manager: manager.to_string(),
            iface,
            path,
        }
    });
    let host = state::HostState {
        interface: c.iface.clone(),
        sysctls,
        firewall: !c.options.disable_firewall,
        router: c.is_router(),
        routing: true,
        dns,
    };
    if let Err(e) = host.save(state_path) {
        eprintln!("  could not save the host state: {}", e);
    }
}

/// Undoes the host changes that a previous run left behind, before this one
/// starts.
///
/// The counterpart of `RestoreResidualState` of the official client: a run
/// that died without restoring the sysctls or without removing its tables
/// leaves them for the next start to clean.
fn cleanup_residual(state_path: &std::path::Path) {
    let host = match state::HostState::load(state_path) {
        Some(h) => h,
        None => return,
    };
    eprintln!("cleaning up the state of a previous run");
    if host.router {
        firewall::teardown_router();
    }
    // A run that was killed leaves its interface up: it goes away before the
    // rules that filter it.
    if !host.interface.is_empty() {
        let _ = netlink::delete_interface(&host.interface);
    }
    if host.firewall {
        firewall::flush_firewall();
    }
    // The host may still be pointed at the resolver of the dead run: the
    // manager that owns its DNS is asked to revert, the counterpart of
    // `restoreUncleanShutdownDNS` of the official client.
    if let Some(dns) = &host.dns {
        crate::dns::restore_unclean(&dns.manager, &dns.iface, &dns.path);
    }
    // The redirect of the DNS of the host outlives a killed run the same way:
    // its table points at a resolver that is gone, so every lookup of the host
    // would be sent to a closed port. It is removed here, before the file of
    // the resolver is written again.
    let _ = firewall::remove_output_dnat();
    if !host.interface.is_empty() {
        firewall::flush_routes(&host.interface);
    }
    if host.routing {
        firewall::cleanup_routing();
    }
    // The sysctls are restored last, as `cleanup_routing` does, so a table that
    // still needed the mark is flushed while the setting is still in place.
    if !host.sysctls.is_empty() {
        firewall::restore_saved_sysctls(&host.sysctls);
    }
    state::HostState::remove(state_path);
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
        userspace: !c.tunnel.is_kernel(),
        ssh_enabled: false,
        // The exit node, the routing and the relay follow the map and the
        // options, not a flag of their own.
        exit_node: false,
        firewall: !opts.disable_firewall,
        routing: !opts.disable_client_routes,
        port_forwarding: false,
        relay: !c.relay_urls.is_empty(),
        log_level: String::new(),
        cpu_profile: false,
        persistence: true,
        selected_networks: Vec::new(),
        networks: c.networks_inventory(),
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

/// The `networks` command: list, select or deselect the networks of the map.
///
/// The official client is a daemon and the command talks to it through a unix
/// socket; here the client persists the networks of its last map and its
/// selection, and the command reads and writes those files.
fn cmd_networks(c: &Cli) {
    if c.has("help") {
        cli::usage_networks();
        return;
    }
    match c.subcommand.as_str() {
        "list" | "ls" => networks_list(c),
        "select" => networks_select(c),
        "deselect" => networks_deselect(c),
        _ => cli::usage_networks(),
    }
}

/// The networks of the last map, the selector and the selector file.
fn networks_state(
    c: &Cli,
) -> (
    Vec<state::NetworkEntry>,
    selector::RouteSelector,
    std::path::PathBuf,
) {
    let path = selector::path(&c.state_path());
    let sel = selector::RouteSelector::load(&path);
    let nets = State::load(&c.state_path())
        .map(|s| s.networks)
        .unwrap_or_default();
    (nets, sel, path)
}

/// `networks list`: the networks of the map and their selection state
/// (`printNetworks` of the official client).
fn networks_list(c: &Cli) {
    let (nets, sel, _) = networks_state(c);
    if nets.is_empty() {
        println!("No networks available.");
        return;
    }
    println!("Available Networks:");
    for n in &nets {
        // A v6 exit pair is hidden: its v4 entry carries its range.
        if n.hidden {
            continue;
        }
        // An explicit user selection in the selector file wins; otherwise the
        // effective state that the running client last wrote is reported. That
        // state already carries the exit-node reconciliation (at most one exit
        // node active), which the file alone cannot reproduce because it does
        // not know management's `SkipAutoApply`. With no client running the
        // entry keeps its recorded value, which defaults to selected.
        let status = if sel.is_deselect_all() {
            "Not Selected"
        } else if sel.has_user_selection(&n.id) {
            if sel.is_selected(&n.id) {
                "Selected"
            } else {
                "Not Selected"
            }
        } else if n.selected {
            "Selected"
        } else {
            "Not Selected"
        };
        if !n.domains.is_empty() {
            println!(
                "\n  - ID: {}\n    Domains: {}\n    Status: {}",
                n.id,
                n.domains.join(", "),
                status
            );
            if n.resolved.is_empty() {
                println!("    Resolved IPs: -");
            } else {
                println!("    Resolved IPs:");
                for (d, ips) in &n.resolved {
                    println!("      [{}]: {}", d, ips.join(", "));
                }
            }
        } else {
            println!(
                "\n  - ID: {}\n    Network: {}\n    Status: {}",
                n.id, n.network, status
            );
        }
    }
}

/// The text of the `multierror` package with the format of the official
/// client (`client/errors/errors.go`): a header and one tab-asterisk line per
/// error, without the trailing blank line of the default format.
fn multierror_text(errors: &[String]) -> String {
    if errors.len() == 1 {
        return format!("1 error occurred:\n\t* {}", errors[0]);
    }
    let points: Vec<String> = errors.iter().map(|e| format!("* {}", e)).collect();
    format!(
        "{} errors occurred:\n\t{}",
        errors.len(),
        points.join("\n\t")
    )
}

/// The error of every route that is not in the map (`route '<id>' is not
/// available`).
fn unavailable_errors(ids: &[String]) -> Vec<String> {
    ids.iter()
        .map(|id| format!("route '{}' is not available", id))
        .collect()
}

/// `networks select`: selects routes by NetID, or `all`.
fn networks_select(c: &Cli) {
    if c.args.len() < 2 {
        eprintln!("Error: requires at least 1 arg(s), only received 0");
        std::process::exit(1);
    }
    let ids: Vec<String> = c.args[1..].to_vec();
    let (nets, mut sel, path) = networks_state(c);
    let all: Vec<String> = nets.iter().map(|n| n.id.clone()).collect();

    if ids.len() == 1 && ids[0] == "all" {
        sel.select_all();
        if let Err(e) = sel.save(&path) {
            eprintln!("could not save the selection: {}", e);
        }
        println!("Networks selected successfully.");
        return;
    }

    let ids = expand_v6_exit_pairs(ids, &nets);
    let unavailable = sel.select_routes(&ids, c.has("append"), &all);
    // The exit nodes are mutually exclusive: a selection that activates one
    // deselects every other.
    if request_activates_exit_node(&ids, &nets) {
        let others = other_exit_ids(&nets, &ids);
        let _ = sel.deselect_routes(&others, &all);
    }
    if let Err(e) = sel.save(&path) {
        eprintln!("could not save the selection: {}", e);
    }
    if !unavailable.is_empty() {
        // The official daemon wraps the error twice (`select routes` inside
        // the multierror of the route manager) and formats it with the
        // `client/errors.formatError` of `hashicorp/go-multierror`.
        let inner = multierror_text(&unavailable_errors(&unavailable));
        eprintln!(
            "Error: failed to select networks: {}",
            multierror_text(&[format!("select routes: {}", inner)])
        );
        std::process::exit(1);
    }
    println!("Networks selected successfully.");
}

/// `networks deselect`: deselects routes by NetID, or `all`.
fn networks_deselect(c: &Cli) {
    if c.args.len() < 2 {
        eprintln!("Error: requires at least 1 arg(s), only received 0");
        std::process::exit(1);
    }
    let ids: Vec<String> = c.args[1..].to_vec();
    let (nets, mut sel, path) = networks_state(c);
    let all: Vec<String> = nets.iter().map(|n| n.id.clone()).collect();

    if ids.len() == 1 && ids[0] == "all" {
        sel.deselect_all_routes();
    } else {
        let ids = expand_v6_exit_pairs(ids, &nets);
        let unavailable = sel.deselect_routes(&ids, &all);
        if !unavailable.is_empty() {
            if let Err(e) = sel.save(&path) {
                eprintln!("could not save the selection: {}", e);
            }
            eprintln!(
                "Error: failed to deselect networks: deselect routes: {}",
                multierror_text(&unavailable_errors(&unavailable))
            );
            std::process::exit(1);
        }
    }
    if let Err(e) = sel.save(&path) {
        eprintln!("could not save the selection: {}", e);
    }
    println!("Networks deselected successfully.");
}

/// The network of an entry.
fn network_entry<'a>(
    nets: &'a [state::NetworkEntry],
    id: &str,
) -> Option<&'a state::NetworkEntry> {
    nets.iter().find(|n| n.id == id)
}

/// Whether a network range contains the prefix.
///
/// The v4 entry of an exit pair carries its merged range, e.g.
/// `"0.0.0.0/0, ::/0"`, so every comma-separated component is checked; the
/// official compares the raw `routesMap[id][0].Network` instead.
fn network_has(network: &str, prefix: &str) -> bool {
    network.split(',').any(|p| p.trim() == prefix)
}

/// Whether the NetID is an exit node (a default route).
fn is_exit_id(nets: &[state::NetworkEntry], id: &str) -> bool {
    network_entry(nets, id)
        .map(|n| network_has(&n.network, "0.0.0.0/0") || network_has(&n.network, "::/0"))
        .unwrap_or(false)
}

/// Appends the paired "-v6" exit node of every v4 exit node in the request
/// (`ExpandV6ExitPairs`).
fn expand_v6_exit_pairs(mut ids: Vec<String>, nets: &[state::NetworkEntry]) -> Vec<String> {
    for id in ids.clone() {
        if network_entry(nets, &id)
            .map(|n| network_has(&n.network, "0.0.0.0/0"))
            .unwrap_or(false)
        {
            let v6 = format!("{}-v6", id);
            if nets
                .iter()
                .any(|n| n.id == v6 && network_has(&n.network, "::/0"))
                && !ids.contains(&v6)
            {
                ids.push(v6);
            }
        }
    }
    ids
}

/// Whether a selection activates an exit node (`requestActivatesExitNode`).
fn request_activates_exit_node(ids: &[String], nets: &[state::NetworkEntry]) -> bool {
    ids.iter().any(|id| is_exit_id(nets, id))
}

/// Every exit node that is not in the request (`otherExitNodeIDs`).
fn other_exit_ids(nets: &[state::NetworkEntry], requested: &[String]) -> Vec<String> {
    nets.iter()
        .filter(|n| network_has(&n.network, "0.0.0.0/0") || network_has(&n.network, "::/0"))
        .map(|n| n.id.clone())
        .filter(|id| !requested.contains(id))
        .collect()
}

/// Disconnects from the network.
fn cmd_down(c: &Cli) {
    let iface = c.flag_or("interface-name", "thinwg0");
    // A running client cleans up by itself; what follows is for one that died.
    let stopped = match state::stop_running(&c.state_path(), Duration::from_secs(20)) {
        Some(true) => {
            println!("client stopped");
            true
        }
        Some(false) => {
            eprintln!("the running client did not stop; the host state is left in place");
            std::process::exit(1);
        }
        None => false,
    };
    crate::sshd::stop();
    match netlink::delete_interface(&iface) {
        Ok(()) => println!("interface {} removed", iface),
        Err(_) if stopped => {}
        Err(e) => println!("could not remove {}: {}", iface, e),
    }
    // The record of a run that died without cleaning up is honoured here too:
    // a `down` of another process has no memory of the sysctls that run
    // changed, and the record is the only place where they are written down.
    cleanup_residual(&c.state_path());
    firewall::teardown_router();
    firewall::flush_firewall();
    // The redirect of the DNS of the host is removed with the rest, so a
    // `down` after a killed run does not leave the host without resolution.
    let _ = firewall::remove_output_dnat();
    firewall::flush_routes(&iface);
    firewall::cleanup_routing();
    State::remove(&c.state_path());
    state::HostState::remove(&c.state_path());
}

/// Shows the status of the client.
fn cmd_status(c: &Cli) {
    if c.has("help") {
        cli::usage_status();
        return;
    }
    // The status of a client that runs in another process comes from the
    // state file. The server is not asked: a login here would register a peer.
    let state = match State::load(&c.state_path()) {
        Some(s) if s.connected => s,
        _ => {
            eprintln!("status: the client is not connected");
            std::process::exit(1);
        }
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

/// Enrolls the peer without keeping the tunnel up.
fn cmd_logout(c: &Cli) {
    let (host, _) = credentials(c);
    State::remove(&c.state_path());
    // The peer is gone: the key is of no use any more.
    state::remove_key(&c.state_path());
    servers::remove(&c.state_path());
    println!(
        "removed the local state and key; the peer is still registered on {} (delete it in the dashboard)",
        host
    );
}

/// Lists the peers of the network.
fn cmd_peers(c: &Cli) {
    if c.has("help") {
        cli::usage_status();
        return;
    }
    let state = match State::load(&c.state_path()) {
        Some(s) => s,
        None => {
            eprintln!("peers: the client is not connected");
            std::process::exit(1);
        }
    };
    cli::print_peers(&state);
}

/// Starts the local proxies that the environment asks for.
fn start_proxies() {
    // Port forwarding: a local port is forwarded to a remote address
    // through the tunnel. The specification has the form
    // `local_port:remote_host:remote_port`. It is an extra of
    // ThinNetBird, not a flag of the official client, so it is read from
    // the environment.
    if let Ok(spec) = std::env::var("TNB_PORT_FORWARD") {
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

    // SOCKS5 proxy: a local proxy that forwards through the tunnel. The
    // official client exposes it through the same environment variable,
    // so the surface stays the one of the official client.
    if let Ok(port) = std::env::var("NB_SOCKS5_LISTENER_PORT") {
        if let Ok(p) = port.parse::<u16>() {
            if let Err(e) = crate::socks::start(p) {
                eprintln!("  {}", e);
            }
        }
    }
}

/// The `expose` command of the official client publishes a port through the
/// NetBird reverse proxy, which this client does not implement. It is refused
/// rather than silently turned into a loopback local forward.
fn expose_unsupported() -> &'static str {
    "Error: expose is not supported: this client has no NetBird reverse proxy or ingress API; ports are not published to peers. Use `thinnetbird forward <local_port>:<remote_host>:<remote_port>` for a loopback-only local forward."
}

fn cmd_expose(c: &Cli) {
    if c.has("help") {
        cli::usage_expose();
        return;
    }
    eprintln!("{}", expose_unsupported());
    std::process::exit(1);
}

/// The specification of `forward`, or the error to show.
fn forward_spec(c: &Cli) -> Result<String, String> {
    match c.args.as_slice() {
        [spec] if !spec.is_empty() => Ok(spec.clone()),
        [] => Err(
            "forward: a specification is required: <local_port>:<remote_host>:<remote_port>"
                .to_string(),
        ),
        _ => Err(
            "forward: expected one specification: <local_port>:<remote_host>:<remote_port>"
                .to_string(),
        ),
    }
}

/// Forwards a local TCP port on 127.0.0.1 to a remote host. It is a local
/// forward only: it does not publish the port to other NetBird peers.
fn cmd_forward(c: &Cli) {
    if c.has("help") {
        cli::usage_forward();
        return;
    }
    let spec = match forward_spec(c) {
        Ok(spec) => spec,
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(1);
        }
    };
    match crate::portfwd::start(&spec) {
        Ok(()) => {
            println!(
                "local port forward started on 127.0.0.1 (not exposed to NetBird peers)"
            );
        }
        Err(e) => {
            eprintln!("forward: {}", e);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    /// A stop ends the pause between two attempts at once.
    #[test]
    fn a_stop_ends_the_pause() {
        let start = Instant::now();
        sleep_unless(&AtomicBool::new(true), Duration::from_secs(30));
        assert!(start.elapsed() < Duration::from_secs(5));
        let start = Instant::now();
        sleep_unless(&AtomicBool::new(false), Duration::from_millis(50));
        assert!(start.elapsed() >= Duration::from_millis(50));
    }

    #[test]
    fn a_part_that_is_not_built_in_is_refused() {
        let missing = |line: &str, variable: &str| {
            let argv: Vec<String> = line.split(' ').map(str::to_string).collect();
            missing_part(&Cli::parse(&argv), |name| name == variable)
        };
        let wanted = |built: bool, name| if built { None } else { Some(name) };
        assert_eq!(missing("up", ""), None);
        assert_eq!(missing("up --network-monitor=false", ""), None);
        assert_eq!(
            missing("up --enable-rosenpass", ""),
            wanted(cfg!(feature = "rosenpass"), "rosenpass")
        );
        assert_eq!(missing("up --allow-server-ssh", ""), wanted(cfg!(feature = "ssh"), "ssh"));
        assert_eq!(missing("up -N", ""), wanted(cfg!(feature = "netmon"), "netmon"));
        assert_eq!(
            missing("up", "NB_SOCKS5_LISTENER_PORT"),
            wanted(cfg!(feature = "socks"), "socks")
        );
        assert_eq!(missing("up", "TNB_PORT_FORWARD"), wanted(cfg!(feature = "portfwd"), "portfwd"));
        assert_eq!(
            missing("forward 8080:127.0.0.1:80", ""),
            wanted(cfg!(feature = "portfwd"), "portfwd")
        );
        assert_eq!(missing("expose 80", ""), None);
    }

    fn parse(line: &str) -> Cli {
        let argv: Vec<String> = line.split(' ').map(str::to_string).collect();
        Cli::parse(&argv)
    }

    #[test]
    fn unsupported_flags_fail_and_only_display_filters_warn() {
        let err = check_flags(&parse("up --anonymize")).unwrap_err();
        assert!(err.contains("--anonymize"), "{}", err);
        let err = check_flags(&parse("up --log-level debug")).unwrap_err();
        assert!(err.contains("--log-level"), "{}", err);
        let err = check_flags(&parse("up --extra-iface-blacklist eth0")).unwrap_err();
        assert!(err.contains("--extra-iface-blacklist"), "{}", err);
        let err = check_flags(&parse("up --disable-auto-connect")).unwrap_err();
        assert!(err.contains("--disable-auto-connect"), "{}", err);
        let warnings = check_flags(&parse("status --filter-by-status connected")).unwrap();
        assert_eq!(warnings, ["filter-by-status"]);
    }

    #[test]
    fn expose_is_refused_and_forward_requires_a_spec() {
        let msg = expose_unsupported();
        assert!(msg.contains("not supported"));
        assert!(msg.contains("not published to peers"));
        assert!(forward_spec(&parse("forward")).is_err());
        assert_eq!(
            forward_spec(&parse("forward 8080:100.64.0.5:80")).unwrap(),
            "8080:100.64.0.5:80"
        );
        assert!(forward_spec(&parse("forward a b")).is_err());
    }
}

#[cfg(test)]
mod setup_key_tests {
    use super::*;

    #[test]
    fn the_newline_of_the_setup_key_file_is_not_part_of_the_key() {
        let path = std::env::temp_dir().join(format!("tnb-setup-key-{}", std::process::id()));
        std::fs::write(&path, "A1B2-C3D4\n").unwrap();
        let key = read_setup_key(path.to_str().unwrap());
        std::fs::remove_file(&path).unwrap();
        assert_eq!(key.as_deref(), Some("A1B2-C3D4"));
    }
}
