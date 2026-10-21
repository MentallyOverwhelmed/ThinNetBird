//! ThinNetBird: a minimal NetBird client.
//!
//! Command line interface, modelled after the official client:
//!
//! ```text
//!   thinnetbird up       [flags]   connect to the network
//!   thinnetbird down     [flags]   disconnect
//!   thinnetbird status   [flags]   show the connection status
//!   thinnetbird debug    [flags]   dump the internal state
//!   thinnetbird routes   [flags]   list the network routes
//!   thinnetbird dns      [flags]   list the DNS servers
//!   thinnetbird relay    [flags]   list the relay servers
//!   thinnetbird version  [flags]   print the version
//! ```

pub mod client;
pub mod conn;
pub mod h2;
pub mod ifaddrs;
pub mod h2client;
pub mod hpack;
pub mod hpack_tables;
pub mod ice;
pub mod mgmt;
pub mod nacl;
pub mod netlink;
pub mod signal;
pub mod stun;
pub mod tls;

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

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn usage() {
    println!(
        "thinnetbird {}\n\
         \n\
         Usage:\n  \
         thinnetbird up       [flags]   connect to the network\n  \
         thinnetbird down     [flags]   disconnect\n  \
         thinnetbird status   [flags]   show the connection status\n  \
         thinnetbird debug    [flags]   dump the internal state\n  \
         thinnetbird routes   [flags]   list the network routes\n  \
         thinnetbird dns      [flags]   list the DNS servers\n  \
         thinnetbird relay    [flags]   list the relay servers\n  \
         thinnetbird version  [flags]   print the version\n  \
         thinnetbird selftest            check the subsystems\n\
         \n\
         Flags:\n  \
         --management-url <url>   management server (default api.netbird.io)\n  \
         --setup-key <key>        setup key used to enroll the peer\n  \
         --hostname <name>        hostname reported to the server\n  \
         --interface <name>       WireGuard interface (default thinwg0)\n  \
         --duration <seconds>     how long to stay connected (default 3600)\n",
        VERSION
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("help");
    let flags = parse_flags(&args[2..]);

    match cmd {
        "up" => cmd_up(&flags),
        "down" => cmd_down(&flags),
        "status" | "debug" | "routes" | "dns" | "relay" => cmd_status(&flags, cmd),
        "version" => println!("thinnetbird {}", VERSION),
        "selftest" => cmd_selftest(),
        "help" | "--help" | "-h" => usage(),
        _ => {
            usage();
            std::process::exit(2);
        }
    }
}

/// Parses `--name value` and `--name=value` flags.
fn parse_flags(args: &[String]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(rest) = a.strip_prefix("--") {
            if let Some((k, v)) = rest.split_once('=') {
                out.push((k.to_string(), v.to_string()));
                i += 1;
                continue;
            }
            if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                out.push((rest.to_string(), args[i + 1].clone()));
                i += 2;
                continue;
            }
            out.push((rest.to_string(), "true".to_string()));
        }
        i += 1;
    }
    out
}

fn flag(flags: &[(String, String)], name: &str) -> Option<String> {
    flags
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.clone())
}

/// Self test: reports the state of every subsystem.
///
/// The Docker validation uses it to check that the binary runs on the
/// target architecture.
fn cmd_selftest() {
    use std::io::Write;
    let k = nacl::PeerKey::generate();
    let mut out = std::io::stdout();
    writeln!(out, "pubkey       {}", k.public_base64()).unwrap();
    writeln!(out, "tls          {:?}", tls::client_config().is_ok()).unwrap();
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
}

/// Connects to the network and brings the tunnel up.
fn cmd_up(flags: &[(String, String)]) {
    let host = flag(flags, "management-url").unwrap_or_else(|| "api.netbird.io".into());
    let setup_key = flag(flags, "setup-key")
        .or_else(|| std::env::var("NB_SETUP_KEY").ok())
        .unwrap_or_default();
    let hostname = flag(flags, "hostname")
        .or_else(|| std::env::var("NB_HOSTNAME").ok())
        .unwrap_or_else(|| "thinnetbird".into());
    let iface = flag(flags, "interface").unwrap_or_else(|| "thinwg0".into());
    let duration: u64 = flag(flags, "duration")
        .and_then(|d| d.parse().ok())
        .unwrap_or(3600);

    if setup_key.is_empty() {
        eprintln!("a setup key is required (--setup-key or NB_SETUP_KEY)");
        std::process::exit(1);
    }

    let mut c = match client::up(&host, &setup_key, &hostname, &iface) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("up failed: {}", e);
            std::process::exit(1);
        }
    };

    println!("connected to {}", host);
    println!("  interface : {}", c.iface);
    println!("  overlay IP: {}", c.our_ip);
    println!("  FQDN      : {}", c.fqdn);
    println!("  DNS       : {}", c.dns);
    println!("  MTU       : {}", c.mtu);
    println!("  signal    : {}:{}", c.signal_host, c.signal_port);
    println!("  relay     : {:?}", c.relay_urls);
    println!("  peers     : {}", c.peers.len());

    // Signal reader thread (second connection, as the official client does).
    let events = client::spawn_signal_reader(
        &c.signal_host.clone(),
        c.signal_port,
        c.mgmt.key().clone(),
    );

    c.send_offers();

    client::run(&mut c, events, Duration::from_secs(duration));

    println!("disconnecting");
    let _ = netlink::delete_interface(&c.iface);
}

fn cmd_down(flags: &[(String, String)]) {
    let iface = flag(flags, "interface").unwrap_or_else(|| "thinwg0".into());
    match netlink::delete_interface(&iface) {
        Ok(()) => println!("interface {} removed", iface),
        Err(e) => println!("could not remove {}: {}", iface, e),
    }
}

fn cmd_status(flags: &[(String, String)], cmd: &str) {
    let host = flag(flags, "management-url").unwrap_or_else(|| "api.netbird.io".into());
    let setup_key = flag(flags, "setup-key")
        .or_else(|| std::env::var("NB_SETUP_KEY").ok())
        .unwrap_or_default();
    let hostname = flag(flags, "hostname")
        .or_else(|| std::env::var("NB_HOSTNAME").ok())
        .unwrap_or_else(|| "thinnetbird".into());
    let iface = flag(flags, "interface").unwrap_or_else(|| "thinwg0".into());

    let mut mgmt = match mgmt::MgmtClient::connect(&host, 443) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("status: {}", e);
            std::process::exit(1);
        }
    };
    if !setup_key.is_empty() {
        let meta = mgmt::MgmtClient::peer_meta(&hostname);
        if let Err(e) = mgmt.login(&setup_key, meta) {
            eprintln!("status: login failed: {}", e);
            std::process::exit(1);
        }
    }
    let sync = match mgmt.sync() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("status: sync failed: {}", e);
            std::process::exit(1);
        }
    };

    let pc = sync.peer_config.clone().unwrap_or_default();
    let nc = sync.netbird_config.clone().unwrap_or_default();
    let nm = sync.network_map.clone().unwrap_or_default();

    match cmd {
        "routes" => {
            println!("network routes:");
            for r in &nm.routes {
                println!("  {}  via {}", r.network, r.peer);
            }
        }
        "dns" => {
            println!("dns servers:");
            if let Some(dc) = &nm.dns_config {
                for g in &dc.name_server_groups {
                    for ns in &g.name_servers {
                        println!("  {}:{}", ns.ip, ns.port);
                    }
                }
            }
        }
        "relay" => {
            println!("relay servers:");
            if let Some(r) = &nc.relay {
                for u in &r.urls {
                    println!("  {}", u);
                }
            }
        }
        "debug" => {
            println!("interface  : {}", iface);
            println!("overlay IP : {}", pc.address);
            println!("fqdn       : {}", pc.fqdn);
            println!("dns        : {}", pc.dns);
            println!("mtu        : {}", pc.mtu);
            println!("signal     : {:?}", nc.signal.as_ref().map(|s| s.uri.clone()));
            println!("stun       : {:?}", nc.stuns.iter().map(|s| s.uri.clone()).collect::<Vec<_>>());
            println!("relay      : {:?}", nc.relay.as_ref().map(|r| r.urls.clone()));
            println!("routes     : {}", nm.routes.len());
            println!("peers      :");
            for p in &nm.remote_peers {
                println!(
                    "  {} ({}) allowed={:?}",
                    p.fqdn, p.wg_pub_key, p.allowed_ips
                );
            }
        }
        _ => {
            println!("status     : connected");
            println!("overlay IP : {}", pc.address);
            println!("fqdn       : {}", pc.fqdn);
            println!("peers      : {}", nm.remote_peers.len());
            println!("routes     : {}", nm.routes.len());
        }
    }
}
