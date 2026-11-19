//! The NetBird client: bring-up, teardown and status.
//!
//! This is the part that makes the spike a real client: it logs in against
//! the management server, applies the network map to the kernel WireGuard
//! interface and establishes peer to peer connections through the signal
//! server.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::conn::{IceEvent, IceRunner};
use crate::ice::{self, Candidate, CandidateType};
use crate::mgmt::MgmtClient;
use crate::pb;
use crate::netlink;
use crate::signal::SignalClient;
use crate::sigpb;
use crate::stun::IceCredentials;

/// A peer of the network map.
#[derive(Clone, Debug)]
pub struct PeerInfo {
    pub wg_pubkey: String,
    pub allowed_ips: Vec<String>,
    pub fqdn: String,
    pub endpoint: Option<SocketAddr>,
    pub connected: bool,
    pub last_handshake: Option<Duration>,
}

/// The client state.
pub struct Client {
    /// The key of the peer: the connection with the management server
    /// lives in the thread that reads the updates of the network map.
    pub mgmt_key: crate::nacl::PeerKey,
    /// The updates of the network map that the management server sends.
    pub sync_events: Receiver<pb::SyncResponse>,
    pub signal: SignalClient,
    pub ice: IceRunner,
    pub iface: String,
    pub wg_port: u16,
    /// The tunnel of the client, in the kernel module or in userspace.
    pub tunnel: crate::wg::Tunnel,
    pub our_ip: String,
    pub our_ip6: String,
    pub dns: String,
    pub mtu: u16,
    pub fqdn: String,
    pub peers: Vec<PeerInfo>,
    pub routes: Vec<(String, String)>,
    /// The networks that every peer routes, by public key.
    pub routed: HashMap<String, Vec<String>>,
    /// The peers that can route every network, by network.
    pub candidates: HashMap<String, Vec<String>>,
    pub dns_servers: Vec<String>,
    pub relay_urls: Vec<String>,
    /// The token that authenticates this peer with the relay server.
    pub relay_token: Vec<u8>,
    /// The handle of the relay server, when it is connected.
    pub relay: Option<crate::relay::Handle>,
    /// The events that come from the relay server.
    pub relay_events: Option<Receiver<RelayEvent>>,
    /// The local proxy of the peers that go through the relay.
    pub relay_proxies: HashMap<String, crate::relay::Proxy>,
    pub stun_servers: Vec<String>,
    pub signal_host: String,
    pub signal_port: u16,
    pub state: String,
    /// Peers that answered a connectivity check.
    connected: HashMap<String, SocketAddr>,
    /// Our public address, discovered with STUN.
    public_addr: Option<std::net::IpAddr>,
    /// The session id of the handshake. The recent versions of NetBird only
    /// start the ICE negotiation when the offer carries one.
    session_id: Vec<u8>,
    /// Events coming from the ICE socket reader thread.
    ice_events: Receiver<IceEvent>,
    /// Pending STUN transaction used to discover the reflexive address.
    pending_stun: Option<([u8; 12], SocketAddr)>,
    /// Fingerprint of the candidate list already queued for every peer, so the
    /// trickle does not become a flood.
    sent_candidates: HashMap<String, u64>,
    /// When the offer was last queued for every peer.
    last_offer_to: HashMap<String, std::time::Instant>,
    /// The last offer answered for every peer (its ufrag and session id) and
    /// when, so a peer that repeats it does not get a new answer.
    answered: HashMap<String, (u64, std::time::Instant)>,
    /// Last time the endpoint of a peer was restored.
    last_refresh: HashMap<String, std::time::Instant>,
    /// Whether the route of the exit node is already installed.
    exit_node_installed: bool,
    /// The options of the connection.
    pub options: Options,
    /// The public key of this peer.
    pub public_key: String,
    /// The resolver of the DNS, when it is running.
    pub resolver: Option<Arc<crate::dns::Resolver>>,
    // Rosenpass is not supported: no pre-shared key is used.
}

/// Tells which peers of the map are new and which ones are gone.
///
/// The state of the peers that stay (the address, the last handshake) is
/// kept: only the list of the allowed IPs and the name are updated.
pub fn merge_peers(old: &mut Vec<PeerInfo>, fresh: &[PeerInfo]) -> (Vec<String>, Vec<String>) {
    let mut added = Vec::new();
    for p in fresh {
        match old.iter_mut().find(|k| k.wg_pubkey == p.wg_pubkey) {
            Some(k) => {
                k.allowed_ips = p.allowed_ips.clone();
                k.fqdn = p.fqdn.clone();
            }
            None => {
                added.push(p.wg_pubkey.clone());
                let mut k = p.clone();
                k.endpoint = None;
                k.connected = false;
                k.last_handshake = None;
                old.push(k);
            }
        }
    }
    let gone: Vec<String> = old
        .iter()
        .filter(|k| !fresh.iter().any(|n| n.wg_pubkey == k.wg_pubkey))
        .map(|k| k.wg_pubkey.clone())
        .collect();
    old.retain(|k| fresh.iter().any(|n| n.wg_pubkey == k.wg_pubkey));
    (added, gone)
}

/// Options of the connection, taken from the command line.
#[derive(Clone, Debug)]
pub struct Options {
    /// Name of the WireGuard interface.
    pub interface: String,
    /// MTU of the interface: zero takes the one of the peer configuration.
    pub mtu: u16,
    /// WireGuard listen port: zero picks a free one.
    pub wg_port: u16,
    /// Do not configure the DNS.
    pub disable_dns: bool,
    /// Run the tunnel in userspace, over a TUN device.
    pub userspace: bool,
    /// Do not manage the firewall rules.
    pub disable_firewall: bool,
    /// Do not request the IPv6 overlay.
    pub disable_ipv6: bool,
    /// Do not install the routes of the network map.
    pub disable_client_routes: bool,
    /// Do not act as a router for the server routes.
    pub disable_server_routes: bool,
    /// Block the inbound connections.
    pub block_inbound: bool,
    /// Block the access to the local networks.
    pub block_lan_access: bool,
    /// Run the SSH server.
    pub ssh: bool,
    /// Allow the SSH server from the management server.
    pub allow_server_ssh: bool,
    /// Disable the SSH authentication.
    pub disable_ssh_auth: bool,
    /// Act as an exit node.
    pub exit_node: bool,
    /// Accept the routes of the network map.
    pub routing: bool,
    /// Use the relay.
    pub relay: bool,
    /// Enable the port forwarding.
    pub port_forwarding: bool,
    /// Connect to the peers only when there is traffic.
    pub lazy_connection: bool,
    /// Descriptor of the TUN interface, when the caller already owns it.
    /// On Android the VpnService provides it, so the client does not open
    /// `/dev/net/tun` itself.
    pub tun_fd: Option<i32>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            interface: "thinwg0".to_string(),
            mtu: 0,
            wg_port: 0,
            disable_dns: false,
        userspace: false,
            disable_firewall: false,
            disable_ipv6: false,
            disable_client_routes: false,
            disable_server_routes: false,
            block_inbound: false,
            block_lan_access: false,
            ssh: false,
            allow_server_ssh: false,
            disable_ssh_auth: false,
            exit_node: false,
            routing: false,
            relay: false,
            port_forwarding: false,
            lazy_connection: false,
            tun_fd: None,
        }
    }
}

/// Connects and brings the tunnel up.
///
/// The `key` is the identity of the peer: resolved from `NB_PRIVATE_KEY` or
/// from the key file of the previous run when the host logs in again as a peer
/// that is already registered, or a fresh one otherwise.  `reuse_identity` says
/// which of the two it is.
pub fn up(
    host: &str,
    setup_key: &str,
    hostname: &str,
    opts: &Options,
    key: crate::nacl::PeerKey,
    reuse_identity: bool,
) -> Result<Client, String> {
    let iface = opts.interface.as_str();
    let mut opts = opts.clone();
    let mut mgmt = MgmtClient::connect(host, 443, key)?;
    let meta = MgmtClient::peer_meta(hostname);
    // The device flow is only for a first registration without a setup key: it
    // prints a URL and waits for a human.  When the key of an already
    // registered peer was restored there is nothing to authenticate - the
    // management recognises the peer by its public key - so running the flow
    // here would block the client on a URL nobody is going to open.
    let jwt = if setup_key.is_empty() && !reuse_identity {
        crate::oauth::device_flow(&mut mgmt).unwrap_or_default()
    } else {
        String::new()
    };
    let login = mgmt.login(setup_key, &jwt, meta)?;
    let peer_config = login.peer_config.clone().unwrap_or_default();
    let netbird_config = login.netbird_config.clone().unwrap_or_default();

    let our_ip = peer_config.address.split('/').next().unwrap_or("").to_string();
    let our_ip6 = String::new();
    let dns = peer_config.dns.clone();
    let mtu = if opts.mtu > 0 {
        opts.mtu
    } else if peer_config.mtu > 0 {
        peer_config.mtu as u16
    } else {
        1280
    };
    let fqdn = peer_config.fqdn.clone();
    if peer_config.lazy_connection_enabled {
        opts.lazy_connection = true;
    }

    let signal_uri = netbird_config
        .signal
        .as_ref()
        .map(|s| s.uri.clone())
        .unwrap_or_default();
    let (signal_host, signal_port) = ice::split_host_port(&signal_uri, 443);
    let stun_servers: Vec<String> = netbird_config
        .stuns
        .iter()
        .map(|s| s.uri.clone())
        .collect();
    let relay_cfg = netbird_config.relay.clone().unwrap_or_default();
    let relay_urls: Vec<String> = relay_cfg.urls.clone();
    // The token authenticates the peer with the relay server: the payload
    // is the expiration timestamp and the signature the management server
    // computed with the secret both share.
    let relay_token: Vec<u8> = if relay_cfg.token_signature.is_empty() {
        Vec::new()
    } else {
        let sig = crate::mgmt::base64_decode(&relay_cfg.token_signature).unwrap_or_default();
        let mut algo = vec![1u8]; // HMAC-SHA256
        algo.extend_from_slice(&sig);
        algo.extend_from_slice(relay_cfg.token_payload.as_bytes());
        algo
    };

    let (sync, sync_stream) = mgmt.sync_stream()?;
    let nm = sync.network_map.clone().unwrap_or_default();

    // The stream of the management server stays open: it sends the
    // updates of the map of the network, that is, the peers that come
    // and the peers that go. A thread reads them and the main loop
    // applies them.
    let mgmt_key = mgmt.key().clone();
    let priv_key = mgmt_key.private_bytes();
    let (sync_tx, sync_rx) = std::sync::mpsc::channel::<pb::SyncResponse>();
    crate::thread::spawn_named("tnb-mgmt", move || {
        let mut mgmt = mgmt;
        loop {
            match mgmt.sync_next(sync_stream) {
                Ok(Some(resp)) => {
                    if std::env::var("TNB_DEBUG_SYNC").is_ok() {
                        let n = resp
                            .network_map
                            .as_ref()
                            .map(|m| m.remote_peers.len())
                            .unwrap_or(0);
                        eprintln!("the map of the network was updated: {} peers", n);
                    }
                    if sync_tx.send(resp).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    eprintln!("the stream of the management server ended: {}", e);
                    break;
                }
            }
        }
    });

    let mut peers: Vec<PeerInfo> = nm
        .remote_peers
        .iter()
        .map(|p| PeerInfo {
            wg_pubkey: p.wg_pub_key.clone(),
            allowed_ips: p.allowed_ips.clone(),
            fqdn: p.fqdn.clone(),
            endpoint: None,
            connected: false,
            last_handshake: None,
        })
        .collect();

    let mut routes: Vec<(String, String)> = Vec::new();
    if !opts.disable_client_routes {
        for r in &nm.routes {
            if std::env::var("TNB_DEBUG_ROUTES").is_ok() {
                eprintln!("  route {} via {}", r.network, r.peer);
            }
            routes.push((r.network.clone(), r.peer.clone()));
        }
    }

    // Every peer that announces a network can route it, but only one of
    // them can be the gateway: the kernel checks the destination of every
    // packet against the allowed IPs of the peers and picks the most
    // specific one, so the network has to be in a single peer.
    //
    // The peer that connects first takes it, so the network is assigned
    // when the connections are known and not when the map arrives.
    let mut candidates: HashMap<String, Vec<String>> = HashMap::new();
    for (network, peer) in &routes {
        let entry = candidates.entry(network.clone()).or_default();
        if !entry.contains(peer) {
            entry.push(peer.clone());
        }
    }
    let routed: HashMap<String, Vec<String>> = HashMap::new();
    let mut dns_servers: Vec<String> = Vec::new();
    // The groups of name servers with the domains whose queries go to them:
    // the names of the peers are in the domain of the network, and the
    // server of the network is the one that knows them.
    let mut dns_groups: Vec<crate::dns::Group> = Vec::new();
    if !opts.disable_dns {
        if let Some(dc) = &nm.dns_config {
            for g in &dc.name_server_groups {
                let servers: Vec<std::net::SocketAddr> = g
                    .name_servers
                    .iter()
                    .filter_map(|ns| ns.ip.parse::<std::net::Ipv4Addr>().ok())
                    .map(|ip| {
                        std::net::SocketAddr::new(std::net::IpAddr::V4(ip), 53)
                    })
                    .collect();
                if servers.is_empty() {
                    continue;
                }
                for ns in &g.name_servers {
                    dns_servers.push(ns.ip.clone());
                }
                dns_groups.push(crate::dns::Group {
                    domains: g.domains.clone(),
                    servers,
                });
            }
        }
    }

    // The tunnel lives in the module of the kernel when the device has it.
    // The devices that do not have it (an old router, for example) get the
    // tunnel in userspace, over a TUN device: the routing of the host is
    // the same, so every feature of the client works the same way.
    //
    // The listen port has to be free: the kernel WireGuard module creates a
    // UDP socket for it and fails with EADDRINUSE if another process (for
    // example the official client running on the same host) already uses it.
    let wg_port = if opts.wg_port > 0 {
        opts.wg_port
    } else {
        free_udp_port()?
    };
    // The netlink layout depends on the kernel module: the current ones use
    // YNL and the old ones generic netlink with the legacy attributes.
    let priv_key = priv_key;
    #[cfg(target_os = "android")]
    let layout: Option<netlink::Layout> = None;
    #[cfg(not(target_os = "android"))]
    let layout = if opts.userspace {
        None
    } else {
        if let Err(e) = netlink::delete_interface(iface) {
            eprintln!("delete_interface({}): {}", iface, e);
        }
        match netlink::create_interface(iface) {
            Ok(_) => match netlink::detect_layout(iface, &priv_key, wg_port) {
                Ok(l) => {
                    eprintln!("wireguard netlink layout: ok");
                    Some(l)
                }
                Err(e) => {
                    eprintln!("  the kernel module is not usable ({}), the tunnel goes to userspace", e);
                    None
                }
            },
            Err(e) => {
                eprintln!("  the kernel module is not usable ({}), the tunnel goes to userspace", e);
                None
            }
        }
    };
    // In userspace the interface is a TUN device of this program: it has
    // to exist before the address and the routes are set.
    let tun = if layout.is_none() {
        eprintln!("wireguard: the tunnel runs in userspace");
        #[cfg(target_os = "android")]
        {
            let fd = opts.tun_fd.ok_or("the TUN descriptor of the VpnService is missing")?;
            Some(crate::wg::tun::Tun::from_fd(fd)?)
        }
        #[cfg(not(target_os = "android"))]
        {
            Some(crate::wg::tun::Tun::open(iface)?)
        }
    } else {
        None
    };

    // Our overlay address, and bring the interface up so that the kernel
    // installs the routes for the peers allowed IPs.
    #[cfg(not(target_os = "android"))]
    {
        if let Ok(ip) = our_ip.parse::<std::net::Ipv4Addr>() {
            if let Err(e) = crate::ifaddrs::set_address(iface, ip, 16) {
                eprintln!("  set_address({}, {}) failed: {}", iface, ip, e);
            }
        }
        if peer_config.address_v6.len() >= 17 {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&peer_config.address_v6[..16]);
            let prefix = peer_config.address_v6[16];
            let ip = std::net::Ipv6Addr::from(oct);
            if let Err(e) = crate::ifaddrs::set_address6(iface, ip, prefix) {
                eprintln!("  set_address6({}, {}) failed: {}", iface, ip, e);
            }
        }
        crate::ifaddrs::set_link_up(iface, true).map_err(|e| format!("link up: {}", e))?;
        if let Some(l) = layout {
            if let Err(e) = netlink::set_fwmark(l, iface, crate::firewall::FW_MARK) {
                eprintln!("  set_fwmark failed: {}", e);
            }
        }
        if let Err(e) = crate::ifaddrs::set_mtu(iface, mtu) {
            eprintln!("  set_mtu({}) failed: {}", iface, e);
        }
    }
    let _ = (iface, mtu);

    // Peers without endpoint yet: the allowed IPs create the routes.
    for p in &peers {
        // The allowed IPs keep their prefix: the kernel routes the whole
        // network through the peer that routes it.
        let allowed: Vec<netlink::AllowedIp> = p
            .allowed_ips
            .iter()
            .filter_map(|a| netlink::AllowedIp::parse(a))
            .chain(
                routed
                    .get(&p.wg_pubkey)
                    .map(|v| {
                        v.iter()
                            .filter_map(|a| netlink::AllowedIp::parse(a))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default(),
            )
            .collect();
        if allowed.is_empty() {
            continue;
        }
        let mut pubkey = [0u8; 32];
        if let Some(bytes) = crate::mgmt::base64_decode(&p.wg_pubkey) {
            if bytes.len() == 32 {
                pubkey.copy_from_slice(&bytes);
            }
        }
        if let Some(l) = layout {
            let _ = netlink::set_peers(
                l,
                iface,
                &[netlink::Peer {
                    public_key: pubkey,
                    allowed_ips: allowed,
                    endpoint: None,
                    keepalive: 25,
                }],
            );
        }
    }

    // The addresses of the peers go through the tunnel, one route each, so
    // they are not taken by another client of the same network.
    for p in &peers {
        for allowed in &p.allowed_ips {
            if let Some(addr) = allowed
                .split('/')
                .next()
                .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
            {
                let _ = crate::firewall::add_host_route(iface, addr);
            }
            if let Some(addr) = allowed
                .split('/')
                .next()
                .and_then(|ip| ip.parse::<std::net::Ipv6Addr>().ok())
            {
                let _ = crate::firewall::add_host_route6(iface, addr);
            }
        }
    }

    // Routes of the network map: the peer that routes a network is the
    // gateway, and the exit node is the peer that routes everything.
    if !opts.disable_client_routes {
        for (network, peer) in &routes {
            let gateway = match peers
                .iter()
                .find(|p| &p.wg_pubkey == peer)
                .and_then(|p| {
                    p.allowed_ips
                        .iter()
                        .filter_map(|a| a.split('/').next())
                        .find_map(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
                }) {
                Some(g) => g,
                None => continue,
            };
            // The default route goes to the table of the exit node: in
            // the main table it would take the traffic of the host.
            if network == "0.0.0.0/0" {
                continue;
            }
            // The route is installed when the peer that routes the
            // network connects: the other peers that announce it may be
            // behind a NAT that does not forward the traffic.
            let _ = gateway;
        }
        // The exit node routes every address, so it becomes the default
        // gateway of the host.
        //
        // The route goes to a table of its own: the traffic of the client
        // itself carries the mark of the interface, so it leaves the host
        // directly and the tunnel does not send the traffic of the tunnel
        // through itself.

    }

    // The SSH server: the official client embeds one, but the system sshd
    // does the same job with a fraction of the size.
    if opts.ssh {
        if let Err(e) = crate::sshd::start(iface, opts.disable_ssh_auth) {
            eprintln!("  ssh server: {}", e);
        }
    }

    // The firewall of the peers, unless it is disabled. The rules come
    // from the map of the network.
    if !opts.disable_firewall {
        let mut rules: Vec<crate::firewall::FirewallRule> = Vec::new();
        for r in &nm.firewall_rules {
            let direction = if r.direction == pb::RuleDirection::In as i32 {
                "in".to_string()
            } else {
                "out".to_string()
            };
            let protocol = match r.protocol {
                x if x == pb::RuleProtocol::Tcp as i32 => "tcp",
                x if x == pb::RuleProtocol::Udp as i32 => "udp",
                _ => "any",
            };
            let action = if r.action == pb::RuleAction::Drop as i32 {
                "drop"
            } else {
                "accept"
            };
            rules.push(crate::firewall::FirewallRule {
                direction,
                protocol: protocol.to_string(),
                port: r.port.clone(),
                action: action.to_string(),
                source: String::new(),
                destination: String::new(),
            });
        }
        // Block access to the local networks from the tunnel.
        if opts.block_lan_access {
            for net in &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
                rules.push(crate::firewall::FirewallRule {
                    direction: "in".to_string(),
                    protocol: "any".to_string(),
                    port: String::new(),
                    action: "drop".to_string(),
                    source: String::new(),
                    destination: net.to_string(),
                });
            }
        }
        if let Err(e) = crate::firewall::apply_firewall(&rules, &opts.interface) {
            eprintln!("  firewall: {}", e);
        }
    }

    // The relay server is used when the peers cannot reach each other
    // directly, so the connection is only opened when it is needed.
    let (relay, relay_events) = if opts.relay {
        match connect_relay_to(&relay_urls, &relay_token, &mgmt_key) {
            Ok(h) => (Some(h.0), Some(h.1)),
            Err(e) => {
                eprintln!("  relay: {}", e);
                (None, None)
            }
        }
    } else {
        (None, None)
    };

    // Signal channel (sending) with the same identity as the management one.
    // The receiving side uses a separate connection: the signal server refuses
    // a second registration of the same peer id.
    let signal = SignalClient::connect_sender(&signal_host, signal_port, mgmt_key.clone())?;

    // ICE runner: the socket is shared with the WireGuard traffic.
    let creds = IceCredentials::generate();
    let (mut ice, events) =
        IceRunner::new(wg_port, our_ip.parse::<std::net::Ipv4Addr>().ok(), creds.clone())
            .map_err(|_| "ice runner failed".to_string())?;

    // The tunnel: the module of the kernel when the device has it, the
    // TUN device of this program when it does not.
    let tunnel = match layout {
        Some(l) => crate::wg::Tunnel::Kernel {
            layout: l,
            iface: iface.to_string(),
            port: wg_port,
        },
        None => {
            let tun = tun.ok_or("the TUN device of the tunnel is not open")?;
            let device = crate::wg::device::Device::new(priv_key);
            crate::wg::Tunnel::Userspace { device, tun }
        }
    };

    // The resolver of the DNS for the peers: it listens in the address of
    // the peer of the overlay and forwards the queries to the servers of
    // the network, and the resolv.conf of the host points to it.
    #[cfg(target_os = "android")]
    let resolver: Option<std::sync::Arc<crate::dns::Resolver>> = None;
    #[cfg(not(target_os = "android"))]
    let resolver = if opts.disable_dns || dns_servers.is_empty() {
        None
    } else {
        let local: std::net::Ipv4Addr = match our_ip.parse() {
            Ok(ip) => ip,
            Err(_) => {
                eprintln!("  the address of the peer is not an address: {}", our_ip);
                return Err("the address of the peer is not an address".into());
            }
        };
        let upstreams: Vec<std::net::SocketAddr> = dns_servers
            .iter()
            .filter_map(|d| d.parse::<std::net::Ipv4Addr>().ok())
            .map(|ip| std::net::SocketAddr::new(std::net::IpAddr::V4(ip), 53))
            .collect();
        if upstreams.is_empty() {
            None
        } else {
            let stop = Arc::new(AtomicBool::new(false));
            let groups = dns_groups.clone();
            match crate::dns::Resolver::start_with_groups(
                local,
                53,
                groups,
                upstreams.clone(),
                stop,
            ) {
                Ok(resolver) => {
                    eprintln!("  the resolver of the DNS listens in {}", local);
                    let _ = crate::dns::ResolvConf::setup(
                        std::path::Path::new("/etc/resolv.conf"),
                        local,
                        &upstreams
                            .iter()
                            .map(|a| a.ip())
                            .collect::<Vec<std::net::IpAddr>>(),
                    );
                    Some(resolver)
                }
                Err(e) => {
                    eprintln!(
                        "  the resolver of the DNS does not start in {}: {}",
                        local, e
                    );
                    None
                }
            }
        }
    };

    let public_key = mgmt_key.public_base64();
    Ok(Client {
        mgmt_key,
        sync_events: sync_rx,
        signal,
        ice,
        iface: iface.to_string(),
        wg_port,
        tunnel,
        our_ip,
        our_ip6,
        dns,
        mtu,
        fqdn,
        peers,
        routes,
        routed,
        candidates,
        dns_servers,
        relay_urls,
        relay_token,
        relay,
        relay_events,
        relay_proxies: HashMap::new(),
        stun_servers,
        signal_host: signal_host.clone(),
        signal_port,
        state: "connected".to_string(),
        connected: HashMap::new(),
        last_refresh: HashMap::new(),
        exit_node_installed: false,
        session_id: random_session_id(),
        public_addr: None,
        ice_events: events,
        pending_stun: None,
        sent_candidates: HashMap::new(),
        last_offer_to: HashMap::new(),
        answered: HashMap::new(),
        options: opts.clone(),
        public_key,
        resolver,

    })
}

/// Opens the connection with the relay server.
///
/// The connection is owned by the reader thread: the client sends the
/// messages of the peers through a channel, so the socket is never used by
/// two threads at the same time.
fn connect_relay_to(
    urls: &[String],
    token: &[u8],
    key: &crate::nacl::PeerKey,
) -> Result<(crate::relay::Handle, Receiver<RelayEvent>), String> {
    let url = match urls.first() {
        Some(u) => u.clone(),
        None => return Err("the network has no relay server".into()),
    };
    if token.is_empty() {
        return Err("the network has no relay token".into());
    }
    // The address of the relay can be overridden, to test the client
    // against a local server.
    let url = match std::env::var("NB_RELAY_URL") {
        Ok(u) if !u.is_empty() => u,
        _ => url,
    };
    let relay = crate::relay::Relay::connect(&url, key, token)?;
    eprintln!("  relay connected: {} ({})", url, relay.instance_url);
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    // The reader thread owns the connection and writes the messages that
    // the client sends through the channel.
    let events = spawn_relay_reader(relay, rx);
    Ok((crate::relay::Handle { tx, address: url }, events))
}

/// Decodes the list of peer ids of a message of the relay server.
fn peer_ids_of(payload: &[u8]) -> Vec<[u8; crate::relay::PEER_ID_SIZE]> {
    let mut out = Vec::new();
    let mut rest = payload;
    while rest.len() >= crate::relay::PEER_ID_SIZE {
        let mut id = [0u8; crate::relay::PEER_ID_SIZE];
        id.copy_from_slice(&rest[..crate::relay::PEER_ID_SIZE]);
        out.push(id);
        rest = &rest[crate::relay::PEER_ID_SIZE..];
    }
    out
}

/// The datagrams that come from the relay server.
pub enum RelayEvent {
    /// A datagram of a peer: the id of the peer and the payload.
    ///
    /// The server only knows the hash of the public key of the peer, so
    /// the id comes as it is and the client translates it.
    Datagram {
        /// The id of the peer that sent it.
        id: [u8; crate::relay::PEER_ID_SIZE],
        /// The payload of the datagram.
        data: Vec<u8>,
    },
    /// The peers that are online in the relay server.
    PeersOnline(Vec<[u8; crate::relay::PEER_ID_SIZE]>),
    /// The peers that went offline in the relay server.
    PeersWentOffline(Vec<[u8; crate::relay::PEER_ID_SIZE]>),
    /// The connection with the relay server was lost.
    Disconnected,
}

/// Starts the reader thread of the relay server.
///
/// The thread owns the connection: it reads the messages of the server and
/// writes the ones that the client sends through the channel, so the socket
/// is never used by two threads at the same time.
///
/// The peer id of the server is the hash of the public key, so the datagrams
/// of a peer are matched with the proxy that serves it.
pub fn spawn_relay_reader(
    relay: crate::relay::Relay,
    outgoing: Receiver<Vec<u8>>,
) -> Receiver<RelayEvent> {
    let (tx, rx) = mpsc::channel();
    crate::thread::spawn_named("tnb-relay", move || {
        let mut relay = relay;
        loop {
            // The messages that the client sends go first, so the peers do
            // not wait for the server to say something.
            while let Ok(msg) = outgoing.try_recv() {
                if let Err(e) = relay.send(&msg) {
                    eprintln!("  relay write: {}", e);
                    break;
                }
            }
            match relay.read_message() {
                Ok(Some(m)) => match m.kind {
                    crate::relay::msg::TRANSPORT => {
                        if m.payload.len() >= crate::relay::PEER_ID_SIZE {
                            let mut id = [0u8; crate::relay::PEER_ID_SIZE];
                            id.copy_from_slice(&m.payload[..crate::relay::PEER_ID_SIZE]);
                            let data = m.payload[crate::relay::PEER_ID_SIZE..].to_vec();
                            let _ = tx.send(RelayEvent::Datagram { id, data });
                        }
                    }
                    crate::relay::msg::PEERS_ONLINE
                    | crate::relay::msg::PEERS_WENT_OFFLINE => {
                        let ids = peer_ids_of(&m.payload);
                        let event = if m.kind == crate::relay::msg::PEERS_ONLINE {
                            RelayEvent::PeersOnline(ids)
                        } else {
                            RelayEvent::PeersWentOffline(ids)
                        };
                        let _ = tx.send(event);
                    }
                    _ => {}
                },
                Ok(None) => continue,
                Err(e) => {
                    eprintln!("  relay: {}", e);
                    break;
                }
            }
        }
        let _ = tx.send(RelayEvent::Disconnected);
    });
    rx
}

/// Events coming from the signal reader thread.
pub enum SignalEvent {
    /// A message from a peer.
    Message {
        from: String,
        body: sigpb::Body,
    },
    Error(String),
}

/// Starts the signal reader thread (a second connection, as the official
/// client does: one to send, one to receive).
pub fn spawn_signal_reader(
    host: &str,
    port: u16,
    key: crate::nacl::PeerKey,
) -> Receiver<SignalEvent> {
    let (tx, rx) = mpsc::channel();
    let host = host.to_string();
    crate::thread::spawn_named("tnb-signal", move || {
        let mut sig = match SignalClient::connect_receiver(&host, port, key) {
            Ok(s) => s,
            Err(e) => {
                let _ = tx.send(SignalEvent::Error(e));
                return;
            }
        };
        loop {
            match sig.recv() {
                Ok(Some((from, body))) => {
                    if tx.send(SignalEvent::Message { from, body }).is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = tx.send(SignalEvent::Error("signal stream closed".into()));
                    break;
                }
                Err(e) => {
                    let _ = tx.send(SignalEvent::Error(e));
                    break;
                }
            }
        }
    });
    rx
}

/// Runs the client loop for the given duration.
///
/// `on_change` is called every time a peer connects, so the state file
/// stays up to date.
pub fn run(
    client: &mut Client,
    events: Receiver<SignalEvent>,
    relay_events: Receiver<RelayEvent>,
    duration: Option<Duration>,
    mut on_change: Option<Box<dyn FnMut(&Client)>>,
) {
    let start = Instant::now();
    let mut last_offer = Instant::now() - Duration::from_secs(60);
    let mut last_state = Instant::now() - Duration::from_secs(60);

    // Per-phase accounting of what the loop leaks, printed every 30 s.  The
    // allocation counter alone says how much; this says where.
    let mut phase = [0i64; 5];   // signal, map, ice, tun, checks
    let mut last_phase = Instant::now();

    while duration.map(|d| start.elapsed() < d).unwrap_or(true) && !crate::STOP.load(std::sync::atomic::Ordering::Relaxed) {
        let m0 = crate::counting_alloc::net();
        // Process the signal events (non blocking).
        while let Ok(ev) = events.try_recv() {
            match ev {
                SignalEvent::Message { from, body } => {
                    handle_signal_message(client, &from, &body);
                }
                SignalEvent::Error(e) => {
                    eprintln!("signal error: {}", e);
                }
            }
        }

        let m1 = crate::counting_alloc::net();

        // The updates of the map of the network: the peers that come and
        // the peers that go.
        while let Ok(resp) = client.sync_events.try_recv() {
            client.apply_map_update(resp);
        }

        let m1b = crate::counting_alloc::net();

        // Process the ICE socket events.
        while let Ok(ev) = client.ice_events_try_recv() {
            match ev {
                IceEvent::Datagram(data, from) => {
                    if crate::stun::StunMessage::is_stun(&data) {
                        if let Some(msg) = crate::stun::StunMessage::parse(&data) {
                            match msg.msg_type {
                                crate::stun::BINDING_SUCCESS => {
                                    if let Some((tx_id, _)) = &client.pending_stun {
                                        if *tx_id == msg.tx_id {
                                            if let Some(addr) = msg.xor_mapped_address {
                                                if std::env::var("TNB_DEBUG_ICE").is_ok() {
                                                    eprintln!(
                                                        "  srflx candidate: {}:{}",
                                                        addr.ip(),
                                                        addr.port()
                                                    );
                                                }
                                                client.public_addr = Some(addr.ip());
                                                client.pending_stun = None;
                                                // The public address is part of the
                                                // candidate set now: this queues the
                                                // new list for the peers that do not
                                                // have it yet, once.
                                                client.send_candidates();
                                            }
                                        }
                                    }
                                    // The answer to one of our checks: the
                                    // candidate we checked works, so the peer
                                    // is reachable at that address.
                                    if let Some((peer, addr)) = client.ice.on_stun_response(&msg)
                                    {
                                        if std::env::var("TNB_DEBUG_STUN").is_ok() {
                                            eprintln!("  check answered by {} at {}", peer, addr);
                                        }
                                        client.mark_connected(&peer, addr, true);
                                    }
                                }
                                crate::stun::BINDING_REQUEST => {
                                    // The peer is checking us: answer it and
                                    // learn its endpoint from the source
                                    // address (peer reflexive candidate).
                                    if std::env::var("TNB_DEBUG_STUN").is_ok() {
                                        eprintln!(
                                            "  check from {} (username {})",
                                            from, msg.username.as_deref().unwrap_or("<none>")
                                        );
                                    }
                                    if let Some(username) = &msg.username {
                                        if let Some((_our, their)) = username.split_once(':') {
                                            if let Some(peer) =
                                                client.ice.peer_by_remote_ufrag(their)
                                            {
                                                // Use the opposite ICE role,
                                                // otherwise the peer rejects
                                                // our checks (role conflict).
                                                if let Some(ctrl) = msg.is_controlling {
                                                    client.ice.set_peer_role(&peer, ctrl);
                                                }
                                            }
                                        }
                                    }
                                    if let Some(resp) = client.ice.answer_check(&msg, from) {
                                        let _ = client.ice.send(&resp, from);
                                    }
                                    // The USERNAME of a check is
                                    // "remote_ufrag:local_ufrag" for whoever
                                    // sent it, so the peer ufrag comes second.
                                    if let Some(username) = &msg.username {
                                        if let Some((_our, their)) = username.split_once(':') {
                                            if let Some(peer) =
                                                client.ice.peer_by_remote_ufrag(their)
                                            {
                                                // The source of the check is the
                                                // address the peer really uses
                                                // to reach us: it is the only
                                                // candidate that works when the
                                                // peer hides its own addresses
                                                // behind a NAT.
                                                client.ice.add_reflexive(&peer, from);
                                                client.mark_connected(&peer, from, true);
                                            }
                                        }
                                    }
                                }
                                // (binding success is handled in the
                                // outer match above)
                                _ => {}

                            }
                        }
                    } else if !client.tunnel.is_kernel() {
                        // WireGuard traffic of the tunnel in userspace: the
                        // device of the tunnel decrypts it and writes the
                        // packet in the TUN device.
                        if let Some((to, answer)) = client.tunnel.receive(from, &data) {
                            if let Err(e) = client.ice.send(&answer, to) {
                                eprintln!("  wireguard: {}", e);
                            }
                        }
                    } else {
                        // WireGuard traffic: forward it to the kernel interface.
                        // The kernel checks the source address of the packet
                        // against the allowed IPs of the peer, so it has to
                        // keep the address the peer used.
                        let src = match from.ip() {
                            std::net::IpAddr::V4(v4) => Some(v4),
                            _ => None,
                        };
                        match client.ice.forward_to_wg(&data, src) {
                            Ok(n) => {
                                if std::env::var("TNB_DEBUG_ICE").is_ok() {
                                    eprintln!(
                                        "  forwarded {} bytes of WireGuard traffic to the kernel (port {})",
                                        n,
                                        client.ice.wg_port
                                    );
                                }
                                // The kernel moves the endpoint of the peer
                                // to the source of the packet, which is our
                                // own address, so it has to be restored.
                                client.refresh_endpoints();
                            }
                            Err(e) => eprintln!("  forward to WireGuard failed: {}", e),
                        }
                    }
                }
            }
        }

        // The datagrams that the kernel sends to the proxies of the relayed
        // peers go to the relay server.
        let relayed: Vec<String> = client.relay_proxies.keys().cloned().collect();
        for peer in relayed {
            let mut buf = [0u8; 2048];
            let n = match client.relay_proxies.get(&peer) {
                Some(p) => match p.take_datagram(&mut buf) {
                    Ok(n) => n,
                    // No datagram right now: the socket is not ready.
                    Err(_) => continue,
                },
                None => continue,
            };
            if let Err(e) = client.relay_send(&peer, &buf[..n]) {
                eprintln!("  relay send to {}: {}", peer, e);
            }
        }

        // The traffic of the peers that go through the relay.
        while let Ok(ev) = relay_events.try_recv() {
            match ev {
                RelayEvent::Datagram { id, data } => {
                    let wg_port = client.wg_port;
                    if let Some(peer) = client.peer_of_id(&id) {
                        if let Some(proxy) = client.relay_proxies.get(&peer) {
                            if let Err(e) = proxy.inject(wg_port, &data) {
                                eprintln!("  relay: {}", e);
                            }
                        }
                    }
                }
                RelayEvent::PeersOnline(ids) => {
                    for id in ids {
                        if let Some(peer) = client.peer_of_id(&id) {
                            eprintln!("  relay: {} is online", peer);
                            if let Err(e) = client.use_relay_for(&peer) {
                                eprintln!("  relay: {}", e);
                            }
                        }
                    }
                }
                RelayEvent::PeersWentOffline(ids) => {
                    for id in ids {
                        if let Some(peer) = client.peer_of_id(&id) {
                            eprintln!("  relay: {} went offline", peer);
                            client.leave_relay(&peer);
                        }
                    }
                }
                RelayEvent::Disconnected => {
                    eprintln!("  relay: the connection with the server was lost");
                }
            }
        }

        let m1c = crate::counting_alloc::net();

        // The packets of the network that the TUN device of the tunnel in
        // userspace gives: they go to the peer that may use the
        // destination as the source.
        if !client.tunnel.is_kernel() {
            let mut buf = [0u8; 2048];
            loop {
                match client.tunnel.read_packet(&mut buf) {
                    Ok(Some((packet, dest))) => {
                        if let Some(peer) = client.tunnel.peer_of_address(&dest) {
                            if let Some((to, datagram)) =
                                client.tunnel.encrypt_for(&peer, &packet)
                            {
                                if let Err(e) = client.ice.send(&datagram, to) {
                                    eprintln!("  wireguard: {}", e);
                                }
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        eprintln!("  tun read: {}", e);
                        break;
                    }
                }
            }
        }

        // Send the connectivity checks that are due.
        client.ice.run_checks();
        let m2 = crate::counting_alloc::net();

        // The state file is refreshed here, not on every turn of this loop.
        // The loop runs ten times a second, and the write rebuilds the whole
        // State (2.4 kB, one String per peer) and rewrites the file: measured
        // on the router, that is 24 kB/s of tmpfs writes and about a third of
        // its only core, with no traffic at all.  Five seconds is far faster
        // than anything reads that file.
        if last_state.elapsed() > Duration::from_secs(5) {
            last_state = Instant::now();
            if let Some(cb) = on_change.as_mut() {
                cb(client);
            }
        }

        // Re-send the offers now and then, so that peers that come up later
        // also connect to us.
        if last_offer.elapsed() > Duration::from_secs(30) {
            last_offer = Instant::now();
            client.send_offers();
        }

        std::thread::sleep(Duration::from_millis(100));
        let m3 = crate::counting_alloc::net();
        phase[0] += m1 - m0;      // signal events
        phase[1] += m1b - m1;     // map updates
        phase[2] += m1c - m1b;    // ICE datagrams
        phase[3] += m2 - m1c;     // the TUN read
        phase[4] += m3 - m2;      // the checks and the state file
        if last_phase.elapsed() > Duration::from_secs(30) {
            last_phase = Instant::now();
            eprintln!(
                "phases: signal {} B  map {} B  ice {} B  tun {} B  checks {} B  (worst {})",
                phase[0], phase[1], phase[2], phase[3], phase[4],
                ["signal", "map", "ice", "tun", "checks"]
                    .iter()
                    .zip(phase.iter())
                    .max_by_key(|(_, v)| **v)
                    .map(|(n, v)| format!("{} {}", n, v))
                    .unwrap_or_default()
            );
            // The traffic of the signal channel, which is what the writer
            // thread spends its time on: how many messages leave, how many are
            // lost because the destination peer does not answer, and how many
            // connections (each one a TLS handshake) had to be opened.
            eprintln!(
                "signal: sent {}  timeouts {}  connections {}",
                crate::signal::SENT.load(std::sync::atomic::Ordering::Relaxed),
                crate::signal::TIMEOUTS.load(std::sync::atomic::Ordering::Relaxed),
                crate::signal::REOPENS.load(std::sync::atomic::Ordering::Relaxed),
            );
            phase = [0i64; 5];
        }
    }
}

impl Client {
    /// Non blocking read of the ICE events.
    fn ice_events_try_recv(&mut self) -> Result<IceEvent, ()> {
        self.ice_events
            .try_recv()
            .map_err(|_| ())
    }

    /// Our public address, if it is already known.
    pub fn public_ip(&self) -> Option<Vec<u8>> {
        match self.public_addr {
            Some(std::net::IpAddr::V4(v4)) => Some(v4.octets().to_vec()),
            Some(std::net::IpAddr::V6(v6)) => Some(v6.octets().to_vec()),
            None => None,
        }
    }

    /// Sends the offer to the peers that need it.
    ///
    /// A peer that is already connected is not offered again: the negotiation
    /// has finished, and re-offering only makes the peer answer, re-send its
    /// candidates and restart the checks.  Measured on the router, offering to
    /// a connected peer every thirty seconds is most of the traffic of the
    /// signal channel with the tunnel idle.  A connected peer is offered again
    /// only every five minutes, as a safety net for an endpoint that moved.
    pub fn send_offers(&mut self) {
        let creds = self.ice.creds.clone();
        let payload = format!("{}:{}", creds.ufrag, creds.pwd);
        let now = std::time::Instant::now();
        let mut due: Vec<String> = Vec::new();
        for p in &self.peers {
            let connected = self.connected.contains_key(&p.wg_pubkey);
            let every = if connected {
                Duration::from_secs(300)
            } else {
                Duration::from_secs(30)
            };
            let send = self
                .last_offer_to
                .get(&p.wg_pubkey)
                .map(|t| now.saturating_duration_since(*t) >= every)
                .unwrap_or(true);
            if send {
                due.push(p.wg_pubkey.clone());
            }
        }
        for peer in due {
            let body = sigpb::Body {
                r#type: sigpb::body::Type::Offer as i32,
                payload: payload.clone(),
                session_id: Some(self.session_id.clone()),
                // The peers send their WireGuard traffic to this port: it is
                // the port the kernel listens on, so the packets reach the
                // interface without any forwarding.
                wg_listen_port: self.wg_port as u32,
                net_bird_version: "0.81.2".to_string(),
                mode: Some(sigpb::Mode { direct: Some(true) }),
                features_supported: vec![],
                rosenpass_config: None,
                relay_server_address: self.relay_urls.first().cloned(),
                relay_server_ip: self.public_ip(),
            };
            match self.signal.send_queued(&peer, &body) {
                Ok(true) => {
                    self.last_offer_to.insert(peer, now);
                }
                Ok(false) => {}
                Err(e) => eprintln!("offer to {} failed: {}", peer, e),
            }
        }
        self.send_candidates();
    }

    /// Sends our candidates to the peers that need them, once.
    ///
    /// Every offer used to re-send the whole list to every peer of the network
    /// (7 peers x 8 candidates = 56 unary gRPC calls, each one waiting for the
    /// destination peer to answer), and the offers arrive every few seconds:
    /// measured on the router that is the thread that keeps a third of the
    /// core busy, and the peer that re-offers never converges because it keeps
    /// receiving the same candidates over and over.
    ///
    /// Two rules make it a trickle, which is what ICE is: a peer without a
    /// session cannot use a candidate (it has no credentials to build a check
    /// with), and a peer that already has this exact list is skipped.
    pub fn send_candidates(&mut self) {
        self.discover_public_addr();
        let candidates = self.local_candidates();
        let fingerprint = candidates_fingerprint(&self.ice.creds.ufrag, &candidates);
        let peers: Vec<String> = self
            .peers
            .iter()
            .map(|p| p.wg_pubkey.clone())
            .filter(|k| self.ice.has_session(k))
            .collect();
        for peer in peers {
            if self.sent_candidates.get(&peer).copied() == Some(fingerprint) {
                continue;
            }
            let session_id = self.ice.session_id(&peer);
            let mut queued = true;
            for c in &candidates {
                let body = sigpb::Body {
                    r#type: sigpb::body::Type::Candidate as i32,
                    payload: c.to_ice_string(),
                    session_id: session_id.clone(),
                    wg_listen_port: self.wg_port as u32,
                    net_bird_version: "0.81.2".to_string(),
                    mode: Some(sigpb::Mode { direct: Some(true) }),
                    features_supported: vec![],
                    rosenpass_config: None,
                    relay_server_address: None,
                    relay_server_ip: None,
                };
                match self.signal.send_queued(&peer, &body) {
                    Ok(true) => {
                        if std::env::var("TNB_DEBUG_ICE").is_ok() {
                            eprintln!("  candidate queued for {}: {}", peer, c.to_ice_string());
                        }
                    }
                    // The queue is full: the list is incomplete, so it does not
                    // count as sent and the next round tries again.
                    Ok(false) => {
                        queued = false;
                        break;
                    }
                    Err(e) => {
                        eprintln!("candidate to {} failed: {}", peer, e);
                        queued = false;
                        break;
                    }
                }
            }
            if queued {
                self.sent_candidates.insert(peer, fingerprint);
            }
        }
    }

    /// Our local candidates.
    ///
    /// The addresses of the tunnel itself are left out: they are only reachable
    /// through the tunnel that this negotiation is setting up, so they are
    /// never a usable path and they only add traffic and failed checks.
    fn local_candidates(&self) -> Vec<Candidate> {
        let mut candidates = ice::host_candidates(self.ice.local_port);
        let own: Vec<std::net::IpAddr> = [self.our_ip.as_str(), self.our_ip6.as_str()]
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        candidates.retain(|c| !own.contains(&c.address));
        if let Some(addr) = self.public_addr {
            if !candidates.iter().any(|c| c.address == addr) {
                let mut c = Candidate::new(CandidateType::Srflx, addr, self.ice.local_port, 1);
                c.raddr = self.ice.local_addr;
                c.rport = Some(self.ice.local_port);
                candidates.push(c);
            }
        }
        if std::env::var("TNB_DEBUG_ICE").is_ok() {
            for c in &candidates {
                eprintln!("    local candidate {}", c.to_ice_string());
            }
        }
        candidates
    }

    /// Asks the STUN server for our public address, when it is not known yet.
    ///
    /// The answer arrives through the event channel of the ICE socket, which
    /// the reader thread owns.
    fn discover_public_addr(&mut self) {
        if self.pending_stun.is_some() || self.public_addr.is_some() {
            return;
        }
        let stun = match self.stun_servers.first() {
            Some(s) => s,
            None => return,
        };
        match ice::resolve_stun(stun, 3478) {
            Ok(server) => {
                let tx_id = self.ice.next_transaction_id();
                let req = ice::srflx_request(&tx_id);
                match self.ice.send(&req, server) {
                    Ok(_) => {
                        if std::env::var("TNB_DEBUG_ICE").is_ok() {
                            eprintln!("  stun request sent to {}", server);
                        }
                        self.pending_stun = Some((tx_id, server));
                    }
                    Err(e) => eprintln!("  stun error: {}", e),
                }
            }
            Err(e) => eprintln!("  stun error: {}", e),
        }
    }

    /// Marks a peer as connected and configures its endpoint.
    ///
    /// `direct` tells whether the address comes from an incoming check: the
    /// source of a check is a peer reflexive address, so it is reachable
    /// from the peer side, while the address of our own check response is
    /// the server reflexive one, which needs NAT hairpinning.
    fn mark_connected(&mut self, peer: &str, addr: SocketAddr, direct: bool) {
        let known = self.connected.get(peer).copied();
        if known.is_some() && !direct {
            return;
        }
        // An ICE event is raised for every datagram that selects an address, so
        // this used to reconfigure the peer (routes, tunnel endpoint and the
        // exit node table, each one a spawn of `ip`) every time.  Measured on
        // the router: 327 "peer connected" in a few minutes, all of them with
        // the same endpoint, which is most of the CPU the client was burning
        // and a steady allocation churn.  If the address did not change there is
        // nothing to redo.
        if known == Some(addr) {
            return;
        }
        eprintln!(
            "peer connected: {} at {} (direct={})",
            peer, addr, direct
        );
        self.connected.insert(peer.to_string(), addr);
        if let Some(p) = self.peers.iter_mut().find(|p| p.wg_pubkey == peer) {
            p.endpoint = Some(addr);
            p.connected = true;
        }
        // The networks the peer routes are given to it first: the allowed
        // IPs of the kernel interface need them.
        self.assign_routes(peer);
        self.configure_peer(peer);
        // The peer may be the exit node: the route goes to a table of its
        // own, so the traffic of the host does not leave through it.
        self.install_exit_node(peer);
    }

    /// Applies an update of the map of the network.
    ///
    /// The management server sends in the stream of the sync the peers
    /// that come and the peers that go. The new ones are added to the
    /// tunnel, their addresses go through it, and the ones that go are
    /// removed.
    pub fn apply_map_update(&mut self, resp: pb::SyncResponse) {
        let nm = match resp.network_map {
            Some(nm) => nm,
            None => return,
        };

        // The peers of the map.
        let mut fresh: Vec<PeerInfo> = Vec::new();
        for p in &nm.remote_peers {
            fresh.push(PeerInfo {
                wg_pubkey: p.wg_pub_key.clone(),
                allowed_ips: p.allowed_ips.clone(),
                fqdn: p.fqdn.clone(),
                endpoint: None,
                connected: false,
                last_handshake: None,
            });
        }

        // The peers that come and the ones that go.
        let (added, gone) = merge_peers(&mut self.peers, &fresh);
        for p in self.peers.clone().iter() {
            if !added.contains(&p.wg_pubkey) {
                continue;
            }
            eprintln!("new peer: {} ({})", p.fqdn, p.wg_pubkey);
            let mut pubkey = [0u8; 32];
            if let Some(bytes) = crate::mgmt::base64_decode(&p.wg_pubkey) {
                if bytes.len() == 32 {
                    pubkey.copy_from_slice(&bytes);
                }
            }
            // The tunnel needs the allowed IPs of the peer, or the kernel
            // does not send it any packet.
            let allowed: Vec<netlink::AllowedIp> = p
                .allowed_ips
                .iter()
                .filter_map(|a| netlink::AllowedIp::parse(a))
                .collect();
            if !allowed.is_empty() {
                let ips: Vec<crate::wg::AllowedIp> =
                    allowed.iter().map(|a| (a.addr, a.prefix)).collect();
                let _ = self.tunnel.set_peer(&pubkey, &ips, None, 25);
            }
            // The address of the peer goes through the tunnel, one route
            // each, so it is not taken by another client of the network.
            for a in &p.allowed_ips {
                if let Some(addr) = a
                    .split('/')
                    .next()
                    .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
                {
                    let _ = crate::firewall::add_host_route(&self.iface, addr);
                }
                if let Some(addr) = a
                    .split('/')
                    .next()
                    .and_then(|ip| ip.parse::<std::net::Ipv6Addr>().ok())
                {
                    let _ = crate::firewall::add_host_route6(&self.iface, addr);
                }
            }
        }

        // The firewall rules of the network: the management server sends
        // them with the map, and the client applies them with nftables.
        if !self.options.disable_firewall {
            let mut rules: Vec<crate::firewall::FirewallRule> = Vec::new();
            for r in &nm.firewall_rules {
                let direction = if r.direction == pb::RuleDirection::In as i32 {
                    "in".to_string()
                } else {
                    "out".to_string()
                };
                let protocol = match r.protocol {
                    x if x == pb::RuleProtocol::Tcp as i32 => "tcp",
                    x if x == pb::RuleProtocol::Udp as i32 => "udp",
                    _ => "any",
                };
                let action = if r.action == pb::RuleAction::Drop as i32 {
                    "drop"
                } else {
                    "accept"
                };
                rules.push(crate::firewall::FirewallRule {
                    direction,
                    protocol: protocol.to_string(),
                    port: r.port.clone(),
                    action: action.to_string(),
                    source: String::new(),
                    destination: String::new(),
                });
            }
            let _ = crate::firewall::apply_firewall(&rules, &self.iface);
        }

        // The peers that go.
        for peer in gone {
            eprintln!("peer gone: {}", peer);
            self.connected.remove(&peer);
        }

        // The networks of the map may have changed: the exit node can
        // have come, and the routes are assigned when the peers connect.
        if !self.options.disable_client_routes {
            self.routes.clear();
            for r in &nm.routes {
                self.routes.push((r.network.clone(), r.peer.clone()));
            }
            self.candidates.clear();
            for (network, peer) in self.routes.clone() {
                let entry = self.candidates.entry(network).or_default();
                if !entry.contains(&peer) {
                    entry.push(peer);
                }
            }
        }

        // The peers are told about our offer and our candidates, so they
        // start the negotiation with us.
        self.send_offers();
    }

    /// Gives the peer the networks it can route.
    ///
    /// The map of network announces the same network in every peer that
    /// can route it, but only one of them can be the gateway: the kernel
    /// picks the peer with the most specific allowed IP, so the network
    /// has to be in a single peer. The first one that connects takes it.
    fn assign_routes(&mut self, peer: &str) {
        self.assign_routes_inner(peer);
    }

    fn assign_routes_inner(&mut self, peer: &str) {
        // The networks that another connected peer already routes.
        let mut assigned: Vec<String> = Vec::new();
        for (network, peers) in &self.candidates {
            for p in peers {
                if p != peer && self.connected.contains_key(p) {
                    assigned.push(network.clone());
                    break;
                }
            }
        }
        for (network, peers) in &self.candidates {
            if assigned.contains(network) || !peers.contains(&peer.to_string()) {
                continue;
            }
            let entry = self.routed.entry(peer.to_string()).or_default();
            if !entry.contains(network) {
                entry.push(network.clone());
            }
            // The route to the network goes through the peer that took
            // it. The default route is not here: it goes to the table of
            // the exit node.
            if network == "0.0.0.0/0" {
                continue;
            }
            // The gateway comes from the allowed IPs of the peer.
            let is_v6 = network.contains(':');
            if is_v6 {
                if let Some(gateway) = self
                    .peers
                    .iter()
                    .find(|p| &p.wg_pubkey == peer)
                    .and_then(|p| {
                        p.allowed_ips
                            .iter()
                            .filter_map(|a| a.split('/').next())
                            .find_map(|ip| ip.parse::<std::net::Ipv6Addr>().ok())
                    })
                {
                    if let Err(e) =
                        crate::firewall::add_route6(&self.iface, network, gateway, 100)
                    {
                        eprintln!("  route {}: {}", network, e);
                    }
                }
            } else {
                if let Some(gateway) = self
                    .peers
                    .iter()
                    .find(|p| &p.wg_pubkey == peer)
                    .and_then(|p| {
                        p.allowed_ips
                            .iter()
                            .filter_map(|a| a.split('/').next())
                            .find_map(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
                    })
                {
                    if let Err(e) =
                        crate::firewall::add_route(&self.iface, network, gateway, 100)
                    {
                        eprintln!("  route {}: {}", network, e);
                    }
                }
            }
        }
    }

    /// Installs the route of the exit node, when the peer routes every
    /// address.
    ///
    /// The route goes to a table of its own and the rule that reaches it
    /// skips the traffic with the mark: the packets of the client itself
    /// and the packets the kernel sends through the interface leave the
    /// host directly, or the tunnel would send the traffic of the tunnel
    /// through itself.
    fn install_exit_node(&mut self, peer: &str) {
        if !self.options.exit_node || self.exit_node_installed {
            return;
        }
        // The peer has to route every address.
        if !self
            .routed
            .get(peer)
            .map(|v| v.iter().any(|n| n == "0.0.0.0/0"))
            .unwrap_or(false)
        {
            return;
        }
        let gateway = match self.peers.iter().find(|p| p.wg_pubkey == peer) {
            Some(p) => p
                .allowed_ips
                .iter()
                .filter_map(|a| a.split('/').next())
                .find_map(|ip| ip.parse::<std::net::Ipv4Addr>().ok()),
            None => None,
        };
        let gateway = match gateway {
            Some(g) => g,
            None => return,
        };
        let mark = crate::firewall::FW_MARK;
        let table = crate::firewall::ROUTE_TABLE;
        let priority = crate::firewall::RULE_PRIORITY;
        if let Err(e) =
            crate::firewall::add_route_to_table(&self.iface, "0.0.0.0/0", gateway, 100, table)
        {
            eprintln!("  exit node: {}", e);
            return;
        }
        if let Err(e) = crate::firewall::add_rule(mark, table, priority) {
            eprintln!("  exit node rule: {}", e);
            return;
        }
        self.exit_node_installed = true;
        eprintln!("  exit node: {} via {}", peer, gateway);
    }

    /// Configures the endpoint of a peer in the kernel interface.
    fn configure_peer(&mut self, peer: &str) {
        let (pubkey, allowed, endpoint, fqdn) = {
            let p = match self.peers.iter().find(|p| p.wg_pubkey == peer) {
                Some(p) => p,
                None => return,
            };
            let mut pubkey = [0u8; 32];
            if let Some(bytes) = crate::mgmt::base64_decode(&p.wg_pubkey) {
                if bytes.len() == 32 {
                    pubkey.copy_from_slice(&bytes);
                }
            }
            let mut allowed: Vec<netlink::AllowedIp> = p
                .allowed_ips
                .iter()
                .filter_map(|a| netlink::AllowedIp::parse(a))
                .chain(
                    self.routed
                        .get(&p.wg_pubkey)
                        .map(|v| {
                            v.iter()
                                .filter_map(|a| netlink::AllowedIp::parse(a))
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default(),
                )
                .collect();
            let endpoint = match p.endpoint {
                Some(e) => e,
                None => return,
            };
            // The direct connection comes from the public address of the
            // peer, so it has to be allowed as well.
            let host = netlink::AllowedIp::host(endpoint.ip());
            if !allowed.contains(&host) {
                allowed.push(host);
            }
            (pubkey, allowed, endpoint, p.fqdn.clone())
        };
        let ips: Vec<crate::wg::AllowedIp> = allowed
            .iter()
            .map(|a| (a.addr, a.prefix))
            .collect();
        if let Err(e) =
            self.tunnel
                .set_peer(&pubkey, &ips, Some(endpoint), 25)
        {
            eprintln!("  set_peers({}) failed: {}", fqdn, e);
        } else if std::env::var("TNB_DEBUG_STUN").is_ok() {
            eprintln!("  peer {} endpoint {}", fqdn, endpoint);
        }
    }

    /// The peers that answered a connectivity check.
    pub fn connected_peers(&self) -> HashMap<String, std::net::SocketAddr> {
        self.connected.clone()
    }

    /// Connects to the relay server, when the peer needs it.
    ///
    /// The relay forwards the traffic of the peers that cannot reach each
    /// other directly, so it is only used when a peer stays unreachable.
    pub fn connect_relay(&mut self) -> Result<(), String> {
        if self.relay.is_some() {
            return Ok(());
        }
        let url = match self.relay_urls.first() {
            Some(u) => u.clone(),
            None => return Err("no relay server in the network".into()),
        };
        if self.relay_token.is_empty() {
            return Err("no relay token in the network".into());
        }
        let (handle, events) = connect_relay_to(&self.relay_urls, &self.relay_token, &self.mgmt_key)?;
        eprintln!("relay connected: {} ({})", url, handle.address);
        self.relay = Some(handle);
        self.relay_events = Some(events);
        // The state of the peers is watched, so the server tells us which
        // ones can be reached through it.
        let peers: Vec<String> = self.peers.iter().map(|p| p.wg_pubkey.clone()).collect();
        if let Err(e) = self.relay_subscribe(&peers) {
            eprintln!("  relay subscribe: {}", e);
        }
        Ok(())
    }

    /// Sends a packet to a peer through the relay server.
    ///
    /// The message goes through the channel of the reader thread, which
    /// owns the connection with the server.
    pub fn relay_send(&mut self, peer: &str, payload: &[u8]) -> Result<(), String> {
        let dst = crate::relay::hash_peer_id(peer);
        let msg = crate::relay::transport_message(&dst, payload);
        let relay = self.relay.as_ref().ok_or("the relay is not connected")?;
        relay
            .tx
            .send(msg)
            .map_err(|_| "the relay connection is gone".to_string())
    }

    /// The public key of the peer with the given relay id.
    ///
    /// The relay server only knows the hash of the public key of a peer,
    /// so the client keeps the table that translates one into the other.
    pub fn peer_of_id(&self, id: &[u8; crate::relay::PEER_ID_SIZE]) -> Option<String> {
        self.peers
            .iter()
            .find(|p| crate::relay::hash_peer_id(&p.wg_pubkey) == *id)
            .map(|p| p.wg_pubkey.clone())
    }

    /// Subscribes to the state of the peers, so the server tells us when
    /// they come online and forwards their traffic.
    pub fn relay_subscribe(&mut self, peers: &[String]) -> Result<(), String> {
        if peers.is_empty() {
            return Ok(());
        }
        let ids: Vec<[u8; crate::relay::PEER_ID_SIZE]> =
            peers.iter().map(|p| crate::relay::hash_peer_id(p)).collect();
        let msg = crate::relay::peer_ids_message(crate::relay::msg::SUBSCRIBE_PEER_STATE, &ids);
        let relay = self.relay.as_ref().ok_or("the relay is not connected")?;
        relay
            .tx
            .send(msg)
            .map_err(|_| "the relay connection is gone".to_string())
    }

    /// Leaves the relay: the peer goes back to the direct connection.
    pub fn leave_relay(&mut self, peer: &str) {
        self.relay_proxies.remove(peer);
    }

    /// Moves a peer to the relay.
    ///
    /// The kernel interface sends the datagrams to the endpoint of the
    /// peer, so pointing it at a local proxy is enough to divert the
    /// traffic to the relay server.
    pub fn use_relay_for(&mut self, peer: &str) -> Result<(), String> {
        if self.relay_proxies.contains_key(peer) {
            return Ok(());
        }
        self.connect_relay()?;
        let proxy = crate::relay::Proxy::bind()?;
        let endpoint = proxy.local_addr;
        let mut pubkey = [0u8; 32];
        if let Some(bytes) = crate::mgmt::base64_decode(peer) {
            if bytes.len() == 32 {
                pubkey.copy_from_slice(&bytes);
            }
        }
        // The peer keeps its allowed IPs, but its endpoint is the proxy.
        let allowed: Vec<netlink::AllowedIp> = self
            .peers
            .iter()
            .find(|p| p.wg_pubkey == peer)
            .map(|p| {
                p.allowed_ips
                    .iter()
                    .filter_map(|a| netlink::AllowedIp::parse(a))
                    .collect()
            })
            .unwrap_or_default();
        netlink::set_peers(
            match self.tunnel.layout() {
                Some(l) => l,
                None => return Ok(()),
            },
            &self.iface,
            &[netlink::Peer {
                public_key: pubkey,
                allowed_ips: allowed,
                endpoint: Some(endpoint),
                keepalive: 25,
            }],
        )
        .map_err(|e| format!("relay peer {}: {}", peer, e))?;
        self.relay_proxies.insert(peer.to_string(), proxy);
        eprintln!("  peer {} goes through the relay", peer);
        Ok(())
    }

    /// Restores the endpoints of the connected peers.
    ///
    /// The kernel moves the endpoint of a peer to the source address of the
    /// last packet it received. The packets we forward to the interface
    /// come from our own address, so the endpoint has to be set again. The
    /// refresh is throttled: with a busy link the packets arrive too fast
    /// to reconfigure the interface on every one of them.
    fn refresh_endpoints(&mut self) {
        let now = std::time::Instant::now();
        let peers: Vec<String> = self
            .peers
            .iter()
            .filter(|p| p.connected && p.endpoint.is_some())
            .map(|p| p.wg_pubkey.clone())
            .collect();
        for p in peers {
            if let Some(last) = self.last_refresh.get(&p) {
                if now.duration_since(*last) < std::time::Duration::from_millis(200) {
                    continue;
                }
            }
            self.last_refresh.insert(p.clone(), now);
            self.configure_peer(&p);
        }
    }
}

/// Generates a random session id (5 bytes, like the upstream client).
fn random_session_id() -> Vec<u8> {
    let mut id = vec![0u8; 5];
    unsafe {
        libc::getrandom(id.as_mut_ptr() as *mut libc::c_void, id.len(), 0);
    }
    id
}

/// Picks a free UDP port for the WireGuard interface.
fn free_udp_port() -> Result<u16, String> {
    for _ in 0..32 {
        let mut b = [0u8; 2];
        unsafe {
            libc::getrandom(b.as_mut_ptr() as *mut libc::c_void, 2, 0);
        }
        let port = 49152u16 + (u16::from_le_bytes(b) % 16384);
        // Check that the port is free.
        let sock = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if sock < 0 {
            continue;
        }
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as u16;
        addr.sin_port = port.to_be();
        addr.sin_addr.s_addr = libc::INADDR_ANY;
        let rc = unsafe {
            libc::bind(
                sock,
                &addr as *const libc::sockaddr_in as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        unsafe { libc::close(sock) };
        if rc == 0 {
            return Ok(port);
        }
    }
    Err("no free UDP port found".into())
}

/// Whether a message of the signal server comes from a peer that speaks
/// Handles an incoming signal message.
/// Fingerprint of a candidate list: our ufrag and every candidate.
///
/// Two equal fingerprints mean the peer already has exactly this list, so
/// sending it again only costs a round trip through the signal server.
fn candidates_fingerprint(ufrag: &str, candidates: &[Candidate]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    ufrag.hash(&mut h);
    for c in candidates {
        c.to_ice_string().hash(&mut h);
    }
    h.finish()
}

/// Fingerprint of an offer: its ufrag and its session id.
///
/// A peer that repeats the same offer is waiting for the answer it did not
/// get; a peer that restarted (new session id or new ufrag) is a new
/// negotiation and has to be answered.
fn offer_fingerprint(ufrag: &str, session_id: Option<&Vec<u8>>) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    ufrag.hash(&mut h);
    session_id.hash(&mut h);
    h.finish()
}

fn handle_signal_message(client: &mut Client, from: &str, body: &sigpb::Body) {
    let r#type = body.r#type;
    // One line per message used to be printed here; with a chatty peer that is
    // thousands of lines an hour and a measurable amount of the core.
    if std::env::var("TNB_DEBUG_ICE").is_ok() {
        eprintln!(
            "signal message from {}: type={} payload={} port={}",
            from, r#type, body.payload, body.wg_listen_port
        );
    }
    match r#type {
        t if t == sigpb::body::Type::Offer as i32 => {
            if let Some(creds) = IceCredentials::parse(&body.payload) {
                if std::env::var("TNB_DEBUG_ICE").is_ok() {
                    eprintln!(
                        "offer from {}: ufrag={} port={} version={}",
                        from, creds.ufrag, body.wg_listen_port, body.net_bird_version
                    );
                }
                if let Some(sid) = &body.session_id {
                    client.session_id = sid.clone();
                }
                client
                    .ice
                    .add_session(from, creds.clone(), body.session_id.clone(), body.wg_listen_port as u16);
                // Answer with our credentials, once per offer.  The peer
                // repeats the offer while it waits for the answer, and every
                // repetition used to produce a new answer *and* the whole
                // candidate list again: that is the churn that kept the signal
                // writer at a third of the core.
                let fingerprint = offer_fingerprint(&creds.ufrag, body.session_id.as_ref());
                let already = client
                    .answered
                    .get(from)
                    .map(|(f, t)| *f == fingerprint && t.elapsed() < Duration::from_secs(60))
                    .unwrap_or(false);
                if already {
                    if std::env::var("TNB_DEBUG_ICE").is_ok() {
                        eprintln!("  offer from {} repeated: already answered", from);
                    }
                } else {
                    let payload = format!("{}:{}", client.ice.creds.ufrag, client.ice.creds.pwd);
                    let answer = sigpb::Body {
                        r#type: sigpb::body::Type::Answer as i32,
                        payload,
                        session_id: body.session_id.clone(),
                        wg_listen_port: client.wg_port as u32,
                        net_bird_version: "0.81.2".to_string(),
                        mode: Some(sigpb::Mode { direct: Some(true) }),
                        features_supported: vec![],
                        rosenpass_config: None,
                        relay_server_address: client.relay_urls.first().cloned(),
                        relay_server_ip: client.public_ip(),
                    };
                    match client.signal.send_queued(from, &answer) {
                        Ok(true) => {
                            client
                                .answered
                                .insert(from.to_string(), (fingerprint, std::time::Instant::now()));
                            if std::env::var("TNB_DEBUG_ICE").is_ok() {
                                eprintln!("  answer queued for {}", from);
                            }
                        }
                        // The queue was full: not answered, so it will be.
                        Ok(false) => {}
                        Err(e) => eprintln!("  answer to {} failed: {}", from, e),
                    }
                }
                client.send_candidates();
            }
        }
        t if t == sigpb::body::Type::Answer as i32 => {
            if let Some(creds) = IceCredentials::parse(&body.payload) {
                if std::env::var("TNB_DEBUG_ICE").is_ok() {
                    eprintln!(
                        "answer from {}: ufrag={} port={}",
                        from, creds.ufrag, body.wg_listen_port
                    );
                }
                if let Some(sid) = &body.session_id {
                    client.session_id = sid.clone();
                }
                client
                    .ice
                    .add_session(from, creds, body.session_id.clone(), body.wg_listen_port as u16);
                client.send_candidates();
            }
        }
        t if t == sigpb::body::Type::Candidate as i32 => {
            if let Some(c) = Candidate::parse(&body.payload) {
                if std::env::var("TNB_DEBUG_ICE").is_ok() {
                    eprintln!(
                        "candidate from {}: {} {} ({}:{})",
                        from,
                        c.to_ice_string(),
                        match c.kind {
                            CandidateType::Host => "host",
                            CandidateType::Srflx => "srflx",
                            CandidateType::Prflx => "prflx",
                            CandidateType::Relay => "relay",
                        },
                        c.address,
                        c.port
                    );
                }
                client.ice.add_candidate(from, c);
            }
        }
        _ => {}
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    fn peer(key: &str, ips: &[&str]) -> PeerInfo {
        PeerInfo {
            wg_pubkey: key.to_string(),
            allowed_ips: ips.iter().map(|s| s.to_string()).collect(),
            fqdn: format!("{}.netbird.selfhosted", key),
            endpoint: None,
            connected: false,
            last_handshake: None,
        }
    }

    /// The peers of the map: the new ones are added and the ones that go
    /// are removed, and the state of the others is kept.
    #[test]
    fn the_peers_of_the_map_are_merged() {
        let mut old = vec![peer("aaa", &["100.126.0.1/16"]), peer("bbb", &["100.126.0.2/16"])];
        old[0].connected = true;

        let fresh = vec![
            peer("aaa", &["100.126.0.1/16"]),
            peer("ccc", &["100.126.0.3/16"]),
        ];
        let (added, gone) = merge_peers(&mut old, &fresh);
        assert_eq!(added, vec!["ccc".to_string()]);
        assert_eq!(gone, vec!["bbb".to_string()]);
        assert_eq!(old.len(), 2);
        // The state of the peer that stays is kept.
        assert!(old[0].connected);
        assert_eq!(old[0].wg_pubkey, "aaa");
    }
}
