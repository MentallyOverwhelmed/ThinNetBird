//! The NetBird client: bring-up, teardown and status.
//!
//! This is the part that makes the spike a real client: it logs in against
//! the management server, applies the network map to the kernel WireGuard
//! interface and establishes peer to peer connections through the signal
//! server.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use crate::conn::{IceEvent, IceRunner};
use crate::ice::{self, Candidate, CandidateType};
use crate::mgmt::MgmtClient;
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
    pub mgmt: MgmtClient,
    pub signal: SignalClient,
    pub ice: IceRunner,
    pub iface: String,
    pub wg_port: u16,
    /// The netlink layout the kernel module understands.
    pub layout: netlink::Layout,
    pub our_ip: String,
    pub our_ip6: String,
    pub dns: String,
    pub mtu: u16,
    pub fqdn: String,
    pub peers: Vec<PeerInfo>,
    pub routes: Vec<(String, String)>,
    pub dns_servers: Vec<String>,
    pub relay_urls: Vec<String>,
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
    /// Last time the endpoint of a peer was restored.
    last_refresh: HashMap<String, std::time::Instant>,
}

/// Connects and brings the tunnel up.
pub fn up(
    host: &str,
    setup_key: &str,
    hostname: &str,
    iface: &str,
) -> Result<Client, String> {
    let mut mgmt = MgmtClient::connect(host, 443)?;
    let meta = MgmtClient::peer_meta(hostname);
    let login = mgmt.login(setup_key, meta)?;
    let peer_config = login.peer_config.clone().unwrap_or_default();
    let netbird_config = login.netbird_config.clone().unwrap_or_default();

    let our_ip = peer_config.address.split('/').next().unwrap_or("").to_string();
    let our_ip6 = String::new();
    let dns = peer_config.dns.clone();
    let mtu = if peer_config.mtu > 0 {
        peer_config.mtu as u16
    } else {
        1280
    };
    let fqdn = peer_config.fqdn.clone();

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
    let relay_urls: Vec<String> = netbird_config
        .relay
        .as_ref()
        .map(|r| r.urls.clone())
        .unwrap_or_default();

    let sync = mgmt.sync()?;
    let nm = sync.network_map.clone().unwrap_or_default();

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
    for r in &nm.routes {
        routes.push((r.network.clone(), r.peer.clone()));
    }
    let mut dns_servers: Vec<String> = Vec::new();
    if let Some(dc) = &nm.dns_config {
        for g in &dc.name_server_groups {
            for ns in &g.name_servers {
                dns_servers.push(ns.ip.clone());
            }
        }
    }

    // Kernel WireGuard interface.
    //
    // The listen port has to be free: the kernel WireGuard module creates a
    // UDP socket for it and fails with EADDRINUSE if another process (for
    // example the official client running on the same host) already uses it.
    let wg_port = free_udp_port()?;
    // The netlink layout depends on the kernel module: the current ones use
    // YNL and the old ones generic netlink with the legacy attributes.
    let priv_key = mgmt.key().private_bytes();
    if let Err(e) = netlink::delete_interface(iface) {
        eprintln!("delete_interface({}): {}", iface, e);
    }
    netlink::create_interface(iface).map_err(|e| format!("create {}: {}", iface, e))?;
    // The probe also applies the final configuration.
    let layout = netlink::detect_layout(iface, &priv_key, wg_port)
        .map_err(|e| format!("detect layout: {}", e))?;
    eprintln!("wireguard netlink layout: {:?}", layout);

    // Our overlay address, and bring the interface up so that the kernel
    // installs the routes for the peers allowed IPs.
    if let Ok(ip) = our_ip.parse::<std::net::Ipv4Addr>() {
        if let Err(e) = crate::ifaddrs::set_address(iface, ip, 16) {
            eprintln!("  set_address({}, {}) failed: {}", iface, ip, e);
        }
    }
    crate::ifaddrs::set_link_up(iface, true).map_err(|e| format!("link up: {}", e))?;
    // The MTU comes from the peer configuration: it has to match the one
    // of the peers, or the big packets are dropped and the connections
    // stall.
    if let Err(e) = crate::ifaddrs::set_mtu(iface, mtu) {
        eprintln!("  set_mtu({}) failed: {}", iface, e);
    }

    // Peers without endpoint yet: the allowed IPs create the routes.
    for p in &peers {
        let allowed: Vec<std::net::IpAddr> = p
            .allowed_ips
            .iter()
            .filter_map(|a| a.split('/').next().and_then(|ip| ip.parse().ok()))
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
        let _ = netlink::set_peers(
            layout,
            iface,
            &[netlink::Peer {
                public_key: pubkey,
                allowed_ips: allowed,
                endpoint: None,
                keepalive: 25,
            }],
        );
    }

    // Signal channel (sending) with the same identity as the management one.
    // The receiving side uses a separate connection: the signal server refuses
    // a second registration of the same peer id.
    let signal = SignalClient::connect_sender(&signal_host, signal_port, mgmt.key().clone())?;

    // ICE runner: the socket is shared with the WireGuard traffic.
    let creds = IceCredentials::generate();
    let (mut ice, events) =
        IceRunner::new(wg_port, our_ip.parse::<std::net::Ipv4Addr>().ok(), creds.clone())
            .map_err(|e| e.to_string())?;

    Ok(Client {
        mgmt,
        signal,
        ice,
        iface: iface.to_string(),
        wg_port,
        layout,
        our_ip,
        our_ip6,
        dns,
        mtu,
        fqdn,
        peers,
        routes,
        dns_servers,
        relay_urls,
        stun_servers,
        signal_host: signal_host.clone(),
        signal_port,
        state: "connected".to_string(),
        connected: HashMap::new(),
        last_refresh: HashMap::new(),
        session_id: random_session_id(),
        public_addr: None,
        ice_events: events,
        pending_stun: None,
    })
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
    std::thread::spawn(move || {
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
pub fn run(client: &mut Client, events: Receiver<SignalEvent>, duration: Duration) {
    let start = Instant::now();
    let mut last_offer = Instant::now() - Duration::from_secs(60);

    while start.elapsed() < duration {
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
                                                // The candidate holds the public
                                                // address and port, and the
                                                // related address is the local
                                                // one the mapping was made
                                                // from.
                                                let mut c = Candidate::new(
                                                    CandidateType::Srflx,
                                                    addr.ip(),
                                                    addr.port(),
                                                    1,
                                                );
                                                c.raddr = client.ice.local_addr;
                                                c.rport = Some(client.ice.local_port);
                                                eprintln!("  srflx candidate: {}", c.to_ice_string());
                                                client.public_addr = Some(addr.ip());
                                                client.pending_stun = None;
                                                client.send_candidate_to_peers(&c);
                                            }
                                        }
                                    }
                                }
                                crate::stun::BINDING_REQUEST => {
                                    // The peer is checking us: answer it and
                                    // learn its endpoint from the source
                                    // address (peer reflexive candidate).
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
                                                client.mark_connected(&peer, from, true);
                                            }
                                        }
                                    }
                                }
                                crate::stun::BINDING_SUCCESS => {
                                    if let Some((peer, addr)) = client.ice.on_stun_response(&msg)
                                    {
                                        client.mark_connected(&peer, addr, false);
                                    }
                                }
                                _ => {}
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

        // Send the connectivity checks that are due.
        client.ice.run_checks();

        // Re-send the offers now and then, so that peers that come up later
        // also connect to us.
        if last_offer.elapsed() > Duration::from_secs(30) {
            last_offer = Instant::now();
            client.send_offers();
        }

        std::thread::sleep(Duration::from_millis(100));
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

    /// Sends the offer to every peer and our candidates.
    pub fn send_offers(&mut self) {
        let creds = self.ice.creds.clone();
        let payload = format!("{}:{}", creds.ufrag, creds.pwd);
        for p in &self.peers {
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
            if let Err(e) = self.signal.send(&p.wg_pubkey, &body) {
                eprintln!("offer to {} failed: {}", p.fqdn, e);
            }
        }
        self.send_candidates();
    }

    /// Sends our candidates to every peer.
    pub fn send_candidates(&mut self) {
        let mut candidates = ice::host_candidates(self.ice.local_port);
        // The server reflexive candidate is discovered asynchronously: the
        // reader thread owns the socket, so the response arrives through the
        // event channel.
        if self.pending_stun.is_none() {
            if let Some(stun) = self.stun_servers.first() {
                match ice::resolve_stun(stun, 3478) {
                    Ok(server) => {
                        let tx_id = self.ice.next_transaction_id();
                        let req = ice::srflx_request(&tx_id);
                        match self.ice.send(&req, server) {
                            Ok(_) => {
                                eprintln!("  stun request sent to {}", server);
                                self.pending_stun = Some((tx_id, server));
                            }
                            Err(e) => eprintln!("  stun error: {}", e),
                        }
                    }
                    Err(e) => eprintln!("  stun error: {}", e),
                }
            }
        }
        eprintln!("  {} local candidates", candidates.len());
        for c in &candidates {
            eprintln!("    {}", c.to_ice_string());
        }
        for p in &self.peers {
            for c in &candidates {
                let body = sigpb::Body {
                    r#type: sigpb::body::Type::Candidate as i32,
                    payload: c.to_ice_string(),
                    session_id: None,
                    wg_listen_port: self.wg_port as u32,
                    net_bird_version: "0.81.2".to_string(),
                    mode: Some(sigpb::Mode { direct: Some(true) }),
                    features_supported: vec![],
                    rosenpass_config: None,
                    relay_server_address: None,
                    relay_server_ip: None,
                };
                if let Err(e) = self.signal.send(&p.wg_pubkey, &body) {
                    eprintln!("candidate to {} failed: {}", p.fqdn, e);
                } else if std::env::var("TNB_DEBUG_ICE").is_ok() {
                    eprintln!("  candidate sent to {}: {}", p.fqdn, c.to_ice_string());
                }
            }
        }
    }

    /// Sends a single candidate to every peer.
    fn send_candidate_to_peers(&mut self, c: &Candidate) {
        for p in &self.peers {
            let body = sigpb::Body {
                r#type: sigpb::body::Type::Candidate as i32,
                payload: c.to_ice_string(),
                wg_listen_port: self.wg_port as u32,
                net_bird_version: "0.81.2".to_string(),
                mode: Some(sigpb::Mode { direct: Some(true) }),
                features_supported: vec![],
                rosenpass_config: None,
                relay_server_address: self.relay_urls.first().cloned(),
                session_id: self.ice.session_id(&p.wg_pubkey),
                relay_server_ip: self.public_ip(),
            };
            let _ = self.signal.send(&p.wg_pubkey, &body);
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
        eprintln!(
            "peer connected: {} at {} (direct={})",
            peer, addr, direct
        );
        self.connected.insert(peer.to_string(), addr);
        if let Some(p) = self.peers.iter_mut().find(|p| p.wg_pubkey == peer) {
            p.endpoint = Some(addr);
            p.connected = true;
        }
        self.configure_peer(peer);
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
            let mut allowed: Vec<std::net::IpAddr> = p
                .allowed_ips
                .iter()
                .filter_map(|a| a.split('/').next().and_then(|ip| ip.parse().ok()))
                .collect();
            let endpoint = match p.endpoint {
                Some(e) => e,
                None => return,
            };
            // The direct connection comes from the public address of the
            // peer, so it has to be allowed as well.
            if let std::net::IpAddr::V4(v4) = endpoint.ip() {
                if !allowed.contains(&std::net::IpAddr::V4(v4)) {
                    allowed.push(std::net::IpAddr::V4(v4));
                }
            }
            (pubkey, allowed, endpoint, p.fqdn.clone())
        };
        if let Err(e) = netlink::set_peers(
            self.layout,
            &self.iface,
            &[netlink::Peer {
                public_key: pubkey,
                allowed_ips: allowed,
                endpoint: Some(endpoint),
                keepalive: 25,
            }],
        ) {
            eprintln!("  set_peers({}) failed: {}", fqdn, e);
        }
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

/// Handles an incoming signal message.
fn handle_signal_message(client: &mut Client, from: &str, body: &sigpb::Body) {
    let r#type = body.r#type;
    eprintln!(
        "signal message from {}: type={} payload={:?} port={} session={:?}",
        from, r#type, body.payload, body.wg_listen_port, body.session_id
    );
    match r#type {
        t if t == sigpb::body::Type::Offer as i32 => {
            if let Some(creds) = IceCredentials::parse(&body.payload) {
                eprintln!(
                    "offer from {}: ufrag={} port={} version={}",
                    from, creds.ufrag, body.wg_listen_port, body.net_bird_version
                );
                if let Some(sid) = &body.session_id {
                    client.session_id = sid.clone();
                }
                client
                    .ice
                    .add_session(from, creds, body.session_id.clone(), body.wg_listen_port as u16);
                // Answer with our credentials.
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
                match client.signal.send(from, &answer) {
                    Ok(()) => eprintln!("  answer sent to {}", from),
                    Err(e) => eprintln!("  answer to {} failed: {}", from, e),
                }
                client.send_candidates();
            }
        }
        t if t == sigpb::body::Type::Answer as i32 => {
            if let Some(creds) = IceCredentials::parse(&body.payload) {
                eprintln!(
                    "answer from {}: ufrag={} port={}",
                    from, creds.ufrag, body.wg_listen_port
                );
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
                client.ice.add_candidate(from, c);
            }
        }
        _ => {}
    }
}
