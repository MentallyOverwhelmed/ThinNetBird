//! Peer connection manager: ICE socket, connectivity checks and the bridge
//! between the ICE socket and the kernel WireGuard interface.
//!
//! ## Why a bridge is needed
//!
//! The official client runs WireGuard in userspace (`wireguard-go`) and shares
//! its UDP socket with the ICE agent, so the port the peer learns through STUN
//! is the same one the WireGuard traffic uses.
//!
//! We use the kernel WireGuard instead (that is what keeps the binary small),
//! and the kernel owns its own UDP socket, so the port learned through STUN is
//! not the WireGuard port. The bridge fixes that: datagrams that arrive on the
//! ICE socket and are not STUN are forwarded to the kernel interface, and the
//! kernel sends straight to the endpoint we configured for the peer.
//!
//! The peer does not care about the source port of the packets it receives
//! (WireGuard authenticates the payload, not the address).

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::ice::{Candidate, IceSession};
use crate::stun::{self, IceCredentials};
use crate::thread::Waker;

/// Events produced by the socket reader thread.
pub enum IceEvent {
    /// A datagram arrived on the ICE socket.
    Datagram(Vec<u8>, SocketAddr),
}

/// Runs the ICE socket and the connectivity checks.
pub struct IceRunner {
    pub socket: UdpSocket,
    pub local_port: u16,
    /// The local address of the ICE socket.
    pub local_addr: Option<std::net::IpAddr>,
    pub sessions: HashMap<String, IceSession>,
    /// Port of the kernel WireGuard interface (traffic is forwarded here).
    pub wg_port: u16,
    /// Address of the WireGuard interface: the packets are delivered to it
    /// so that the kernel matches the interface.
    pub wg_addr: Option<std::net::Ipv4Addr>,
    /// Sockets used to forward the traffic to the kernel interface, bound to
    /// the source endpoint of each peer so the kernel keeps the real endpoint.
    forward_socks: HashMap<SocketAddr, ForwardSocket>,
    /// Local ICE credentials, shared by every peer.
    pub creds: IceCredentials,
    /// Transaction id -> (peer, when it was sent), to match the STUN responses.
    ///
    /// The timestamp is not decoration: this map is only emptied when a response
    /// matches, and on this network our checks are never answered, so every one
    /// of them used to stay here for ever.  Measured on the router with the
    /// tunnel idle: +86 kB/min of memory asked and never returned (the
    /// allocation counter in the client, 2026-11-10).
    pending: HashMap<[u8; 12], (String, Instant)>,
    last_check: HashMap<String, Instant>,
    /// When the checks were last scanned.  The client loop calls `run_checks`
    /// ten times a second, but a check is due at most every two seconds: the
    /// intervening scans only clone the session keys and their candidates, which
    /// measured 22 kB/s of allocation churn and a fifth of the router's core.
    last_scan: Option<Instant>,
}

/// How long the address of this host is used before it is looked up again: the
/// IPv6 address of a host can change while the one of the peer stays.
const LOCAL_ADDRESS_AGE: Duration = Duration::from_secs(10);

/// A socket that hands the datagrams of one endpoint to the kernel interface.
struct ForwardSocket {
    socket: UdpSocket,
    /// The address of the kernel interface that the datagrams go to.
    to: SocketAddr,
    opened: Instant,
}

/// The datagrams that may wait for the main loop. Anybody can send to the
/// socket, so the queue has a limit.
const QUEUED_DATAGRAMS: usize = 1024;

impl IceRunner {
    /// Creates the ICE socket and starts the reader thread.
    pub fn new(
        wg_port: u16,
        wg_addr: Option<std::net::Ipv4Addr>,
        creds: IceCredentials,
        client: Arc<Waker>,
    ) -> io::Result<(Self, Receiver<IceEvent>)> {
        let socket = bind_ice_socket()?;
        socket.set_read_timeout(Some(Duration::from_millis(200)))?;
        // The traffic of the client itself does not go through the exit
        // node: it carries the mark, so the rule of the exit node skips it.
        // Without it the STUN requests would leave the host through the
        // tunnel, and the public address of the peer would be the one of
        // the exit node.
        set_socket_mark(&socket, crate::firewall::FW_MARK);
        let local_socket_addr = socket.local_addr()?;
        let local_port = local_socket_addr.port();
        if crate::debug::on("ICE") {
            eprintln!("  ice: local_port={} wg_port={}", local_port, wg_port);
        }
        let local_addr = match local_socket_addr.ip() {
            std::net::IpAddr::V4(v4) if v4.is_unspecified() => None,
            std::net::IpAddr::V6(v6) if v6.is_unspecified() => None,
            ip => Some(ip),
        };
        let (tx, rx) = mpsc::sync_channel(QUEUED_DATAGRAMS);

        let read_socket = socket.try_clone()?;
        let events = tx.clone();
        crate::thread::spawn_named("tnb-ice", move || {
            let mut buf = [0u8; 2048];
            loop {
                match read_socket.recv_from(&mut buf) {
                    Ok((n, from)) => {
                        // A dual-stack IPv6 socket reports IPv4 peers as
                        // IPv4-mapped addresses: keep them IPv4 everywhere
                        // else (endpoint, reflexive candidates, responses).
                        let from = unmapped_addr(from);
                        if crate::debug::on("ICE") && !from.ip().is_loopback() {
                            eprintln!("  ice recv {} bytes first=0x{:02x} from {}", n, buf[0], from);
                        }
                        if crate::debug::on("ICE")
                            && n >= 4
                            && buf[1] == 0
                            && buf[2] == 0
                            && buf[3] == 0
                            && (1..=4).contains(&buf[0])
                        {
                            eprintln!("  ice recv WG {} bytes (type {}) from {}", n, buf[0], from);
                        }
                        // A full queue drops the datagram, like a full
                        // socket does.
                        if let Err(mpsc::TrySendError::Disconnected(_)) =
                            events.try_send(IceEvent::Datagram(buf[..n].to_vec(), from))
                        {
                            break;
                        }
                        client.wake();
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) => continue,
                }
            }
        });

        let runner = Self {
            socket: socket.try_clone()?,
            local_port,
            local_addr,
            sessions: HashMap::new(),
            wg_port,
            wg_addr,
            forward_socks: HashMap::new(),
            creds,
            pending: HashMap::new(),
            last_check: HashMap::new(),
            last_scan: None,
        };
        Ok((runner, rx))
    }

    /// Registers a peer session (after the offer/answer exchange).
    pub fn add_session(&mut self, peer: &str, remote: IceCredentials) {
        let session = self
            .sessions
            .entry(peer.to_string())
            .or_insert_with(|| IceSession::new(self.creds.clone(), self.local_port));
        session.remote_creds = Some(remote);
    }

    /// Forgets the session of a peer.
    pub fn remove_session(&mut self, peer: &str) {
        self.sessions.remove(peer);
        self.last_check.remove(peer);
    }

    /// Forgets the sessions of the peers that left the network.
    pub fn retain_sessions(&mut self, peers: &[String]) {
        self.sessions.retain(|k, _| peers.contains(k));
        self.last_check.retain(|k, _| peers.contains(k));
    }

    /// Records the ICE role of a peer: we have to use the opposite one.
    pub fn set_peer_role(&mut self, peer: &str, controlling: bool) {
        if let Some(s) = self.sessions.get_mut(peer) {
            s.peer_controlling = Some(controlling);
        }
    }

    /// Returns the remote ufrag of a peer, if it is known.
    pub fn remote_ufrag(&self, peer: &str) -> Option<String> {
        self.sessions
            .get(peer)
            .and_then(|s| s.remote_creds.as_ref().map(|c| c.ufrag.clone()))
    }

    /// Whether a peer has a session, that is, whether the offer/answer
    /// exchange with it has started.
    ///
    /// Our candidates are only useful to a peer that has our credentials: a
    /// peer without a session cannot build a single check, so sending it the
    /// candidate list is pure traffic.
    pub fn has_session(&self, peer: &str) -> bool {
        self.sessions.contains_key(peer)
    }

    /// How long the selected pair of a peer has been silent, if it has one.
    ///
    /// `None` when the peer has no session or no pair has been selected yet.
    pub fn selected_silence(&self, peer: &str, now: Instant) -> Option<Duration> {
        self.sessions.get(peer).and_then(|s| s.selected_silence(now))
    }

    /// Drops the selected pair of a peer, so it nominates from a clean state.
    pub fn reset_selected(&mut self, peer: &str) {
        if let Some(s) = self.sessions.get_mut(peer) {
            s.reset_selected();
        }
    }

    /// Finds the peer whose remote ufrag matches.
    pub fn peer_by_remote_ufrag(&self, ufrag: &str) -> Option<String> {
        self.sessions
            .iter()
            .find(|(_, s)| {
                s.remote_creds
                    .as_ref()
                    .map(|c| c.ufrag == ufrag)
                    .unwrap_or(false)
            })
            .map(|(k, _)| k.clone())
    }

    /// The peer a connectivity check belongs to, from its USERNAME.
    ///
    /// The USERNAME of a check is the pair of ufrags of the session, but the
    /// order depends on who wrote it: the official client puts the sender
    /// first (`sender:receiver`), while others reverse it. The peer is the
    /// component that is not our own ufrag, never a fixed position — taking
    /// the second one made us look up our own ufrag, so the source of the
    /// check was never learned as a peer reflexive candidate.
    pub fn peer_by_check_username(&self, username: &str) -> Option<String> {
        let (first, second) = username.split_once(':')?;
        let remote = if first == self.creds.ufrag {
            second
        } else if second == self.creds.ufrag {
            first
        } else {
            return None;
        };
        self.peer_by_remote_ufrag(remote)
    }

    /// Adds a remote candidate; returns true when it is new.
    pub fn add_candidate(&mut self, peer: &str, c: Candidate) -> bool {
        let mut new = false;
        if let Some(s) = self.sessions.get_mut(peer) {
            new = s.add_remote_candidate(c);
        }
        if new {
            self.last_check.remove(peer);
        }
        new
    }

    /// Adds the address a check came from as a peer reflexive candidate.
    ///
    /// The peer may be behind a NAT that hides its address, so the source
    /// of the check is the only way to know where it listens.
    pub fn add_reflexive(&mut self, peer: &str, addr: SocketAddr) -> bool {
        let mut new = false;
        if let Some(s) = self.sessions.get_mut(peer) {
            new = s.add_reflexive(addr);
        }
        if new {
            self.last_check.remove(peer);
        }
        new
    }

    /// Sends the connectivity checks that are due. Returns the peers that
    /// answered.
    pub fn run_checks(&mut self) -> Vec<(String, SocketAddr)> {
        let now = Instant::now();
        // A check is due every two seconds at most; scanning five times faster
        // only allocates (measured: 22 kB/s of churn and a fifth of the core).
        if let Some(t) = self.last_scan {
            if now.saturating_duration_since(t) < Duration::from_millis(500) {
                return Vec::new();
            }
        }
        self.last_scan = Some(now);
        let peers: Vec<String> = self.sessions.keys().cloned().collect();
        for peer in peers {
            let due = self
                .last_check
                .get(&peer)
                .map(|t| now.duration_since(*t) > Duration::from_secs(2))
                .unwrap_or(true);
            if !due {
                continue;
            }
            self.last_check.insert(peer.clone(), now);
            // A check that has not been answered in ten seconds is not going to
            // be: drop it, or the map grows for the whole life of the process.
            self.pending
                .retain(|_, v| now.saturating_duration_since(v.1) < Duration::from_secs(10));

            let session = match self.sessions.get_mut(&peer) {
                Some(s) => s,
                None => continue,
            };
            let candidates: Vec<Candidate> = session.remote_candidates.clone();
            for c in candidates {
                if let Some(msg) = session.build_check(&c) {
                    if let Some(tx_id) = last_transaction_id(&msg) {
                        self.pending.insert(tx_id, (peer.clone(), now));
                        match self.socket.send_to(&msg, c.socket_addr()) {
                            Ok(n) => {
                                if crate::debug::on("ICE") {
                                    eprintln!(
                                        "  check sent {} bytes to {} (port {})",
                                        n,
                                        c.socket_addr(),
                                        c.port
                                    );
                                }
                            }
                            Err(e) => {
                                // A rule of the host may drop the check
                                // (nft output drop makes sendto return
                                // EPERM): expected in some benches, so it is
                                // only printed with the ICE debug on.
                                if crate::debug::on("ICE") {
                                    eprintln!(
                                        "  check send to {} failed: {}",
                                        c.socket_addr(),
                                        e
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        Vec::new()
    }

    /// Whether a check comes from a peer that has our password.
    pub fn is_authentic_check(&self, msg: &stun::StunMessage, data: &[u8]) -> bool {
        msg.verify_integrity(data, &self.creds.pwd)
    }

    /// Handles a STUN response: returns the selected address of the peer.
    ///
    /// The peer signs it with its password; another one is ignored, and the
    /// check goes on waiting for the answer of the peer.
    pub fn on_stun_response(
        &mut self,
        msg: &stun::StunMessage,
        data: &[u8],
    ) -> Option<(String, SocketAddr)> {
        let (peer, _) = self.pending.get(&msg.tx_id)?;
        let remote = self.sessions.get(peer)?.remote_creds.as_ref()?;
        if !msg.verify_integrity(data, &remote.pwd) {
            return None;
        }
        let peer = self.pending.remove(&msg.tx_id)?.0;
        let session = self.sessions.get_mut(&peer)?;
        let addr = session.on_response(msg)?;
        Some((peer, addr))
    }

    /// Builds the response to an incoming connectivity check.
    ///
    /// The peer expects the USERNAME `our_ufrag:their_ufrag` and verifies the
    /// integrity with our local password.
    pub fn answer_check(
        &self,
        msg: &stun::StunMessage,
        from: SocketAddr,
    ) -> Option<Vec<u8>> {
        let username = msg.username.as_ref()?;
        // The USERNAME of a check carries the two ufrags of the session. The
        // order depends on the implementation, so look for ours instead of
        // assuming a position.
        let mut parts = username.split(':');
        let first = parts.next()?;
        let second = parts.next()?;
        let remote_ufrag = if first == self.creds.ufrag {
            second
        } else if second == self.creds.ufrag {
            first
        } else {
            return None;
        };
        // The response is authenticated with OUR password (the peer verifies
        // it with its remotePwd).
        let resp = stun::binding_success(&msg.tx_id, from, &self.creds.pwd);
        if crate::debug::on("STUN") {
            eprintln!(
                "  answering check: username={} our_pwd={} remote_pwd={} resp={}",
                username,
                self.creds.pwd,
                self.sessions
                    .values()
                    .find(|s| {
                        s.remote_creds
                            .as_ref()
                            .map(|c| c.ufrag == remote_ufrag)
                            .unwrap_or(false)
                    })
                    .and_then(|s| s.remote_creds.as_ref().map(|c| c.pwd.clone()))
                    .unwrap_or_default(),
                resp.iter().map(|b| format!("{:02x}", b)).collect::<String>()
            );
        }
        Some(resp)
    }

    /// Forwards a non STUN datagram to the kernel WireGuard interface.
    ///
    /// The datagram keeps the peer's real source address and port. The kernel
    /// records that source as the endpoint of the peer, so it has to be the
    /// same endpoint the rest of the tunnel uses.
    ///
    /// The kernel answers an IPv6 peer from the address that received the
    /// datagram, so it goes to the address of this host on the way to the peer.
    pub fn forward_to_wg(&mut self, data: &[u8], from: SocketAddr) -> io::Result<usize> {
        let usable = self
            .forward_socks
            .get(&from)
            .is_some_and(|f| from.is_ipv4() || f.opened.elapsed() < LOCAL_ADDRESS_AGE);
        if !usable {
            self.forward_socks.remove(&from);
            if self.forward_socks.len() >= 64 {
                self.forward_socks.clear();
            }
            let ip = match (from, self.wg_addr) {
                (SocketAddr::V6(_), _) => local_address_to(from)?,
                (_, Some(ip)) => std::net::IpAddr::V4(ip),
                _ => std::net::IpAddr::from([127, 0, 0, 1]),
            };
            let socket = ForwardSocket {
                socket: transparent_socket(from)?,
                to: SocketAddr::new(ip, self.wg_port),
                opened: Instant::now(),
            };
            self.forward_socks.insert(from, socket);
        }
        let f = &self.forward_socks[&from];
        f.socket.send_to(data, f.to)
    }

    /// Sends a datagram from the ICE socket.
    pub fn send(&self, data: &[u8], to: SocketAddr) -> io::Result<usize> {
        if crate::debug::on("ICE")
            && data.len() >= 4
            && data[1] == 0
            && data[2] == 0
            && data[3] == 0
            && (1..=4).contains(&data[0])
        {
            eprintln!("  ice send WG {} bytes (type {}) to {}", data.len(), data[0], to);
        }
        match self.socket.send_to(data, to) {
            Ok(n) => {
                if crate::debug::on("ICE") {
                    eprintln!("  ice send {} bytes to {}", n, to);
                }
                Ok(n)
            }
            Err(e) => {
                eprintln!("  ice send {} bytes to {} failed: {}", data.len(), to, e);
                Err(e)
            }
        }
    }
}

/// Binds the ICE socket to every local address of both families when the
/// kernel supports IPv6, so the same port sends to IPv4 and IPv6 candidates.
/// Without IPv6 it falls back to the IPv4 socket used before.
fn bind_ice_socket() -> io::Result<UdpSocket> {
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd >= 0 {
        let result = (|| -> io::Result<()> {
            let off: libc::c_int = 0;
            unsafe {
                if libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_V6ONLY,
                    &off as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                ) != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sa.sin6_family = libc::AF_INET6 as u16;
            if unsafe {
                libc::bind(
                    fd,
                    &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                return Ok(unsafe {
                    <UdpSocket as std::os::fd::FromRawFd>::from_raw_fd(fd)
                })
            }
            Err(_) => unsafe {
                libc::close(fd);
            },
        }
    }
    UdpSocket::bind(std::net::SocketAddr::from(([0, 0, 0, 0], 0)))
}

/// Turns an IPv4-mapped IPv6 address into its IPv4 form.
fn unmapped_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(a) => match a.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::new(std::net::IpAddr::V4(ip), a.port()),
            None => addr,
        },
        _ => addr,
    }
}

/// Sets the mark of the traffic of a socket.
///
/// The mark tells the routing rules that the traffic does not go through
/// the tunnel.
pub fn set_socket_mark(socket: &UdpSocket, mark: u32) {
    set_stream_mark(socket, mark);
}

/// Sets the mark of the traffic of a stream.
pub fn set_stream_mark(socket: &impl std::os::fd::AsRawFd, mark: u32) {
    const SO_MARK: libc::c_int = 36;
    let fd = socket.as_raw_fd();
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            SO_MARK,
            &mark as *const u32 as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc != 0 && crate::debug::on("MARK") {
        eprintln!("setsockopt(SO_MARK, {}) failed: errno {}", mark, std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
    }
}

/// Extracts the transaction id of a STUN message.
fn last_transaction_id(msg: &[u8]) -> Option<[u8; 12]> {
    if msg.len() < 20 {
        return None;
    }
    let mut id = [0u8; 12];
    id.copy_from_slice(&msg[8..20]);
    Some(id)
}

/// The address of this host that the traffic to a peer leaves from.
fn local_address_to(peer: SocketAddr) -> io::Result<std::net::IpAddr> {
    let socket = UdpSocket::bind("[::]:0")?;
    set_socket_mark(&socket, crate::firewall::FW_MARK);
    socket.connect(peer)?;
    Ok(socket.local_addr()?.ip())
}

/// Binds a UDP socket to the remote endpoint with IP_TRANSPARENT.
///
/// The datagram enters the kernel WireGuard socket with the peer's real
/// source address and port, so the kernel keeps that endpoint instead of
/// replacing it with the ephemeral port of a shared forwarding socket.
fn transparent_socket(addr: SocketAddr) -> io::Result<UdpSocket> {
    const IP_TRANSPARENT: libc::c_int = 19;
    let domain = match addr {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    let fd = unsafe { libc::socket(domain, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let result = (|| -> io::Result<()> {
        let enabled = 1i32;
        let (level, option) = if addr.is_ipv6() {
            (libc::IPPROTO_IPV6, libc::IPV6_TRANSPARENT)
        } else {
            (libc::IPPROTO_IP, IP_TRANSPARENT)
        };
        unsafe {
            if libc::setsockopt(
                fd,
                level,
                option,
                &enabled as *const i32 as *const libc::c_void,
                std::mem::size_of::<i32>() as libc::socklen_t,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        match addr {
            SocketAddr::V4(v4) => {
                let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                sa.sin_family = libc::AF_INET as u16;
                sa.sin_port = addr.port().to_be();
                sa.sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                };
                if unsafe {
                    libc::bind(
                        fd,
                        &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    )
                } != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
            SocketAddr::V6(v6) => {
                let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                sa.sin6_family = libc::AF_INET6 as u16;
                sa.sin6_port = addr.port().to_be();
                sa.sin6_addr = libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                };
                sa.sin6_scope_id = v6.scope_id();
                if unsafe {
                    libc::bind(
                        fd,
                        &sa as *const libc::sockaddr_in6 as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                    )
                } != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        Ok(())
    })();
    match result {
        Ok(()) => Ok(unsafe { <UdpSocket as std::os::fd::FromRawFd>::from_raw_fd(fd) }),
        Err(e) => {
            unsafe {
                libc::close(fd);
            }
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waker() -> Arc<Waker> {
        Arc::new(Waker::new().unwrap())
    }

    fn creds(ufrag: &str, pwd: &str) -> IceCredentials {
        IceCredentials {
            ufrag: ufrag.to_string(),
            pwd: pwd.to_string(),
        }
    }

    #[test]
    fn only_the_peer_can_answer_a_check() {
        let (mut ice, _events) = IceRunner::new(0, None, creds("ours", "our password"), waker()).unwrap();
        ice.add_session("peer", creds("theirs", "their password"));
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let addr = peer.local_addr().unwrap();
        let candidate = Candidate::new(crate::ice::CandidateType::Host, addr.ip(), addr.port(), 1);
        ice.add_candidate("peer", candidate);
        ice.run_checks();
        let mut buf = [0u8; 512];
        let n = peer.recv(&mut buf).unwrap();
        let check = stun::StunMessage::parse(&buf[..n]).unwrap();
        assert!(check.verify_integrity(&buf[..n], "their password"));

        let mut answer = |password: &str| {
            let data = stun::binding_success(&check.tx_id, addr, password);
            ice.on_stun_response(&stun::StunMessage::parse(&data).unwrap(), &data)
        };
        assert_eq!(answer("a guess"), None);
        assert_eq!(answer("their password"), Some(("peer".to_string(), addr)));
    }

    #[test]
    fn an_ipv4_peer_is_seen_as_ipv4_on_the_dual_stack_socket() {
        let (ice, events) = IceRunner::new(0, None, creds("ours", "our password"), waker()).unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = peer.local_addr().unwrap();
        peer.send_to(b"ping", ("127.0.0.1", ice.local_port)).unwrap();
        match events.recv_timeout(Duration::from_secs(5)).unwrap() {
            IceEvent::Datagram(data, from) => {
                assert_eq!(data, b"ping");
                assert_eq!(from, addr);
            }
        }
    }

    #[test]
    fn a_check_reaches_an_ipv6_candidate() {
        let peer = match UdpSocket::bind("[::1]:0") {
            Ok(s) => s,
            Err(_) => return,
        };
        let (mut ice, events) = IceRunner::new(0, None, creds("ours", "our password"), waker()).unwrap();
        assert!(ice.socket.local_addr().unwrap().is_ipv6());
        ice.add_session("peer", creds("theirs", "their password"));
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let addr = peer.local_addr().unwrap();
        let candidate = Candidate::new(crate::ice::CandidateType::Host, addr.ip(), addr.port(), 1);
        ice.add_candidate("peer", candidate);
        ice.run_checks();

        let mut buf = [0u8; 512];
        let (n, src) = peer.recv_from(&mut buf).unwrap();
        let check = stun::StunMessage::parse(&buf[..n]).unwrap();
        assert!(check.verify_integrity(&buf[..n], "their password"));

        let data = stun::binding_success(&check.tx_id, addr, "their password");
        peer.send_to(&data, src).unwrap();
        match events.recv_timeout(Duration::from_secs(5)).unwrap() {
            IceEvent::Datagram(_, from) => assert_eq!(from, addr),
        }
        assert_eq!(
            ice.on_stun_response(&stun::StunMessage::parse(&data).unwrap(), &data),
            Some(("peer".to_string(), addr))
        );
    }

    #[test]
    fn transparent_socket_keeps_an_ipv6_source() {
        let Ok(receiver) = UdpSocket::bind("[::1]:0") else {
            return;
        };
        let from: SocketAddr = "[fd00::2]:23456".parse().unwrap();
        let sock = match transparent_socket(from) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("transparent IPv6 socket: {}", e),
        };
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        sock.send_to(b"v6", receiver.local_addr().unwrap()).unwrap();
        let mut buf = [0u8; 8];
        let (n, src) = receiver.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"v6");
        assert_eq!(src, from);
    }

    #[test]
    fn a_check_needs_our_password() {
        let (ice, _events) = IceRunner::new(0, None, creds("ours", "our password"), waker()).unwrap();
        let authentic = |password: &str| {
            let theirs = creds("theirs", "their password");
            let data = stun::binding_request(&theirs, "ours", password, &[1; 12], 1, true);
            ice.is_authentic_check(&stun::StunMessage::parse(&data).unwrap(), &data)
        };
        assert!(authentic("our password"));
        assert!(!authentic("a guess"));
    }
}
