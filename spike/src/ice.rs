//! Minimal ICE implementation: enough for the NetBird peer handshake.
//!
//! The upstream client uses pion/ice, which is a full ICE agent. This is a
//! reduced version that covers what a peer-to-peer connection needs:
//!
//! * host candidates (local interface addresses) and server reflexive
//!   candidates (discovered with a STUN binding request),
//! * trickle of candidates over the signal channel,
//! * connectivity checks (STUN binding requests with ICE short-term
//!   credentials) and the corresponding responses,
//! * selection of the first pair that answers.
//!
//! Candidate serialization follows RFC 5245 section 15.1, the same format
//! pion uses (`ice.MarshalCandidate` / `ice.UnmarshalCandidate`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::stun::{self, IceCredentials};

/// Candidate type.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CandidateType {
    Host,
    Srflx,
    Prflx,
    Relay,
}

impl CandidateType {
    fn as_str(&self) -> &'static str {
        match self {
            CandidateType::Host => "host",
            CandidateType::Srflx => "srflx",
            CandidateType::Prflx => "prflx",
            CandidateType::Relay => "relay",
        }
    }

    fn from_str(s: &str) -> Option<CandidateType> {
        match s {
            "host" => Some(CandidateType::Host),
            "srflx" => Some(CandidateType::Srflx),
            "prflx" => Some(CandidateType::Prflx),
            "relay" => Some(CandidateType::Relay),
            _ => None,
        }
    }

    /// Type preference (RFC 5245).
    fn preference(&self) -> u32 {
        match self {
            CandidateType::Host => 126,
            CandidateType::Prflx => 110,
            CandidateType::Srflx => 100,
            CandidateType::Relay => 0,
        }
    }
}

/// An ICE candidate.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub foundation: String,
    pub component: u8,
    pub transport: String,
    pub priority: u32,
    pub address: IpAddr,
    pub port: u16,
    pub kind: CandidateType,
    pub raddr: Option<IpAddr>,
    pub rport: Option<u16>,
}

impl Candidate {
    /// Builds a candidate with the standard priority computation.
    pub fn new(kind: CandidateType, address: IpAddr, port: u16, component: u8) -> Self {
        let local_pref = 65535 - (65535 - (match address {
            IpAddr::V4(v4) => v4.octets()[3] as u32,
            IpAddr::V6(v6) => v6.octets()[15] as u32,
        }));
        let priority =
            (kind.preference() << 24) + (local_pref << 8) + (256 - component as u32);
        Self {
            foundation: String::new(),
            component,
            transport: "udp".to_string(),
            priority,
            address,
            port,
            kind,
            raddr: None,
            rport: None,
        }
    }

    /// Serializes the candidate in the ICE format used by pion.
    pub fn to_ice_string(&self) -> String {
        let foundation = if self.foundation.is_empty() {
            "1"
        } else {
            &self.foundation
        };
        let mut s = format!(
            "candidate:{} {} {} {} {} {} typ {}",
            foundation,
            self.component,
            self.transport,
            self.priority,
            self.address,
            self.port,
            self.kind.as_str()
        );
        if let Some(raddr) = self.raddr {
            s.push_str(&format!(" raddr {}", raddr));
        }
        if let Some(rport) = self.rport {
            s.push_str(&format!(" rport {}", rport));
        }
        s.push_str(" generation 0");
        s
    }

    /// Parses a candidate in the ICE format.
    pub fn parse(raw: &str) -> Option<Candidate> {
        let raw = raw.trim_ascii().strip_prefix("candidate:").unwrap_or(raw.trim_ascii());
        let mut parts = raw.split_ascii_whitespace();
        let foundation = parts.next()?.to_string();
        let component: u8 = parts.next()?.parse().ok()?;
        let transport = parts.next()?.to_string();
        let priority: u32 = parts.next()?.parse().ok()?;
        let address: IpAddr = parts.next()?.parse().ok()?;
        let port: u16 = parts.next()?.parse().ok()?;
        let typ = parts.next()?;
        if typ != "typ" {
            return None;
        }
        let kind = CandidateType::from_str(parts.next()?)?;
        let mut raddr = None;
        let mut rport = None;
        while let Some(key) = parts.next() {
            match key {
                "raddr" => raddr = parts.next().and_then(|v| v.parse().ok()),
                "rport" => rport = parts.next().and_then(|v| v.parse().ok()),
                _ => {
                    parts.next();
                }
            }
        }
        Some(Candidate {
            foundation,
            component,
            transport,
            priority,
            address,
            port,
            kind,
            raddr,
            rport,
        })
    }

    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.address, self.port)
    }
}

/// Gathers the host candidates of the local host.
pub fn host_candidates(port: u16) -> Vec<Candidate> {
    let mut out = Vec::new();
    for (index, (_name, ip)) in interface_addresses().into_iter().enumerate() {
        if ip.is_loopback() {
            continue;
        }
        let mut c = Candidate::new(CandidateType::Host, ip, port, 1);
        // RFC 5245 ice-char does not allow '-', '.' or '_' from interface names.
        c.foundation = (index + 1).to_string();
        out.push(c);
    }
    out
}

/// Builds a STUN binding request used to discover the server reflexive
/// address. It has no credentials: it is sent to the STUN server, not to a
/// peer.
pub fn srflx_request(tx_id: &[u8; 12]) -> Vec<u8> {
    let mut req = Vec::with_capacity(20);
    req.extend_from_slice(&stun::BINDING_REQUEST.to_be_bytes());
    req.extend_from_slice(&0u16.to_be_bytes());
    req.extend_from_slice(&stun::MAGIC_COOKIE.to_be_bytes());
    req.extend_from_slice(tx_id);
    req
}

/// Resolves a STUN server address (the URI may carry a hostname).
pub fn resolve_stun(uri: &str, default_port: u16) -> io::Result<SocketAddr> {
    let (host, port) = split_host_port(uri, default_port);
    crate::resolve::resolve(&host, port)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid stun server"))?
        .into_iter()
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid stun server"))
}

/// Splits "host:port" (or "scheme:host:port").
pub fn split_host_port(uri: &str, default_port: u16) -> (String, u16) {
    let mut s = uri.trim_ascii();
    for prefix in ["stun:", "stuns:", "turn:", "turns:", "relay://", "rel://"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
            break;
        }
    }
    if let Some(i) = s.find('/') {
        s = &s[..i];
    }
    match s.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(p) => (h.to_string(), p),
            Err(_) => (s.to_string(), default_port),
        },
        None => (s.to_string(), default_port),
    }
}

/// Local interface addresses (name, ip).
///
/// Uses the `getifaddrs` syscall directly: the `libc` crate does not expose
/// it, and the struct layout is stable ABI.
pub fn interface_addresses() -> Vec<(String, IpAddr)> {
    let mut out = Vec::new();
    // struct ifaddrs { next, name, flags, addr, netmask, ifu_broadaddr, data, ... }
    #[repr(C)]
    struct IfAddrs {
        next: *mut IfAddrs,
        name: *mut libc::c_char,
        flags: u32,
        addr: *mut libc::sockaddr,
        netmask: *mut libc::sockaddr,
        ifu_broadaddr: *mut libc::sockaddr,
        data: *mut libc::c_void,
    }
    unsafe {
        let mut ifap: *mut IfAddrs = std::ptr::null_mut();
        // getifaddrs(int *ifap) -> int  (syscall number varies per arch, so we
        // use the glibc symbol through dlsym-less extern declaration).
        extern "C" {
            fn getifaddrs(ifap: *mut *mut IfAddrs) -> libc::c_int;
            fn freeifaddrs(ifa: *mut IfAddrs) -> libc::c_int;
        }
        if getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.addr.is_null() {
                let family = (*ifa.addr).sa_family as i32;
                let name = if ifa.name.is_null() {
                    String::new()
                } else {
                    std::ffi::CStr::from_ptr(ifa.name)
                        .to_string_lossy()
                        .into_owned()
                };
                if family == libc::AF_INET {
                    let sa = ifa.addr as *const libc::sockaddr_in;
                    let ip = Ipv4Addr::from(u32::from_be((*sa).sin_addr.s_addr));
                    out.push((name.clone(), IpAddr::V4(ip)));
                } else if family == libc::AF_INET6 {
                    let sa = ifa.addr as *const libc::sockaddr_in6;
                    let ip = Ipv6Addr::from((*sa).sin6_addr.s6_addr);
                    out.push((name, IpAddr::V6(ip)));
                }
            }
            cur = ifa.next;
        }
        freeifaddrs(ifap);
    }
    out
}

/// A pending connectivity check.
pub struct PendingCheck {
    pub tx_id: [u8; 12],
    pub candidate: Candidate,
    pub sent_at: std::time::Instant,
}

/// The local ICE state of a peer connection.
pub struct IceSession {
    pub creds: IceCredentials,
    pub remote_creds: Option<IceCredentials>,
    /// The session id of the peer: the recent versions of NetBird reject
    /// the messages that do not carry the same one.
    pub session_id: Option<Vec<u8>>,
    /// The ICE role of the peer: we must use the opposite one, otherwise
    /// the peer rejects our checks with a role conflict.
    pub peer_controlling: Option<bool>,
    pub local_port: u16,
    pub remote_candidates: Vec<Candidate>,
    pub pending: Vec<PendingCheck>,
    pub selected: Option<SocketAddr>,
    /// When the selected address last answered a check. A peer can be
    /// reachable at several of its addresses at once, and every answered
    /// check would otherwise move the tunnel to a different one: measured on
    /// the client, 372 endpoint changes in 180 s, each one reconfiguring the
    /// routes of the peer. The selected address keeps the path while it
    /// answers, like the nominated pair of the official ICE agent.
    pub selected_at: Option<std::time::Instant>,
    /// Peer reflexive candidates discovered from incoming checks.
    pub reflexive: Vec<Candidate>,
}

/// The candidates a session keeps of the ones the peer sent.
const MAX_REMOTE: usize = 64;
/// The candidates a session keeps of the ones learned from incoming checks.
const MAX_REFLEXIVE: usize = 8;

impl IceSession {
    pub fn new(creds: IceCredentials, local_port: u16) -> Self {
        Self {
            creds,
            remote_creds: None,
            session_id: None,
            peer_controlling: None,
            local_port,
            remote_candidates: Vec::new(),
            pending: Vec::new(),
            selected: None,
            selected_at: None,
            reflexive: Vec::new(),
        }
    }

    /// Adds a remote candidate and returns true when it is new.
    pub fn add_remote_candidate(&mut self, c: Candidate) -> bool {
        if self
            .remote_candidates
            .iter()
            .any(|x| x.address == c.address && x.port == c.port && x.kind == c.kind)
        {
            return false;
        }
        // The oldest ones are at the front, after the reflexive ones.
        while self.count(false) >= MAX_REMOTE {
            let Some(i) = self.remote_candidates.iter().position(|x| self.may_drop(x, false))
            else {
                return false;
            };
            self.remote_candidates.remove(i);
        }
        self.remote_candidates.push(c);
        true
    }

    /// Adds the address a check came from as a peer reflexive candidate.
    ///
    /// The peer that sends a check can be behind a NAT that hides its
    /// address, so the source of the check is the only way to know where
    /// it really listens. The address is also the one the peer uses to
    /// reach us, so it replaces the candidates that do not work.
    pub fn add_reflexive(&mut self, addr: SocketAddr) -> bool {
        if self
            .reflexive
            .iter()
            .any(|x| x.socket_addr() == addr)
        {
            return false;
        }
        // The newest ones are at the front.
        while self.count(true) >= MAX_REFLEXIVE {
            let Some(i) = self.remote_candidates.iter().rposition(|x| self.may_drop(x, true))
            else {
                return false;
            };
            let old = self.remote_candidates.remove(i).socket_addr();
            self.reflexive.retain(|x| x.socket_addr() != old);
        }
        let mut c = Candidate::new(CandidateType::Prflx, addr.ip(), addr.port(), 1);
        c.foundation = "reflexive".to_string();
        self.reflexive.push(c.clone());
        // The reflexive candidate comes first: it is the address the peer
        // used to reach us, so it is the one that answers.
        self.remote_candidates.insert(0, c);
        true
    }

    /// Whether a candidate was learned from an incoming check. The peer writes
    /// the fields of its own candidates, so the list decides, not a name.
    fn is_reflexive(&self, c: &Candidate) -> bool {
        c.kind == CandidateType::Prflx
            && self.reflexive.iter().any(|x| x.socket_addr() == c.socket_addr())
    }

    /// How many candidates came from incoming checks, or from the peer.
    fn count(&self, reflexive: bool) -> usize {
        self.remote_candidates
            .iter()
            .filter(|x| self.is_reflexive(x) == reflexive)
            .count()
    }

    /// Whether a candidate can make room for a new one of its kind. The
    /// selected address stays: it carries the traffic.
    fn may_drop(&self, c: &Candidate, reflexive: bool) -> bool {
        self.is_reflexive(c) == reflexive && self.selected != Some(c.socket_addr())
    }

    /// Builds the connectivity check for a remote candidate.
    pub fn build_check(&mut self, c: &Candidate) -> Option<Vec<u8>> {
        let remote = self.remote_creds.as_ref()?;
        if crate::debug::on("ICE") {
            eprintln!("  ice check dest={}:{}", c.address, c.port);
        }
        let mut tx_id = [0u8; 12];
        crate::random::fill(&mut tx_id);
        // NetBird assigns the controlling role to the peer with the greater
        // base64 public key; the signal handler sets peer_controlling from it.
        let controlling = !self.peer_controlling.unwrap_or(true);
        let msg = stun::binding_request(
            &self.creds,
            &remote.ufrag,
            &remote.pwd,
            &tx_id,
            c.priority,
            controlling,
        );
        if crate::debug::on("STUN") {
            eprintln!(
                "  check to {}:{} ufrag={} pwd={} controlling={} hex={}",
                c.address,
                c.port,
                remote.ufrag,
                remote.pwd,
                controlling,
                msg.iter().map(|b| format!("{:02x}", b)).collect::<String>()
            );
        }
        // Checks that never get an answer must not pile up in `pending`: it is
        // only emptied by on_response(), so a peer that does not answer (or
        // answers from another address) leaves one entry here every two
        // seconds, for ever.  Measured on the router with the tunnel idle:
        // ~240 kB/min of RSS that never comes back.  A check that has not been
        // answered in ten seconds is not going to be.
        const PENDING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
        let now = std::time::Instant::now();
        self.pending
            .retain(|p| now.saturating_duration_since(p.sent_at) < PENDING_TIMEOUT);
        self.pending.push(PendingCheck {
            tx_id,
            candidate: c.clone(),
            sent_at: std::time::Instant::now(),
        });
        Some(msg)
    }

    /// Handles a response: returns the selected address when a check succeeds.
    ///
    /// The path is sticky: once an address answers, another one only replaces
    /// it after the selected one has been silent for `SELECTED_STALE`. Without
    /// it every round of checks selected a different reachable address of the
    /// same peer, and the tunnel endpoint moved with it.
    pub fn on_response(&mut self, msg: &stun::StunMessage) -> Option<SocketAddr> {
        let idx = self
            .pending
            .iter()
            .position(|p| p.tx_id == msg.tx_id)?;
        let check = self.pending.remove(idx);
        // The pair works: the remote endpoint is the candidate we checked.
        let addr = check.candidate.socket_addr();
        let now = std::time::Instant::now();
        if let Some(selected) = self.selected {
            if selected == addr {
                self.selected_at = Some(now);
                return Some(addr);
            }
            // A different address: keep the current path while it answers.
            if self
                .selected_at
                .map(|t| now.saturating_duration_since(t) < SELECTED_STALE)
                .unwrap_or(false)
            {
                return None;
            }
        }
        self.selected = Some(addr);
        self.selected_at = Some(now);
        Some(addr)
    }

    /// How long the selected pair has been silent: the time since the selected
    /// address last answered a check. `None` when no pair is selected.
    ///
    /// It is the `LastReceived` of the pair of the official ICE agent: a pair
    /// that has not received anything for six seconds is disconnected
    /// (`iceDisconnectedTimeoutDefault`) and is failed after twelve
    /// (`disconnected + failed`).
    pub fn selected_silence(&self, now: std::time::Instant) -> Option<std::time::Duration> {
        self.selected_at.map(|t| now.saturating_duration_since(t))
    }

    /// Drops the selected pair, so a peer that answers again nominates from a
    /// clean state (the `closeAgent` of the official renews the session).
    pub fn reset_selected(&mut self) {
        self.selected = None;
        self.selected_at = None;
    }
}

/// How long the selected address may stay silent before another one that
/// answers may replace it. The checks are sent every two seconds, so this is
/// three missed rounds: a lost packet does not move the tunnel, a path that is
/// really gone does.
const SELECTED_STALE: std::time::Duration = std::time::Duration::from_secs(6);

#[cfg(test)]
mod tests {
    use super::*;

    fn attr_types(msg: &[u8]) -> Vec<u16> {
        let len = u16::from_be_bytes([msg[2], msg[3]]) as usize;
        let end = (20 + len).min(msg.len());
        let mut out = Vec::new();
        let mut off = 20;
        while off + 4 <= end {
            let ty = u16::from_be_bytes([msg[off], msg[off + 1]]);
            let alen = u16::from_be_bytes([msg[off + 2], msg[off + 3]]) as usize;
            out.push(ty);
            off += 4 + alen + (4 - alen % 4) % 4;
        }
        out
    }

    /// A session keeps a limited number of candidates: the newest ones and
    /// the selected address.
    #[test]
    fn the_candidates_of_a_session_are_limited() {
        let creds = IceCredentials {
            ufrag: "u".to_string(),
            pwd: "p".to_string(),
        };
        let mut s = IceSession::new(creds, 1);
        let host = |port: u16| {
            Candidate::new(CandidateType::Host, "192.0.2.1".parse().unwrap(), port, 1)
        };
        let from = |port: u16| SocketAddr::new("192.0.2.2".parse().unwrap(), port);
        s.selected = Some(host(1).socket_addr());
        for port in 1..=500 {
            let mut c = host(port);
            c.foundation = "reflexive".to_string();
            assert!(s.add_remote_candidate(c));
            assert!(s.add_reflexive(from(port)));
        }
        assert_eq!(s.remote_candidates.len(), MAX_REMOTE + MAX_REFLEXIVE);
        assert_eq!(s.reflexive.len(), MAX_REFLEXIVE);
        let has = |a: SocketAddr| s.remote_candidates.iter().any(|c| c.socket_addr() == a);
        assert!(has(host(1).socket_addr()));
        assert!(!has(host(2).socket_addr()));
        assert!(has(host(500).socket_addr()));
        assert!(!has(from(1)));
        assert!(has(from(500)));
    }

    #[test]
    fn check_targets_candidate_port_and_uses_controlling_role() {
        let local = IceCredentials {
            ufrag: "localufrag123456".to_string(),
            pwd: "localpassword".to_string(),
        };
        let remote = IceCredentials {
            ufrag: "remoteufrag12345".to_string(),
            pwd: "remotepassword".to_string(),
        };
        let mut s = IceSession::new(local, 40000);
        s.remote_creds = Some(remote);
        // Peer is controlled: we must act as the controlling agent.
        s.peer_controlling = Some(false);
        let candidate = Candidate::new(
            CandidateType::Srflx,
            "203.0.113.7".parse().unwrap(),
            51820,
            1,
        );
        let msg = s.build_check(&candidate).unwrap();
        assert!(attr_types(&msg).contains(&stun::ATTR_USE_CANDIDATE));
        let pending = s.pending.last().unwrap();
        assert_eq!(pending.candidate.port, 51820);
        assert_eq!(pending.candidate.socket_addr().port(), 51820);
        assert_eq!(s.on_response(&stun::StunMessage {
            msg_type: stun::BINDING_SUCCESS,
            tx_id: pending.tx_id,
            username: None,
            is_controlling: None,
            xor_mapped_address: None,
            integrity: None,
        }), Some("203.0.113.7:51820".parse().unwrap()));

        // Peer is controlling: we must not send USE-CANDIDATE.
        s.peer_controlling = Some(true);
        let msg = s.build_check(&candidate).unwrap();
        assert!(!attr_types(&msg).contains(&stun::ATTR_USE_CANDIDATE));
    }

    #[test]
    fn host_candidates_use_ice_char_foundations() {
        for c in host_candidates(51820) {
            let line = c.to_ice_string();
            let foundation = line
                .strip_prefix("candidate:")
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap();
            assert!(!foundation.is_empty());
            assert!(foundation
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '+' || ch == '/'));
        }
    }
}
