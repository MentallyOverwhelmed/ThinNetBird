//! The local resolver of the DNS, for the peers of the network.
//!
//! The official client runs a resolver in the address of the peer of the
//! overlay (`100.x.x.x`) and points the `resolv.conf` of the host to it.
//! The resolver forwards the queries to the servers of the network, which
//! are the ones that know the names of the peers.
//!
//! The queries are forwarded as they come: the message is not parsed, only
//! the transaction id is looked at, so the answer of the server goes back
//! to the one that asked.
//!
//! The resolver listens in UDP and TCP. The port is 53 when it is free
//! (then 5053, then a random one) and, when it is not, a `DNAT` of the
//! output sends the traffic of the port 53 of the address of the peer to
//! the port of the resolver, as the official client does
//! (`service_listener.go`): the `resolv.conf` of the host always says 53.
//!
//! The DNS of the host is not always a plain file: the system may own it
//! with systemd-resolved, NetworkManager or resolvconf. The manager is
//! detected once and used, the same way the official client does
//! (`host_unix.go`).

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::proc::{Command, Stdio};
use crate::thread::Places;

/// The port of the DNS.
const DNS_PORT: u16 = 53;
/// The port that the official client uses before a random one.
const CUSTOM_DNS_PORT: u16 = 5053;
/// The number of random ports that are tried before giving up.
const RANDOM_PORT_ATTEMPTS: u32 = 5;
/// The time that a query waits for the answer of the server.
const TIMEOUT: Duration = Duration::from_secs(5);

/// A group of name servers, with the domains whose queries go to them.
///
/// The network tells which names are in its own domain (the ones of the
/// peers) and which servers answer them: the queries of those names do
/// not go to the resolver of the internet. A group marked as `primary` is
/// the one that answers the rest (the root zone of the official client).
#[derive(Clone, PartialEq)]
pub struct Group {
    /// The domains, with the dot at the front (".netbird.selfhosted").
    pub domains: Vec<String>,
    /// The servers of the group.
    pub servers: Vec<SocketAddr>,
    /// Whether the group answers every name (the root zone).
    pub primary: bool,
    /// Whether the domains of the group are search domains of the host.
    pub search_enabled: bool,
    /// Whether a domain of the group also matches its subdomains. The
    /// upstream resolvers of the network match the subdomains; the domains of
    /// a routed network do not, unless the domain is written as a wildcard
    /// (`*.example.com`), the way the official forwarder matches them
    /// (`getMatchingEntries` in `dnsfwd/forwarder.go`).
    pub match_subdomains: bool,
}

/// The resolver of the DNS.
pub struct Resolver {
    /// The socket that listens in the address of the peer of the overlay.
    socket: UdpSocket,
    /// The listener of the same address and port, for the queries in TCP.
    tcp: TcpListener,
    /// The groups of servers of the network, with their domains. They change
    /// with the updates of the map of the network.
    groups: Mutex<Vec<Group>>,
    /// The servers of the network, to where the queries that do not match
    /// any domain go.
    upstreams: Mutex<Vec<SocketAddr>>,
    /// The sink of the names the resolver answered, for the routes defined by
    /// domains: the client adds the addresses of the answer to the peer that
    /// owns the domain, the way the `DnsInterceptor` of the official client
    /// does (`client/internal/routemanager/dnsinterceptor`). It is `None` when
    /// no route of domains is served.
    observer: Mutex<Option<std::sync::mpsc::Sender<Resolution>>>,
    /// The places for the queries that wait for a server.
    queries: Places,
    /// The places for the connections in TCP.
    connections: Places,
    /// Whether the resolver has to stop.
    stop: Arc<AtomicBool>,
}

/// How many queries and how many connections are served at a time.
const MAX_QUERIES: usize = 64;
/// How many answers the forwarder remembers.
const MAX_CACHED: usize = 1024;
/// How many addresses a set of a route remembers at once.
const MAX_SET_ADDRESSES: usize = 256;
/// How long an address stays in a set without being resolved again.
const SET_ENTRY_TTL: Duration = Duration::from_secs(300);

/// The addresses of a domain set, with the last time each one was resolved,
/// so the set stays bounded and drops stale entries when it is updated.
#[derive(Default)]
struct SetEntries {
    addrs: Vec<(IpAddr, Instant)>,
}

impl SetEntries {
    fn prune(&mut self, now: Instant) {
        self.addrs
            .retain(|(_, at)| now.saturating_duration_since(*at) < SET_ENTRY_TTL);
    }

    fn active(&self, now: Instant) -> Vec<IpAddr> {
        self.addrs
            .iter()
            .filter(|(_, at)| now.saturating_duration_since(*at) < SET_ENTRY_TTL)
            .map(|(a, _)| *a)
            .collect()
    }

    /// Adds the addresses of an answer and tells whether the set changed
    /// (new addresses, expired ones or the cap evicting the oldest).
    fn remember(&mut self, addrs: &[IpAddr], now: Instant) -> bool {
        let before: Vec<IpAddr> = self.addrs.iter().map(|(a, _)| *a).collect();
        self.prune(now);
        for addr in addrs {
            match self.addrs.iter_mut().find(|(a, _)| a == addr) {
                Some((_, at)) => *at = now,
                None => self.addrs.push((*addr, now)),
            }
        }
        if self.addrs.len() > MAX_SET_ADDRESSES {
            self.addrs.sort_by_key(|(_, at)| *at);
            let excess = self.addrs.len() - MAX_SET_ADDRESSES;
            self.addrs.drain(..excess);
        }
        let after: Vec<IpAddr> = self.addrs.iter().map(|(a, _)| *a).collect();
        after != before
    }
}

/// Records the addresses of an answer in a set and gives the active list when
/// it changed, so the firewall is only updated when needed.
fn remember_set(
    sets: &mut HashMap<String, SetEntries>,
    set: &str,
    addrs: &[IpAddr],
    now: Instant,
) -> Option<Vec<IpAddr>> {
    let entry = sets.entry(set.to_string()).or_default();
    entry.remember(addrs, now).then(|| entry.active(now))
}

/// The name of a query and the addresses of its answer (A and AAAA), the
/// payload the resolver reports for a route defined by domains.
pub type Resolution = (String, Vec<IpAddr>);

/// The port of the DNS of the client: the first free in UDP and TCP.
///
/// The official client tries 53, then 5053, then a random free port (five
/// attempts), and the port has to be free in both protocols because the
/// resolver listens in the two (`evalListenAddress` in the official
/// `service_listener.go`). A port that is not 53 needs the `DNAT` of the
/// output, which `ResolvConf::setup` installs.
pub fn select_port(local: Ipv4Addr) -> io::Result<u16> {
    for port in [DNS_PORT, CUSTOM_DNS_PORT] {
        if port_is_free(local, port) {
            return Ok(port);
        }
    }
    for _ in 0..RANDOM_PORT_ATTEMPTS {
        let probe = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0)))?;
        let port = probe.local_addr()?.port();
        drop(probe);
        if port_is_free(local, port) {
            return Ok(port);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "no port free for the DNS in UDP and TCP",
    ))
}

/// Whether the port can be bound in UDP and TCP at the same time.
fn port_is_free(local: Ipv4Addr, port: u16) -> bool {
    let addr = SocketAddr::new(IpAddr::V4(local), port);
    let udp = match UdpSocket::bind(addr) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let tcp = match TcpListener::bind(addr) {
        Ok(s) => s,
        Err(_) => return false,
    };
    drop(udp);
    drop(tcp);
    true
}

/// Binds the UDP socket and the TCP listener in the same port.
///
/// With a port of 0 the kernel picks it: the two sockets have to end in
/// the same port, so the port of the first one is used for the second.
fn bind_both(local: Ipv4Addr, port: u16) -> io::Result<(UdpSocket, TcpListener)> {
    let addr = SocketAddr::new(IpAddr::V4(local), port);
    if port != 0 {
        let udp = UdpSocket::bind(addr)?;
        let tcp = TcpListener::bind(addr)?;
        return Ok((udp, tcp));
    }
    for _ in 0..10 {
        let udp = UdpSocket::bind(addr)?;
        let picked = udp.local_addr()?.port();
        let tcp_addr = SocketAddr::new(IpAddr::V4(local), picked);
        if let Ok(tcp) = TcpListener::bind(tcp_addr) {
            return Ok((udp, tcp));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "no port free for the DNS in UDP and TCP",
    ))
}

impl Resolver {
    /// Starts the resolver in the address of the peer of the overlay.
    ///
    /// The address is the one of the interface of the tunnel, so the peers
    /// reach it through the tunnel.
    pub fn start(
        local: Ipv4Addr,
        upstreams: Vec<IpAddr>,
        stop: Arc<AtomicBool>,
    ) -> io::Result<Arc<Resolver>> {
        Self::start_with_port(local, DNS_PORT, upstreams, stop)
    }

    /// The same, in a port of our own: the tests do not need the root.
    pub fn start_with_port(
        local: Ipv4Addr,
        port: u16,
        upstreams: Vec<IpAddr>,
        stop: Arc<AtomicBool>,
    ) -> io::Result<Arc<Resolver>> {
        let upstreams: Vec<SocketAddr> = upstreams
            .into_iter()
            .map(|ip| SocketAddr::new(ip, DNS_PORT))
            .collect();
        Self::start_with_sockets(local, port, upstreams, stop)
    }

    /// The same, with the servers of the network already with their port.
    pub fn start_with_sockets(
        local: Ipv4Addr,
        port: u16,
        upstreams: Vec<SocketAddr>,
        stop: Arc<AtomicBool>,
    ) -> io::Result<Arc<Resolver>> {
        Self::start_with_groups(local, port, Vec::new(), upstreams, stop)
    }

    /// The same, with the groups of servers and their domains.
    pub fn start_with_groups(
        local: Ipv4Addr,
        port: u16,
        groups: Vec<Group>,
        upstreams: Vec<SocketAddr>,
        stop: Arc<AtomicBool>,
    ) -> io::Result<Arc<Resolver>> {
        let (socket, tcp) = bind_both(local, port)?;
        socket.set_read_timeout(Some(Duration::from_millis(500)))?;
        let resolver = Arc::new(Resolver {
            queries: Places::new(MAX_QUERIES),
            connections: Places::new(MAX_QUERIES),
            socket,
            tcp,
            groups: Mutex::new(groups),
            upstreams: Mutex::new(upstreams),
            observer: Mutex::new(None),
            stop,
        });
        let worker = Arc::clone(&resolver);
        crate::thread::spawn_named("tnb-dns", move || worker.run());
        let tcp_worker = Arc::clone(&resolver);
        crate::thread::spawn_named("tnb-dnstcp", move || tcp_worker.run_tcp());
        Ok(resolver)
    }

    /// The socket, for the tests.
    pub fn local_port(&self) -> u16 {
        self.socket.local_addr().map(|a| a.port()).unwrap_or(0)
    }

    /// Sets the sink of the answers, so the routes defined by domains can add
    /// the addresses of a name to the peer that owns the domain.
    pub fn set_observer(&self, sink: std::sync::mpsc::Sender<Resolution>) {
        if let Ok(mut o) = self.observer.lock() {
            *o = Some(sink);
        }
    }

    /// Reports the name and the addresses of an answer to the sink, when there
    /// is one. Only the answers with addresses (A or AAAA) are reported: a
    /// refusal or a NODATA carries nothing to route.
    fn report(&self, query: &[u8], answer: &[u8]) {
        let sink = match self.observer.lock() {
            Ok(o) => o.clone(),
            Err(_) => None,
        };
        let sink = match sink {
            Some(s) => s,
            None => return,
        };
        let name = match qname(query) {
            Some(n) => n.to_ascii_lowercase(),
            None => return,
        };
        let ips = answer_ips(answer);
        if crate::debug::on("DOMAINS") {
            eprintln!("  dns-report: {} -> {:?}", name, ips);
        }
        if !ips.is_empty() {
            let _ = sink.send((name, ips));
        }
    }

    /// Replaces the groups and the servers with those of a new map of the
    /// network: the management server may change the DNS while the client is
    /// connected, and the resolver has to follow it without restarting.
    pub fn update(&self, groups: Vec<Group>, upstreams: Vec<SocketAddr>) {
        if let Ok(mut g) = self.groups.lock() {
            *g = groups;
        }
        if let Ok(mut u) = self.upstreams.lock() {
            *u = upstreams;
        }
    }

    /// The loop of the resolver: it reads the queries and sends the
    /// answers back.
    ///
    /// Every query is forwarded on a socket of its own, so the answer of the
    /// server can never be taken for another query of a client (the resolver
    /// listens in the port of the overlay and the server may answer in the
    /// same one).
    fn run(self: Arc<Self>) {
        let mut buf = [0u8; 4096];
        while !self.stop.load(Ordering::Relaxed) {
            let (n, from) = match self.socket.recv_from(&mut buf) {
                Ok(v) => v,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(ref e) if e.kind() == io::ErrorKind::TimedOut => continue,
                Err(_) => continue,
            };
            if n < 12 {
                continue;
            }
            let query = buf[..n].to_vec();
            let id: [u8; 2] = [query[0], query[1]];
            // The query goes to the servers of the group of its domain,
            // and the answer comes back to the one that asked.
            let upstreams = self.servers_for(&query);
            let worker = Arc::clone(&self);
            self.queries.spawn("tnb-dnsq", move || {
                let any: SocketAddr = SocketAddr::from(([0, 0, 0, 0], 0));
                if let Ok(socket) = UdpSocket::bind(any) {
                    if let Some(answer) = forward(&socket, &query, &upstreams, from, id) {
                        // The names of the domains of the routed networks are
                        // reported, so the traffic to their addresses goes to
                        // the peer that owns the domain.
                        worker.report(&query, &answer);
                        let _ = socket.send_to(&answer, from);
                    }
                }
            });
        }
    }

    /// The loop of the resolver in TCP: it accepts the connections and
    /// answers each one in a thread of its own.
    ///
    /// The queries in TCP come with the size of the message at the front
    /// (two bytes); the answer goes back the same way.
    fn run_tcp(self: Arc<Self>) {
        if self.tcp.set_nonblocking(true).is_err() {
            return;
        }
        while !self.stop.load(Ordering::Relaxed) {
            match self.tcp.accept() {
                Ok((stream, _)) => {
                    let worker = Arc::clone(&self);
                    self.connections.spawn("tnb-dnstcpq", move || worker.serve_tcp(stream));
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(200));
                }
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        }
    }

    /// Answers one query in TCP, forwarding it over UDP as the rest.
    fn serve_tcp(&self, mut stream: TcpStream) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let mut len_buf = [0u8; 2];
        if stream.read_exact(&mut len_buf).is_err() {
            return;
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if len < 12 || len > 4096 {
            return;
        }
        let mut query = vec![0u8; len];
        if stream.read_exact(&mut query).is_err() {
            return;
        }
        let id = [query[0], query[1]];
        let upstreams = self.servers_for(&query);
        let any: SocketAddr = SocketAddr::from(([0, 0, 0, 0], 0));
        let answer = match UdpSocket::bind(any) {
            Ok(socket) => forward(&socket, &query, &upstreams, any, id),
            Err(_) => None,
        };
        if let Some(answer) = answer {
            self.report(&query, &answer);
            let mut out = Vec::with_capacity(2 + answer.len());
            out.extend_from_slice(&(answer.len() as u16).to_be_bytes());
            out.extend_from_slice(&answer);
            let _ = stream.write_all(&out);
        }
    }
}

/// The servers that answer the query.
///
/// The group of the domain of the name wins; then the primary group (the
/// root zone, which the official client checks after the domains); and, when
/// there is neither, the servers of the network.
impl Resolver {
    fn servers_for(&self, query: &[u8]) -> Vec<SocketAddr> {
        let groups = match self.groups.lock() {
            Ok(g) => g,
            Err(_) => return self.upstreams.lock().map(|u| u.clone()).unwrap_or_default(),
        };
        if let Some(name) = qname(query) {
            let name = name.to_ascii_lowercase();
            for g in groups.iter() {
                if g.primary || g.servers.is_empty() {
                    continue;
                }
                for d in &g.domains {
                    if domain_matches(d, &name, g.match_subdomains) {
                        return g.servers.clone();
                    }
                }
            }
        }
        // The primary group answers every other name.
        let primary: Vec<SocketAddr> = groups
            .iter()
            .filter(|g| g.primary)
            .flat_map(|g| g.servers.clone())
            .collect();
        if !primary.is_empty() {
            return primary;
        }
        drop(groups);
        self.upstreams.lock().map(|u| u.clone()).unwrap_or_default()
    }
}

/// Whether a domain of a group matches a name.
///
/// The dot at the front and the dot at the end are dropped before the match.
/// A domain written as a wildcard (`*.example.com`) matches its base and every
/// subdomain; a plain domain matches only itself, unless the group asks for
/// the subdomains too, which is what the upstream resolvers of the network do.
pub(crate) fn domain_matches(pattern: &str, name: &str, match_subdomains: bool) -> bool {
    let trimmed = pattern.trim_start_matches('.');
    let wildcard = trimmed.starts_with("*.");
    let base = trimmed
        .trim_start_matches("*.")
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if base.is_empty() {
        return false;
    }
    if wildcard || match_subdomains {
        name == base || name.ends_with(&format!(".{}", base))
    } else {
        name == base
    }
}

/// The name that the query asks for.
///
/// The name is in the message of the DNS, starting in the byte 12, with
/// the labels separated by dots and the end in a zero.
fn qname(query: &[u8]) -> Option<String> {
    if query.len() < 13 {
        return None;
    }
    let mut name = String::new();
    let mut i = 12;
    while i < query.len() {
        let len = query[i] as usize;
        if len == 0 {
            break;
        }
        if len > 63 || i + 1 + len > query.len() {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(&query[i + 1..i + 1 + len]));
        i += 1 + len;
    }
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

/// Sends the query to the servers of the network and waits for the answer.
///
/// The first server that answers wins, and the answer goes back to the
/// client with the id of the query.
fn forward(
    socket: &UdpSocket,
    query: &[u8],
    upstreams: &[SocketAddr],
    client: SocketAddr,
    id: [u8; 2],
) -> Option<Vec<u8>> {
    let _ = client;
    let mut buf = [0u8; 4096];
    for up in upstreams {
        if socket.send_to(query, up).is_err() {
            continue;
        }
        // The answer of the server has the same id, so the socket can be
        // shared by the queries.
        let deadline = std::time::Instant::now() + TIMEOUT;
        while std::time::Instant::now() < deadline {
            socket
                .set_read_timeout(Some(Duration::from_millis(200)))
                .ok()?;
            match socket.recv_from(&mut buf) {
                Ok((n, from)) if from.ip() == up.ip() => {
                    if n >= 2 && buf[0] == id[0] && buf[1] == id[1] {
                        return Some(buf[..n].to_vec());
                    }
                }
                Ok(_) => continue,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(ref e) if e.kind() == io::ErrorKind::TimedOut => break,
                Err(_) => break,
            }
        }
    }
    // The server did not answer: the client gets a failure with its question.
    let qend = question(query).map(|(_, _, qend)| qend).unwrap_or(12);
    Some(build_response(query, qend, RCODE_SERVFAIL))
}

/// The port that the clients of a routed domain send their queries to (the
/// `ForwarderClientPort` of the official, `dns/dns.go`).
pub const FORWARDER_CLIENT_PORT: u16 = 5353;

/// The port that the forwarder of a routing peer really listens on (the
/// `ForwarderServerPort` of the official). The traffic of the port 5353 that
/// arrives to the peer is redirected here by the firewall. `NB_DNS_FORWARDER_PORT`
/// overrides it, the way the official manager does (`dnsfwd/manager.go`).
pub const FORWARDER_SERVER_PORT: u16 = 22054;

/// The port of the forwarder, with the override of the environment.
pub fn forwarder_server_port() -> u16 {
    match std::env::var("NB_DNS_FORWARDER_PORT") {
        Ok(value) => value
            .parse::<u16>()
            .ok()
            .filter(|port| *port > 0)
            .unwrap_or(FORWARDER_SERVER_PORT),
        Err(_) => FORWARDER_SERVER_PORT,
    }
}

/// A domain that the forwarder serves, with the nft set of the addresses it
/// resolves to. The official pairs a domain with the `Set` of its route
/// (`dnsfwd.ForwarderEntry`); the forwarder fills that set as it answers, so
/// the NAT and the ACLs of the route, which read the set, follow the name.
#[derive(Clone, PartialEq)]
pub struct ForwarderEntry {
    /// The domains of one route, lowercased and without the trailing dot.
    pub domains: Vec<String>,
    /// The name of the nft set of the addresses of those domains.
    pub set_name: String,
}

/// The forwarder of the domains of the routed networks (the `dnsfwd` of the
/// official client, `client/internal/dnsfwd`).
///
/// A routing peer that serves a route defined by *domains* resolves those
/// names for the other peers: the peers send the queries of the domain to the
/// overlay address of the routing peer, at the `FORWARDER_CLIENT_PORT`, and
/// the firewall redirects them to the `FORWARDER_SERVER_PORT` where this
/// forwarder listens. Only the domains of the routes are answered: anything
/// else gets a `REFUSED`, so a query of a name that this peer does not own is
/// never forwarded (and never poisons the name with a wrong answer).
pub struct Forwarder {
    /// The socket that listens in the address of the peer of the overlay.
    socket: UdpSocket,
    /// The listener of the same address and port, for the queries in TCP.
    tcp: TcpListener,
    /// The domains of the routes that this peer serves, with the set of the
    /// addresses of each route.
    entries: Mutex<Vec<ForwarderEntry>>,
    /// The servers of the network where the queries are resolved.
    upstreams: Mutex<Vec<SocketAddr>>,
    /// The last answer of the upstream for a name, to answer a query when the
    /// upstream fails (the `cache` of the official forwarder).
    cache: Mutex<HashMap<(String, u16), Vec<u8>>>,
    /// The addresses that each set of a route holds, so the set is written whole
    /// and rebuilt after the table of the router is replaced.
    sets: Mutex<HashMap<String, SetEntries>>,
    /// Serializes the writes of the sets to the firewall without holding the
    /// sets lock while nft or iptables run.
    updates: Mutex<()>,
    /// The places for the queries that wait for a server.
    queries: Places,
    /// The places for the connections in TCP.
    connections: Places,
    /// Whether the forwarder has to stop.
    stop: Arc<AtomicBool>,
}

impl Forwarder {
    /// Starts the forwarder in the address of the peer of the overlay, in the
    /// port that the official uses for it.
    pub fn start(
        local: Ipv4Addr,
        entries: Vec<ForwarderEntry>,
        upstreams: Vec<SocketAddr>,
        stop: Arc<AtomicBool>,
    ) -> io::Result<Arc<Forwarder>> {
        let (socket, tcp) = bind_both(local, forwarder_server_port())?;
        socket.set_read_timeout(Some(Duration::from_millis(500)))?;
        let forwarder = Arc::new(Forwarder {
            queries: Places::new(MAX_QUERIES),
            connections: Places::new(MAX_QUERIES),
            socket,
            tcp,
            entries: Mutex::new(normalize_entries(entries)),
            upstreams: Mutex::new(upstreams),
            cache: Mutex::new(HashMap::new()),
            sets: Mutex::new(HashMap::new()),
            updates: Mutex::new(()),
            stop,
        });
        let worker = Arc::clone(&forwarder);
        crate::thread::spawn_named("tnb-fwd", move || worker.run());
        let tcp_worker = Arc::clone(&forwarder);
        crate::thread::spawn_named("tnb-fwdtcp", move || tcp_worker.run_tcp());
        Ok(forwarder)
    }

    /// Replaces the domains served with those of a new map of the network.
    pub fn update(&self, entries: Vec<ForwarderEntry>) {
        if let Ok(mut e) = self.entries.lock() {
            *e = normalize_entries(entries);
        }
        if let Ok(mut c) = self.cache.lock() {
            c.clear();
        }
    }

    /// Writes the remembered addresses of every set into the table of the
    /// router. The table is replaced on every update of the map, which empties
    /// the sets; they are filled again from what the forwarder already
    /// resolved.
    pub fn replay_sets(&self) {
        let _updates = match self.updates.lock() {
            Ok(guard) => guard,
            Err(_) => return,
        };
        let now = Instant::now();
        let snapshot: Vec<(String, Vec<IpAddr>)> = {
            let mut sets = match self.sets.lock() {
                Ok(sets) => sets,
                Err(_) => return,
            };
            sets.retain(|_, entry| {
                entry.prune(now);
                !entry.addrs.is_empty()
            });
            sets.iter()
                .map(|(set, entry)| (set.clone(), entry.active(now)))
                .filter(|(_, addrs)| !addrs.is_empty())
                .collect()
        };
        for (set, addrs) in snapshot {
            crate::firewall::update_domain_set(&set, &addrs);
        }
    }

    /// The loop of the forwarder: it reads the queries and sends the answers
    /// back.
    fn run(self: Arc<Self>) {
        let mut buf = [0u8; 4096];
        while !self.stop.load(Ordering::Relaxed) {
            let (n, from) = match self.socket.recv_from(&mut buf) {
                Ok(v) => v,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(ref e) if e.kind() == io::ErrorKind::TimedOut => continue,
                Err(_) => continue,
            };
            if n < 12 {
                continue;
            }
            let query = buf[..n].to_vec();
            let worker = Arc::clone(&self);
            self.queries.spawn("tnb-fwdq", move || {
                let answer = worker.answer(&query);
                let _ = worker.socket.send_to(&answer, from);
            });
        }
    }

    /// The loop of the forwarder in TCP: it accepts the connections and
    /// answers each one in a thread of its own.
    fn run_tcp(self: Arc<Self>) {
        if self.tcp.set_nonblocking(true).is_err() {
            return;
        }
        while !self.stop.load(Ordering::Relaxed) {
            match self.tcp.accept() {
                Ok((stream, _)) => {
                    let worker = Arc::clone(&self);
                    self.connections.spawn("tnb-fwdtcpq", move || worker.serve_tcp(stream));
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(200));
                }
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(200));
                }
            }
        }
    }

    /// Answers one query in TCP, forwarding it over UDP as the rest.
    fn serve_tcp(&self, mut stream: TcpStream) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let mut len_buf = [0u8; 2];
        if stream.read_exact(&mut len_buf).is_err() {
            return;
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if len < 12 || len > 4096 {
            return;
        }
        let mut query = vec![0u8; len];
        if stream.read_exact(&mut query).is_err() {
            return;
        }
        let answer = self.answer(&query);
        let mut out = Vec::with_capacity(2 + answer.len());
        out.extend_from_slice(&(answer.len() as u16).to_be_bytes());
        out.extend_from_slice(&answer);
        let _ = stream.write_all(&out);
    }

    /// The answer of a query: a refusal when the domain is not one of ours, a
    /// resolved answer when it is, and the errors of the official forwarder
    /// otherwise.
    fn answer(&self, query: &[u8]) -> Vec<u8> {
        let (name, qtype, qend) = match question(query) {
            Some(v) => v,
            None => return build_response(query, query.len(), RCODE_SERVFAIL),
        };
        if !self.serves(&name) {
            return build_response(query, qend, RCODE_REFUSED);
        }
        match qtype {
            // A/AAAA and the record types the official resolves.
            QTYPE_A | QTYPE_NS | QTYPE_CNAME | QTYPE_PTR | QTYPE_MX | QTYPE_TXT | QTYPE_AAAA
            | QTYPE_SRV => {
                if let Some(mut answer) = self.forward(query) {
                    // The official rebuilds the answer with its own TTL.
                    patch_ttl(&mut answer, FORWARDER_TTL);
                    // The addresses of the answer go to the set of the route,
                    // which the NAT and the ACLs of the route read.
                    self.remember(&name, &answer);
                    if let Ok(mut cache) = self.cache.lock() {
                        // A route of a wildcard serves any number of names.
                        if cache.len() >= MAX_CACHED {
                            cache.clear();
                        }
                        cache.insert((name, qtype), answer.clone());
                    }
                    return answer;
                }
                if let Ok(cache) = self.cache.lock() {
                    if let Some(cached) = cache.get(&(name.clone(), qtype)) {
                        if let Some(answer) =
                            cached_response(query, qend, &name, qtype, cached)
                        {
                            return answer;
                        }
                    }
                }
                build_response(query, qend, RCODE_SERVFAIL)
            }
            // The domain is ours, but the type is not one we resolve: the
            // official answers an empty NOERROR (a NODATA) instead of letting
            // the name fall through and be poisoned with an NXDOMAIN.
            _ => build_response(query, qend, RCODE_NOERROR),
        }
    }

    /// Whether a name is one of the domains of the routes that this peer
    /// serves.
    fn serves(&self, name: &str) -> bool {
        self.matching_set(name).is_some()
    }

    /// The set of the route a name belongs to, when the name is one of the
    /// domains of a route that this peer serves.
    fn matching_set(&self, name: &str) -> Option<String> {
        let entries = self.entries.lock().ok()?;
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        for entry in entries.iter() {
            if entry.domains.iter().any(|d| domain_matches(d, &name, false)) {
                return Some(entry.set_name.clone());
            }
        }
        None
    }

    /// Records the addresses of an answer in the set of the route the name
    /// belongs to, so the NAT and the ACLs of the route cover them.
    fn remember(&self, name: &str, answer: &[u8]) {
        let set = match self.matching_set(name) {
            Some(set) => set,
            None => return,
        };
        let addrs = answer_ips(answer);
        if addrs.is_empty() {
            return;
        }
        // The set is written whole, so it remembers what it already holds and
        // a name that resolves again does not drop the addresses of another
        // name of the same route (a wildcard route serves many).
        let changed = {
            let mut sets = match self.sets.lock() {
                Ok(sets) => sets,
                Err(_) => return,
            };
            remember_set(&mut sets, &set, &addrs, Instant::now())
        };
        if changed.is_none() {
            return;
        }
        // The lock is dropped before the firewall runs; the update lock keeps
        // the writes in order with the freshest list of the set.
        let _updates = match self.updates.lock() {
            Ok(guard) => guard,
            Err(_) => return,
        };
        let all = match self.sets.lock() {
            Ok(sets) => sets
                .get(&set)
                .map(|entry| entry.active(Instant::now()))
                .unwrap_or_default(),
            Err(_) => return,
        };
        crate::firewall::update_domain_set(&set, &all);
    }

    /// Sends the query to the servers of the network and waits for the answer,
    /// which is given back as it comes.
    fn forward(&self, query: &[u8]) -> Option<Vec<u8>> {
        let upstreams = self.upstreams.lock().ok()?.clone();
        let socket = UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0))).ok()?;
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .ok()?;
        let mut buf = [0u8; 4096];
        let id = [query[0], query[1]];
        for up in upstreams {
            if socket.send_to(query, up).is_err() {
                continue;
            }
            let deadline = std::time::Instant::now() + TIMEOUT;
            while std::time::Instant::now() < deadline {
                match socket.recv_from(&mut buf) {
                    Ok((n, from)) if from.ip() == up.ip() => {
                        if n >= 12 && buf[0] == id[0] && buf[1] == id[1] {
                            return Some(buf[..n].to_vec());
                        }
                    }
                    Ok(_) => continue,
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(ref e) if e.kind() == io::ErrorKind::TimedOut => break,
                    Err(_) => break,
                }
            }
        }
        None
    }
}

/// The response codes that the forwarder uses.
const RCODE_NOERROR: u8 = 0;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_REFUSED: u8 = 5;

/// The types of the queries that the forwarder resolves (the list of the
/// official, `dnsfwd/forwarder.go:316-320`).
const QTYPE_A: u16 = 1;
const QTYPE_NS: u16 = 2;
const QTYPE_CNAME: u16 = 5;
const QTYPE_PTR: u16 = 12;
const QTYPE_MX: u16 = 15;
const QTYPE_TXT: u16 = 16;
const QTYPE_AAAA: u16 = 28;
const QTYPE_SRV: u16 = 33;

/// The entries, with the domains normalized so the match of a name is a plain
/// comparison.
fn normalize_entries(entries: Vec<ForwarderEntry>) -> Vec<ForwarderEntry> {
    entries
        .into_iter()
        .map(|e| ForwarderEntry {
            domains: normalize_domains(&e.domains),
            set_name: e.set_name,
        })
        .filter(|e| !e.domains.is_empty())
        .collect()
}

/// The addresses of the records of an answer (A and AAAA), which are the ones
/// the set of a route of domains holds.
fn answer_ips(answer: &[u8]) -> Vec<IpAddr> {
    let mut out = Vec::new();
    if answer.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([answer[4], answer[5]]) as usize;
    let an = u16::from_be_bytes([answer[6], answer[7]]) as usize;
    let mut i = 12;
    for _ in 0..qd {
        i = match skip_name(answer, i) {
            Some(n) => n + 4,
            None => return out,
        };
    }
    for _ in 0..an {
        i = match skip_name(answer, i) {
            Some(n) => n,
            None => return out,
        };
        if i + 10 > answer.len() {
            return out;
        }
        let rtype = u16::from_be_bytes([answer[i], answer[i + 1]]);
        let rdlen = u16::from_be_bytes([answer[i + 8], answer[i + 9]]) as usize;
        let rd = i + 10;
        if rd + rdlen > answer.len() {
            return out;
        }
        match (rtype, rdlen) {
            (1, 4) => {
                let mut b = [0u8; 4];
                b.copy_from_slice(&answer[rd..rd + 4]);
                out.push(IpAddr::from(b));
            }
            (28, 16) => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&answer[rd..rd + 16]);
                out.push(IpAddr::from(b));
            }
            _ => {}
        }
        i = rd + rdlen;
    }
    out
}

/// The domains, lowercased and without the dot at the end, so the match of a
/// name is a plain comparison.
fn normalize_domains(domains: &[String]) -> Vec<String> {
    domains
        .iter()
        .filter_map(|d| {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            if d.is_empty() {
                None
            } else {
                Some(d)
            }
        })
        .collect()
}

/// The name, the type and the end of the question of a query.
///
/// The question is the name (from the byte 12, with the labels separated by
/// dots and the end in a zero), two bytes of the type and two of the class.
fn question(query: &[u8]) -> Option<(String, u16, usize)> {
    let name = qname(query)?;
    let mut i = 12;
    while i < query.len() {
        let len = query[i] as usize;
        if len == 0 {
            break;
        }
        if len > 63 || i + 1 + len > query.len() {
            return None;
        }
        i += 1 + len;
    }
    // `i` is the zero that ends the name.
    let qend = i + 5;
    if qend > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[i + 1], query[i + 2]]);
    Some((name, qtype, qend))
}

/// Builds a response that only carries the header and the question, with the
/// given response code.
fn build_response(query: &[u8], qend: usize, rcode: u8) -> Vec<u8> {
    let qend = qend.min(query.len());
    let mut out = vec![0u8; qend.max(12)];
    out[..qend].copy_from_slice(&query[..qend]);
    // The query is answered: the `QR` bit is set, the `RD` of the query is
    // echoed and the server is able to recurse (`RA`).
    out[2] = 0x80 | (query[2] & 0x01);
    out[3] = 0x80 | (rcode & 0x0f);
    // One question, no answers.
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[6..8].copy_from_slice(&0u16.to_be_bytes());
    out[8..10].copy_from_slice(&0u16.to_be_bytes());
    out[10..12].copy_from_slice(&0u16.to_be_bytes());
    out
}

/// A cached answer for a query, when its question matches; the transaction id
/// is replaced with the one of the query.
fn cached_response(
    query: &[u8],
    qend: usize,
    name: &str,
    qtype: u16,
    cached: &[u8],
) -> Option<Vec<u8>> {
    let (cached_name, cached_qtype, cached_qend) = question(cached)?;
    if cached_qtype != qtype || !cached_name.eq_ignore_ascii_case(name) {
        return None;
    }
    if query.get(qend.checked_sub(2)?..qend) != cached.get(cached_qend.checked_sub(2)?..cached_qend)
    {
        return None;
    }
    let mut answer = cached.to_vec();
    answer[..2].copy_from_slice(query.get(..2)?);
    Some(answer)
}

/// The TTL that the forwarder gives to the records it answers (the `dnsTTL`
/// of the official, `dnsfwd/manager.go`).
const FORWARDER_TTL: u32 = 60;

/// Sets the TTL of every answer of a response, the way the official forwarder
/// rebuilds its answers with its own TTL (`resutil.IPsToRRs(..., f.ttl)`).
fn patch_ttl(response: &mut [u8], ttl: u32) {
    if response.len() < 12 {
        return;
    }
    let qd = u16::from_be_bytes([response[4], response[5]]) as usize;
    let an = u16::from_be_bytes([response[6], response[7]]) as usize;
    let mut i = 12;
    for _ in 0..qd {
        i = match skip_name(response, i) {
            Some(n) => n + 4,
            None => return,
        };
    }
    for _ in 0..an {
        i = match skip_name(response, i) {
            Some(n) => n,
            None => return,
        };
        if i + 10 > response.len() {
            return;
        }
        let rdlen = u16::from_be_bytes([response[i + 8], response[i + 9]]) as usize;
        response[i + 4..i + 8].copy_from_slice(&ttl.to_be_bytes());
        i += 10 + rdlen;
    }
}

/// The offset just after the name that starts in `start`: the labels until the
/// zero, or the two bytes of a compression pointer.
fn skip_name(msg: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    while i < msg.len() {
        let len = msg[i];
        if len == 0 {
            return Some(i + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Some(i + 2);
        }
        if len > 63 {
            return None;
        }
        i += 1 + len as usize;
    }
    None
}

/// The name servers of the host, read from its `resolv.conf`.
///
/// The official forwarder resolves through the resolver of the host
/// (`net.DefaultResolver`), which is the `resolv.conf`; the same file is read
/// here so the domains of a route are resolved the way the host would.
pub fn host_nameservers() -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::new();
    if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("");
            let mut parts = line.split_ascii_whitespace();
            if parts.next() != Some("nameserver") {
                continue;
            }
            if let Some(ip) = parts.next().and_then(|s| s.parse::<IpAddr>().ok()) {
                let addr = SocketAddr::new(ip, DNS_PORT);
                if !out.contains(&addr) {
                    out.push(addr);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpStream, UdpSocket};

    #[test]
    fn the_configuration_is_replaced_and_keeps_its_mode() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("tnb-resolv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("resolv.conf");
        let backup = backup_path(&path);
        std::fs::write(&path, "nameserver 192.0.2.1\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        std::fs::write(&backup, "nameserver 192.0.2.1\n").unwrap();
        let before = std::fs::metadata(&path).unwrap();

        replace_conf(&path, b"nameserver 192.0.2.2\n").unwrap();
        let after = std::fs::metadata(&path).unwrap();
        assert_ne!(after.ino(), before.ino());
        assert_eq!(after.mode(), before.mode());

        restore_conf(&path, b"nameserver 192.0.2.1\n");
        assert_eq!(std::fs::read(&path).unwrap(), b"nameserver 192.0.2.1\n");
        assert!(!backup.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The resolver forwards the query to the server of the network and
    /// gives the answer back to the one that asked.
    #[test]
    fn the_query_goes_to_the_server_and_the_answer_comes_back() {
        // The server of the network: it answers with a fixed message.
        let upstream = UdpSocket::bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        crate::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            if let Ok((n, from)) = upstream.recv_from(&mut buf) {
                let mut answer = buf[..n].to_vec();
                answer[2] = 0x81;
                answer[3] = 0x80; // a response
                let _ = upstream.send_to(&answer, from);
            }
        });

        let stop = Arc::new(AtomicBool::new(false));
        let resolver = Resolver::start_with_sockets(
            "127.0.0.1".parse().unwrap(),
            0,
            vec![upstream_addr],
            stop,
        )
        .unwrap();
        let port = resolver.local_port();

        // The client asks something.
        let client = UdpSocket::bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let mut query = vec![0x12, 0x34, 0x01, 0x00];
        query.extend_from_slice(&[0u8; 8]);
        query.extend_from_slice(&[0u8; 4]); // the question
        client
            .send_to(&query, ("127.0.0.1", port))
            .unwrap();

        client
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        let mut answer = [0u8; 1024];
        let (n, _) = client.recv_from(&mut answer).unwrap();
        assert_eq!(&answer[..2], &[0x12, 0x34]);
        assert!(n >= 12);
    }

    /// The resolver answers in UDP and TCP in a port that is not 53, which
    /// is the case that needs the `DNAT` of the output in production.
    #[test]
    fn the_resolver_answers_udp_and_tcp_out_of_the_port_53() {
        // The server of the network: it answers every query.
        let upstream = UdpSocket::bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        crate::thread::spawn(move || loop {
            let mut buf = [0u8; 1024];
            match upstream.recv_from(&mut buf) {
                Ok((n, from)) => {
                    let mut answer = buf[..n].to_vec();
                    answer[2] = 0x81;
                    answer[3] = 0x80;
                    let _ = upstream.send_to(&answer, from);
                }
                Err(_) => break,
            }
        });

        let stop = Arc::new(AtomicBool::new(false));
        let resolver =
            Resolver::start_with_sockets("127.0.0.1".parse().unwrap(), 0, vec![upstream_addr], stop)
                .unwrap();
        let port = resolver.local_port();
        assert_ne!(port, DNS_PORT, "the test runs out of the port 53");

        let mut query = vec![0x56, 0x78, 0x01, 0x00];
        query.extend_from_slice(&[0u8; 8]);
        query.extend_from_slice(&[0u8; 4]);

        // UDP.
        let client = UdpSocket::bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        client.send_to(&query, ("127.0.0.1", port)).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        let mut answer = [0u8; 1024];
        let (n, _) = client.recv_from(&mut answer).unwrap();
        assert_eq!(&answer[..2], &[0x56, 0x78]);
        assert!(n >= 12);

        // TCP.
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        let mut framed = Vec::with_capacity(2 + query.len());
        framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
        framed.extend_from_slice(&query);
        stream.write_all(&framed).unwrap();
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).unwrap();
        let n = u16::from_be_bytes(len) as usize;
        assert!(n >= 12);
        let mut answer = vec![0u8; n];
        stream.read_exact(&mut answer).unwrap();
        assert_eq!(&answer[..2], &[0x56, 0x78]);
    }

    /// The queries of the network domain go to the servers of their
    /// group, and the rest to those of the main group.
    #[test]
    fn the_queries_of_the_domain_go_to_their_group() {
            // The query of "peer.netbird.selfhosted".
            let mut query = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            for label in ["peer", "netbird", "selfhosted"] {
                query.push(label.len() as u8);
                query.extend_from_slice(label.as_bytes());
            }
            query.push(0);
            query.extend_from_slice(&[0, 1, 0, 1]);

            let group_server: SocketAddr = "127.0.0.2:53".parse().unwrap();
            let main_server: SocketAddr = "127.0.0.3:53".parse().unwrap();
            let resolver = Resolver {
                queries: Places::new(1),
                connections: Places::new(1),
                socket: UdpSocket::bind("127.0.0.1:0").unwrap(),
                tcp: TcpListener::bind("127.0.0.1:0").unwrap(),
                groups: Mutex::new(vec![Group {
                    domains: vec![".netbird.selfhosted".to_string()],
                    servers: vec![group_server],
                    primary: false,
                    search_enabled: true,
                    match_subdomains: true,
                }]),
                upstreams: Mutex::new(vec![main_server]),
                observer: Mutex::new(None),
                stop: Arc::new(AtomicBool::new(false)),
            };

            // The query of the network domain goes to its group.
            assert_eq!(
                resolver.servers_for(&query),
                vec![group_server],
                "the query of the domain goes to its group"
            );

            // The one of another name goes to the main group.
            let mut other = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            other.push(7);
            other.extend_from_slice(b"example");
            other.push(0);
            other.extend_from_slice(&[0, 1, 0, 1]);
            assert_eq!(resolver.servers_for(&other), vec![main_server]);
        }

    /// The search domains of the groups and the file are merged, without
    /// duplicates and without the dot of the end.
    #[test]
    fn the_search_domains_are_merged() {
        let groups = vec![Group {
            domains: vec![".netbird.selfhosted".to_string()],
            servers: vec!["100.64.0.1:53".parse().unwrap()],
            primary: true,
            search_enabled: true,
            match_subdomains: true,
        }];
        let original = vec!["example.com".to_string(), "netbird.selfhosted".to_string()];
        assert_eq!(
            merge_search(&groups, &original),
            vec!["netbird.selfhosted".to_string(), "example.com".to_string()]
        );
    }

    /// The forwarder of the routed domains answers the domains of its routes
    /// and refuses everything else, so a query it does not own never leaves.
    #[test]
    fn the_forwarder_serves_its_domains_and_refuses_the_rest() {
        // The server of the network: it answers with the question and one
        // answer, so a forwarded query is told apart from a built refusal.
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        crate::thread::spawn(move || loop {
            let mut buf = [0u8; 1024];
            match upstream.recv_from(&mut buf) {
                Ok((n, from)) => {
                    if n < 12 {
                        continue;
                    }
                    let mut answer = buf[..n].to_vec();
                    answer[2] = 0x81;
                    answer[3] = 0x80;
                    answer[6] = 0;
                    answer[7] = 1; // one answer
                    let _ = upstream.send_to(&answer, from);
                }
                Err(_) => break,
            }
        });

        let stop = Arc::new(AtomicBool::new(false));
        let _forwarder = Forwarder::start(
            "127.0.0.1".parse().unwrap(),
            vec![ForwarderEntry {
                domains: vec!["example.test".to_string()],
                set_name: "nb-test".to_string(),
            }],
            vec![upstream_addr],
            stop,
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(200));

        let query = |name: &str| {
            let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            for label in name.split('.') {
                q.push(label.len() as u8);
                q.extend_from_slice(label.as_bytes());
            }
            q.push(0);
            q.extend_from_slice(&[0, 1, 0, 1]);
            q
        };
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let target = ("127.0.0.1", forwarder_server_port());

        // The domain of the route is answered.
        client.send_to(&query("example.test"), target).unwrap();
        let mut buf = [0u8; 1024];
        let (n, _) = client.recv_from(&mut buf).unwrap();
        assert!(n >= 12);
        assert_eq!(buf[3] & 0x0f, RCODE_NOERROR, "the served domain is answered");

        // Another name gets a refusal.
        client.send_to(&query("other.test"), target).unwrap();
        let (n, _) = client.recv_from(&mut buf).unwrap();
        assert!(n >= 12);
        assert_eq!(buf[3] & 0x0f, RCODE_REFUSED, "the other name is refused");
    }

    /// A domain written as a wildcard matches its base and every subdomain,
    /// and a plain domain matches only itself unless the group asks for the
    /// subdomains too. This is the match of the forwarder (`matching_set`), of
    /// the resolver groups (`servers_for`) and of the routes of the client
    /// (`drain_domain_events`).
    #[test]
    fn a_wildcard_matches_its_subdomains_and_a_plain_domain_only_itself() {
        // The wildcard: the base and the subdomains, no other name.
        assert!(domain_matches("*.example.com", "example.com", false));
        assert!(domain_matches("*.example.com", "www.example.com", false));
        assert!(domain_matches("*.example.com", "a.b.example.com", false));
        assert!(!domain_matches("*.example.com", "example.org", false));
        assert!(!domain_matches("*.example.com", "notexample.com", false));
        // The leading dot of the groups of the network is dropped first.
        assert!(domain_matches(".netbird.selfhosted", "peer.netbird.selfhosted", true));
        // A plain domain only matches itself, unless the group wants the
        // subdomains (a name server group of the network).
        assert!(domain_matches("example.com", "example.com", false));
        assert!(!domain_matches("example.com", "www.example.com", false));
        assert!(domain_matches("example.com", "www.example.com", true));
    }

    fn dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut q = Vec::new();
        q.extend_from_slice(&id.to_be_bytes());
        q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0, 1]);
        q
    }

    fn test_forwarder(entries: Vec<ForwarderEntry>) -> Forwarder {
        Forwarder {
            socket: UdpSocket::bind("127.0.0.1:0").unwrap(),
            tcp: TcpListener::bind("127.0.0.1:0").unwrap(),
            entries: Mutex::new(normalize_entries(entries)),
            upstreams: Mutex::new(Vec::new()),
            cache: Mutex::new(HashMap::new()),
            sets: Mutex::new(HashMap::new()),
            updates: Mutex::new(()),
            queries: Places::new(1),
            connections: Places::new(1),
            stop: Arc::new(AtomicBool::new(false)),
        }
    }

    #[test]
    fn the_failed_forward_keeps_the_question_and_id() {
        let query = dns_query(0xbeef, "example.test", QTYPE_A);
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let answer = forward(
            &socket,
            &query,
            &[],
            "127.0.0.1:9".parse().unwrap(),
            [0xbe, 0xef],
        )
        .unwrap();
        assert_eq!(answer.len(), query.len());
        assert_eq!(&answer[..2], &[0xbe, 0xef]);
        assert_eq!(answer[3] & 0x0f, RCODE_SERVFAIL);
        assert_eq!(u16::from_be_bytes([answer[4], answer[5]]), 1);
        assert_eq!(u16::from_be_bytes([answer[6], answer[7]]), 0);
        assert_eq!(&answer[12..], &query[12..]);
    }

    #[test]
    fn the_cached_answer_gets_the_id_of_the_query() {
        let forwarder = test_forwarder(vec![ForwarderEntry {
            domains: vec!["example.test".to_string()],
            set_name: "nb-test".to_string(),
        }]);
        let old_query = dns_query(0x1111, "example.test", QTYPE_A);
        let new_query = dns_query(0x2222, "example.test", QTYPE_A);
        let mut cached = old_query.clone();
        cached[2] = 0x81;
        cached[3] = 0x80;
        cached[6..8].copy_from_slice(&1u16.to_be_bytes());
        cached.extend_from_slice(&[
            0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7,
        ]);
        forwarder
            .cache
            .lock()
            .unwrap()
            .insert(("example.test".to_string(), QTYPE_A), cached.clone());

        let answer = forwarder.answer(&new_query);
        assert_eq!(&answer[..2], &[0x22, 0x22]);
        assert_eq!(&answer[12..], &cached[12..]);

        // A cached answer whose question does not match is not served.
        let other = dns_query(0x3333, "other.test", QTYPE_A);
        let mut wrong = other.clone();
        wrong[2] = 0x81;
        wrong[3] = 0x80;
        wrong[6..8].copy_from_slice(&1u16.to_be_bytes());
        forwarder
            .cache
            .lock()
            .unwrap()
            .insert(("example.test".to_string(), QTYPE_A), wrong);
        let refused = forwarder.answer(&new_query);
        assert_eq!(&refused[..2], &[0x22, 0x22]);
        assert_eq!(refused[3] & 0x0f, RCODE_SERVFAIL);
        assert_eq!(&refused[12..], &new_query[12..]);
        assert_eq!(u16::from_be_bytes([refused[6], refused[7]]), 0);
    }

    #[test]
    fn the_domain_set_is_bounded_and_expires_entries() {
        let ip = |n: u16| IpAddr::from([10, (n >> 8) as u8, n as u8, 1]);
        let t0 = Instant::now();
        let mut set = SetEntries::default();
        for n in 0..MAX_SET_ADDRESSES as u16 + 5 {
            let at = t0 + Duration::from_secs(n as u64);
            assert!(set.remember(&[ip(n)], at));
        }
        assert_eq!(set.addrs.len(), MAX_SET_ADDRESSES);
        let now = t0 + Duration::from_secs(MAX_SET_ADDRESSES as u64 + 5);
        let active = set.active(now);
        assert_eq!(active.len(), MAX_SET_ADDRESSES);
        assert!(!active.contains(&ip(0)));
        assert!(!active.contains(&ip(4)));
        assert!(active.contains(&ip(5)));
        assert!(active.contains(&ip(MAX_SET_ADDRESSES as u16 + 4)));
        // Seeing the same address again does not change the set.
        assert!(!set.remember(&[ip(5)], now));

        // Entries not seen for the TTL are dropped on the next update.
        let later = now + SET_ENTRY_TTL + Duration::from_secs(1);
        assert!(set.active(later).is_empty());
        assert!(set.remember(&[ip(999)], later));
        assert_eq!(set.active(later), vec![ip(999)]);

        let mut sets = HashMap::new();
        assert!(remember_set(&mut sets, "nb-test", &[ip(1)], t0).is_some());
        assert!(remember_set(&mut sets, "nb-test", &[ip(1)], now).is_none());
        assert!(remember_set(&mut sets, "nb-test", &[ip(2)], now).is_some());
        assert!(remember_set(&mut sets, "nb-test", &[ip(3)], later).is_some());
        assert_eq!(sets["nb-test"].active(later), vec![ip(3)]);
    }
}

/// The `resolv.conf` of the host, with the resolver of the client.
///
/// The original file is kept, so the client can put it back when it goes
/// down. The DNS of the host may belong to systemd-resolved, to
/// NetworkManager or to resolvconf, which the official client detects and
/// uses with their own tools (`host_unix.go`): here the same tools are
/// called (`resolvectl`, `nmcli`, `resolvconf`), which is what the dbus
/// calls of the official client do in the end, without adding a library of
/// dbus to the binary.
pub struct ResolvConf {
    /// Which manager of the system owns the DNS.
    manager: Manager,
    /// The address of the resolver of the client (the peer of the overlay).
    local: Ipv4Addr,
    /// The interface of the tunnel, for the per-link managers.
    iface: String,
    /// The path of the `resolv.conf`, for the file manager.
    path: PathBuf,
    /// The original content of the file, for the file manager.
    original: Option<Vec<u8>>,
    /// The port of the redirect of the port 53, when the resolver does not
    /// listen in 53.
    dnat_port: Option<u16>,
}

/// The manager of the DNS of the system.
enum Manager {
    /// systemd-resolved, configured per link with `resolvectl`.
    Systemd,
    /// NetworkManager, configured with `nmcli`.
    NetworkManager,
    /// resolvconf, with the `resolvconf` tool.
    Resolvconf { open: bool },
    /// The plain `/etc/resolv.conf`, rewritten by us.
    File,
}

impl ResolvConf {
    /// Points the DNS of the host to the resolver of the client.
    ///
    /// The servers of the network are left as the second choice in the
    /// plain file, so the names of the internet keep working when the
    /// resolver of the client is not answering. The `dnat_port` is the
    /// port of the resolver: when it is not 53 the traffic of the port 53
    /// of the address of the peer is redirected to it.
    pub fn setup(
        path: &Path,
        iface: &str,
        local: Ipv4Addr,
        dnat_port: u16,
        groups: &[Group],
        upstreams: &[IpAddr],
    ) -> ResolvConf {
        let (manager, reason) = detect_manager(path);
        eprintln!(
            "  the DNS of the system is managed by: {} ({})",
            manager_name(&manager),
            reason
        );
        // A copy of the original file, like the official client does, so it
        // can be put back if the client dies without restoring it. A copy of
        // an earlier run (an unclean shutdown) is kept: the backup is always
        // the file before the client touched it.
        let backup = backup_path(path);
        let original = match std::fs::read(&backup) {
            Ok(b) => Some(b),
            Err(_) => match std::fs::read(path) {
                Ok(b) => {
                    if let Err(e) = replace_conf(&backup, &b) {
                        eprintln!("  the copy {} can not be written: {}", backup.display(), e);
                    }
                    Some(b)
                }
                Err(_) => None,
            },
        };
        let dnat_port = if dnat_port != DNS_PORT {
            match crate::firewall::add_output_dnat(local, dnat_port) {
                Ok(()) => {
                    eprintln!(
                        "  the DNS of the port {} of {} redirects to {}",
                        DNS_PORT, local, dnat_port
                    );
                    Some(dnat_port)
                }
                Err(e) => {
                    eprintln!(
                        "  the DNS of the port {} of {} does not redirect to {}: {}",
                        DNS_PORT, local, dnat_port, e
                    );
                    None
                }
            }
        } else {
            None
        };
        let conf = ResolvConf {
            manager,
            local,
            iface: iface.to_string(),
            path: path.to_path_buf(),
            original,
            dnat_port,
        };
        conf.apply(groups, upstreams);
        conf
    }

    /// Points the DNS of the host to the servers of a new map of the network.
    pub fn update(&self, groups: &[Group], upstreams: &[IpAddr]) {
        self.apply(groups, upstreams);
    }

    /// Puts the DNS of the host back the way it was.
    pub fn restore(&self) {
        match &self.manager {
            Manager::Systemd => {
                run("resolvectl", &["revert", self.iface.as_str()]);
                run("resolvectl", &["flush-caches"]);
            }
            Manager::NetworkManager => {
                // `device modify` changes the applied connection only: a
                // reapply puts the connection of the profile back, which is
                // what a delete of the applied connection does on dbus.
                run("nmcli", &["device", "reapply", self.iface.as_str()]);
            }
            Manager::Resolvconf { open } => {
                if *open {
                    run("resolvconf", &["-f", "-d", self.iface.as_str()]);
                } else {
                    run("resolvconf", &["-d", self.iface.as_str()]);
                }
            }
            Manager::File => self.restore_file(),
        }
    }

    /// The fields a later run needs to undo the change: the manager that owns
    /// the DNS, the interface of the tunnel and the path of the plain file.
    pub fn journal(&self) -> (&'static str, String, String) {
        let manager = match &self.manager {
            Manager::Systemd => "systemd",
            Manager::NetworkManager => "networkmanager",
            Manager::Resolvconf { open: true } => "resolvconf-open",
            Manager::Resolvconf { open: false } => "resolvconf",
            Manager::File => "file",
        };
        (manager, self.iface.clone(), self.path.display().to_string())
    }

    /// Applies the configuration to the manager that owns the DNS.
    fn apply(&self, groups: &[Group], upstreams: &[IpAddr]) {
        // The primary group answers every name: the resolver of the client
        // becomes the main one of the host, as with `RouteAll`.
        let route_all = groups.iter().any(|g| g.primary);
        match &self.manager {
            Manager::Systemd => self.apply_systemd(route_all, groups),
            Manager::NetworkManager => self.apply_network_manager(route_all, groups),
            Manager::Resolvconf { open } => self.apply_resolvconf(*open, groups, upstreams),
            Manager::File => self.apply_file(groups, upstreams),
        }
    }

    /// Configures the link of the tunnel in systemd-resolved.
    fn apply_systemd(&self, route_all: bool, groups: &[Group]) {
        let local = self.local.to_string();
        let iface = self.iface.as_str();
        run("resolvectl", &["dns", iface, local.as_str()]);
        // We do not support DNSSEC nor DNS over TLS: some systems have them
        // on by default.
        run("resolvectl", &["dnssec", iface, "no"]);
        run("resolvectl", &["dnsovertls", iface, "no"]);
        if route_all {
            run("resolvectl", &["default-route", iface, "yes"]);
        } else {
            run("resolvectl", &["default-route", iface, "no"]);
        }
        // The domains of the network go to this link: the search domains
        // as they are and the ones of the match only with the `~` at the
        // front. The `~.` of the root zone makes the resolver the main one
        // of the host (`RouteAll`).
        let domains = domain_list(route_all, groups);
        if !domains.is_empty() {
            let mut args: Vec<&str> = vec!["domain", iface];
            for d in &domains {
                args.push(d.as_str());
            }
            run("resolvectl", &args);
        }
        run("resolvectl", &["flush-caches"]);
    }

    /// Configures the device of the tunnel in NetworkManager.
    fn apply_network_manager(&self, route_all: bool, groups: &[Group]) {
        let local = self.local.to_string();
        let iface = self.iface.as_str();
        let mut args = vec![
            "device",
            "modify",
            iface,
            "ipv4.dns",
            local.as_str(),
            "ipv4.ignore-auto-dns",
            "yes",
        ];
        if route_all {
            args.push("ipv4.dns-priority");
            args.push("-500");
        }
        run("nmcli", &args);
        let domains = domain_list(route_all, groups);
        if !domains.is_empty() {
            let list = domains.join(" ");
            run(
                "nmcli",
                &["device", "modify", iface, "ipv4.dns-search", list.as_str()],
            );
        }
        // The IPv6 of the device is best effort: it may not have one.
        run(
            "nmcli",
            &[
                "device",
                "modify",
                iface,
                "ipv6.dns",
                local.as_str(),
                "ipv6.ignore-auto-dns",
                "yes",
            ],
        );
    }

    /// Hands the file to the `resolvconf` tool, which owns the DNS.
    fn apply_resolvconf(&self, open: bool, groups: &[Group], upstreams: &[IpAddr]) {
        let mut content = String::new();
        let search = merge_search(groups, &[]);
        if !search.is_empty() {
            content.push_str(&format!("search {}\n", search.join(" ")));
        }
        content.push_str(&format!("nameserver {}\n", self.local));
        for up in upstreams {
            content.push_str(&format!("nameserver {}\n", up));
        }
        if open {
            run_with_stdin("resolvconf", &["-x", "-a", self.iface.as_str()], &content);
        } else {
            run_with_stdin("resolvconf", &["-a", self.iface.as_str()], &content);
        }
    }

    /// Rewrites the plain `/etc/resolv.conf`.
    ///
    /// Only the `nameserver` lines are replaced: the `search`, the `options`
    /// and the comments of the original are kept, as the task of parity asks.
    /// The `search` of the groups is merged with the one of the original.
    fn apply_file(&self, groups: &[Group], upstreams: &[IpAddr]) {
        let original = self.original.clone().unwrap_or_default();
        let text = String::from_utf8_lossy(&original);
        let mut kept: Vec<&str> = Vec::new();
        let mut original_search: Vec<String> = Vec::new();
        for line in text.lines() {
            let without_comment = line.split('#').next().unwrap_or("");
            let key = without_comment.split_ascii_whitespace().next().unwrap_or("");
            match key {
                "nameserver" => {}
                "search" => {
                    for d in without_comment.split_ascii_whitespace().skip(1) {
                        original_search.push(d.to_string());
                    }
                }
                "domain" => {
                    if let Some(d) = without_comment.split_ascii_whitespace().nth(1) {
                        original_search.push(d.to_string());
                    }
                }
                _ => kept.push(line),
            }
        }
        let search = merge_search(groups, &original_search);
        let mut out = String::new();
        out.push_str("# Generated by ThinNetBird\n");
        out.push_str(&format!(
            "# The original file is kept in {}\n\n",
            backup_path(&self.path).display()
        ));
        for line in &kept {
            out.push_str(line);
            out.push('\n');
        }
        if !search.is_empty() {
            out.push_str("search ");
            out.push_str(&search.join(" "));
            out.push('\n');
        }
        out.push_str(&format!("nameserver {}\n", self.local));
        for up in upstreams {
            out.push_str(&format!("nameserver {}\n", up));
        }
        if let Err(e) = replace_conf(&self.path, out.as_bytes()) {
            eprintln!("  {} can not be written: {}", self.path.display(), e);
        }
    }

    /// Puts the original file back and drops the backup.
    fn restore_file(&self) {
        if let Some(original) = &self.original {
            restore_conf(&self.path, original);
        }
    }
}

impl Drop for ResolvConf {
    fn drop(&mut self) {
        if self.dnat_port.is_some() {
            if let Err(e) = crate::firewall::remove_output_dnat() {
                eprintln!(
                    "  the DNS of the port {} of the host does not stop redirecting: {}",
                    DNS_PORT, e
                );
            }
        }
        self.restore();
    }
}

/// Replaces a file of the DNS of the host in one step, with the mode it had.
fn replace_conf(path: &Path, data: &[u8]) -> io::Result<()> {
    let Ok(text) = std::str::from_utf8(data) else {
        return std::fs::write(path, data);
    };
    let mode = std::fs::metadata(path).map(|m| m.permissions());
    crate::state::replace_file(path, text, false, true)?;
    match mode {
        Ok(mode) => std::fs::set_permissions(path, mode),
        Err(_) => Ok(()),
    }
}

/// Puts the original file back. The copy goes away once it is in place.
fn restore_conf(path: &Path, original: &[u8]) {
    match replace_conf(path, original) {
        Ok(()) => {
            let _ = std::fs::remove_file(backup_path(path));
        }
        Err(e) => eprintln!("  {} can not be restored: {}", path.display(), e),
    }
}

/// Puts the DNS of the host back after a run that died without restoring it.
///
/// The counterpart of `restoreUncleanShutdownDNS` of the official client
/// (`client/internal/dns/unclean_shutdown_unix.go`): the manager that owns the
/// DNS is asked to revert the link of the tunnel, and the plain file is put
/// back from the backup that `ResolvConf::setup` left next to it.
pub fn restore_unclean(manager: &str, iface: &str, path: &str) {
    match manager {
        "systemd" => {
            run("resolvectl", &["revert", iface]);
            run("resolvectl", &["flush-caches"]);
        }
        "networkmanager" => {
            run("nmcli", &["device", "reapply", iface]);
        }
        "resolvconf" => {
            run("resolvconf", &["-d", iface]);
        }
        "resolvconf-open" => {
            run("resolvconf", &["-f", "-d", iface]);
        }
        "file" => {
            let path = Path::new(path);
            let backup = backup_path(path);
            if let Ok(original) = std::fs::read(&backup) {
                restore_conf(path, &original);
            }
        }
        _ => return,
    }
    eprintln!("  the DNS of the host of a previous run was restored");
}

/// The name of the manager, for the log.
fn manager_name(manager: &Manager) -> &'static str {
    match manager {
        Manager::Systemd => "systemd-resolved",
        Manager::NetworkManager => "NetworkManager",
        Manager::Resolvconf { open } => {
            if *open {
                "resolvconf (openresolv)"
            } else {
                "resolvconf"
            }
        }
        Manager::File => "file",
    }
}

/// Detects which manager of the system owns the DNS.
///
/// The order is the one of the official client (`getOSDNSManagerType` in
/// `host_unix.go`): systemd-resolved when it owns the resolution of libc
/// (nss-resolve or the stub of the loopback), then the header of the
/// `resolv.conf`, then the plain file.
fn detect_manager(path: &Path) -> (Manager, String) {
    let resolved = is_systemd_resolved_running();
    let nss = nss_resolve_ahead();
    let stub = stub_in_resolv_conf(path);
    if resolved && (nss || stub) {
        return (
            Manager::Systemd,
            format!(
                "systemd-resolved active (nss-resolve={}, stub={})",
                nss, stub
            ),
        );
    }
    if let Ok(text) = std::fs::read_to_string(path) {
        for line in text.lines() {
            if line.is_empty() {
                continue;
            }
            if !line.starts_with('#') {
                break;
            }
            if line.contains("NetworkManager") {
                if command_exists("nmcli") {
                    return (Manager::NetworkManager, "NetworkManager header (nmcli)".to_string());
                }
                return (
                    Manager::File,
                    "NetworkManager header (no nmcli)".to_string(),
                );
            }
            if line.contains("resolvconf") {
                let open = resolvconf_is_open();
                let reason = if open {
                    "resolvconf header (openresolv)"
                } else {
                    "resolvconf header"
                };
                return (Manager::Resolvconf { open }, reason.to_string());
            }
        }
    }
    (
        Manager::File,
        format!(
            "no manager matched (resolved={}, nss-resolve={}, stub={})",
            resolved, nss, stub
        ),
    )
}

/// Whether systemd-resolved is running.
///
/// The official client asks the bus; here the socket of the service of
/// resolved (varlink) is looked at, and the `systemctl` is a second choice.
fn is_systemd_resolved_running() -> bool {
    if Path::new("/run/systemd/resolve/io.systemd.Resolve").exists() {
        return true;
    }
    if command_exists("systemctl") {
        return run("systemctl", &["is-active", "--quiet", "systemd-resolved"]);
    }
    false
}

/// Whether nss-resolve is listed before dns in the hosts of `nsswitch.conf`.
fn nss_resolve_ahead() -> bool {
    let text = match std::fs::read_to_string("/etc/nsswitch.conf") {
        Ok(t) => t,
        Err(_) => return false,
    };
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        if fields.len() < 2 || fields[0] != "hosts:" {
            continue;
        }
        for module in &fields[1..] {
            match *module {
                "dns" => return false,
                "resolve" => return true,
                _ => {}
            }
        }
    }
    false
}

/// Whether the stub of systemd-resolved (127.0.0.53) is in the `resolv.conf`.
fn stub_in_resolv_conf(path: &Path) -> bool {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return false,
    };
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut parts = line.split_ascii_whitespace();
        if parts.next() == Some("nameserver") && parts.next() == Some("127.0.0.53") {
            return true;
        }
    }
    false
}

/// Whether the `resolvconf` of the system is the one of openresolv.
fn resolvconf_is_open() -> bool {
    let output = match Command::new("resolvconf")
        .arg("--version")
        .stdout(Stdio::Piped)
        .stderr(Stdio::Piped)
        .output()
    {
        Ok(o) => o,
        Err(_) => return false,
    };
    String::from_utf8_lossy(&output.stdout).contains("openresolv")
        || String::from_utf8_lossy(&output.stderr).contains("openresolv")
}

/// The path of the backup of the `resolv.conf` of the client.
fn backup_path(path: &Path) -> PathBuf {
    let mut backup = path.as_os_str().to_os_string();
    backup.push(".original.thinnetbird");
    PathBuf::from(backup)
}

/// The domains of the network for systemd-resolved and NetworkManager.
///
/// The search domains go as they are; the ones of the match only go with
/// the `~` at the front, which asks for those names only. The `~.` of the
/// root zone (route all) makes the resolver of the client the main one.
fn domain_list(route_all: bool, groups: &[Group]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for g in groups {
        for d in &g.domains {
            let d = d.trim_start_matches('.').trim_end_matches('.');
            if d.is_empty() {
                continue;
            }
            if g.search_enabled {
                out.push(d.to_string());
            } else {
                out.push(format!("~{}", d));
            }
        }
    }
    if route_all {
        out.push("~.".to_string());
    }
    out
}

/// The search domains of the groups and of the file, without duplicates and
/// without the dot of the end, at most six.
fn merge_search(groups: &[Group], original: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for g in groups {
        if !g.search_enabled {
            continue;
        }
        for d in &g.domains {
            let d = d.trim_start_matches('.').trim_end_matches('.');
            if !d.is_empty() && !out.iter().any(|x| x == d) {
                out.push(d.to_string());
            }
        }
    }
    for d in original {
        let d = d.trim_end_matches('.');
        if !d.is_empty() && !out.iter().any(|x| x == d) {
            out.push(d.to_string());
        }
    }
    out.truncate(6);
    out
}

/// Whether a program of the system exists (its `--version` starts).
fn command_exists(program: &str) -> bool {
    Command::new(program)
        .arg("--version")
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
        .status()
        .is_ok()
}

/// Runs a program of the system and says whether it finished well.
fn run(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .stdout(Stdio::Null)
        .stderr(Stdio::Null)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Runs a program of the system with something in its standard input.
fn run_with_stdin(program: &str, args: &[&str], input: &str) -> bool {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::Piped)
        .stdout(Stdio::Null)
        .stderr(Stdio::Null);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => return false,
    };
    if let Some(stdin) = child.stdin.as_mut() {
        let _ = stdin.write_all(input.as_bytes());
    }
    match child.wait_with_output() {
        Ok(out) => out.status.success(),
        Err(_) => false,
    }
}
