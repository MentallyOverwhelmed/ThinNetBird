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

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The port of the DNS.
const DNS_PORT: u16 = 53;
/// The time that a query waits for the answer of the server.
const TIMEOUT: Duration = Duration::from_secs(5);

/// A group of name servers, with the domains whose queries go to them.
///
/// The network tells which names are in its own domain (the ones of the
/// peers) and which servers answer them: the queries of those names do
/// not go to the resolver of the internet.
#[derive(Clone)]
pub struct Group {
    /// The domains, with the dot at the front (".netbird.selfhosted").
    pub domains: Vec<String>,
    /// The servers of the group.
    pub servers: Vec<SocketAddr>,
}

/// The resolver of the DNS.
pub struct Resolver {
    /// The socket that listens in the address of the peer of the overlay.
    socket: UdpSocket,
    /// The groups of servers of the network, with their domains.
    groups: Vec<Group>,
    /// The servers of the network, to where the queries that do not match
    /// any domain go.
    upstreams: Vec<SocketAddr>,
    /// The transactions that are waiting, by the id of the query.
    pending: Arc<Mutex<HashMap<[u8; 2], Vec<u8>>>>,
    /// Whether the resolver has to stop.
    stop: Arc<AtomicBool>,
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
        let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(local), port))?;
        socket.set_read_timeout(Some(Duration::from_millis(500)))?;
        let resolver = Arc::new(Resolver {
            socket,
            groups,
            upstreams,
            pending: Arc::new(Mutex::new(HashMap::new())),
            stop,
        });
        let worker = Arc::clone(&resolver);
        crate::thread::spawn_named("tnb-dns", move || worker.run());
        Ok(resolver)
    }

    /// The socket, for the tests.
    pub fn local_port(&self) -> u16 {
        self.socket.local_addr().map(|a| a.port()).unwrap_or(0)
    }

    /// The loop of the resolver: it reads the queries and sends the
    /// answers back.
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
            let pending = Arc::clone(&self.pending);
            let socket = match self.socket.try_clone() {
                Ok(s) => s,
                Err(_) => continue,
            };
            let client = from;
            pending.lock().unwrap().insert(id, vec![]);
            crate::thread::spawn_named("tnb-dnsq", move || {
                if let Some(answer) = forward(&socket, &query, &upstreams, client, id) {
                    let _ = socket.send_to(&answer, client);
                }
                pending.lock().unwrap().remove(&id);
            });
        }
    }
}

/// The servers that answer the query.
///
/// The names of the domain of the network (the ones of the peers) go to
/// the servers of their group; the rest go to the servers of the network.
impl Resolver {
    fn servers_for(&self, query: &[u8]) -> Vec<SocketAddr> {
        if let Some(name) = qname(query) {
            for g in &self.groups {
                if g.servers.is_empty() {
                    continue;
                }
                for d in &g.domains {
                    let d = d.trim_start_matches('.');
                    if name == d || name.ends_with(&format!(".{}", d)) {
                        return g.servers.clone();
                    }
                }
            }
        }
        self.upstreams.clone()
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
    // The server did not answer: the client gets a failure.
    let mut failure = query.to_vec();
    failure[2] = 0x81;
    failure[3] = 0x82; // SERVFAIL
    failure.truncate(12);
    Some(failure)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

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
                socket: UdpSocket::bind("127.0.0.1:0").unwrap(),
                groups: vec![Group {
                    domains: vec![".netbird.selfhosted".to_string()],
                    servers: vec![group_server],
                }],
                upstreams: vec![main_server],
                pending: Arc::new(Mutex::new(HashMap::new())),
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
}

/// The `resolv.conf` of the host, with the resolver of the client.
///
/// The original file is kept, so the client can put it back when it goes
/// down.
pub struct ResolvConf {
    path: std::path::PathBuf,
    original: Option<Vec<u8>>,
}

impl ResolvConf {
    /// Points the `resolv.conf` of the host to the resolver of the client.
    ///
    /// The servers of the network are left as the second choice, so the
    /// names of the internet keep working when the resolver of the client
    /// is not answering.
    pub fn setup(path: &std::path::Path, local: Ipv4Addr, upstreams: &[IpAddr]) -> ResolvConf {
        let original = std::fs::read(path).ok();
        // A copy of the original file, like the official client does, so it
        // can be put back if the client dies without restoring it.
        if let Some(original) = &original {
            let mut backup = path.as_os_str().to_os_string();
            backup.push(".original.thinnetbird");
            let _ = std::fs::write(std::path::PathBuf::from(backup), original);
        }
        let mut text = String::new();
        text.push_str("# Generated by ThinNetBird\n");
        text.push_str(&format!("nameserver {}\n", local));
        for up in upstreams {
            text.push_str(&format!("nameserver {}\n", up));
        }
        let _ = std::fs::write(path, text);
        ResolvConf {
            path: path.to_path_buf(),
            original,
        }
    }

    /// Puts the `resolv.conf` of the host back.
    pub fn restore(&self) {
        if let Some(original) = &self.original {
            let _ = std::fs::write(&self.path, original);
        }
    }
}

impl Drop for ResolvConf {
    fn drop(&mut self) {
        self.restore();
    }
}
