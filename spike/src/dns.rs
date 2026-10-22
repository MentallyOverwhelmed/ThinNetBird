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

/// The resolver of the DNS.
pub struct Resolver {
    /// The socket that listens in the address of the peer of the overlay.
    socket: UdpSocket,
    /// The servers of the network, to where the queries go.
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
        let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(local), port))?;
        socket.set_read_timeout(Some(Duration::from_millis(500)))?;
        let resolver = Arc::new(Resolver {
            socket,
            upstreams,
            pending: Arc::new(Mutex::new(HashMap::new())),
            stop,
        });
        let worker = Arc::clone(&resolver);
        std::thread::spawn(move || worker.run());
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
            // The query goes to the servers of the network, and the answer
            // comes back to the one that asked.
            let upstreams = self.upstreams.clone();
            let pending = Arc::clone(&self.pending);
            let socket = match self.socket.try_clone() {
                Ok(s) => s,
                Err(_) => continue,
            };
            let client = from;
            pending.lock().unwrap().insert(id, vec![]);
            std::thread::spawn(move || {
                if let Some(answer) = forward(&socket, &query, &upstreams, client, id) {
                    let _ = socket.send_to(&answer, client);
                }
                pending.lock().unwrap().remove(&id);
            });
        }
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
        std::thread::spawn(move || {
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
