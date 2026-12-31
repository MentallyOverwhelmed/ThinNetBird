//! Client of the NetBird relay server.
//!
//! The relay server forwards the WireGuard traffic of the peers that cannot
//! reach each other directly. The upstream client speaks QUIC, but the
//! server also listens for WebSocket, which is a lot smaller to implement
//! and works over the same TLS stack the rest of the client uses.
//!
//! The protocol is a stream of binary frames, each one with a version byte,
//! a message type and the payload:
//!
//! ```text
//!   version(1) | type(1) | payload
//! ```
//!
//! The first message is the authentication: the magic header, the hashed
//! peer id and the token that the management server delivered.
//!
//! The connection belongs to the reader thread: it reads the messages of
//! the server and writes the ones the client sends through a channel, so
//! the socket is never used by two threads at the same time.

use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::mpsc::Sender;
use std::time::Duration;

use crate::nacl::PeerKey;

/// Current version of the relay protocol.
pub const PROTOCOL_VERSION: u8 = 1;

/// Message types of the relay protocol.
pub mod msg {
    /// The data of a peer.
    pub const TRANSPORT: u8 = 3;
    /// The close of a connection.
    pub const CLOSE: u8 = 4;
    /// The health check.
    pub const HEALTH_CHECK: u8 = 5;
    /// The authentication of the client.
    pub const AUTH: u8 = 6;
    /// The answer of the authentication.
    pub const AUTH_RESPONSE: u8 = 7;
    /// The subscription to the state of a peer.
    pub const SUBSCRIBE_PEER_STATE: u8 = 8;
    /// The cancellation of a subscription.
    pub const UNSUBSCRIBE_PEER_STATE: u8 = 9;
    /// The notification that peers came online.
    pub const PEERS_ONLINE: u8 = 10;
    /// The notification that peers went offline.
    pub const PEERS_WENT_OFFLINE: u8 = 11;
}

/// The magic header of the authentication message.
const MAGIC: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

/// Size of the peer id: the "sha-" prefix and the hash.
pub const PEER_ID_SIZE: usize = 4 + 32;

/// The time the reader waits for the server before it goes back to the
/// messages that the client sends.
const READ_TIMEOUT: Duration = Duration::from_millis(50);

/// Largest WebSocket frame the client accepts from the relay.
const MAX_FRAME: usize = 1 << 20;

/// Header plus payload of the largest accepted frame.
const MAX_BUFFER: usize = MAX_FRAME + 14;

/// The hash of a peer id, the way the relay server identifies the peers.
///
/// The peer id is the public key of the peer, and the server uses the hash
/// of it so the keys never travel on the wire.
pub fn hash_peer_id(public_key: &str) -> [u8; PEER_ID_SIZE] {
    // The hash is SHA-256 of the public key. The client has no SHA-256
    // implementation of its own, but the TLS stack brings one: the HMAC of
    // ring computes SHA-256 as well.
    let digest = crate::hash::sha256(public_key.as_bytes());
    let mut out = [0u8; PEER_ID_SIZE];
    out[..4].copy_from_slice(b"sha-");
    out[4..].copy_from_slice(&digest);
    out
}

/// A message of the relay protocol.
pub struct Message {
    /// The type of the message.
    pub kind: u8,
    /// The payload of the message.
    pub payload: Vec<u8>,
}

/// Builds the authentication message.
pub fn auth_message(peer_id: &[u8; PEER_ID_SIZE], token: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(2 + 4 + PEER_ID_SIZE + token.len());
    msg.push(PROTOCOL_VERSION);
    msg.push(msg::AUTH);
    msg.extend_from_slice(&MAGIC);
    msg.extend_from_slice(peer_id);
    msg.extend_from_slice(token);
    msg
}

/// Builds a transport message for a destination peer.
pub fn transport_message(dst: &[u8; PEER_ID_SIZE], payload: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(2 + PEER_ID_SIZE + payload.len());
    msg.push(PROTOCOL_VERSION);
    msg.push(msg::TRANSPORT);
    msg.extend_from_slice(dst);
    msg.extend_from_slice(payload);
    msg
}

/// The answer to a health check of the server.
///
/// The server probes the connection periodically and drops the peers that do
/// not answer within its timeout (`HealthCheckInterval + HealthCheckTimeout`).
/// The answer is the same message the server sends: the version and the type.
pub fn healthcheck_message() -> Vec<u8> {
    vec![PROTOCOL_VERSION, msg::HEALTH_CHECK]
}

/// Builds a message with a list of peer ids.
pub fn peer_ids_message(kind: u8, ids: &[[u8; PEER_ID_SIZE]]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(2 + ids.len() * PEER_ID_SIZE);
    msg.push(PROTOCOL_VERSION);
    msg.push(kind);
    for id in ids {
        msg.extend_from_slice(id);
    }
    msg
}

/// The socket with the relay server.
pub enum Socket {
    /// Plain WebSocket, without TLS.
    Plain(TcpStream),
    /// WebSocket over TLS.
    Tls(Box<crate::tls::TlsStream>),
}

impl Socket {
    /// The address of the server.
    fn peer_ip(&self) -> Option<std::net::IpAddr> {
        match self {
            Socket::Plain(s) => s.peer_addr().ok().map(|a| a.ip()),
            Socket::Tls(s) => s.peer_ip(),
        }
    }

    /// Sets the time the reads wait for the server.
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> std::io::Result<()> {
        match self {
            Socket::Plain(s) => s.set_read_timeout(timeout),
            Socket::Tls(s) => s.set_read_timeout(timeout),
        }
    }

    /// Whether the error means that there was nothing to read.
    fn is_timeout(e: &std::io::Error) -> bool {
        matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        )
    }
}

impl Read for Socket {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Socket::Plain(s) => s.read(buf),
            Socket::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Socket {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Socket::Plain(s) => s.write(buf),
            Socket::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Socket::Plain(s) => s.flush(),
            Socket::Tls(s) => s.flush(),
        }
    }
}

/// The connection with the relay server.
///
/// The connection belongs to a single thread: the reader thread reads the
/// messages of the server and writes the ones the client sends through a
/// channel, so the socket is never used by two threads at the same time.
pub struct Relay {
    /// The socket with the server.
    socket: Socket,
    /// The URL of the server, for the logs.
    pub address: String,
    /// The instance URL the server answered with.
    pub instance_url: String,
    /// The bytes that came from the server and are not parsed yet.
    buf: Vec<u8>,
}

/// How long the relay server may take for each answer of the handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

impl Relay {
    /// Connects to the relay server and authenticates.
    ///
    /// The token comes from the management server: it is the signature of
    /// the relay server verifies.
    pub fn connect(
        url: &str,
        key: &PeerKey,
        token: &[u8],
    ) -> Result<Relay, String> {
        let (host, port) = split_relay_url(url)?;
        Relay::connect_to(&host, port, url, key, token)
    }

    /// Connects to a relay server with the host and the port resolved.
    pub fn connect_to(
        host: &str,
        port: u16,
        url: &str,
        key: &PeerKey,
        token: &[u8],
    ) -> Result<Relay, String> {
        let socket = if url.starts_with("rel://") || url.starts_with("ws://") {
            // Plain WebSocket, without TLS.
            let sock = crate::resolve::connect_marked(host, port, crate::firewall::FW_MARK)
                .map_err(|e| format!("relay connect {}: {}", url, e))?;
            let _ = crate::tls::set_dead_path_timeout(sock.as_raw_fd());
            Socket::Plain(sock)
        } else {
            // TLS: the "rels://" scheme.
            let tls = crate::tls::connect(host, port, "http/1.1")
                .map_err(|e| format!("relay tls {}: {}", url, e))?;
            let _ = tls.set_dead_path_timeout();
            Socket::Tls(Box::new(tls))
        };
        Relay::login(socket, url, key, token)
    }

    /// Authenticates on a connection that is open already.
    pub fn login(
        socket: Socket,
        url: &str,
        key: &PeerKey,
        token: &[u8],
    ) -> Result<Relay, String> {
        let mut relay = Relay {
            socket,
            address: url.to_string(),
            instance_url: String::new(),
            buf: Vec::new(),
        };
        relay.handshake(key, token)?;
        Ok(relay)
    }

    /// The address of the server, for the peers that can not resolve its name.
    pub fn server_ip(&self) -> Option<std::net::IpAddr> {
        self.socket.peer_ip()
    }

    /// Does the WebSocket upgrade and the authentication.
    fn handshake(&mut self, key: &PeerKey, token: &[u8]) -> Result<(), String> {
        let (host, port) = split_relay_url(&self.address)?;
        let default_port = if self.address.starts_with("rels://") || self.address.starts_with("wss://") {
            443
        } else {
            80
        };
        let host_header = if host.contains(':') {
            if port == default_port {
                format!("[{}]", host)
            } else {
                format!("[{}]:{}", host, port)
            }
        } else if port == default_port {
            host
        } else {
            format!("{}:{}", host, port)
        };
        let request = format!(
            "GET /relay HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             \r\n",
            host_header
        );
        self.socket
            .set_read_timeout(Some(HANDSHAKE_TIMEOUT))
            .map_err(|e| format!("relay timeout: {}", e))?;
        self.socket
            .write_all(request.as_bytes())
            .map_err(|e| format!("relay handshake: {}", e))?;
        self.socket
            .flush()
            .map_err(|e| format!("relay handshake: {}", e))?;

        // The answer of the upgrade is a HTTP response, followed by the
        // WebSocket frames.
        let head = self.read_until_headers()?;
        let response = String::from_utf8_lossy(&head).to_string();
        if !response.contains(" 101 ") {
            return Err(format!(
                "relay: unexpected answer {}",
                response.lines().next().unwrap_or("")
            ));
        }

        // The authentication.
        let peer_id = hash_peer_id(&key.public_base64());
        let auth = auth_message(&peer_id, token);
        if crate::debug::on("RELAY") {
            eprintln!(
                "  relay auth: version {} type {} peer_id {} token_len {} payload {}",
                PROTOCOL_VERSION,
                msg::AUTH,
                String::from_utf8_lossy(&peer_id[..8]),
                token.len(),
                String::from_utf8_lossy(token.get(33..).unwrap_or_default().trim_ascii_end())
            );
        }
        self.write_frame(&auth)?;

        // The server answers with the instance URL.
        let answer = self
            .read_message()?
            .ok_or("relay: the server did not answer the authentication")?;
        if answer.kind != msg::AUTH_RESPONSE {
            return Err(format!("relay: unexpected message type {}", answer.kind));
        }
        self.instance_url = String::from_utf8_lossy(&answer.payload).to_string();

        // The reads have a timeout from now on: the reader thread goes back
        // to the messages that the client sends every few milliseconds.
        self.socket
            .set_read_timeout(Some(READ_TIMEOUT))
            .map_err(|e| format!("relay timeout: {}", e))?;
        Ok(())
    }

    /// Reads until the end of the HTTP headers.
    ///
    /// The bytes that come after the headers are the first frames of the
    /// WebSocket, so they stay in the buffer of the connection.
    fn read_until_headers(&mut self) -> Result<Vec<u8>, String> {
        loop {
            if let Some(pos) = find_headers_end(&self.buf) {
                let head = self.buf[..pos].to_vec();
                self.buf.drain(..pos);
                return Ok(head);
            }
            let mut chunk = [0u8; 256];
            let n = self
                .socket
                .read(&mut chunk)
                .map_err(|e| format!("relay handshake read: {}", e))?;
            if n == 0 {
                return Err("relay: the server closed the connection".into());
            }
            self.buf.extend_from_slice(&chunk[..n]);
            if self.buf.len() > 16384 {
                return Err("relay: the answer of the server is too long".into());
            }
        }
    }

    /// Reads the next message of the protocol.
    ///
    /// It returns `Ok(None)` when the server did not send anything yet: the
    /// socket has a timeout, so the reader thread can go back to the
    /// messages that the client sends. An error means that the connection
    /// with the server is gone.
    pub fn read_message(&mut self) -> Result<Option<Message>, String> {
        loop {
            // The frames that are already in the buffer go first.
            if let Some(frame) = parse_frame(&mut self.buf)? {
                match frame {
                    Frame::Binary(payload) => {
                        if payload.len() < 2 {
                            continue;
                        }
                        // The server probes the connection with a health check
                        // and closes it when there is no answer, so the probe
                        // is answered at once and never reaches the client.
                        if payload[1] == msg::HEALTH_CHECK {
                            let reply = healthcheck_message();
                            if let Err(e) = self.write_frame(&reply) {
                                return Err(format!("relay healthcheck: {}", e));
                            }
                            continue;
                        }
                        return Ok(Some(Message {
                            kind: payload[1],
                            payload: payload[2..].to_vec(),
                        }));
                    }
                    Frame::Ping(payload) => {
                        let _ = self.write_frame_opcode(0xa, &payload);
                        continue;
                    }
                    Frame::Close => {
                        return Err("relay: the server closed the connection".into())
                    }
                    Frame::Other => continue,
                }
            }
            // More bytes are needed: the read has a timeout.
            let mut chunk = [0u8; 4096];
            match self.socket.read(&mut chunk) {
                Ok(0) => {
                    return Err("relay: the server closed the connection".into())
                }
                Ok(n) => {
                    self.buf.extend_from_slice(&chunk[..n]);
                    if self.buf.len() > MAX_BUFFER {
                        return Err("relay: the frame exceeds the size limit".into());
                    }
                }
                Err(e) if Socket::is_timeout(&e) => return Ok(None),
                Err(e) => return Err(format!("relay read: {}", e)),
            }
        }
    }

    /// Sends a message to the server.
    pub fn send(&mut self, data: &[u8]) -> Result<(), String> {
        self.write_frame(data)
    }

    /// Writes a WebSocket frame.
    fn write_frame(&mut self, data: &[u8]) -> Result<(), String> {
        self.write_frame_opcode(0x2, data)
    }

    /// Writes a WebSocket frame with the given opcode.
    fn write_frame_opcode(&mut self, opcode: u8, data: &[u8]) -> Result<(), String> {
        // The client always masks the frames.
        let mut frame = Vec::with_capacity(data.len() + 14);
        frame.push(0x80 | opcode);
        let len = data.len();
        if len < 126 {
            frame.push(0x80 | len as u8);
        } else if len <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        let mut mask = [0u8; 4];
        crate::random::fill(&mut mask);
        frame.extend_from_slice(&mask);
        for (i, b) in data.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        self.socket
            .write_all(&frame)
            .map_err(|e| format!("relay write: {}", e))
    }

}

/// Takes a frame from the buffer, when there is a complete one.
fn parse_frame(data: &mut Vec<u8>) -> Result<Option<Frame>, String> {
    if data.len() < 2 {
        return Ok(None);
    }
    let opcode = data[0] & 0x0f;
    let fin = data[0] & 0x80 != 0;
    let masked = data[1] & 0x80 != 0;
    let mut len = (data[1] & 0x7f) as usize;
    let mut head = 2;
    if len == 126 {
        if data.len() < 4 {
            return Ok(None);
        }
        len = u16::from_be_bytes([data[2], data[3]]) as usize;
        head = 4;
    } else if len == 127 {
        if data.len() < 10 {
            return Ok(None);
        }
        let mut ext = [0u8; 8];
        ext.copy_from_slice(&data[2..10]);
        let len64 = u64::from_be_bytes(ext);
        if len64 > MAX_FRAME as u64 {
            return Err(format!(
                "relay: frame of {} bytes exceeds the size limit",
                len64
            ));
        }
        len = len64 as usize;
        head = 10;
    }
    if len > MAX_FRAME {
        return Err(format!(
            "relay: frame of {} bytes exceeds the size limit",
            len
        ));
    }
    if !fin || opcode == 0 {
        return Err("relay: fragmented frames are not supported".into());
    }
    let mut mask = [0u8; 4];
    if masked {
        if data.len() < head + 4 {
            return Ok(None);
        }
        mask.copy_from_slice(&data[head..head + 4]);
        head += 4;
    }
    if data.len() < head + len {
        return Ok(None);
    }
    let mut payload = data[head..head + len].to_vec();
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    data.drain(..head + len);
    Ok(Some(match opcode {
        0x2 => Frame::Binary(payload),
        0x8 => Frame::Close,
        0x9 => Frame::Ping(payload),
        _ => Frame::Other,
    }))
}

/// A frame of the WebSocket protocol.
enum Frame {
    /// A binary frame: the messages of the protocol.
    Binary(Vec<u8>),
    /// A ping: the answer is a pong.
    Ping(Vec<u8>),
    /// The close of the connection.
    Close,
    /// A frame of a type the protocol does not use.
    Other,
}

/// The handle of the relay connection.
///
/// The client uses it to send the messages of the peers: they go through a
/// channel and the reader thread writes them in the socket.
pub struct Handle {
    /// The channel of the outgoing messages.
    pub tx: Sender<Vec<u8>>,
}

/// A local proxy that carries the traffic of a relayed peer.
///
/// The kernel interface sends the encrypted datagrams to the endpoint of
/// the peer, so pointing it at this proxy is enough to divert them to the
/// relay server. The traffic that comes back from the relay is injected
/// in the kernel interface with the same source address, so the kernel
/// accepts it.
pub struct Proxy {
    /// The socket that receives the datagrams of the kernel.
    socket: UdpSocket,
    /// The address the kernel has to use as the endpoint of the peer.
    pub local_addr: std::net::SocketAddr,
}

impl Proxy {
    /// Opens a proxy for a peer.
    pub fn bind() -> Result<Proxy, String> {
        let socket = UdpSocket::bind(std::net::SocketAddr::from(([127, 0, 0, 1], 0)))
            .map_err(|e| format!("relay proxy: {}", e))?;
        // The socket is polled from the main loop: it must never block, or a
        // peer without a datagram right now would freeze the whole client.
        socket
            .set_nonblocking(true)
            .map_err(|e| format!("relay proxy: {}", e))?;
        let local_addr = socket
            .local_addr()
            .map_err(|e| format!("relay proxy: {}", e))?;
        Ok(Proxy { socket, local_addr })
    }

    /// Reads a datagram that the kernel sent to the proxy.
    pub fn read_datagram(&mut self, out: &mut [u8; 2048]) -> Result<usize, String> {
        self.socket
            .recv(out)
            .map_err(|e| format!("relay proxy read: {}", e))
    }

    /// Injects a datagram that came from the relay in the kernel.
    ///
    /// The datagram is sent to the WireGuard port of the kernel with the
    /// address of the proxy as the source, which is the endpoint the kernel
    /// has configured for the peer.
    pub fn inject(&self, wg_port: u16, data: &[u8]) -> Result<(), String> {
        self.socket
            .send_to(data, std::net::SocketAddr::from(([127, 0, 0, 1], wg_port)))
            .map(|_| ())
            .map_err(|e| format!("relay proxy inject: {}", e))
    }

    /// Reads the datagram the kernel sent to the proxy.
    ///
    /// The kernel sends the encrypted datagram to the endpoint of the peer,
    /// which is the address of this proxy, so the datagram can be wrapped
    /// in a transport message and sent to the relay server.
    pub fn take_datagram(&self, out: &mut [u8; 2048]) -> Result<usize, String> {
        self.socket
            .recv(out)
            .map_err(|e| format!("relay proxy read: {}", e))
    }
}

/// Splits a `rel://` or `rels://` URL into the host and the port.
pub fn split_relay_url(url: &str) -> Result<(String, u16), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("relay: unsupported URL {}", url))?;
    let default_port = match scheme {
        "rels" | "wss" => 443,
        "rel" | "ws" => 80,
        _ => return Err(format!("relay: unsupported URL {}", url)),
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let end = after
            .find(']')
            .ok_or_else(|| format!("relay: malformed IPv6 URL {}", url))?;
        let host = &after[..end];
        let tail = &after[end + 1..];
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("relay: bad port in {}", url))?
        } else {
            return Err(format!("relay: malformed IPv6 URL {}", url));
        };
        (host.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            // Unbracketed IPv6 literal without a port; IPv6 literals should be bracketed.
            return Err(format!("relay: malformed IPv6 URL {}", url));
        }
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("relay: bad port in {}", url))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() {
        return Err(format!("relay: the URL {} has no host", url));
    }
    Ok((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_url_defaults_by_scheme() {
        assert_eq!(split_relay_url("rel://relay.example").unwrap(), ("relay.example".into(), 80));
        assert_eq!(split_relay_url("ws://relay.example").unwrap(), ("relay.example".into(), 80));
        assert_eq!(split_relay_url("rels://relay.example").unwrap(), ("relay.example".into(), 443));
        assert_eq!(split_relay_url("wss://relay.example").unwrap(), ("relay.example".into(), 443));
        assert_eq!(split_relay_url("rels://relay.example:8443/path").unwrap(), ("relay.example".into(), 8443));
    }

    #[test]
    fn relay_url_parses_ipv6_literals() {
        assert_eq!(split_relay_url("rels://[2001:db8::1]").unwrap(), ("2001:db8::1".into(), 443));
        assert_eq!(split_relay_url("rels://[2001:db8::1]:8443/").unwrap(), ("2001:db8::1".into(), 8443));
        assert!(split_relay_url("rels://2001:db8::1").is_err());
        assert!(split_relay_url("rels://relay.example:notaport").is_err());
    }

    #[test]
    fn valid_binary_frame_is_parsed() {
        let mut buf = vec![0x82, 0x03, 1, 2, 3];
        match parse_frame(&mut buf).unwrap().unwrap() {
            Frame::Binary(payload) => assert_eq!(payload, vec![1, 2, 3]),
            _ => panic!("expected binary frame"),
        }
        assert!(buf.is_empty());
    }

    #[test]
    fn oversized_frame_is_rejected_immediately() {
        let mut buf = vec![0x82, 127, 0, 0, 0, 0, 0, 0x10, 0, 1];
        assert!(parse_frame(&mut buf).is_err());
    }

    #[test]
    fn fragmented_frame_is_rejected() {
        let mut fin_false = vec![0x02, 0x01, b'x'];
        assert!(parse_frame(&mut fin_false).is_err());
        let mut continuation = vec![0x80, 0x00];
        assert!(parse_frame(&mut continuation).is_err());
    }
}

/// Finds the end of the HTTP headers.
fn find_headers_end(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}
