//! Signal exchange client: the channel peers use to exchange connection
//! candidates.
//!
//! Replica of `shared/signal/client/grpc.go` from the upstream.
//!
//! The server never sees the payload: the body of every message is encrypted
//! with NaCl box using the peer's WireGuard key pair, exactly like the
//! management channel.
//!
//! Like the official client, two connections are used:
//!
//! * one for the receive stream (`ConnectStream`), registered with the
//!   `x-wiretrustee-peer-id` header,
//! * one or more for the unary `Send` RPC, which is how the offers, answers
//!   and candidates are delivered to the other peers.
//!
//! The official client runs `Send` from a goroutine per message and hides the
//! round trip behind a multiplexed gRPC connection, so a destination that is
//! slow to read its stream never delays the messages of another peer. Our
//! HTTP/2 connection is one request at a time, so the same effect is reached
//! with a small pool of sender threads, each with its own connection: a
//! stalled destination blocks one of them, not all.

use std::io::{Read, Write};
use std::sync::mpsc;

use crate::h2client::{grpc_status, H2Conn, H2Error, MgmtConn};
use crate::nacl::PeerKey;
use crate::sigpb;
use crate::tls;
use prost::Message;

const SVC: &str = "signalexchange.SignalExchange";

/// How long the receive stream may be idle before the reader sends a probe
/// and, if the probe is lost, reconnects (`receiveInactivityThreshold` of the
/// official client, `shared/signal/client/grpc.go`).
pub const RECEIVE_INACTIVITY_SECS: u64 = 30;
/// How long the reader waits for the answer to its probe before it treats the
/// receive direction as dead (`receiveProbeTimeout`, 10 s).
pub const RECEIVE_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Header used to identify the peer on the signal server.
pub const HEADER_ID: &str = "x-wiretrustee-peer-id";
/// Header the server sends back once the peer is registered.
pub const HEADER_REGISTERED: &str = "x-wiretrustee-peer-registered";

/// The secretbox keys kept of the senders. Anybody can write to us, so the
/// cache starts again when it is full.
const MAX_PEER_KEYS: usize = 1024;

/// The sender threads, each with its own connection to the signal server.
///
/// Four is what the bench with three peers needs to keep every one of them
/// moving at once; more only adds connections for a burst that ICE will send
/// again anyway.
const SEND_WORKERS: usize = 4;
/// The messages each sender thread may hold before it drops new ones.
const SEND_QUEUE: usize = 64;

/// Messages taken from the queue and handed to the server.
///
/// `AtomicU32` and not `AtomicU64`: this processor has no 64-bit atomics, and
/// the counter would not exist at all.
pub static SENT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
/// Messages whose destination peer did not answer in time.
pub static TIMEOUTS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
/// Connections opened to the signal server: each one is a TLS handshake.
pub static REOPENS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// The generation of the sender connections, see `renew_senders`.
static SENDER_GENERATION: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Makes every sender thread open a new connection for its next message.
///
/// The senders reach the server over the same path as the receive stream: when
/// that one is lost, or the network changed, their connections are lost too,
/// and each would only find out by losing messages.
pub fn renew_senders() {
    SENDER_GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Signal exchange client.
pub struct SignalClient {
    /// Connection with the receive stream (only for the receiver role).
    conn: Option<MgmtConn>,
    key: PeerKey,
    stream_id: u32,
    /// Queue of messages to deliver to the other peers: one per sender
    /// thread, and the next one to use, so the load is spread.
    tx: Option<Vec<std::sync::mpsc::SyncSender<(String, sigpb::Body)>>>,
    tx_next: usize,
    /// Secretbox key of each peer that has written to us, derived once.
    peer_keys: std::collections::HashMap<[u8; crate::nacl::KEY_SIZE], [u8; crate::nacl::KEY_SIZE]>,
}

impl SignalClient {
    /// Connects to the signal server and registers this peer.
    pub fn connect(host: &str, port: u16) -> Result<Self, String> {
        Self::connect_with(host, port, PeerKey::generate())
    }

    /// Connects only to send: no stream is opened, so the peer is not
    /// registered a second time (the signal server refuses it).
    pub fn connect_sender(host: &str, port: u16, key: PeerKey) -> Result<Self, String> {
        let txs = spawn_send_writers(host, port, key.clone());
        Ok(Self {
            conn: None,
            key,
            stream_id: 0,
            tx: Some(txs),
            tx_next: 0,
            peer_keys: std::collections::HashMap::new(),
        })
    }

    /// Connects only to receive: opens the stream that registers the peer.
    pub fn connect_receiver(host: &str, port: u16, key: PeerKey) -> Result<Self, String> {
        let pubkey = key.public_base64();
        let mut conn = open_conn(host, port)?;
        // The read waits at most the inactivity threshold of the official
        // client (`receiveInactivityThreshold`, 30 s): the reader thread uses
        // the timeout as its watchdog tick.
        let _ = conn.set_read_timeout(Some(std::time::Duration::from_secs(
            RECEIVE_INACTIVITY_SECS,
        )));
        let stream_id = conn
            .open_stream(
                &format!("/{}/ConnectStream", SVC),
                host,
                &[(HEADER_ID.to_string(), pubkey.clone())],
                &[],
            )
            .map_err(|e| e.to_string())?;
        let headers = conn
            .read_response_headers(stream_id)
            .map_err(|e| e.to_string())?;
        let registered = headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(HEADER_REGISTERED))
            .map(|(_, v)| !v.is_empty())
            .unwrap_or(false);
        if !registered {
            return Err("the signal server did not confirm the registration".into());
        }
        Ok(Self {
            conn: Some(conn),
            key,
            stream_id,
            tx: None,
            tx_next: 0,
            peer_keys: std::collections::HashMap::new(),
        })
    }

    /// Connects to the signal server reusing an existing key pair (the peer
    /// identity must be the same one used on the management channel).
    pub fn connect_with(host: &str, port: u16, key: PeerKey) -> Result<Self, String> {
        let pubkey = key.public_base64();

        // Receive connection: the bidirectional stream.
        let mut conn = open_conn(host, port)?;
        let stream_id = conn
            .open_stream(
                &format!("/{}/ConnectStream", SVC),
                host,
                &[(HEADER_ID.to_string(), pubkey.clone())],
                &[],
            )
            .map_err(|e| e.to_string())?;
        let headers = conn
            .read_response_headers(stream_id)
            .map_err(|e| e.to_string())?;
        let registered = headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(HEADER_REGISTERED))
            .map(|(_, v)| !v.is_empty())
            .unwrap_or(false);
        if !registered {
            return Err("the signal server did not confirm the registration".into());
        }

        // Send connections: a pool of them, used for the unary `Send`. They do
        // not open a stream, so the peer is registered only once.
        //
        // Each queue is bounded on purpose.  The server does not complete the
        // `Send` call until the destination peer answers, so one unresponsive
        // peer stalls one sender thread; the others keep going.  Dropping a
        // message when every queue is full is harmless (ICE re-sends its
        // candidates anyway).
        let txs = spawn_send_writers(host, port, key.clone());

        Ok(Self {
            conn: Some(conn),
            key,
            stream_id,
            tx: Some(txs),
            tx_next: 0,
            peer_keys: std::collections::HashMap::new(),
        })
    }

    /// Our public key (the peer's WireGuard identity).
    pub fn public_key(&self) -> String {
        self.key.public_base64()
    }

    /// The peer key pair (shared with the management channel).
    pub fn key(&self) -> &PeerKey {
        &self.key
    }

    /// Encrypts and sends a message to a remote peer.
    ///
    /// Never blocks: if the queue of the writer is full (the peer is not
    /// answering and the server has not completed the previous calls), the
    /// message is dropped instead of piling up.
    pub fn send(&mut self, remote_key: &str, body: &sigpb::Body) -> Result<(), String> {
        self.send_queued(remote_key, body).map(|_| ())
    }

    /// The same, telling whether the message was really queued.
    ///
    /// The queues are bounded and drop on purpose when every sender thread is
    /// stalled, so a caller that keeps state — the candidates a peer already
    /// has, the offers it already answered — has to know that the message
    /// never left: recording it as sent would leave that peer without
    /// candidates for ever.  The threads are tried in turn, so a destination
    /// that is stuck only costs its own thread.
    pub fn send_queued(&mut self, remote_key: &str, body: &sigpb::Body) -> Result<bool, String> {
        let txs = self.tx.as_ref().ok_or("signal client cannot send")?;
        if txs.is_empty() {
            return Err("the signal writer is gone".into());
        }
        let n = txs.len();
        let mut msg = Some((remote_key.to_string(), body.clone()));
        for i in 0..n {
            let idx = (self.tx_next + i) % n;
            // The previous try sent the value back when the queue was full.
            let m = match msg.take() {
                Some(m) => m,
                None => break,
            };
            match txs[idx].try_send(m) {
                Ok(()) => {
                    self.tx_next = (idx + 1) % n;
                    return Ok(true);
                }
                // The queue of that thread is full: try the next one.
                Err(std::sync::mpsc::TrySendError::Full(m)) => msg = Some(m),
                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                    return Err("the signal writer is gone".into())
                }
            }
        }
        // Every queue is full: dropped on purpose, like the official client
        // does not guarantee delivery either (ICE re-sends).
        Ok(false)
    }

    /// Sends a message over the bidirectional stream instead of the unary
    /// `Send` RPC.
    pub fn send_stream(&mut self, remote_key: &str, body: &sigpb::Body) -> Result<(), String> {
        let conn = self.conn.as_mut().ok_or("signal client has no stream")?;
        let remote_bytes = crate::mgmt::base64_decode(remote_key).ok_or("invalid remote key")?;
        if remote_bytes.len() != 32 {
            return Err("invalid remote key length".into());
        }
        let mut remote = [0u8; 32];
        remote.copy_from_slice(&remote_bytes);
        let sealed = self.key.seal(&remote, &body.encode_to_vec());
        let env = sigpb::EncryptedMessage {
            key: self.key.public_base64(),
            remote_key: remote_key.to_string(),
            body: sealed.into(),
        };
        conn.send_stream_message(self.stream_id, &env.encode_to_vec())
            .map_err(|e| e.to_string())
    }

    /// Decrypts and decodes a message of the receive stream into the key of
    /// the sender and the body, deriving the secretbox key of the peer once
    /// and keeping it.
    fn decode_stream_message(
        &mut self,
        raw: &[u8],
    ) -> Result<(String, sigpb::Body), String> {
        let env = sigpb::EncryptedMessage::decode(raw).map_err(|e| e.to_string())?;
        let sender_bytes = crate::mgmt::base64_decode(&env.key).ok_or("invalid sender key")?;
        if sender_bytes.len() != 32 {
            return Err("invalid sender key length".into());
        }
        let mut sender = [0u8; 32];
        sender.copy_from_slice(&sender_bytes);
        // Deriving the secretbox key of a peer is an X25519 operation and the
        // peer is the same one over and over: it is derived once and kept.
        let own_key = &self.key;
        let secretbox = match self.peer_keys.get(&sender) {
            Some(k) => *k,
            None => {
                let k = own_key.secretbox_key(&sender);
                if self.peer_keys.len() >= MAX_PEER_KEYS {
                    self.peer_keys.clear();
                }
                self.peer_keys.insert(sender, k);
                k
            }
        };
        let plain = crate::nacl::open_with_key(&secretbox, &env.body)
            .ok_or("could not decrypt the signal message")?;
        // The payload can be a Message (which carries the Body) or the Body
        // itself, depending on who encrypted it. Decoding a Body as a Message
        // never fails (the unknown fields are ignored), so the body field is
        // the one that tells them apart.
        let body = match sigpb::Message::decode(plain.as_slice()) {
            Ok(m) => match m.body {
                Some(b) => b,
                None => sigpb::Body::decode(plain.as_slice()).map_err(|e| e.to_string())?,
            },
            Err(_) => sigpb::Body::decode(plain.as_slice()).map_err(|e| e.to_string())?,
        };
        Ok((env.key, body))
    }

    /// The next event of the receive stream, telling a closed stream from a
    /// stream that is merely idle (the read timeout) so the watchdog of the
    /// reader can send a probe and only reconnect when the probe is lost.
    pub fn recv_event(&mut self) -> SignalRecv {
        loop {
            let conn = match self.conn.as_mut() {
                Some(c) => c,
                None => return SignalRecv::Failed("signal client cannot receive".into()),
            };
            let raw = match conn.recv_message(self.stream_id) {
                Ok(Some(m)) => m,
                Ok(None) => return SignalRecv::Closed,
                Err(H2Error::Io(ref e)) if e.kind() == std::io::ErrorKind::TimedOut => {
                    return SignalRecv::Inactive;
                }
                Err(e) => return SignalRecv::Failed(e.to_string()),
            };
            // A message that does not decrypt says something about its sender,
            // not about the stream: the next one is read.
            match self.decode_stream_message(&raw) {
                Ok((from, body)) => return SignalRecv::Message(from, body),
                Err(e) => {
                    if crate::debug::on("ICE") {
                        eprintln!("signal message ignored: {}", e);
                    }
                }
            }
        }
    }

    /// Sends a heartbeat to this very peer, which the signal server routes
    /// back: it exercises the whole receive path, so the watchdog can tell a
    /// stream that is alive from one that is not (the probe of the official
    /// client, `sendReceiveProbe`).
    pub fn send_heartbeat(&mut self) -> Result<(), String> {
        let me = self.key.public_base64();
        let body = sigpb::Body {
            r#type: sigpb::body::Type::Heartbeat as i32,
            ..Default::default()
        };
        self.send(&me, &body)
    }

    /// A handle to the queue of the writers, so a thread other than the one
    /// that owns the client (the reader watchdog) can send a probe.
    pub fn sender(&self) -> Option<ProbeSender> {
        self.tx.as_ref().map(|txs| ProbeSender {
            txs: txs.clone(),
            next: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0)),
        })
    }
}

/// The handle the receive watchdog uses to send its probe.
///
/// The probe is a message to itself: the server routes it back, which proves
/// that the receive stream carries data. It must not wait behind the traffic
/// of a peer that is slow to answer, so it goes to the first sender thread
/// with room, and the watchdog only counts it as sent when one took it.
#[derive(Clone)]
pub struct ProbeSender {
    txs: Vec<mpsc::SyncSender<(String, sigpb::Body)>>,
    next: std::sync::Arc<std::sync::atomic::AtomicU32>,
}

impl ProbeSender {
    /// Queues the probe; false when every queue is full.
    pub fn try_send(&self, msg: (String, sigpb::Body)) -> bool {
        let n = self.txs.len();
        if n == 0 {
            return false;
        }
        let start = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed) as usize % n;
        let mut payload = msg;
        for i in 0..n {
            let idx = (start + i) % n;
            match self.txs[idx].try_send(payload) {
                Ok(()) => return true,
                Err(mpsc::TrySendError::Full(m)) => payload = m,
                Err(mpsc::TrySendError::Disconnected(_)) => return false,
            }
        }
        false
    }
}

/// The outcome of a read of the signal receive stream.
pub enum SignalRecv {
    /// A message of a peer.
    Message(String, sigpb::Body),
    /// The server closed the stream.
    Closed,
    /// Nothing arrived before the read timeout: the stream may still be alive.
    Inactive,
    /// The stream is broken.
    Failed(String),
}

/// Starts the pool of sender threads and returns their queues.
///
/// Each thread has its own connection to the signal server, because the
/// hand-rolled HTTP/2 client handles one request at a time: sharing one
/// connection would put every peer behind the slowest destination, which is
/// what made the queue overflow and the candidates of one peer get dropped
/// behind the answers of another.
fn spawn_send_writers(
    host: &str,
    port: u16,
    key: PeerKey,
) -> Vec<std::sync::mpsc::SyncSender<(String, sigpb::Body)>> {
    let mut txs = Vec::with_capacity(SEND_WORKERS);
    for _ in 0..SEND_WORKERS {
        let (tx, rx) = mpsc::sync_channel::<(String, sigpb::Body)>(SEND_QUEUE);
        let authority = host.to_string();
        spawn_send_writer(host.to_string(), key.clone(), rx, move || open_send_conn(&authority, port));
        txs.push(tx);
    }
    txs
}

/// Starts the thread that delivers the queued messages.
///
/// One connection for every message is not an option on this hardware: a TLS
/// handshake costs tens of milliseconds on a 666 MHz core, and a peer that
/// never answers makes the call time out.  The timeout cancels the stream and
/// keeps the connection; only a protocol error throws it away.
fn spawn_send_writer<S: Read + Write>(
    host: String,
    key: PeerKey,
    rx: std::sync::mpsc::Receiver<(String, sigpb::Body)>,
    open: impl Fn() -> Result<H2Conn<S>, String> + Send + 'static,
) {
    crate::thread::spawn_named("tnb-sigsend", move || {
        let mut generation = SENDER_GENERATION.load(std::sync::atomic::Ordering::Relaxed);
        let mut failures: u32 = 0;
        let mut conn = open().ok();
        REOPENS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if conn.is_none() {
            eprintln!("signal send connection failed");
        }
        // Our own public key is the same for every message and computing it is
        // an X25519 multiplication: it is done once.  The same goes for the
        // secretbox key of each peer.
        let own_public_base64 = key.public_base64();
        let mut peer_keys: std::collections::HashMap<
            [u8; crate::nacl::KEY_SIZE],
            [u8; crate::nacl::KEY_SIZE],
        > = std::collections::HashMap::new();
        while let Ok((remote_key, body)) = rx.recv() {
            SENT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let started = std::time::Instant::now();
            let current = SENDER_GENERATION.load(std::sync::atomic::Ordering::Relaxed);
            if generation != current {
                generation = current;
                conn = None;
            }
            let reused = conn.is_some();
            if conn.is_none() {
                match open() {
                    Ok(c) => {
                        conn = Some(c);
                        failures = 0;
                        REOPENS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    Err(e) => {
                        eprintln!("signal send connection failed: {}", e);
                        std::thread::sleep(crate::client::stream_reconnect_delay(failures));
                        failures = failures.saturating_add(1);
                        continue;
                    }
                }
            }
            let Some(c) = conn.as_mut() else { continue };
            let mut result = deliver(
                c,
                &key,
                &own_public_base64,
                &mut peer_keys,
                &host,
                &remote_key,
                &body,
            );
            // The server closes a connection that was idle, which only shows
            // at the next message: that message goes once more, on a new one.
            if reused && matches!(result, Err(DeliverError::Fatal(_))) {
                conn = open().ok();
                REOPENS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if let Some(c) = conn.as_mut() {
                    result = deliver(
                        c,
                        &key,
                        &own_public_base64,
                        &mut peer_keys,
                        &host,
                        &remote_key,
                        &body,
                    );
                }
            }
            match result {
                Ok(()) => {
                    if crate::debug::on("ICE") {
                        eprintln!(
                            "signal send {} bytes to {} ok in {} ms",
                            body.encode_to_vec().len(),
                            remote_key,
                            started.elapsed().as_millis()
                        );
                    }
                }
                // The peer did not answer: the message is lost, which ICE
                // tolerates (it sends its candidates again), and the
                // connection stays.
                Err(DeliverError::Timeout) => {
                    TIMEOUTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if crate::debug::on("ICE") {
                        eprintln!(
                            "signal send: {} did not answer in time ({} ms)",
                            remote_key,
                            started.elapsed().as_millis()
                        );
                    }
                }
                // A protocol error leaves the HTTP/2 connection in an unknown
                // state: throw it away and open another one.
                Err(DeliverError::Fatal(e)) => {
                    eprintln!(
                        "signal send failed after {} ms: {}",
                        started.elapsed().as_millis(),
                        e
                    );
                    conn = None;
                }
            }
        }
    });
}

/// Opens a TLS + HTTP/2 connection to the signal server.
fn open_conn(host: &str, port: u16) -> Result<MgmtConn, String> {
    let stream = tls::connect(host, port, "h2").map_err(|e| format!("tls: {}", e))?;
    crate::servers::remember(host, stream.peer_ip());
    let _ = stream.set_dead_path_timeout();
    H2Conn::new(stream).start().map_err(|e| format!("h2: {}", e))
}

/// Opens the connection used for the unary `Send`, with a read timeout.
///
/// The server completes that call only when the destination peer answers.  A
/// peer that never answers would leave the writer blocked and every following
/// message queued behind it, which is exactly what was measured on the router.
fn open_send_conn(host: &str, port: u16) -> Result<MgmtConn, String> {
    let stream = tls::connect(host, port, "h2").map_err(|e| format!("tls: {}", e))?;
    crate::servers::remember(host, stream.peer_ip());
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let _ = stream.set_dead_path_timeout();
    H2Conn::new(stream).start().map_err(|e| format!("h2: {}", e))
}

/// Why a delivery failed.
enum DeliverError {
    /// The destination peer did not answer in time.  The stream was cancelled
    /// and the connection is still good: it is used again for the next
    /// message, which is what keeps the TLS handshake out of the loop.
    Timeout,
    /// Anything else: the connection is in an unknown state and is dropped.
    Fatal(String),
}

/// Encrypts and delivers a message with the unary `Send` RPC.
fn deliver<S: Read + Write>(
    conn: &mut H2Conn<S>,
    own_key: &PeerKey,
    own_public_base64: &str,
    peer_keys: &mut std::collections::HashMap<[u8; crate::nacl::KEY_SIZE], [u8; crate::nacl::KEY_SIZE]>,
    authority: &str,
    remote_key: &str,
    body: &sigpb::Body,
) -> Result<(), DeliverError> {
    let remote_bytes = crate::mgmt::base64_decode(remote_key)
        .ok_or_else(|| DeliverError::Fatal("invalid remote key".into()))?;
    if remote_bytes.len() != 32 {
        return Err(DeliverError::Fatal("invalid remote key length".into()));
    }
    let mut remote = [0u8; 32];
    remote.copy_from_slice(&remote_bytes);

    // The secretbox key of a peer is derived with X25519, which on this
    // processor is the expensive part of the whole call: it is derived once
    // per peer and kept, never once per message.
    let secretbox = match peer_keys.get(&remote) {
        Some(k) => *k,
        None => {
            let k = own_key.secretbox_key(&remote);
            peer_keys.insert(remote, k);
            k
        }
    };

    // The upstream client encrypts the Body itself: the `Message` type is
    // only used locally. Encrypting the Message would make the peer unable
    // to parse it.
    let sealed = crate::nacl::seal_with_key(&secretbox, &body.encode_to_vec());
    let env = sigpb::EncryptedMessage {
        key: own_public_base64.to_string(),
        remote_key: remote_key.to_string(),
        body: sealed.into(),
    };
    // The signal server waits for the answer of the destination peer before
    // completing the `Send` call, so the response has to be read: a
    // fire-and-forget leaves the server hanging and the following messages
    // are never delivered.
    // The peer id header identifies the sender on the signal server, also
    // for the unary calls.
    let headers = vec![(HEADER_ID.to_string(), own_public_base64.to_string())];
    let resp = match conn.call(
        &format!("/{}/Send", SVC),
        authority,
        &headers,
        &env.encode_to_vec(),
    ) {
        Ok(r) => r,
        // The read timed out: the peer did not answer.  The stream is
        // cancelled and the connection is kept, so the next message does not
        // pay for another handshake.
        Err(H2Error::Io(ref e)) if e.kind() == std::io::ErrorKind::TimedOut => {
            let id = conn.last_stream_id();
            if let Err(e) = conn.reset_stream(id) {
                return Err(DeliverError::Fatal(e.to_string()));
            }
            return Err(DeliverError::Timeout);
        }
        Err(e) => return Err(DeliverError::Fatal(e.to_string())),
    };
    grpc_status(&resp).map_err(DeliverError::Fatal)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    /// What the server does with a message it has read.
    #[derive(Clone, Copy)]
    enum Then {
        Answer,
        Close,
    }
    use Then::{Answer, Close};

    /// Reads one frame of HTTP/2: its type, flags, stream and payload.
    fn read_frame(conn: &mut TcpStream) -> std::io::Result<(u8, u8, [u8; 4], Vec<u8>)> {
        let mut head = [0; 9];
        conn.read_exact(&mut head)?;
        let mut payload = vec![0; u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize];
        conn.read_exact(&mut payload)?;
        Ok((head[3], head[4], [head[5], head[6], head[7], head[8]], payload))
    }

    /// The messages that a signal server reads, each with the number of its
    /// connection. Every connection has a list of what follows its messages
    /// and is closed at the end of the list.
    fn messages_read(sent: &[&str], connections: &[&[Then]]) -> Vec<(usize, String)> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (own, peer) = (PeerKey::generate(), PeerKey::generate());
        let (own_public, peer_public) = (own.public_bytes(), peer.public_base64());
        let connections: Vec<Vec<Then>> = connections.iter().map(|c| c.to_vec()).collect();
        let (read_tx, read_rx) = mpsc::channel();
        std::thread::spawn(move || {
            for (number, then) in connections.into_iter().enumerate() {
                let (mut conn, _) = listener.accept().unwrap();
                conn.read_exact(&mut [0; 24]).unwrap();
                for then in then {
                    let (stream, data) = loop {
                        let Ok((kind, flags, stream, data)) = read_frame(&mut conn) else { return };
                        if kind == 0 && flags & 1 != 0 {
                            break (stream, data);
                        }
                    };
                    let message = sigpb::EncryptedMessage::decode(&data[5..]).unwrap();
                    let body = peer.open(&own_public, &message.body).unwrap();
                    let body = sigpb::Body::decode(body.as_slice()).unwrap();
                    read_tx.send((number + 1, body.payload)).unwrap();
                    if let Answer = then {
                        // HEADERS that end the stream: status 200, grpc-status 0.
                        let mut answer = vec![0, 0, 16, 1, 5];
                        answer.extend_from_slice(&stream);
                        answer.extend_from_slice(b"\x88\x00\x0bgrpc-status\x010");
                        conn.write_all(&answer).unwrap();
                    }
                }
            }
        });
        let (tx, rx) = mpsc::sync_channel(SEND_QUEUE);
        spawn_send_writer("signal.test".into(), own, rx, move || {
            let stream = TcpStream::connect(address).map_err(|e| e.to_string())?;
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            H2Conn::new(stream).start().map_err(|e| e.to_string())
        });
        for payload in sent {
            let body = sigpb::Body { payload: payload.to_string(), ..Default::default() };
            tx.send((peer_public.clone(), body)).unwrap();
        }
        let mut read: Vec<(usize, String)> = Vec::new();
        while read.last().map(|(_, payload)| payload.as_str()) != sent.last().copied() {
            match read_rx.recv_timeout(Duration::from_secs(10)) {
                Ok(message) => read.push(message),
                Err(e) => panic!("the last message did not arrive: {e}, read so far: {read:?}"),
            }
        }
        read
    }

    fn expected(messages: &[(usize, &str)]) -> Vec<(usize, String)> {
        messages.iter().map(|(number, payload)| (*number, payload.to_string())).collect()
    }

    #[test]
    fn a_message_after_an_idle_close_arrives_once() {
        let read = messages_read(&["one", "two", "three"], &[&[Answer], &[Answer, Answer]]);
        assert_eq!(read, expected(&[(1, "one"), (2, "two"), (2, "three")]));
    }

    /// The sender cannot tell a message that was read from one that was lost,
    /// so the peer gets it twice. Peers bear that: an offer is answered again,
    /// and a known candidate is ignored.
    #[test]
    fn a_message_without_an_answer_is_sent_twice() {
        let read = messages_read(&["one", "two", "three"], &[&[Answer, Close], &[Answer, Answer]]);
        assert_eq!(read, expected(&[(1, "one"), (1, "two"), (2, "two"), (2, "three")]));
    }

    #[test]
    fn a_message_is_repeated_only_once() {
        let read = messages_read(&["one", "two", "three"], &[&[Answer], &[Close], &[Answer]]);
        assert_eq!(read, expected(&[(1, "one"), (2, "two"), (3, "three")]));
    }
}
