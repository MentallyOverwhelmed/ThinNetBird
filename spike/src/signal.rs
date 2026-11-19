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
//! * one for the unary `Send` RPC, which is how the offers, answers and
//!   candidates are delivered to the other peers.

use std::sync::mpsc;

use crate::h2client::{grpc_status, H2Conn, H2Error, MgmtConn};
use crate::nacl::PeerKey;
use crate::sigpb;
use crate::tls;
use prost::Message;

const SVC: &str = "signalexchange.SignalExchange";

/// Header used to identify the peer on the signal server.
pub const HEADER_ID: &str = "x-wiretrustee-peer-id";
/// Header the server sends back once the peer is registered.
pub const HEADER_REGISTERED: &str = "x-wiretrustee-peer-registered";

/// Messages taken from the queue and handed to the server.
///
/// `AtomicU32` and not `AtomicU64`: this processor has no 64-bit atomics, and
/// the counter would not exist at all.
pub static SENT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
/// Messages whose destination peer did not answer in time.
pub static TIMEOUTS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
/// Connections opened to the signal server: each one is a TLS handshake.
pub static REOPENS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Signal exchange client.
pub struct SignalClient {
    /// Connection with the receive stream (only for the receiver role).
    conn: Option<MgmtConn>,
    key: PeerKey,
    stream_id: u32,
    /// Queue of messages to deliver to the other peers.
    tx: Option<std::sync::mpsc::SyncSender<(String, sigpb::Body)>>,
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
        let (tx, rx) = mpsc::sync_channel::<(String, sigpb::Body)>(64);
        spawn_send_writer(host.to_string(), port, key.clone(), rx);
        Ok(Self {
            conn: None,
            key,
            stream_id: 0,
            tx: Some(tx),
            peer_keys: std::collections::HashMap::new(),
        })
    }

    /// Connects only to receive: opens the stream that registers the peer.
    pub fn connect_receiver(host: &str, port: u16, key: PeerKey) -> Result<Self, String> {
        let pubkey = key.public_base64();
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
        Ok(Self {
            conn: Some(conn),
            key,
            stream_id,
            tx: None,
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

        // Send connection: a second connection used for the unary `Send`. It
        // does not open a stream, so the peer is registered only once.
        //
        // The queue is bounded on purpose.  The server does not complete the
        // `Send` call until the destination peer answers, so one unresponsive
        // peer stalls the writer and everything queued behind it stays in
        // memory: measured on the router, ~48 kB every 30 s of `sigpb::Body`
        // clones that were never delivered.  Dropping a message when the queue
        // is full is harmless (ICE re-sends its candidates anyway).
        let (tx, rx) = mpsc::sync_channel::<(String, sigpb::Body)>(64);
        spawn_send_writer(host.to_string(), port, key.clone(), rx);

        Ok(Self {
            conn: Some(conn),
            key,
            stream_id,
            tx: Some(tx),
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
    /// The queue is bounded and drops on purpose when the writer is stalled, so
    /// a caller that keeps state — the candidates a peer already has, the
    /// offers it already answered — has to know that the message never left:
    /// recording it as sent would leave that peer without candidates for ever.
    pub fn send_queued(&mut self, remote_key: &str, body: &sigpb::Body) -> Result<bool, String> {
        let tx = self.tx.as_ref().ok_or("signal client cannot send")?;
        match tx.try_send((remote_key.to_string(), body.clone())) {
            Ok(()) => Ok(true),
            Err(std::sync::mpsc::TrySendError::Full(_)) => Ok(false), // dropped on purpose
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                Err("the signal writer is gone".into())
            }
        }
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

    /// Receives the next message from any peer.
    pub fn recv(&mut self) -> Result<Option<(String, sigpb::Body)>, String> {
        let conn = self.conn.as_mut().ok_or("signal client cannot receive")?;
        let raw = match conn.recv_message(self.stream_id) {
            Ok(Some(m)) => m,
            Ok(None) => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        let env = sigpb::EncryptedMessage::decode(raw.as_slice()).map_err(|e| e.to_string())?;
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
        Ok(Some((env.key, body)))
    }
}

/// Starts the thread that delivers the queued messages.
///
/// One connection for every message is not an option on this hardware: a TLS
/// handshake costs tens of milliseconds on a 666 MHz core, and a peer that
/// never answers makes the call time out.  The timeout cancels the stream and
/// keeps the connection; only a protocol error throws it away.
fn spawn_send_writer(
    host: String,
    port: u16,
    key: PeerKey,
    rx: std::sync::mpsc::Receiver<(String, sigpb::Body)>,
) {
    crate::thread::spawn_named("tnb-sigsend", move || {
        let mut conn = open_send_conn(&host, port).ok();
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
            if conn.is_none() {
                match open_send_conn(&host, port) {
                    Ok(c) => {
                        conn = Some(c);
                        REOPENS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    }
                    Err(e) => {
                        eprintln!("signal send connection failed: {}", e);
                        std::thread::sleep(std::time::Duration::from_secs(2));
                        continue;
                    }
                }
            }
            let c = conn.as_mut().expect("just checked");
            match deliver(
                c,
                &key,
                &own_public_base64,
                &mut peer_keys,
                &host,
                &remote_key,
                &body,
            ) {
                Ok(()) => {}
                // The peer did not answer: the message is lost, which ICE
                // tolerates (it sends its candidates again), and the
                // connection stays.
                Err(DeliverError::Timeout) => {
                    TIMEOUTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if std::env::var("TNB_DEBUG_ICE").is_ok() {
                        eprintln!("signal send: {} did not answer in time", remote_key);
                    }
                }
                // A protocol error leaves the HTTP/2 connection in an unknown
                // state: throw it away and open another one.
                Err(DeliverError::Fatal(e)) => {
                    eprintln!("signal send failed: {}", e);
                    conn = None;
                }
            }
        }
    });
}

/// Opens a TLS + HTTP/2 connection to the signal server.
fn open_conn(host: &str, port: u16) -> Result<MgmtConn, String> {
    let stream = tls::connect(host, port, "h2").map_err(|e| format!("tls: {}", e))?;
    H2Conn::new(stream).start().map_err(|e| format!("h2: {}", e))
}

/// Opens the connection used for the unary `Send`, with a read timeout.
///
/// The server completes that call only when the destination peer answers.  A
/// peer that never answers would leave the writer blocked and every following
/// message queued behind it, which is exactly what was measured on the router.
fn open_send_conn(host: &str, port: u16) -> Result<MgmtConn, String> {
    let stream = tls::connect(host, port, "h2").map_err(|e| format!("tls: {}", e))?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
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
fn deliver(
    conn: &mut MgmtConn,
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
