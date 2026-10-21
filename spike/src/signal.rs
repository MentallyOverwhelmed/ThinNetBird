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

use crate::h2client::{grpc_status, H2Conn, MgmtConn};
use crate::nacl::PeerKey;
use crate::sigpb;
use crate::tls;
use prost::Message;

const SVC: &str = "signalexchange.SignalExchange";

/// Header used to identify the peer on the signal server.
pub const HEADER_ID: &str = "x-wiretrustee-peer-id";
/// Header the server sends back once the peer is registered.
pub const HEADER_REGISTERED: &str = "x-wiretrustee-peer-registered";

/// Signal exchange client.
pub struct SignalClient {
    /// Connection with the receive stream (only for the receiver role).
    conn: Option<MgmtConn>,
    key: PeerKey,
    stream_id: u32,
    /// Queue of messages to deliver to the other peers.
    tx: Option<std::sync::mpsc::Sender<(String, sigpb::Body)>>,
}

impl SignalClient {
    /// Connects to the signal server and registers this peer.
    pub fn connect(host: &str, port: u16) -> Result<Self, String> {
        Self::connect_with(host, port, PeerKey::generate())
    }

    /// Connects only to send: no stream is opened, so the peer is not
    /// registered a second time (the signal server refuses it).
    pub fn connect_sender(host: &str, port: u16, key: PeerKey) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel::<(String, sigpb::Body)>();
        let send_host = host.to_string();
        let send_port = port;
        let send_key = key.clone();
        std::thread::spawn(move || {
            let mut conn = match open_conn(&send_host, send_port) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("signal send connection failed: {}", e);
                    return;
                }
            };
            while let Ok((remote_key, body)) = rx.recv() {
                if let Err(e) = deliver(&mut conn, &send_key, &send_host, &remote_key, &body) {
                    eprintln!("signal send failed: {}", e);
                }
            }
        });
        Ok(Self {
            conn: None,
            key,
            stream_id: 0,
            tx: Some(tx),
        })    }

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
        let (tx, rx) = mpsc::channel::<(String, sigpb::Body)>();
        let send_key = key.clone();
        let send_host = host.to_string();
        let send_port = port;
        std::thread::spawn(move || {
            let mut conn = match open_conn(&send_host, send_port) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("signal send connection failed: {}", e);
                    return;
                }
            };
            while let Ok((remote_key, body)) = rx.recv() {
                if let Err(e) = deliver(&mut conn, &send_key, &send_host, &remote_key, &body) {
                    eprintln!("signal send failed: {}", e);
                }
            }
        });

        Ok(Self {
            conn: Some(conn),
            key,
            stream_id,
            tx: Some(tx),
        })    }

    /// Our public key (the peer's WireGuard identity).
    pub fn public_key(&self) -> String {
        self.key.public_base64()
    }

    /// The peer key pair (shared with the management channel).
    pub fn key(&self) -> &PeerKey {
        &self.key
    }

    /// Encrypts and sends a message to a remote peer.
    pub fn send(&mut self, remote_key: &str, body: &sigpb::Body) -> Result<(), String> {
        let tx = self.tx.as_ref().ok_or("signal client cannot send")?;
        tx.send((remote_key.to_string(), body.clone()))
            .map_err(|e| format!("signal send queue: {}", e))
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
        let plain = self
            .key
            .open(&sender, &env.body)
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

/// Opens a TLS + HTTP/2 connection to the signal server.
fn open_conn(host: &str, port: u16) -> Result<MgmtConn, String> {
    let cfg = tls::client_config().map_err(|e| e.to_string())?;
    let cfg = std::sync::Arc::new(cfg);
    let stream = tls::connect(host, port, &cfg).map_err(|e| format!("tls: {}", e))?;
    H2Conn::new(stream).start().map_err(|e| format!("h2: {}", e))
}

/// Encrypts and delivers a message with the unary `Send` RPC.
fn deliver(
    conn: &mut MgmtConn,
    key: &PeerKey,
    authority: &str,
    remote_key: &str,
    body: &sigpb::Body,
) -> Result<(), String> {
    let remote_bytes = crate::mgmt::base64_decode(remote_key).ok_or("invalid remote key")?;
    if remote_bytes.len() != 32 {
        return Err("invalid remote key length".into());
    }
    let mut remote = [0u8; 32];
    remote.copy_from_slice(&remote_bytes);

    // The upstream client encrypts the Body itself: the `Message` type is
    // only used locally. Encrypting the Message would make the peer unable
    // to parse it.
    let sealed = key.seal(&remote, &body.encode_to_vec());
    let env = sigpb::EncryptedMessage {
        key: key.public_base64(),
        remote_key: remote_key.to_string(),
        body: sealed.into(),
    };
    // The signal server waits for the answer of the destination peer before
    // completing the `Send` call, so the response has to be read: a
    // fire-and-forget leaves the server hanging and the following messages
    // are never delivered.
    // The peer id header identifies the sender on the signal server, also
    // for the unary calls.
    let headers = vec![(HEADER_ID.to_string(), key.public_base64())];
    let resp = conn
        .call(
            &format!("/{}/Send", SVC),
            authority,
            &headers,
            &env.encode_to_vec(),
        )
        .map_err(|e| e.to_string())?;
    grpc_status(&resp)?;
    Ok(())
}
