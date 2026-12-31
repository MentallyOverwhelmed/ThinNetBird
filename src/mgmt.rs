//! NetBird management service client.
//!
//! Replica of upstream's `shared/management/client/grpc.go`, on top of the
//! own HTTP/2 client.
//!
//! Flow:
//!   1. `GetServerKey` → server's X25519 public key (unencrypted).
//!   2. `Login` → `LoginRequest` encrypted with NaCl box against that key.
//!   3. `Sync` → stream of encrypted `SyncResponse` (network map).

use crate::h2client::{grpc_status, first_message, H2Conn, MgmtConn};
use crate::live::{self, Problem};
use crate::nacl::PeerKey;
use crate::pb;
use crate::tls;
use prost::Message;

const SVC: &str = "management.ManagementService";

/// Management server client.
pub struct MgmtClient {
    conn: MgmtConn,
    key: PeerKey,
    server_key: [u8; 32],
    authority: String,
    /// Session token (JWT) for authenticated calls.
    token: Option<String>,
}

/// Records the problem behind the error of a call.
fn recorded<T>(result: Result<T, String>) -> Result<T, String> {
    if let Err(e) = &result {
        live::server(Some(Problem::of_call(e)));
    }
    result
}

/// How long the management server may take to answer a call.
const REPLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The read timeout of the open stream: a quiet server is asked for a sign of
/// life after 30 s and has 10 s to answer, like in the official client.
const STREAM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

impl MgmtClient {
    /// Connects to the management server and fetches its public key.
    ///
    /// The identity comes from `NB_PRIVATE_KEY` (WireGuard format, base64):
    /// a client that logs in again as a peer that is already registered
    /// needs its original key, because the setup key is single use and the
    /// management server refuses to add the same key twice.
    ///
    /// The address is a host with an optional port, 443 by default.
    ///
    /// The problem that it finds is recorded for the state file, here and in
    /// the calls that follow; the first map of the network clears it.
    pub fn connect(address: &str, key: PeerKey) -> Result<Self, String> {
        let (host, port, _, authority) =
            crate::tls::parse_https_url(&format!("https://{}", address))?;
        let stream = tls::connect(&host, port, "h2").map_err(|e| {
            live::server(Some(Problem::of_connection(&e)));
            format!("tls: {}", e)
        })?;
        live::beat();
        crate::servers::remember(&host, stream.peer_ip());
        // The management stream is idle when no map updates arrive; keepalive
        // probes keep the NAT mapping open and wake a dead read to reconnect.
        stream
            .set_keepalive(30, 10, 3)
            .map_err(|e| format!("keepalive: {}", e))?;
        // A server that accepts the connection and stays silent keeps the
        // keepalive happy: only a limit on the reads ends the wait.
        stream
            .set_read_timeout(Some(REPLY_TIMEOUT))
            .map_err(|e| format!("read timeout: {}", e))?;
        let conn = recorded(H2Conn::new(stream).start().map_err(|e| format!("h2: {}", e)))?;

        let mut me = Self {
            conn,
            key,
            server_key: [0u8; 32],
            authority,
            token: None,
        };
        me.server_key = recorded(me.get_server_key())?;
        live::beat();
        Ok(me)
    }

    /// `GetServerKey(Empty) returns (ServerKeyResponse)`.
    pub fn get_server_key(&mut self) -> Result<[u8; 32], String> {
        let resp = self
            .conn
            .call(
                &format!("/{}/GetServerKey", SVC),
                &self.authority,
                &self.extra_headers(),
                &[],
            )
            .map_err(|e| e.to_string())?;
        grpc_status(&resp)?;
        let body = first_message(&resp.body).ok_or("empty response")?;
        let sk = pb::ServerKeyResponse::decode(body).map_err(|e| e.to_string())?;
        let raw = base64_decode(&sk.key).ok_or("invalid server key")?;
        if raw.len() != 32 {
            return Err("server key with invalid length".into());
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&raw);
        Ok(out)
    }

    /// `Login(EncryptedMessage) returns (EncryptedMessage)`.
    ///
    /// The body is encrypted with NaCl box: server key + our key.
    pub fn login(&mut self, setup_key: &str, jwt_token: &str, meta: pb::PeerSystemMeta) -> Result<pb::LoginResponse, String> {
        let login = recorded(self.call_login(setup_key, jwt_token, meta));
        live::beat();
        login
    }

    fn call_login(&mut self, setup_key: &str, jwt_token: &str, meta: pb::PeerSystemMeta) -> Result<pb::LoginResponse, String> {
        let req = pb::LoginRequest {
            setup_key: setup_key.to_string(),
            meta: Some(meta),
            jwt_token: jwt_token.to_string(),
            peer_keys: None,
            dns_labels: vec![],
        };
        let body = prost::Message::encode_to_vec(&req);
        let sealed = self.key.seal(&self.server_key, &body);
        let env = pb::EncryptedMessage {
            wg_pub_key: self.key.public_base64(),
            body: sealed.into(),
            version: 0,
        };
        let payload = prost::Message::encode_to_vec(&env);

        let resp = self
            .conn
            .call(
                &format!("/{}/Login", SVC),
                &self.authority,
                &self.extra_headers(),
                &payload,
            )
            .map_err(|e| e.to_string())?;
        grpc_status(&resp)?;
        let raw = first_message(&resp.body).ok_or("empty response")?;
        let env = pb::EncryptedMessage::decode(raw).map_err(|e| e.to_string())?;
        let plain = self
            .key
            .open(&self.server_key, &env.body)
            .ok_or("could not decrypt server response")?;
        pb::LoginResponse::decode(plain.as_slice()).map_err(|e| e.to_string())
    }

    /// `GetDeviceAuthorizationFlow(EncryptedMessage) returns (EncryptedMessage)`.
    ///
    /// The response is ENCRYPTED with NaCl box: used to validate encryption
    /// against the real server without needing to authenticate.
    pub fn device_authorization_flow(
        &mut self,
    ) -> Result<pb::DeviceAuthorizationFlow, String> {
        let req = pb::DeviceAuthorizationFlowRequest {};
        let body = prost::Message::encode_to_vec(&req);
        let sealed = self.key.seal(&self.server_key, &body);
        let env = pb::EncryptedMessage {
            wg_pub_key: self.key.public_base64(),
            body: sealed.into(),
            version: 0,
        };
        let payload = prost::Message::encode_to_vec(&env);

        let resp = self
            .conn
            .call(
                &format!("/{}/GetDeviceAuthorizationFlow", SVC),
                &self.authority,
                &self.extra_headers(),
                &payload,
            )
            .map_err(|e| e.to_string())?;
        grpc_status(&resp)?;
        let raw = first_message(&resp.body).ok_or("empty response")?;
        let env = pb::EncryptedMessage::decode(raw).map_err(|e| e.to_string())?;
        let plain = self
            .key
            .open(&self.server_key, &env.body)
            .ok_or("could not decrypt server response")?;
        pb::DeviceAuthorizationFlow::decode(plain.as_slice()).map_err(|e| e.to_string())
    }

    /// Builds the peer metadata sent on login.
    ///
    /// The overlay of both address families is supported, so the metadata
    /// announces it; use `peer_meta_v6` to keep it out when the host runs
    /// with `--disable-ipv6`.
    pub fn peer_meta(hostname: &str) -> pb::PeerSystemMeta {
        Self::peer_meta_v6(hostname, true)
    }

    /// The NetBird release whose control-plane features this client implements.
    ///
    /// The management server gates firewall port ranges on 0.48.0. Later gates
    /// would change the protocol in ways this client does not implement: the DNS
    /// forwarder port on 0.59.0 and native SSH on 0.60.0. The `-thinnetbird`
    /// suffix identifies the client; the server strips it before comparing.
    const NETBIRD_COMPAT_VERSION: &str = "0.48.0";

    /// The same, telling whether the overlay speaks IPv6.
    ///
    /// The capabilities are the ones of the official client
    /// (`shared/management/client/grpc.go:1084-1093`): `SourcePrefixes` is
    /// always advertised and `IPv6Overlay` only when IPv6 is not disabled.
    pub fn peer_meta_v6(hostname: &str, ipv6: bool) -> pb::PeerSystemMeta {
        // PeerCapabilitySourcePrefixes = 1, PeerCapabilityIPv6Overlay = 2
        // (`shared/management/networkmap/nmdata/peer.go:12-13`).
        let mut capabilities = vec![1];
        if ipv6 {
            capabilities.push(2);
        }
        pb::PeerSystemMeta {
            hostname: hostname.to_string(),
            go_os: "linux".to_string(),
            kernel: kernel_version(),
            core: std::env::consts::ARCH.to_string(),
            platform: "linux".to_string(),
            os: "linux".to_string(),
            netbird_version: format!("{}-thinnetbird", Self::NETBIRD_COMPAT_VERSION),
            ui_version: String::new(),
            kernel_version: kernel_version(),
            os_version: os_version(),
            network_addresses: vec![],
            sys_serial_number: String::new(),
            sys_product_name: String::new(),
            sys_manufacturer: String::new(),
            environment: None,
            files: vec![],
            flags: None,
            capabilities,
            // SyncMessageVersion::Base: the server sends an expanded network
            // map instead of the "components" format, which would have to be
            // recomputed locally.
            sync_message_version: 0,
            certificate_proofs: vec![],
        }
    }

    /// `Sync(EncryptedMessage) returns (stream EncryptedMessage)`.
    ///
    /// Opens the stream and returns the first `SyncResponse` (the network
    /// map) and the id of the stream.
    ///
    /// The stream stays open: the server sends in it the updates of the
    /// map, that is, the peers that come and the peers that go.
    ///
    /// The server only updates what it knows about a registered peer, such as
    /// the version, from the `meta` of this request.
    pub fn sync_stream(
        &mut self,
        meta: &pb::PeerSystemMeta,
    ) -> Result<(pb::SyncResponse, u32), String> {
        let stream = recorded(self.open_sync(meta))?;
        live::server(None);
        Ok(stream)
    }

    fn open_sync(&mut self, meta: &pb::PeerSystemMeta) -> Result<(pb::SyncResponse, u32), String> {
        let req = pb::SyncRequest { meta: Some(meta.clone()) };
        let body = prost::Message::encode_to_vec(&req);
        let sealed = self.key.seal(&self.server_key, &body);
        let env = pb::EncryptedMessage {
            wg_pub_key: self.key.public_base64(),
            body: sealed.into(),
            version: 0,
        };
        let payload = prost::Message::encode_to_vec(&env);

        let stream_id = self
            .conn
            .open_stream(
                &format!("/{}/Sync", SVC),
                &self.authority,
                &self.extra_headers(),
                &payload,
            )
            .map_err(|e| e.to_string())?;

        let first = self.read_sync(stream_id)?;
        // The updates come when the network changes, which may take days.
        self.conn
            .set_read_timeout(Some(STREAM_TIMEOUT))
            .map_err(|e| format!("read timeout: {}", e))?;
        Ok((first, stream_id))
    }

    /// The next update of the network map.
    ///
    /// It is `None` when the server closed the stream.
    pub fn sync_next(
        &mut self,
        stream_id: u32,
        stop: &crate::thread::Stop,
    ) -> Result<Option<pb::SyncResponse>, String> {
        let msg = match self
            .conn
            .recv_message_alive_until(stream_id, || stop.tripped())
            .map_err(|e| e.to_string())?
        {
            Some(m) => m,
            None => return Ok(None),
        };
        let resp = self.read_sync_message(&msg)?;
        Ok(Some(resp))
    }

    /// Reads the first message of the stream of sync.
    fn read_sync(&mut self, stream_id: u32) -> Result<pb::SyncResponse, String> {
        let msg = self
            .conn
            .recv_message(stream_id)
            .map_err(|e| e.to_string())?
            .ok_or("stream closed without sending data")?;
        self.read_sync_message(&msg)
    }

    /// Decrypts and decodes a message of the stream of sync.
    fn read_sync_message(&self, msg: &[u8]) -> Result<pb::SyncResponse, String> {
        let env = pb::EncryptedMessage::decode(msg).map_err(|e| e.to_string())?;
        let plain = self
            .key
            .open(&self.server_key, &env.body)
            .ok_or("could not decrypt the SyncResponse")?;
        let resp = pb::SyncResponse::decode(plain.as_slice()).map_err(|e| e.to_string())?;
        if crate::debug::on("SYNC") {
            eprintln!(
                "the response of the sync: the map {} with {} peers, the envelope {}",
                resp.network_map.is_some(),
                resp.network_map
                    .as_ref()
                    .map(|m| m.remote_peers.len())
                    .unwrap_or(0),
                false,
            );
        }
        Ok(resp)
    }

    /// Extra headers (session token).
    fn extra_headers(&self) -> Vec<(String, String)> {
        match &self.token {
            Some(t) => vec![("authorization".into(), format!("Bearer {}", t))],
            None => vec![],
        }
    }

    /// Public key of the peer (WireGuard identity).
    pub fn public_key(&self) -> String {
        self.key.public_base64()
    }

    /// The peer key pair, so the signal channel can reuse the same identity.
    pub fn key(&self) -> &PeerKey {
        &self.key
    }

    /// The identity of the peer, from the environment or a new one.
    ///
    /// `NB_PRIVATE_KEY` holds the key in WireGuard format (base64), either
    /// directly or as the path of a file with it. An existing peer logs in
    /// with this key; new peers generate one. The second value says whether
    /// the environment was used, so the setup key argument is not required.
    pub fn resolve_key() -> (PeerKey, bool) {
        if let Ok(name) = std::env::var("NB_PRIVATE_KEY") {
            let text = std::fs::read_to_string(&name)
                .ok()
                .unwrap_or_else(|| name.clone());
            let text = text.trim_ascii().to_string();
            if !text.is_empty() {
                if let Some(bytes) = base64_decode(&text) {
                    if bytes.len() == 32 {
                        let mut b = [0u8; 32];
                        b.copy_from_slice(&bytes);
                        return (PeerKey::from_bytes(b), true);
                    }
                }
            }
            eprintln!("NB_PRIVATE_KEY: invalid key, generating a new one");
        }
        (PeerKey::generate(), false)
    }

    /// Server public key (for diagnostics).
    pub fn server_key_for_print(&self) -> [u8; 32] {
        self.server_key
    }
}

/// Kernel version string (best effort).
fn kernel_version() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim_ascii().to_string())
        .unwrap_or_default()
}

/// OS version string (best effort).
fn os_version() -> String {
    std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("PRETTY_NAME="))
                .map(|l| l.trim_start_matches("PRETTY_NAME=").trim_matches('"').to_string())
        })
        .unwrap_or_default()
}

/// Standard base64 with padding (NetBird keys are base64).
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for b in bytes {
        if b == b'=' {
            break;
        }
        let v = val(b)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_meta_reports_the_version_that_negotiates_port_ranges() {
        let meta = MgmtClient::peer_meta_v6("host", true);
        assert_eq!(meta.netbird_version, "0.48.0-thinnetbird");
        assert_eq!(meta.capabilities, vec![1, 2]);
        let meta = MgmtClient::peer_meta_v6("host", false);
        assert_eq!(meta.capabilities, vec![1]);
    }
}
