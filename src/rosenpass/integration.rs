//! The client side of Rosenpass: the manager of `client/internal/rosenpass`
//! (`manager.go` and `netbird_handler.go`) and the key recovery state.
//!
//! The server (`super::server`) runs the exchange over UDP and reports a
//! completed or expired handshake per WireGuard peer. This module keeps the
//! per-peer state the official `NetbirdHandler` keeps (the initialized flag,
//! the chain key and the count of expiries) and turns the events into the
//! pre-shared-key writes the tunnel applies.
//!
//! The rendezvous key of a peer, the one both ends program before the first
//! exchange completes, is the account `--preshared-key` when set and the
//! deterministic seed of the pair of WireGuard keys otherwise
//! (`presharedKey` of `peer/conn.go`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::mpsc::Receiver;

use super::crypto::{mc_keypair, random_key, Key};
use super::server::{Event, Manager};

/// The label of `RatchetKey` (`seed.go`): it domain-separates the expiry
/// ratchet from any other use of the output key.
const RATCHET_LABEL: &[u8] = b"netbird-rosenpass-expiry-ratchet";

/// The state of one peer (`wireGuardPeer` of `netbird_handler.go`).
struct Peer {
    /// The Rosenpass public key of the peer, the `rp.PublicKey` of the peer.
    spk: Vec<u8>,
    /// True once a completed exchange set a Rosenpass-managed PSK.
    initialized: bool,
    /// The key of the last completed exchange, advanced by one ratchet step
    /// on the first expiry. `None` until the first exchange completes and
    /// after the peer falls back to the rendezvous key.
    chain_key: Option<Key>,
    /// The failed renewals since the last completed exchange.
    expiries: u32,
}

/// One write of a pre-shared key for the tunnel.
pub struct KeyUpdate {
    pub wg_key: [u8; 32],
    pub psk: Key,
    /// `SetPresharedKey(..., updateOnly)`: skip the write when the peer is
    /// not configured (the official passes the peer's initialized flag).
    pub update_only: bool,
}

/// The manager and the handler of the official client.
pub struct Integration {
    manager: Manager,
    events: Receiver<Event>,
    /// Our WireGuard public key, base64, an input of the seed key.
    local_key: String,
    /// The account `--preshared-key`, the rendezvous key when set.
    account: Option<Key>,
    peers: HashMap<[u8; 32], Peer>,
}

impl Integration {
    /// Starts the Rosenpass server on a fresh UDP port with a fresh McEliece
    /// key pair (`NewManager` + `Run`).
    pub fn start(local_key: String, account: Option<Key>) -> std::io::Result<Integration> {
        let (spk, ssk) = mc_keypair(&random_key());
        let (manager, events) = Manager::start(spk, ssk)?;
        Ok(Integration {
            manager,
            events,
            local_key,
            account,
            peers: HashMap::new(),
        })
    }

    /// The `RosenpassPubKey` of the offers and answers.
    pub fn pub_key(&self) -> &[u8] {
        self.manager.pub_key()
    }

    /// The `RosenpassServerAddr` the official advertises: `GetAddress()`, a
    /// UDP address with no host, so the port alone (`":port"`).
    pub fn server_addr(&self) -> String {
        format!(":{}", self.manager.port())
    }

    /// The UDP port where the peers reach the server, through the tunnel.
    pub fn port(&self) -> u16 {
        self.manager.port()
    }

    /// Whether Rosenpass has set a managed PSK for the peer, the validator of
    /// `presharedKey` that stops `UpdatePeer` from overwriting it.
    pub fn is_initialized(&self, wg_key: &[u8; 32]) -> bool {
        self.peers.get(wg_key).map(|p| p.initialized).unwrap_or(false)
    }

    /// `OnConnected`: registers the peer when it supports Rosenpass and
    /// starts the exchange when our key is the larger one.
    ///
    /// The official calls this on every connection establishment; here it is
    /// called from the offer and the answer. The exchange is only restarted
    /// when the peer's Rosenpass key is new, so a repeated offer does not
    /// churn the handshakes.
    pub fn on_connected(
        &mut self,
        wg_key: [u8; 32],
        rp_pub: Vec<u8>,
        wireguard_ip: &str,
        rp_addr: &str,
    ) {
        if rp_pub.is_empty() {
            if crate::debug::on("ROSENPASS") {
                eprintln!(
                    "  rosenpass: peer {} advertises no key, skipped",
                    crate::nacl::base64_encode(&wg_key)
                );
            }
            return;
        }
        if let Some(p) = self.peers.get(&wg_key) {
            if p.spk == rp_pub {
                return;
            }
        }

        // The endpoint is only known to the initiator: `bytes.Compare(m.spk,
        // rosenpassPubKey) == 1` starts the exchange, and the peer takes the
        // port of the advertised address with the WireGuard address of the
        // peer as the host.
        let controller = self.manager.pub_key() > rp_pub.as_slice();
        let endpoint = if controller {
            parse_endpoint(wireguard_ip, rp_addr)
        } else {
            None
        };
        if crate::debug::on("ROSENPASS") {
            eprintln!(
                "  rosenpass: peer {} key {} bytes, controller={} addr={} wgip={} endpoint={:?}",
                crate::nacl::base64_encode(&wg_key),
                rp_pub.len(),
                controller,
                rp_addr,
                wireguard_ip,
                endpoint
            );
        }

        // The PSK of the exchange itself: the account key, or the zero key
        // when there is none (`pcfg.PresharedKey` is only set when
        // `m.preSharedKey != nil`).
        let psk = self.account.unwrap_or([0u8; 32]);
        let address = wireguard_ip.parse().ok();
        self.manager
            .add_peer(wg_key, rp_pub.clone(), psk, endpoint, address);
        self.peers.insert(
            wg_key,
            Peer {
                spk: rp_pub,
                initialized: false,
                chain_key: None,
                expiries: 0,
            },
        );
    }

    /// `OnDisconnected`: drops the peer from the exchange.
    pub fn on_disconnected(&mut self, wg_key: [u8; 32]) {
        if self.peers.remove(&wg_key).is_some() {
            self.manager.remove_peer(wg_key);
        }
    }

    /// Drains the events of the exchange, applying the key recovery state,
    /// and returns the PSK writes the tunnel has to make.
    pub fn poll(&mut self) -> Vec<KeyUpdate> {
        let local_key = self.local_key.clone();
        let account = self.account;
        let mut updates = Vec::new();
        while let Ok(ev) = self.events.try_recv() {
            match ev {
                // HandshakeCompleted: program the exchanged key and reset the
                // recovery state.
                Event::Completed { wg_key, key } => {
                    let Some(peer) = self.peers.get_mut(&wg_key) else {
                        continue;
                    };
                    let update_only = peer.initialized;
                    peer.chain_key = Some(key);
                    peer.expiries = 0;
                    peer.initialized = true;
                    updates.push(KeyUpdate {
                        wg_key,
                        psk: key,
                        update_only,
                    });
                }
                // HandshakeExpired: the renewal did not happen, so the key
                // must be replaced without communication.
                Event::Expired { wg_key } => {
                    let Some(peer) = self.peers.get_mut(&wg_key) else {
                        continue;
                    };
                    peer.expiries += 1;
                    let psk = if let Some(prev) = peer.chain_key.filter(|_| peer.expiries == 1) {
                        let next = ratchet_key(&prev);
                        peer.chain_key = Some(next);
                        next
                    } else {
                        let next = rendezvous_key(account, &local_key, &wg_key, &peer.spk);
                        peer.chain_key = None;
                        peer.initialized = false;
                        next
                    };
                    updates.push(KeyUpdate {
                        wg_key,
                        psk,
                        update_only: true,
                    });
                }
            }
        }
        updates
    }
}

/// The successor key of `RatchetKey`: `SHA256(label || previous)`.
fn ratchet_key(prev: &Key) -> Key {
    let mut input = Vec::with_capacity(RATCHET_LABEL.len() + prev.len());
    input.extend_from_slice(RATCHET_LABEL);
    input.extend_from_slice(prev);
    crate::hash::sha256(&input)
}

/// The key both ends converge on without communication: the account key, or
/// the deterministic seed of the pair of WireGuard keys. When the seed
/// cannot be derived (a key shorter than 16 bytes) a random key is used, the
/// fail-closed path of the official.
fn rendezvous_key(
    account: Option<Key>,
    local_key: &str,
    wg_key: &[u8; 32],
    _spk: &[u8],
) -> Key {
    if let Some(key) = account {
        return key;
    }
    let remote = crate::nacl::base64_encode(wg_key);
    crate::client::deterministic_seed_key(local_key, &remote).unwrap_or_else(random_key)
}

/// The initiator's endpoint: the WireGuard address of the peer with the port
/// of the advertised Rosenpass address (`JoinHostPort(wireGuardIP, strPort)`).
///
/// `JoinHostPort` brackets a host that carries a colon, so an IPv6 WireGuard
/// address yields `[fd00::2]:port`; a bare `format!("{host}:{port}")` would
/// not parse and the initiator would never learn an endpoint.
fn parse_endpoint(wireguard_ip: &str, rp_addr: &str) -> Option<SocketAddr> {
    let port = rp_addr.rsplit_once(':').map(|(_, p)| p)?;
    let host = if wireguard_ip.contains(':') {
        format!("[{}]", wireguard_ip)
    } else {
        wireguard_ip.to_string()
    };
    format!("{}:{}", host, port).parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The ratchet of `seed.go`, against its own definition.
    #[test]
    fn the_ratchet_key_matches_sha256() {
        let prev = [0x11u8; 32];
        let mut input = Vec::new();
        input.extend_from_slice(RATCHET_LABEL);
        input.extend_from_slice(&prev);
        assert_eq!(ratchet_key(&prev), crate::hash::sha256(&input));
    }

    /// The rendezvous key with an account key is that key, whatever the
    /// WireGuard keys are.
    #[test]
    fn the_account_key_wins_as_the_rendezvous_key() {
        let account = [0x55u8; 32];
        assert_eq!(
            rendezvous_key(Some(account), "local", &[0x22u8; 32], &[]),
            account
        );
    }

    /// Without an account key the rendezvous key is the deterministic seed
    /// of the pair of WireGuard keys, the same `DeterministicSeedKey` the
    /// peer connection programs.
    #[test]
    fn the_seed_key_is_the_rendezvous_without_an_account_key() {
        let local = "LuryB+6n75r50aMHYEGlv7smnZ1a8izBVvneZzRVWGU=";
        let remote_bytes = [0x7fu8; 32];
        let remote = crate::nacl::base64_encode(&remote_bytes);
        let expected = crate::client::deterministic_seed_key(local, &remote).unwrap();
        assert_eq!(
            rendezvous_key(None, local, &remote_bytes, &[]),
            expected
        );
    }

    /// The endpoint takes the host of the WireGuard address and the port of
    /// the advertised Rosenpass address.
    #[test]
    fn the_endpoint_uses_the_wireguard_host_and_the_rosenpass_port() {
        assert_eq!(
            parse_endpoint("100.64.0.9", ":51234"),
            Some("100.64.0.9:51234".parse().unwrap())
        );
        assert_eq!(
            parse_endpoint("100.64.0.9", "1.2.3.4:6000"),
            Some("100.64.0.9:6000".parse().unwrap())
        );
        // An IPv6 host is bracketed like `net.JoinHostPort` does.
        assert_eq!(
            parse_endpoint("fd00::2", ":51234"),
            Some("[fd00::2]:51234".parse().unwrap())
        );
    }
}
