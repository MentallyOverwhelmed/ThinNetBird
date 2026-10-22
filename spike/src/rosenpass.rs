//! The pre-shared key of Rosenpass, the one that the peers of NetBird 0.7x
//! and later need for the handshake of WireGuard.
//!
//! The official client runs a post-quantum key exchange with the peer (the
//! `cunicu.li/go-rosenpass` library) and programs the result in the
//! WireGuard interface as the pre-shared key of the peer. Until that
//! exchange completes, both ends program the same key, derived from the
//! public keys of the two peers: the **seed key**.
//!
//! The client of here does not run the exchange (it is a protocol of its
//! own, with a library of its own), so it programs the seed key and sends a
//! public key of Rosenpass in the messages of the signal server: the peer
//! tries the exchange, it does not complete, and both ends keep the seed
//! key, which is the same in the two.

use sha2::{Digest, Sha256};

/// The label that separates the ratchet of the expiry of the key.
const RATCHET_LABEL: &[u8] = b"netbird-rosenpass-expiry-ratchet";

/// The seed key of a pair of peers.
///
/// The keys are the public keys of WireGuard in base64, the same way the
/// official client has them. They are ordered before being joined, so the
/// result is the same in the two ends.
///
/// The key is the first 16 bytes of the base64 of each one, joined: 32
/// bytes, the size of a key of WireGuard.
pub fn seed_key(local_key: &str, remote_key: &str) -> Option<[u8; 32]> {
    let local = local_key.as_bytes();
    let remote = remote_key.as_bytes();
    if local.len() < 16 || remote.len() < 16 {
        return None;
    }
    let mut out = [0u8; 32];
    if local_key > remote_key {
        out[..16].copy_from_slice(&local[..16]);
        out[16..].copy_from_slice(&remote[..16]);
    } else {
        out[..16].copy_from_slice(&remote[..16]);
        out[16..].copy_from_slice(&local[..16]);
    }
    Some(out)
}

/// The successor of a key, when the key of the peer expires without a
/// renewal.
///
/// The renewal runs over the tunnel that the key itself opens, so the
/// replacement has to be the same in the two ends without talking.
pub fn ratchet_key(previous: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(RATCHET_LABEL);
    hasher.update(previous);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// A public key of Rosenpass of the client.
///
/// The exchange of Rosenpass is not here, so the key is only a mark that
/// tells the peer that this client speaks the protocol: without it the
/// peer would not program any pre-shared key and the handshake of
/// WireGuard would not match.
#[derive(Clone)]
pub struct Rosenpass {
    /// The public key of the client.
    pub public_key: [u8; 32],
    /// Whether the client accepts the peers that do not speak Rosenpass.
    ///
    /// A peer that does not speak it has no key, and then no pre-shared
    /// key is programmed in any of the two ends.
    pub permissive: bool,
}

impl Rosenpass {
    /// Generates the key pair of the client.
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        unsafe {
            libc::getrandom(bytes.as_mut_ptr() as *mut libc::c_void, 32, 0);
        }
        Rosenpass {
            public_key: bytes,
            permissive: true,
        }
    }

    /// The pre-shared key of a peer, when the two ends have to agree on one.
    ///
    /// It is `None` when the peer does not speak Rosenpass and the client
    /// is permissive: then no key is programmed in any of the two ends.
    pub fn preshared_key(
        &self,
        local_wg_key: &str,
        remote_wg_key: &str,
        remote_has_rosenpass: bool,
    ) -> Option<[u8; 32]> {
        if !remote_has_rosenpass && self.permissive {
            return None;
        }
        seed_key(local_wg_key, remote_wg_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_seed_key_is_the_same_in_the_two_ends() {
        let a = "zOL2sAB3B/I5ivquK96SBMy6LqoOv2BnM9wLlNMxTjs=";
        let b = "ghrNzxavlPTkOHvV9Sn2642pw3xHzclDvXCA84BGpjM=";
        assert_eq!(seed_key(a, b), seed_key(b, a));
    }

    #[test]
    fn the_seed_key_is_the_first_bytes_of_the_base64() {
        let a = "zOL2sAB3B/I5ivquK96SBMy6LqoOv2BnM9wLlNMxTjs=";
        let b = "ghrNzxavlPTkOHvV9Sn2642pw3xHzclDvXCA84BGpjM=";
        let key = seed_key(a, b).unwrap();
        // The keys are ordered, and the bigger one goes first: "zOL2sAB3B"
        // is bigger than "ghrNzxavlPTkOHvV".
        assert_eq!(&key[..16], b"zOL2sAB3B/I5ivqu");
        assert_eq!(&key[16..], b"ghrNzxavlPTkOHvV");
    }

    #[test]
    fn the_ratchet_is_different() {
        let key = [7u8; 32];
        let next = ratchet_key(&key);
        assert_ne!(next, key);
        assert_eq!(next, ratchet_key(&key));
    }
}
