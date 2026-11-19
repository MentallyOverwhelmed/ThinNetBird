//! NaCl box (the Go `nacl/box`) - the encryption of NetBird's management
//! channel.
//!
//! Exact replica of the upstream `encryption/encryption.go`, which uses
//! `golang.org/x/crypto/nacl/box`:
//!
//! ```text
//! nonce = random(24)
//! out   = nonce || tag(16) || secretbox(msg, nonce, X25519(our_priv, peer_pub))
//! ```
//!
//! ## Two details that break interoperability
//!
//! 1. **Key derivation.** Go's `box.Precompute` does:
//!    1. `shared = X25519(clamp(priv), mask(pub))`  (standard X25519)
//!    2. `k1     = HSalsa20(zeros, shared)`
//!    and then `secretbox.Seal` applies `HSalsa20(nonce[0..16], k1)`.
//!    libsodium (and therefore the RustCrypto `crypto_box` crate) inserts one
//!    extra HSalsa20-with-zeros step, so `crypto_box` is NOT compatible with
//!    Go. We use `crypto_secretbox` with the pre-derived key instead.
//!
//! 2. **Tag position.** Go's secretbox writes `tag || ciphertext`; the
//!    RustCrypto AEAD writes `ciphertext || tag`. We use the detached API and
//!    reorder to match Go.
//!
//! The peer's identity IS its WireGuard key (X25519), so the same keys are
//! used for encryption and for the tunnel.

use crate::x25519;
use crate::xsalsa;

pub const NONCE_SIZE: usize = 24;
pub const KEY_SIZE: usize = 32;
pub const TAG_SIZE: usize = 16;

/// The peer's WireGuard/X25519 private key.
#[derive(Clone)]
pub struct PeerKey([u8; KEY_SIZE]);

impl PeerKey {
    /// Generates a new key pair (equivalent to `wg genkey`).
    pub fn generate() -> Self {
        let mut bytes = [0u8; KEY_SIZE];
        // getrandom(2) through libc, same as the Go client.
        unsafe {
            libc::getrandom(bytes.as_mut_ptr() as *mut libc::c_void, KEY_SIZE, 0);
        }
        Self(bytes)
    }

    pub fn from_bytes(b: [u8; KEY_SIZE]) -> Self {
        Self(b)
    }

    /// Public key in base64 (WireGuard format: 32 bytes, standard base64).
    pub fn public_base64(&self) -> String {
        base64_encode(&self.public_bytes())
    }

    pub fn public_bytes(&self) -> [u8; KEY_SIZE] {
        x25519::public_key(&self.0).unwrap_or([0u8; KEY_SIZE])
    }

    /// The private key, as WireGuard expects it.
    pub fn private_bytes(&self) -> [u8; KEY_SIZE] {
        self.0
    }

    /// The secretbox key, derived exactly like Go's `box.Precompute`.
    ///
    /// Deriving it is an X25519 operation.  On the router (666 MHz MIPS, no
    /// 64-bit arithmetic) that is the expensive part of sending a message, so
    /// a caller that talks to the same peer again keeps the result and uses
    /// `seal_with_key` / `open_with_key` instead of sealing the whole thing
    /// again.
    pub fn secretbox_key(&self, remote_pub: &[u8; KEY_SIZE]) -> [u8; KEY_SIZE] {
        let x25519 = x25519::shared_secret(&self.0, remote_pub).unwrap_or([0u8; KEY_SIZE]);
        // k1 = HSalsa20(zeros16, x25519)
        xsalsa::hsalsa20_key(&x25519, &[0u8; 16])
    }

    /// Encrypts a message for the remote peer.
    pub fn seal(&self, remote_pub: &[u8; KEY_SIZE], msg: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; NONCE_SIZE];
        unsafe {
            libc::getrandom(nonce.as_mut_ptr() as *mut libc::c_void, NONCE_SIZE, 0);
        }
        self.seal_with_nonce(remote_pub, msg, &nonce)
    }

    /// Encrypts with a given nonce (for test vectors).
    ///
    /// Output layout is Go's: `nonce(24) || tag(16) || ciphertext`.
    pub fn seal_with_nonce(
        &self,
        remote_pub: &[u8; KEY_SIZE],
        msg: &[u8],
        nonce: &[u8; NONCE_SIZE],
    ) -> Vec<u8> {
        let key = self.secretbox_key(remote_pub);
        // The order of the pieces is the one of Go: the nonce, the tag
        // and the text.
        xsalsa::seal(&key, nonce, msg)
    }

    /// Decrypts a message received from the remote peer.
    pub fn open(&self, remote_pub: &[u8; KEY_SIZE], sealed: &[u8]) -> Option<Vec<u8>> {
        if sealed.len() < NONCE_SIZE + TAG_SIZE {
            return None;
        }
        let key = self.secretbox_key(remote_pub);
        // The order of the pieces: the nonce, the tag and the text.
        xsalsa::open(&key, sealed)
    }
}

/// Encrypts a message with a secretbox key that was already derived.
///
/// The layout is the one of Go: `nonce(24) || tag(16) || ciphertext`.
pub fn seal_with_key(key: &[u8; KEY_SIZE], msg: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; NONCE_SIZE];
    unsafe {
        libc::getrandom(nonce.as_mut_ptr() as *mut libc::c_void, NONCE_SIZE, 0);
    }
    xsalsa::seal(key, &nonce, msg)
}

/// Decrypts a message with a secretbox key that was already derived.
pub fn open_with_key(key: &[u8; KEY_SIZE], sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < NONCE_SIZE + TAG_SIZE {
        return None;
    }
    xsalsa::open(key, sealed)
}

/// Standard base64 with padding (the WireGuard key format).
/// Implemented by hand: the `base64` crate costs ~20 KB.
pub fn base64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test vector generated with `golang.org/x/crypto/nacl/box` (Go):
    ///
    /// ```text
    /// priv = 0102...20   pub = 201f...01   nonce = 1112...28
    /// msg  = "hello netbird thin"
    /// seal = 1112131415161718191a1b1c1d1e1f202122232425262728   (nonce)
    ///        9e6dace0cb2d3260623392c806771ba7                     (tag)
    ///        5531d0f6c5578bf634ce3af53122d3a04a                   (ciphertext)
    /// ```
    ///
    /// If this test fails, the encryption is NOT compatible with the server.
    #[test]
    fn go_test_vector() {
        let priv_key: [u8; 32] = [
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31, 32,
        ];
        let pub_key: [u8; 32] = [
            32, 31, 30, 29, 28, 27, 26, 25, 24, 23, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 12,
            11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1,
        ];
        let nonce: [u8; 24] = [
            0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
            0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
        ];
        let key = PeerKey::from_bytes(priv_key);
        let msg = b"hola netbird thin";
        let sealed = key.seal_with_nonce(&pub_key, msg, &nonce);
        let hex: String = sealed.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(
            hex,
            "1112131415161718191a1b1c1d1e1f202122232425262728\
             9e6dace0cb2d3260623392c806771ba7\
             5531d0f6c5578bf634ce3af53122d3a04a"
        );
        let plain = key.open(&pub_key, &sealed).expect("decrypt");
        assert_eq!(plain, msg);
    }
}

