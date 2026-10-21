//! NaCl box (crypto_box_seal) — el cifrado del canal de gestión de NetBird.
//!
//! Réplica exacta de `encryption/encryption.go` del upstream:
//!   nonce = random(24)
//!   out   = nonce || crypto_box_seal(msg, nonce, peer_pub, our_priv)
//!
//! La identidad del peer ES su clave WireGuard (X25519), por eso se usan las
//! mismas claves para cifrar y para el túnel.

use x25519_dalek::{PublicKey, StaticSecret};
use xsalsa20poly1305::aead::{Aead, KeyInit, Payload};
use xsalsa20poly1305::XSalsa20Poly1305;

pub const NONCE_SIZE: usize = 24;
pub const KEY_SIZE: usize = 32;

/// Clave privada WireGuard/X25519 del peer local.
#[derive(Clone)]
pub struct PeerKey(StaticSecret);

impl PeerKey {
    /// Genera un par de claves nuevo (equivalente a `wg genkey`).
    pub fn generate() -> Self {
        let mut bytes = [0u8; KEY_SIZE];
        // getrandom(2) a través de libc, igual que el cliente Go.
        unsafe {
            libc::getrandom(bytes.as_mut_ptr() as *mut libc::c_void, KEY_SIZE, 0);
        }
        Self(StaticSecret::from(bytes))
    }

    pub fn from_bytes(b: [u8; KEY_SIZE]) -> Self {
        Self(StaticSecret::from(b))
    }

    /// Clave pública en base64 (formato WireGuard: 32 bytes, base64 estándar).
    pub fn public_base64(&self) -> String {
        base64_encode(PublicKey::from(&self.0).as_bytes())
    }

    pub fn public_bytes(&self) -> [u8; KEY_SIZE] {
        PublicKey::from(&self.0).to_bytes()
    }

    /// Cifra un mensaje para el peer remoto.
    pub fn seal(&self, remote_pub: &[u8; KEY_SIZE], msg: &[u8]) -> Vec<u8> {
        let shared = self.0.diffie_hellman(&PublicKey::from(*remote_pub)).to_bytes();
        let cipher = XSalsa20Poly1305::new((&shared).into());
        let mut nonce = [0u8; NONCE_SIZE];
        unsafe {
            libc::getrandom(nonce.as_mut_ptr() as *mut libc::c_void, NONCE_SIZE, 0);
        }
        let ct = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg,
                    aad: &[],
                },
            )
            .expect("seal");
        let mut out = Vec::with_capacity(NONCE_SIZE + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    /// Descifra un mensaje recibido del peer remoto.
    pub fn open(&self, remote_pub: &[u8; KEY_SIZE], sealed: &[u8]) -> Option<Vec<u8>> {
        if sealed.len() < NONCE_SIZE {
            return None;
        }
        let (nonce, ct) = sealed.split_at(NONCE_SIZE);
        let shared = self.0.diffie_hellman(&PublicKey::from(*remote_pub)).to_bytes();
        let cipher = XSalsa20Poly1305::new((&shared).into());
        cipher
            .decrypt(
                nonce.into(),
                Payload {
                    msg: ct,
                    aad: &[],
                },
            )
            .ok()
    }
}

/// Base64 estándar con padding (el formato de clave de WireGuard).
/// Implementado a mano: `base64` como dependencia cuesta ~20 KB.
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
