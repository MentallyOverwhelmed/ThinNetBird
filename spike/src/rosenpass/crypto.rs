//! The cryptography of Rosenpass, as `cunicu.li/go-rosenpass` computes it.
//!
//! Everything here is a direct translation of `crypto.go` and `protocol.go`:
//!
//! * the keyed hash is the HMAC construction over BLAKE2b-256 (the label
//!   says BLAKE2s but the Go code calls `blake2b.New256`);
//! * `hash`/`mix` chain that construction over a list of inputs;
//! * the AEAD is ChaCha20-Poly1305 with a zero nonce during the handshake and
//!   XChaCha20-Poly1305 for the biscuits;
//! * the static KEM is Classic McEliece 460896 (the round-3 ciphertext of the
//!   `cunicu/circl` fork, 188 bytes) and the ephemeral KEM is Kyber-512.
//!
//! The BLAKE2b-256 vectors and the precomputed `kh*` chain are checked
//! against the Go oracle in the tests of `blake2b.rs` and below.

use std::sync::OnceLock;

use rand_core::RngCore;

use crate::blake2b::blake2b256_keyed;
use crate::cipher;

/// A Rosenpass key: 32 bytes.
pub type Key = [u8; 32];

/// The size of the Classic McEliece ciphertext (with the 32-byte
/// confirmation of the round-3 ciphertext of the fork).
pub const MC_CT: usize = 188;
/// The size of the Classic McEliece public key.
pub const MC_PK: usize = 524160;
/// The size of the Classic McEliece secret key.
pub const MC_SK: usize = 13608;
/// The size of the Kyber-512 public key.
pub const KY_PK: usize = 800;
/// The size of the Kyber-512 secret key.
pub const KY_SK: usize = 1632;
/// The size of the Kyber-512 ciphertext.
pub const KY_CT: usize = 768;

/// The labels of `protocol.go`.
const LBL_PROTOCOL: &[u8] = b"Rosenpass v1 mceliece460896 Kyber512 ChaChaPoly1305 BLAKE2s";
const LBL_MAC: &[u8] = b"mac";
const LBL_PEER_ID: &[u8] = b"peer id";
const LBL_BISCUIT_AD: &[u8] = b"biscuit additional data";
const LBL_CKE: &[u8] = b"chaining key extract";
const LBL_CKI: &[u8] = b"chaining key init";
const LBL_MIX: &[u8] = b"mix";
const LBL_RESP_ENC: &[u8] = b"responder handshake encryption";
const LBL_INI_ENC: &[u8] = b"initiator handshake encryption";
const LBL_HS_ENC: &[u8] = b"handshake encryption";
const LBL_USER: &[u8] = b"user";
const LBL_ROSENPASS_EU: &[u8] = b"rosenpass.eu";
const LBL_WIREGUARD_PSK: &[u8] = b"wireguard psk";

/// The keyed BLAKE2b of the Go `blake2`.
fn blake2(k: &Key, d: &[u8]) -> Key {
    blake2b256_keyed(k, d)
}

/// The HMAC construction of the Go `hmac`.
fn hmac(k: &Key, d: &[u8]) -> Key {
    let mut ik = [0u8; 32];
    let mut ok = [0u8; 32];
    for i in 0..32 {
        ik[i] = k[i] ^ 0x36;
        ok[i] = k[i] ^ 0x5c;
    }
    let outer = blake2(&ik, d);
    blake2(&ok, &outer)
}

/// The keyed hash and the mixing of the Go `key` type.
pub trait KeyExt {
    /// `key.hash(data...)`: the key chained through the HMAC.
    fn hash(&self, data: &[&[u8]]) -> Key;
    /// `key.mix(data...)`: each input is folded through `hash(khMix, d)`.
    fn mix(&self, data: &[&[u8]]) -> Key;
}

impl KeyExt for Key {
    fn hash(&self, data: &[&[u8]]) -> Key {
        let mut k = *self;
        for d in data {
            k = hmac(&k, d);
        }
        k
    }

    fn mix(&self, data: &[&[u8]]) -> Key {
        let mix_key = kh().mix;
        let mut k = *self;
        for d in data {
            k = k.hash(&[&mix_key]).hash(&[d]);
        }
        k
    }
}

/// The precomputed `kh*` of `protocol.go`.
#[derive(Clone)]
pub struct Kh {
    pub cke: Key,
    pub cki: Key,
    pub mac: Key,
    pub biscuit_ad: Key,
    pub peer_id: Key,
    pub mix: Key,
    pub osk: Key,
    pub res_enc: Key,
    pub ini_enc: Key,
    pub hs_enc: Key,
}

static KH: OnceLock<Kh> = OnceLock::new();

/// The `kh*` constants, computed once.
pub fn kh() -> &'static Kh {
    KH.get_or_init(|| {
        let proto = [0u8; 32].hash(&[LBL_PROTOCOL]);
        let cke = proto.hash(&[LBL_CKE]);
        Kh {
            cke,
            cki: proto.hash(&[LBL_CKI]),
            mac: proto.hash(&[LBL_MAC]),
            biscuit_ad: proto.hash(&[LBL_BISCUIT_AD]),
            peer_id: proto.hash(&[LBL_PEER_ID]),
            mix: cke.hash(&[LBL_MIX]),
            osk: cke.hash(&[LBL_USER, LBL_ROSENPASS_EU, LBL_WIREGUARD_PSK]),
            res_enc: cke.hash(&[LBL_RESP_ENC]),
            ini_enc: cke.hash(&[LBL_INI_ENC]),
            hs_enc: cke.hash(&[LBL_HS_ENC]),
        }
    })
}

/// `PeerIDFromPublicKey`: the keyed hash of the public key with `khPeerID`.
pub fn peer_id(spk: &[u8]) -> Key {
    kh().peer_id.hash(&[spk])
}

/// ChaCha20-Poly1305 with a 12-byte nonce.
pub fn seal(k: &Key, nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    cipher::seal(k, nonce, aad, pt)
}

/// Opens a ChaCha20-Poly1305 message; `None` when the tag does not match.
pub fn open(k: &Key, nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    cipher::open(k, nonce, aad, ct)
}

/// XChaCha20-Poly1305 with a 24-byte nonce.
pub fn seal_x(k: &Key, nonce: &[u8; 24], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    cipher::seal_x(k, nonce, aad, pt)
}

/// Opens an XChaCha20-Poly1305 message; `None` when the tag does not match.
pub fn open_x(k: &Key, nonce: &[u8; 24], aad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    cipher::open_x(k, nonce, aad, ct)
}

// ----------------------------------------------------------------- random ---

/// The system random source, `crypto/rand` of Go.
pub struct Random;

impl rand_core::RngCore for Random {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut offset = 0;
        while offset < dest.len() {
            let n = unsafe {
                libc::getrandom(
                    dest[offset..].as_mut_ptr() as *mut libc::c_void,
                    dest.len() - offset,
                    0,
                )
            };
            if n <= 0 {
                // getrandom(2) failing is fatal for a key exchange.
                panic!("getrandom failed");
            }
            offset += n as usize;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for Random {}

/// A fresh 32-byte key from the system random source.
pub fn random_key() -> Key {
    let mut k = [0u8; 32];
    Random.fill_bytes(&mut k);
    k
}

/// `n` fresh bytes from the system random source.
pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    Random.fill_bytes(&mut b);
    b
}

// -------------------------------------------------------------------- KEM ---

/// A Classic McEliece 460896 key pair from a 32-byte entropy, the
/// `DeriveKeyPair` of the Go fork. Returns `(public, secret)`.
pub fn mc_keypair(entropy: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    classic_mceliece_rust::circl::keypair(entropy)
}

/// Encapsulates to a Classic McEliece public key: `(ciphertext, key)`.
pub fn mc_encap(pk: &[u8]) -> (Vec<u8>, Key) {
    let mut ct = [0u8; MC_CT];
    let mut key = [0u8; 32];
    classic_mceliece_rust::circl::encapsulate(pk, &mut ct, &mut key, &mut Random);
    (ct.to_vec(), key)
}

/// Decapsulates a Classic McEliece ciphertext. Returns the shared key and
/// whether the confirmation matched; the key is derived either way, exactly
/// like the Go fork (which never errors).
pub fn mc_decap(sk: &[u8], ct: &[u8]) -> (Key, bool) {
    let ct: &[u8; MC_CT] = ct.try_into().expect("bad McEliece ciphertext length");
    let mut key = [0u8; 32];
    let ok = classic_mceliece_rust::circl::decapsulate(ct, sk, &mut key);
    (key, ok)
}

/// A Kyber-512 key pair: `(public, secret)`.
pub fn ky_keypair() -> (Vec<u8>, Vec<u8>) {
    let kp = pqc_kyber::keypair(&mut Random).expect("kyber keypair");
    (kp.public.to_vec(), kp.secret.to_vec())
}

/// Encapsulates to a Kyber-512 public key: `(ciphertext, key)`.
pub fn ky_encap(pk: &[u8]) -> (Vec<u8>, Key) {
    let (ct, ss) = pqc_kyber::encapsulate(pk, &mut Random).expect("kyber encapsulate");
    let mut key = [0u8; 32];
    key.copy_from_slice(&ss);
    (ct.to_vec(), key)
}

/// Decapsulates a Kyber-512 ciphertext.
pub fn ky_decap(sk: &[u8], ct: &[u8]) -> Key {
    let ss = pqc_kyber::decapsulate(ct, sk).expect("kyber decapsulate");
    let mut key = [0u8; 32];
    key.copy_from_slice(&ss);
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The KEM of each direction of the exchange, against itself: the
    /// interoperability with the Go fork is checked by the oracle test.
    #[test]
    fn the_mceliece_round_trip() {
        let (pk, sk) = mc_keypair(&[0x5au8; 32]);
        assert_eq!(pk.len(), MC_PK);
        assert_eq!(sk.len(), MC_SK);
        let (ct, key) = mc_encap(&pk);
        assert_eq!(ct.len(), MC_CT);
        let (key2, ok) = mc_decap(&sk, &ct);
        assert!(ok);
        assert_eq!(key, key2);
    }

    /// A tampered ciphertext is rejected (the confirmation fails).
    #[test]
    fn the_mceliece_rejects_a_tampered_ciphertext() {
        let (pk, sk) = mc_keypair(&[0x33u8; 32]);
        let (mut ct, key) = mc_encap(&pk);
        ct[0] ^= 1;
        let (key2, ok) = mc_decap(&sk, &ct);
        assert!(!ok);
        assert_ne!(key, key2);
    }

    /// The Kyber round trip.
    #[test]
    fn the_kyber_round_trip() {
        let (pk, sk) = ky_keypair();
        assert_eq!(pk.len(), KY_PK);
        assert_eq!(sk.len(), KY_SK);
        let (ct, key) = ky_encap(&pk);
        assert_eq!(ct.len(), KY_CT);
        assert_eq!(key, ky_decap(&sk, &ct));
    }

    /// The `kh*` chain against the Go oracle (`rporacle kh`).
    #[test]
    fn the_precomputed_keys() {
        let kh = kh();
        let hex = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();
        assert_eq!(
            hex(&kh.cke),
            "ee012b3f1b77c05465a3195207910d6f7565077a0d611bc72572a138a0bb47cc"
        );
        assert_eq!(
            hex(&kh.cki),
            "abea67e8d16035b6495cda4786bff0d0dad936ded93c54c8b533652ad98a6946"
        );
        assert_eq!(
            hex(&kh.mac),
            "8779e72b17ae66d7e46d93dc16c3b3c4491e54e1c79b0d8bebb8f2817f297e4b"
        );
        assert_eq!(
            hex(&kh.mix),
            "41d20e68ac3b0eba4e4d8b3a1a01fe18404d9d30c61ae3ba6739053af8d6049f"
        );
        assert_eq!(
            hex(&kh.osk),
            "0cf2591fd46ab229d5df5a72688ce75801e8e6b8673755189cc36482a7cac9c0"
        );
    }
}
