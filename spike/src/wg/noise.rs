//! The handshake of WireGuard: Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s.
//!
//! The client uses the module of the kernel when it is available. The
//! devices that do not have it (an old router, for example) need the
//! handshake in userspace, so it is implemented here: the same messages
//! the module of the kernel sends, with the same derivation of keys.

use blake2::digest::consts::{U16, U32};
use blake2::digest::{Digest, KeyInit, Mac};
use chacha20poly1305::aead::{Aead, KeyInit as AeadKeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

/// The name of the protocol: the first thing the hash is computed with.
const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
/// The label of the first message authentication code.
const LABEL_MAC1: &[u8] = b"mac1----";
/// The label of the cookie.
const LABEL_COOKIE: &[u8] = b"cookie--";

/// Size of the hash of the protocol.
pub const HASH_SIZE: usize = 32;
/// Size of the key of the symmetric cipher.
pub const KEY_SIZE: usize = 32;
/// Size of the public key.
pub const PUBKEY_SIZE: usize = 32;
/// Size of the tag of the cipher.
pub const TAG_SIZE: usize = 16;
/// Size of the timestamp of the handshake.
pub const TIMESTAMP_SIZE: usize = 12;
/// Size of the message authentication codes.
pub const MAC_SIZE: usize = 16;
/// The size of the block of the hash.
const BLOCK_SIZE: usize = 64;

/// The type of the messages of the protocol.
pub const MESSAGE_INITIATION: u32 = 1;
pub const MESSAGE_RESPONSE: u32 = 2;
pub const MESSAGE_COOKIE_REPLY: u32 = 3;
pub const MESSAGE_TRANSPORT: u32 = 4;

/// The sizes of the messages of the handshake.
pub const INITIATION_SIZE: usize = 148;
pub const RESPONSE_SIZE: usize = 92;

/// The hash of the protocol, the start of every handshake.
pub fn initial_hash() -> [u8; HASH_SIZE] {
    blake2s(CONSTRUCTION)
}

/// The key of the chain, the start of every handshake.
pub fn initial_chain_key() -> [u8; HASH_SIZE] {
    blake2s(CONSTRUCTION)
}

/// The hash of the protocol with the data mixed in.
pub fn blake2s(data: &[u8]) -> [u8; HASH_SIZE] {
    let mut h = <blake2::Blake2s<U32> as Digest>::new();
    blake2::digest::Update::update(&mut h, data);
    let out = h.finalize();
    let mut res = [0u8; HASH_SIZE];
    res.copy_from_slice(&out);
    res
}

/// The hash of the protocol with a key, with a size of 128 bits.
pub fn blake2s128(key: &[u8], data: &[u8]) -> [u8; MAC_SIZE] {
    // The message authentication codes of the protocol are a keyed hash
    // with 128 bits, not a keyed hash of the block.
    let mut h = <blake2::Blake2sMac<U16> as KeyInit>::new_from_slice(key)
        .expect("the key of the hash is valid");
    blake2::digest::Update::update(&mut h, data);
    let out = h.finalize().into_bytes();
    let mut res = [0u8; MAC_SIZE];
    res.copy_from_slice(&out[..MAC_SIZE]);
    res
}

/// The keyed hash of the protocol, the base of the key derivation.
pub fn hmac(key: &[u8], data: &[u8]) -> [u8; HASH_SIZE] {
    // The key is padded to the size of the block of the hash, and the two
    // halves of the block are used to compute the inner and the outer
    // hash.
    let mut block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        block[..HASH_SIZE].copy_from_slice(&blake2s(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = [0u8; BLOCK_SIZE];
    let mut outer = [0u8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        inner[i] = block[i] ^ 0x36;
        outer[i] = block[i] ^ 0x5c;
    }
    let mut buf = Vec::with_capacity(BLOCK_SIZE + data.len());
    buf.extend_from_slice(&inner);
    buf.extend_from_slice(data);
    let inner_hash = blake2s(&buf);
    buf.clear();
    buf.extend_from_slice(&outer);
    buf.extend_from_slice(&inner_hash);
    blake2s(&buf)
}

/// The keyed hash of two pieces of data.
pub fn hmac2(key: &[u8], a: &[u8], b: &[u8]) -> [u8; HASH_SIZE] {
    let mut buf = Vec::with_capacity(a.len() + b.len());
    buf.extend_from_slice(a);
    buf.extend_from_slice(b);
    hmac(key, &buf)
}

/// The derivation of one key.
pub fn kdf1(key: &[u8], input: &[u8]) -> [u8; HASH_SIZE] {
    let t0 = hmac(key, input);
    hmac(&t0, &[0x1])
}

/// The derivation of two keys.
pub fn kdf2(key: &[u8], input: &[u8]) -> ([u8; HASH_SIZE], [u8; HASH_SIZE]) {
    let prk = hmac(key, input);
    let t0 = hmac(&prk, &[0x1]);
    let t1 = hmac2(&prk, &t0, &[0x2]);
    (t0, t1)
}

/// The derivation of three keys.
pub fn kdf3(key: &[u8], input: &[u8]) -> ([u8; HASH_SIZE], [u8; HASH_SIZE], [u8; HASH_SIZE]) {
    let prk = hmac(key, input);
    let t0 = hmac(&prk, &[0x1]);
    let t1 = hmac2(&prk, &t0, &[0x2]);
    let t2 = hmac2(&prk, &t1, &[0x3]);
    (t0, t1, t2)
}

/// The state of a handshake.
#[derive(Clone)]
pub struct Handshake {
    /// The hash of the transcript.
    pub hash: [u8; HASH_SIZE],
    /// The key of the chain.
    pub chain_key: [u8; HASH_SIZE],
    /// The ephemeral key of this side.
    pub local_ephemeral: [u8; 32],
    /// The index of the message of this side.
    pub local_index: u32,
    /// The index of the message of the peer.
    pub remote_index: u32,
    /// The ephemeral key of the peer.
    pub remote_ephemeral: [u8; 32],
    /// The state of the handshake.
    pub state: State,
}

/// The states of a handshake.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// Nothing has happened yet.
    Zeroed,
    /// The initiation has been sent.
    InitiationCreated,
    /// The initiation of the peer has been read.
    InitiationConsumed,
    /// The response has been sent.
    ResponseCreated,
    /// The response of the peer has been read.
    ResponseConsumed,
}

impl Default for Handshake {
    fn default() -> Self {
        Handshake {
            hash: initial_hash(),
            chain_key: initial_chain_key(),
            local_ephemeral: [0u8; 32],
            local_index: 0,
            remote_index: 0,
            remote_ephemeral: [0u8; 32],
            state: State::Zeroed,
        }
    }
}

impl Handshake {
    /// Mixes the data into the hash of the transcript.
    pub fn mix_hash(&mut self, data: &[u8]) {
        let mut buf = Vec::with_capacity(HASH_SIZE + data.len());
        buf.extend_from_slice(&self.hash);
        buf.extend_from_slice(data);
        self.hash = blake2s(&buf);
    }

    /// Mixes the data into the key of the chain and derives a new key.
    pub fn mix_key(&mut self, data: &[u8]) -> [u8; KEY_SIZE] {
        let (chain_key, key) = kdf2(&self.chain_key, data);
        self.chain_key = chain_key;
        let mut out = [0u8; KEY_SIZE];
        out.copy_from_slice(&key);
        out
    }
}

/// The key of the message authentication code of the first message.
pub fn mac1_key(our_public: &[u8; 32]) -> [u8; HASH_SIZE] {
    let mut buf = Vec::with_capacity(LABEL_MAC1.len() + 32);
    buf.extend_from_slice(LABEL_MAC1);
    buf.extend_from_slice(our_public);
    blake2s(&buf)
}

/// The key of the cookie.
pub fn cookie_key(our_public: &[u8; 32]) -> [u8; HASH_SIZE] {
    let mut buf = Vec::with_capacity(LABEL_COOKIE.len() + 32);
    buf.extend_from_slice(LABEL_COOKIE);
    buf.extend_from_slice(our_public);
    blake2s(&buf)
}

/// The current time, in the format of the handshake.
///
/// The timestamp is the number of seconds since the epoch, followed by
/// the nanoseconds of the second.
pub fn timestamp() -> [u8; TIMESTAMP_SIZE] {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let mut out = [0u8; TIMESTAMP_SIZE];
    out[..8].copy_from_slice(&(now.as_secs() as u64).to_be_bytes());
    out[8..].copy_from_slice(&(now.subsec_nanos() as u32).to_be_bytes());
    out
}

/// The cipher with the key of the symmetric session.
pub fn cipher(key: &[u8; KEY_SIZE]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(Key::from_slice(key))
}

/// The nonce of the handshake messages: all zeroes.
const ZERO_NONCE: [u8; 12] = [0u8; 12];

/// Encrypts the data with the key and the hash of the transcript.
pub fn seal(
    key: &[u8; KEY_SIZE],
    hash: &[u8; HASH_SIZE],
    data: &[u8],
) -> Vec<u8> {
    let c = cipher(key);
    let nonce = Nonce::from_slice(&ZERO_NONCE);
    c.encrypt(
        nonce,
        Payload {
            msg: data,
            aad: hash,
        },
    )
    .unwrap_or_default()
}

/// Decrypts the data with the key and the hash of the transcript.
pub fn open(
    key: &[u8; KEY_SIZE],
    hash: &[u8; HASH_SIZE],
    data: &[u8],
) -> Option<Vec<u8>> {
    let c = cipher(key);
    let nonce = Nonce::from_slice(&ZERO_NONCE);
    c.decrypt(
        nonce,
        Payload {
            msg: data,
            aad: hash,
        },
    )
    .ok()
}

/// The public key of a private one, with the clamping of the curve.
pub fn public_key(private: &[u8; 32]) -> [u8; 32] {
    let mut clamped = *private;
    clamped[0] &= 248;
    clamped[31] = (clamped[31] & 127) | 64;
    let secret = x25519_dalek::StaticSecret::from(clamped);
    let public = x25519_dalek::PublicKey::from(&secret);
    public.to_bytes()
}

/// The shared secret of a private key and a public one.
pub fn shared_secret(private: &[u8; 32], public: &[u8; 32]) -> Option<[u8; 32]> {
    let mut clamped = *private;
    clamped[0] &= 248;
    clamped[31] = (clamped[31] & 127) | 64;
    let secret = x25519_dalek::StaticSecret::from(clamped);
    let public = x25519_dalek::PublicKey::from(*public);
    let shared = secret.diffie_hellman(&public);
    let bytes = shared.as_bytes();
    if bytes.iter().all(|b| *b == 0) {
        // The point is not on the curve.
        return None;
    }
    Some(*bytes)
}

/// The size of the public key.
pub const PUBLIC_KEY_SIZE: usize = PUBKEY_SIZE;

#[cfg(test)]
mod vector_tests {
    use crate::wg::noise::*;

    #[test]
    fn vectors() {
        let mut our_priv = [0u8; 32];
        for (i, b) in our_priv.iter_mut().enumerate() { *b = (i + 1) as u8; }
        let mut peer_priv = [0u8; 32];
        for (i, b) in peer_priv.iter_mut().enumerate() { *b = (100 + i) as u8; }
        let mut eph_priv = [0u8; 32];
        for (i, b) in eph_priv.iter_mut().enumerate() { *b = (200 + i) as u8; }
        let peer_pub = public_key(&peer_priv);
        let eph_pub = public_key(&eph_priv);
        println!("peerpub {}", peer_pub.iter().map(|b| format!("{:02x}", b)).collect::<String>());
        println!("ephpub {}", eph_pub.iter().map(|b| format!("{:02x}", b)).collect::<String>());

        let mut hash = initial_hash();
        let mut chain = initial_chain_key();
        println!("hash0  {}", hash.iter().map(|b| format!("{:02x}", b)).collect::<String>());
        println!("chain0 {}", chain.iter().map(|b| format!("{:02x}", b)).collect::<String>());

        // mixHash(peerPub)
        let mut buf = Vec::new();
        buf.extend_from_slice(&hash); buf.extend_from_slice(&peer_pub);
        hash = blake2s(&buf);
        println!("prk    {}", hmac(&chain, &eph_pub).iter().map(|b| format!("{:02x}", b)).collect::<String>());
        // mixKey(ephPub)
        let (c1, t1) = kdf2(&chain, &eph_pub);
        chain = c1;
        println!("chain1 {}", chain.iter().map(|b| format!("{:02x}", b)).collect::<String>());
        println!("tmpkey1 {}", t1.iter().map(|b| format!("{:02x}", b)).collect::<String>());
        // mixHash(ephPub)
        let mut buf = Vec::new();
        buf.extend_from_slice(&hash); buf.extend_from_slice(&eph_pub);
        hash = blake2s(&buf);
        println!("hash1  {}", hash.iter().map(|b| format!("{:02x}", b)).collect::<String>());
    }
}
