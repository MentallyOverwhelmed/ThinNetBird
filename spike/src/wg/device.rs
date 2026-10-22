//! The WireGuard device in userspace.
//!
//! The module of the kernel does this job when the device has it. The
//! devices that do not (an old router, for example) need the tunnel in
//! userspace: the device here keeps the state of every peer, does the
//! handshake, and moves the packets between the TUN device and the
//! network.

use chacha20poly1305::aead::Aead;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::wg::noise::{
    self, State, HASH_SIZE, INITIATION_SIZE, KEY_SIZE, MAC_SIZE, MESSAGE_COOKIE_REPLY,
    MESSAGE_INITIATION, MESSAGE_RESPONSE, MESSAGE_TRANSPORT, PUBLIC_KEY_SIZE, RESPONSE_SIZE,
    TAG_SIZE, TIMESTAMP_SIZE,
};

/// The type of the message of the transport.
const TRANSPORT_HEADER: usize = 16;
/// The size of the window of the messages that are accepted.
const REJECT_AFTER_MESSAGES: u64 = 2_000_000;

/// A peer of the tunnel.
pub struct Peer {
    /// The public key of the peer.
    pub public: [u8; 32],
    /// The endpoint of the peer, when it is known.
    pub endpoint: Option<SocketAddr>,
    /// The addresses the peer may use as the source.
    pub allowed_ips: Vec<(std::net::IpAddr, u8)>,
    /// The handshake in course.
    pub handshake: noise::Handshake,
    /// The key that encrypts the messages that go to the peer.
    pub send_key: Option<[u8; KEY_SIZE]>,
    /// The key that decrypts the messages that come from the peer.
    pub recv_key: Option<[u8; KEY_SIZE]>,
    /// The number of the last message that was sent.
    pub send_counter: u64,
    /// The number of the last message that was received.
    pub recv_counter: u64,
    /// The number of the last message that was accepted.
    pub last_received: u64,
    /// Whether the messages that arrive are new.
    pub replay_protected: bool,
    /// The time of the last handshake.
    pub last_handshake: Option<Instant>,
    /// The time the peer was last used.
    pub last_used: Instant,
    /// Whether the peer has to be kept awake.
    pub keepalive: bool,
    /// The index of the message of this side.
    pub index: u32,
    /// The pre-shared key of the peer, the one of Rosenpass.
    pub preshared_key: Option<[u8; 32]>,
}

impl Peer {
    /// Builds a peer with a public key.
    pub fn new(public: [u8; 32]) -> Peer {
        Peer {
            public,
            endpoint: None,
            allowed_ips: Vec::new(),
            handshake: noise::Handshake::default(),
            send_key: None,
            recv_key: None,
            send_counter: 0,
            recv_counter: 0,
            last_received: 0,
            replay_protected: false,
            last_handshake: None,
            last_used: Instant::now(),
            keepalive: false,
            index: 0,
            preshared_key: None,
        }
    }

    /// Sets the pre-shared key of the peer, the one of Rosenpass.
    pub fn set_preshared_key(&mut self, key: Option<[u8; 32]>) {
        self.preshared_key = key;
    }

    /// Whether the tunnel of the peer is ready.
    pub fn is_up(&self) -> bool {
        self.send_key.is_some() && self.recv_key.is_some()
    }

    /// The addresses the peer may use as the source.
    pub fn allows(&self, addr: &std::net::IpAddr) -> bool {
        self.allowed_ips.iter().any(|(ip, prefix)| match (ip, addr) {
            (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) => {
                let mask = if *prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - *prefix)
                };
                u32::from(*a) & mask == u32::from(*b) & mask
            }
            (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) => {
                let mask = if *prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - *prefix)
                };
                u128::from(*a) & mask == u128::from(*b) & mask
            }
            _ => false,
        })
    }

    /// Whether the message that arrives is new.
    ///
    /// The window of the messages that are accepted moves forward with
    /// every message, so a message that arrives twice is rejected.
    fn check_replay(&mut self, counter: u64) -> bool {
        if counter < self.last_received {
            return false;
        }
        if counter > self.last_received + REJECT_AFTER_MESSAGES {
            // The peer was away for too long: the window starts again.
            self.last_received = counter;
            self.replay_protected = false;
            return true;
        }
        if self.replay_protected && counter <= self.last_received {
            return false;
        }
        self.last_received = counter;
        self.replay_protected = true;
        true
    }
}

/// The device of the tunnel: the state of every peer.
pub struct Device {
    /// The private key of this side.
    pub private: [u8; 32],
    /// The public key of this side.
    pub public: [u8; 32],
    /// The peers of the tunnel.
    pub peers: HashMap<[u8; 32], Peer>,
    /// The index of the next message of this side.
    next_index: u32,
    /// The key of the first message authentication code.
    mac1_key: [u8; HASH_SIZE],
    /// The key of the cookie.
    #[allow(dead_code)]
    cookie_key: [u8; HASH_SIZE],
    /// The ephemeral key of the test.
    ephemeral_test: Option<[u8; 32]>,
    /// The index of the test.
    index_test: Option<u32>,
    /// The timestamp of the test.
    timestamp_test: Option<[u8; 12]>,
}

impl Device {
    /// Builds a device with the private key of this side.
    pub fn new(private: [u8; 32]) -> Device {
        let public = noise::public_key(&private);
        Device {
            mac1_key: noise::mac1_key(&public),
            cookie_key: noise::cookie_key(&public),
            private,
            public,
            peers: HashMap::new(),
            next_index: 1,
            ephemeral_test: None,
            index_test: None,
            timestamp_test: None,
        }
    }

    /// The index of the next message of this side.
    fn new_index(&mut self) -> u32 {
        let index = self.next_index;
        self.next_index = self.next_index.wrapping_add(1);
        if self.next_index == 0 {
            self.next_index = 1;
        }
        index
    }

    /// Adds a peer, if it is not known.
    pub fn add_peer(&mut self, public: [u8; 32]) -> &mut Peer {
        self.peers.entry(public).or_insert_with(|| Peer::new(public))
    }

    /// The peer with the public key, if it is known.
    pub fn peer(&self, public: &[u8; 32]) -> Option<&Peer> {
        self.peers.get(public)
    }

    /// The peer that may use the address as the source.
    pub fn peer_by_address(&self, addr: &std::net::IpAddr) -> Option<&Peer> {
        self.peers.values().find(|p| p.allows(addr))
    }

    /// The peer that may use the address as the source, with its key.
    pub fn peer_by_address_mut(&mut self, addr: &std::net::IpAddr) -> Option<&mut Peer> {
        self.peers.values_mut().find(|p| p.allows(addr))
    }

    /// Builds the initiation with a fixed ephemeral key, for the tests.
    pub fn create_initiation_test(
        &mut self,
        peer_key: &[u8; 32],
        ephemeral_private: [u8; 32],
        index: u32,
        timestamp: [u8; 12],
    ) -> Option<Vec<u8>> {
        self.ephemeral_test = Some(ephemeral_private);
        self.index_test = Some(index);
        self.timestamp_test = Some(timestamp);
        self.create_initiation(peer_key)
    }

    /// Starts a handshake with a peer and returns the message.
    pub fn create_initiation(&mut self, peer_key: &[u8; 32]) -> Option<Vec<u8>> {
        // The secret of the static keys, the one of the two sides.
        let static_static = noise::shared_secret(&self.private, peer_key)?;
        let peer_public = self.peers.get(peer_key).map(|p| p.public).unwrap_or(*peer_key);
        let index = match self.index_test.take() {
            Some(i) => i,
            None => self.new_index(),
        };
        let ephemeral_private = match self.ephemeral_test.take() {
            Some(k) => k,
            None => random_key(),
        };
        let ephemeral_public = noise::public_key(&ephemeral_private);

        let mut hs = noise::Handshake::default();
        hs.local_ephemeral = ephemeral_private;
        hs.local_index = index;
        hs.mix_hash(&peer_public);
        let key = hs.mix_key(&ephemeral_public);
        hs.mix_hash(&ephemeral_public);

        // The static key of this side, encrypted.
        let ss = noise::shared_secret(&ephemeral_private, &peer_public)?;
        let (chain_key, enc_key) = noise::kdf2(&hs.chain_key, &ss);
        hs.chain_key = chain_key;
        let static_enc = noise::seal(&enc_key, &hs.hash, &self.public);
        hs.mix_hash(&static_enc);

        // The timestamp, encrypted.
        let (chain_key, enc_key) = noise::kdf2(&hs.chain_key, &static_static);
        hs.chain_key = chain_key;
        let ts = match self.timestamp_test.take() {
            Some(t) => t,
            None => noise::timestamp(),
        };
        let ts_enc = noise::seal(&enc_key, &hs.hash, &ts);
        hs.mix_hash(&ts_enc);

        hs.state = State::InitiationCreated;
        let peer = self.add_peer(*peer_key);
        peer.handshake = hs;
        peer.index = index;

        let mut msg = Vec::with_capacity(INITIATION_SIZE);
        msg.extend_from_slice(&MESSAGE_INITIATION.to_le_bytes());
        msg.extend_from_slice(&index.to_le_bytes());
        msg.extend_from_slice(&ephemeral_public);
        msg.extend_from_slice(&static_enc);
        msg.extend_from_slice(&ts_enc);
        // The first message authentication code covers the message up to
        // the place where it is written.
        let mac1 = noise::blake2s128(&self.mac1_key, &msg);
        msg.extend_from_slice(&mac1);
        // The second one is empty: the client does not use cookies.
        msg.extend_from_slice(&[0u8; MAC_SIZE]);
        Some(msg)
    }

    /// Reads the initiation of a peer and returns the response.
    ///
    /// It returns the public key of the peer and the message of the
    /// response, ready to be sent.
    pub fn consume_initiation(&mut self, msg: &[u8]) -> Option<([u8; 32], Vec<u8>)> {
        if msg.len() != INITIATION_SIZE {
            return None;
        }
        let mut ephemeral_public = [0u8; 32];
        ephemeral_public.copy_from_slice(&msg[8..40]);
        let static_enc = &msg[40..88];
        let _ts_enc = &msg[88..116];
        // The hash of the transcript with the public key of this side.
        let mut hash = noise::blake2s(&{
            let mut b = Vec::with_capacity(HASH_SIZE + 32);
            b.extend_from_slice(&noise::initial_hash());
            b.extend_from_slice(&self.public);
            b
        });
        let mut buf = Vec::with_capacity(HASH_SIZE + 32);
        buf.extend_from_slice(&hash);
        buf.extend_from_slice(&ephemeral_public);
        hash = noise::blake2s(&buf);

        // The key of the chain and the key of the cipher.
        let (mut chain_key, key) = noise::kdf2(&noise::initial_chain_key(), &ephemeral_public);

        // The static key of the peer, decrypted.
        let ss = noise::shared_secret(&self.private, &ephemeral_public)?;
        let (chain_key2, enc_key) = noise::kdf2(&chain_key, &ss);
        chain_key = chain_key2;
        let mut peer_public = [0u8; 32];
        match noise::open(&enc_key, &hash, static_enc) {
            Some(v) => peer_public.copy_from_slice(&v),
            None => return None,
        }

        buf.clear();
        buf.extend_from_slice(&hash);
        buf.extend_from_slice(static_enc);
        hash = noise::blake2s(&buf);

        // The static keys of the two sides.
        let static_static = noise::shared_secret(&self.private, &peer_public)?;
        let (chain_key2, enc_key) = noise::kdf2(&chain_key, &static_static);
        chain_key = chain_key2;
        if noise::open(&enc_key, &hash, &msg[88..116]).is_none() {
            return None;
        }
        buf.clear();
        buf.extend_from_slice(&hash);
        buf.extend_from_slice(&msg[88..116]);
        hash = noise::blake2s(&buf);

        // The response of this side.
        let index = match self.index_test.take() {
            Some(i) => i,
            None => self.new_index(),
        };
        let ephemeral_private = match self.ephemeral_test.take() {
            Some(k) => k,
            None => random_key(),
        };
        let ephemeral_public = noise::public_key(&ephemeral_private);

        let mut hs = noise::Handshake::default();
        hs.hash = hash;
        hs.chain_key = chain_key;
        hs.local_ephemeral = ephemeral_private;
        hs.local_index = index;
        hs.remote_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
        hs.remote_ephemeral = ephemeral_public;
        hs.mix_hash(&ephemeral_public);
        let _ = hs.mix_key(&ephemeral_public);

        let ss = noise::shared_secret(&ephemeral_private, &hs.remote_ephemeral)?;
        let _ = hs.mix_key(&ss);
        let ss = noise::shared_secret(&ephemeral_private, &peer_public)?;
        let _ = hs.mix_key(&ss);

        // The pre-shared key of Rosenpass: the peer that answers mixes it
        // in the handshake, and the one that starts does not.
        let psk = self
            .peers
            .get(&peer_public)
            .and_then(|p| p.preshared_key)
            .unwrap_or([0u8; 32]);
        let (chain_key, tau, key) = noise::kdf3(&hs.chain_key, &psk);
        hs.chain_key = chain_key;
        hs.mix_hash(&tau);

        let empty = noise::seal(&key, &hs.hash, &[]);
        hs.mix_hash(&empty);
        hs.state = State::ResponseCreated;

        let mut response = Vec::with_capacity(RESPONSE_SIZE);
        response.extend_from_slice(&MESSAGE_RESPONSE.to_le_bytes());
        response.extend_from_slice(&index.to_le_bytes());
        response.extend_from_slice(&hs.remote_index.to_le_bytes());
        response.extend_from_slice(&ephemeral_public);
        response.extend_from_slice(&empty);
        let mac1 = noise::blake2s128(&self.mac1_key, &response);
        response.extend_from_slice(&mac1);
        response.extend_from_slice(&[0u8; MAC_SIZE]);

        // The keys of the session: this side answers, so it receives with
        // the first key and sends with the second.
        let (recv_key, send_key) = noise::kdf2(&hs.chain_key, &[]);

        let peer = self.add_peer(peer_public);
        peer.handshake = hs;
        peer.index = index;
        peer.recv_key = Some(recv_key);
        peer.send_key = Some(send_key);
        peer.last_handshake = Some(Instant::now());
        Some((peer_public, response))
    }

    /// Reads the response of a peer and finishes the handshake.
    pub fn consume_response(&mut self, msg: &[u8], receiver: u32) -> Option<[u8; 32]> {
        if msg.len() != RESPONSE_SIZE {
            return None;
        }
        let sender = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
        let mut ephemeral_public = [0u8; 32];
        ephemeral_public.copy_from_slice(&msg[12..44]);
        let empty = &msg[44..60];

        // The peer whose message has this index.
        let key = *self
            .peers
            .iter()
            .find(|(_, p)| p.handshake.local_index == receiver && p.handshake.state == State::InitiationCreated)
            .map(|(k, _)| k)?;
        let peer = self.peers.get_mut(&key)?;
        let hs = peer.handshake.clone();

        let mut hash = hs.hash;
        let mut chain_key = hs.chain_key;
        let mut buf = Vec::with_capacity(HASH_SIZE + 32);
        buf.extend_from_slice(&hash);
        buf.extend_from_slice(&ephemeral_public);
        hash = noise::blake2s(&buf);

        // The three shared secrets of the handshake.
        chain_key = mix_chain(&chain_key, &ephemeral_public);
        let ss = noise::shared_secret(&hs.local_ephemeral, &ephemeral_public)?;
        chain_key = mix_chain(&chain_key, &ss);
        let ss2 = noise::shared_secret(&self.private, &ephemeral_public)?;
        chain_key = mix_chain(&chain_key, &ss2);

        // The key of the pre-shared key, which is empty.
        let (chain_key2, tau, enc_key) = noise::kdf3(&chain_key, &[0u8; 32]);
        chain_key = chain_key2;
        let mut hash2 = hash;
        buf.clear();
        buf.extend_from_slice(&hash2);
        buf.extend_from_slice(&tau);
        hash2 = noise::blake2s(&buf);

        if noise::open(&enc_key, &hash2, empty).is_none() {
            return None;
        }
        buf.clear();
        buf.extend_from_slice(&hash2);
        buf.extend_from_slice(empty);
        hash2 = noise::blake2s(&buf);

        // The keys of the session: this side started, so it sends with the
        // first key and receives with the second.
        let (send_key, recv_key) = noise::kdf2(&chain_key, &[]);

        let peer = self.peers.get_mut(&key)?;
        peer.handshake.hash = hash2;
        peer.handshake.chain_key = chain_key;
        peer.handshake.remote_index = sender;
        peer.handshake.state = State::ResponseConsumed;
        peer.send_key = Some(send_key);
        peer.recv_key = Some(recv_key);
        peer.last_handshake = Some(Instant::now());
        Some(key)
    }

    /// Encrypts a packet for a peer.
    pub fn encrypt(&mut self, peer_key: &[u8; 32], packet: &[u8]) -> Option<Vec<u8>> {
        let peer = self.peers.get_mut(peer_key)?;
        let key = peer.send_key?;
        let counter = peer.send_counter;
        peer.send_counter = peer.send_counter.wrapping_add(1);
        peer.last_used = Instant::now();

        // The data is padded to the size of the block of the cipher.
        let padded_len = packet.len().div_ceil(16) * 16;
        let mut plain = Vec::with_capacity(padded_len);
        plain.extend_from_slice(packet);
        plain.resize(padded_len, 0);

        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        let c = noise::cipher(&key);
        let enc = c
            .encrypt(
                chacha20poly1305::Nonce::from_slice(&nonce),
                chacha20poly1305::aead::Payload { msg: &plain, aad: &[] },
            )
            .ok()?;

        let mut out = Vec::with_capacity(TRANSPORT_HEADER + enc.len());
        out.extend_from_slice(&MESSAGE_TRANSPORT.to_le_bytes());
        out.extend_from_slice(&peer.handshake.remote_index.to_le_bytes());
        out.extend_from_slice(&counter.to_le_bytes());
        out.extend_from_slice(&enc);
        Some(out)
    }

    /// Decrypts a packet that comes from a peer.
    ///
    /// It returns the peer and the packet.
    pub fn decrypt(&mut self, msg: &[u8]) -> Option<([u8; 32], Vec<u8>)> {
        if msg.len() < TRANSPORT_HEADER + TAG_SIZE {
            return None;
        }
        let receiver = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
        let counter = u64::from_le_bytes([
            msg[8], msg[9], msg[10], msg[11], msg[12], msg[13], msg[14], msg[15],
        ]);

        // The peer whose session the message belongs to: the index of the
        // message is the one this side gave to the handshake.
        let key = *self
            .peers
            .iter()
            .find(|(_, p)| p.handshake.local_index == receiver && p.is_up())
            .map(|(k, _)| k)?;
        let peer = self.peers.get_mut(&key)?;
        let enc_key = peer.recv_key?;
        if !peer.check_replay(counter) {
            return None;
        }

        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        let c = noise::cipher(&enc_key);
        let plain = c
            .decrypt(
                chacha20poly1305::Nonce::from_slice(&nonce),
                chacha20poly1305::aead::Payload {
                    msg: &msg[TRANSPORT_HEADER..],
                    aad: &[],
                },
            )
            .ok()?;
        peer.last_used = Instant::now();
        Some((key, plain))
    }
}

/// Mixes the data into the key of the chain, as the noise protocol does.
///
/// The second key of the derivation is not used, so it is dropped.
fn mix_chain(chain: &[u8; HASH_SIZE], data: &[u8]) -> [u8; HASH_SIZE] {
    let (chain_key, _key) = noise::kdf2(chain, data);
    chain_key
}

/// A random key for the ephemeral keys.
fn random_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    unsafe {
        libc::getrandom(key.as_mut_ptr() as *mut libc::c_void, 32, 0);
    }
    key
}

/// The size of the timestamp of the handshake.
pub const TIMESTAMP_LEN: usize = TIMESTAMP_SIZE;
/// The size of the tag of the cipher.
pub const TAG_LEN: usize = TAG_SIZE;
/// The size of the public key.
pub const PUBLIC_KEY_LEN: usize = PUBLIC_KEY_SIZE;
/// The type of the message of the cookie.
pub const COOKIE_REPLY: u32 = MESSAGE_COOKIE_REPLY;

#[cfg(test)]
mod tests {
    use super::*;

    /// The initiation of a handshake, compared with the one of the
    /// reference implementation of WireGuard (wireguard-go).
    #[test]
    fn initiation_matches_the_reference() {
        let mut our_priv = [0u8; 32];
        for (i, b) in our_priv.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        let mut peer_priv = [0u8; 32];
        for (i, b) in peer_priv.iter_mut().enumerate() {
            *b = (100 + i) as u8;
        }
        let mut eph_priv = [0u8; 32];
        for (i, b) in eph_priv.iter_mut().enumerate() {
            *b = (200 + i) as u8;
        }
        let peer_pub = noise::public_key(&peer_priv);

        let mut device = Device::new(our_priv);
        device.add_peer(peer_pub);
        let msg = device
            .create_initiation_test(&peer_pub, eph_priv, 0x19593937, [0u8; 12])
            .expect("the initiation");

        let expected = "01000000373959194d5bab89b0733d9d8dcecf04f321c90b761b7765a6bdb2bddbfad3\
e7abdf1f66001c5882f501a337c5b181043e575895d253b955072ccb93404cc4f64833\
d0a1d35134ab5f09e7f7a0e3b34517b763a34594b48d6e69ed416921e617c124642fff\
52fb4c6b56e7d58b2479638009041a3f85a30bc8c50f2040c68d550000000000000000\
0000000000000000";
        let expected: Vec<u8> = expected
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .as_bytes()
            .chunks(2)
            .map(|c| {
                u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()
            })
            .collect();
        assert_eq!(msg, expected);
    }

    /// The initiation of the reference implementation is understood: the
    /// static key of the peer comes out of it.
    #[test]
    fn initiation_of_the_reference_is_understood() {
        let mut our_priv = [0u8; 32];
        for (i, b) in our_priv.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        let mut peer_priv = [0u8; 32];
        for (i, b) in peer_priv.iter_mut().enumerate() {
            *b = (100 + i) as u8;
        }
        let peer_pub = noise::public_key(&peer_priv);

        let message = "01000000373959194d5bab89b0733d9d8dcecf04f321c90b761b7765a6bdb2bddbfad3\
e7abdf1f6681b799f9d8261a3afb42adb7a6953e055cdaa0ed896b3089894a7dff1b10\
5998baffaba13f03d33753fa2b75a88d25b7b761a96813783763d6db6c505eb29b330b\
c098fbea7437c40bd5978b15a79419a4d6e0ee94e6eec277bfecec0000000000000000\
0000000000000000";
        let message: Vec<u8> = message
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .as_bytes()
            .chunks(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect();

        eprintln!("r-len {}", message.len());
        let mut device = Device::new(our_priv);
        if std::env::var("TNB_DEBUG_WG").is_ok() {
            let mut eph = [0u8; 32];
            eph.copy_from_slice(&message[8..40]);
            let mut h1 = noise::blake2s(&{
                let mut b = Vec::new();
                b.extend_from_slice(&noise::initial_hash());
                b.extend_from_slice(&device.public);
                b
            });
            eprintln!("r-hash1 {}", h1.iter().map(|b| format!("{:02x}", b)).collect::<String>());
            let mut b = Vec::new();
            b.extend_from_slice(&h1);
            b.extend_from_slice(&eph);
            h1 = noise::blake2s(&b);
            eprintln!("r-hash2 {}", h1.iter().map(|b| format!("{:02x}", b)).collect::<String>());
            let (c1, _) = noise::kdf2(&noise::initial_chain_key(), &eph);
            eprintln!("r-chain1 {}", c1.iter().map(|b| format!("{:02x}", b)).collect::<String>());
            let ss = noise::shared_secret(&device.private, &eph).unwrap();
            let (c2, k2) = noise::kdf2(&c1, &ss);
            eprintln!("r-chain2 {}", c2.iter().map(|b| format!("{:02x}", b)).collect::<String>());
            eprintln!("r-key2 {}", k2.iter().map(|b| format!("{:02x}", b)).collect::<String>());
            // The cipher of the reference, to compare.
            let sealed = noise::seal(&k2, &h1, &peer_pub);
            eprintln!("r-sealed {}", sealed.iter().map(|b| format!("{:02x}", b)).collect::<String>());
            eprintln!("r-inmsg  {}", message[40..88].iter().map(|b| format!("{:02x}", b)).collect::<String>());
            // And a round trip with our own code.
            let round = noise::seal(&k2, &h1, &peer_pub);
            eprintln!("r-round  {}", noise::open(&k2, &h1, &round).map(|v| v.iter().map(|b| format!("{:02x}", b)).collect::<String>()).unwrap_or_else(|| "FAILED".to_string()));
        }
        let (peer, response) = device
            .consume_initiation(&message)
            .expect("the initiation of the reference is understood");
        assert_eq!(peer, peer_pub);
        assert_eq!(response.len(), 92);
    }
}

#[cfg(test)]
mod key_tests {
    use super::*;

    /// The public key of the tunnel has to be the one of the management
    /// server, or the peers cannot decrypt our handshakes.
    #[test]
    fn the_public_key_is_the_one_of_the_management() {
        let mut priv_bytes = [0u8; 32];
        for (i, b) in priv_bytes.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        let key = crate::nacl::PeerKey::from_bytes(priv_bytes);
        let mgmt = key.public_base64();
        let ours = crate::nacl::base64_encode(&noise::public_key(&priv_bytes));
        assert_eq!(mgmt, ours);
    }
}
