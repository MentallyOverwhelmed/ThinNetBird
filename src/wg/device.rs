//! The WireGuard device in userspace.
//!
//! The module of the kernel does this job when the device has it. The
//! devices that do not (an old router, for example) need the tunnel in
//! userspace: the device here keeps the state of every peer, does the
//! handshake, and moves the packets between the TUN device and the
//! network.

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
/// The words of the replay window, of 64 messages each.
const WINDOW_WORDS: usize = 32;
/// How far behind the newest message a late one may be.
const WINDOW: u64 = WINDOW_WORDS as u64 * 64;

/// The numbers of the messages that arrived, for the ones that the network
/// repeats or delivers out of order.
#[derive(Default)]
struct ReplayWindow {
    /// The number after the newest message.
    next: u64,
    /// One bit for each of the last `WINDOW` messages.
    seen: [u64; WINDOW_WORDS],
}

impl ReplayWindow {
    fn bit(counter: u64) -> (usize, u64) {
        ((counter % WINDOW / 64) as usize, 1 << (counter % 64))
    }

    /// Whether a message is new.
    fn is_new(&self, counter: u64) -> bool {
        let (word, bit) = Self::bit(counter);
        counter >= self.next || (self.next - counter <= WINDOW && self.seen[word] & bit == 0)
    }

    /// Records a message whose tag is right.
    fn record(&mut self, counter: u64) {
        if counter >= self.next {
            if counter - self.next >= WINDOW {
                self.seen = [0; WINDOW_WORDS];
            } else {
                for skipped in self.next..counter {
                    let (word, bit) = Self::bit(skipped);
                    self.seen[word] &= !bit;
                }
            }
            self.next = counter.saturating_add(1);
        }
        let (word, bit) = Self::bit(counter);
        self.seen[word] |= bit;
    }
}

/// The age at which the side that started a session renews it.
const REKEY_AFTER: Duration = Duration::from_secs(120);
/// The age at which a session ends.
const REJECT_AFTER: Duration = Duration::from_secs(180);
/// The time between two initiations.
const REKEY_TIMEOUT: Duration = Duration::from_secs(5);
/// How many initiations are sent without an answer.
const MAX_INITIATIONS: u32 = 18;
/// The time after which a packet of the peer is acknowledged with an empty one.
const KEEPALIVE: Duration = Duration::from_secs(10);
/// The time between two packets to a peer that is kept awake.
const PERSISTENT_KEEPALIVE: Duration = Duration::from_secs(25);

/// The keys of a finished handshake.
struct Session {
    /// The key that encrypts the messages that go to the peer.
    send_key: [u8; KEY_SIZE],
    /// The key that decrypts the messages that come from the peer.
    recv_key: [u8; KEY_SIZE],
    /// The index of this side, in the messages that arrive.
    local_index: u32,
    /// The index of the peer, in the messages that leave.
    remote_index: u32,
    /// The number of the next message that is sent.
    send_counter: u64,
    /// The messages that arrived.
    replay: ReplayWindow,
    /// The time of the handshake.
    started: Instant,
    /// Whether this side started the handshake.
    initiated: bool,
}

/// Whether more than `limit` passed since a time.
fn passed(since: Instant, now: Instant, limit: Duration) -> bool {
    now.saturating_duration_since(since) >= limit
}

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
    /// The session in use.
    session: Option<Session>,
    /// The session before it, for the messages that are on their way.
    previous: Option<Session>,
    /// The time of the last initiation.
    last_initiation: Option<Instant>,
    /// The initiations that were sent since the last handshake.
    initiations: u32,
    /// The time of the last packet to the peer.
    last_sent: Instant,
    /// The time of the first packet that the peer did not answer yet.
    unanswered: Option<Instant>,
    /// The time of the first packet of the peer that was not answered yet.
    unacknowledged: Option<Instant>,
    /// The timestamp of the newest initiation of the peer.
    last_timestamp: Option<[u8; TIMESTAMP_SIZE]>,
    /// The time of the last handshake.
    pub last_handshake: Option<Instant>,
    /// The time the peer was last used.
    pub last_used: Instant,
    /// Whether the peer has to be kept awake.
    pub keepalive: bool,
    /// The pre-shared key of the peer: the account key of `--preshared-key`
    /// or the Rosenpass seed. All zeros when the peer has none, which is
    /// what the handshake used before the key existed.
    pub preshared_key: [u8; 32],
    /// The index of the message of this side.
    pub index: u32,
}

/// Whether a prefix contains an address.
///
/// The same comparison the kernel uses to give a peer the traffic of the
/// addresses and the networks it owns (`allowedips`).
fn prefix_contains(
    ip: &std::net::IpAddr,
    prefix: u8,
    addr: &std::net::IpAddr,
) -> bool {
    match (ip, addr) {
        (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            u32::from(*a) & mask == u32::from(*b) & mask
        }
        (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            u128::from(*a) & mask == u128::from(*b) & mask
        }
        _ => false,
    }
}

impl Peer {
    /// Builds a peer with a public key.
    pub fn new(public: [u8; 32]) -> Peer {
        Peer {
            public,
            endpoint: None,
            allowed_ips: Vec::new(),
            handshake: noise::Handshake::default(),
            session: None,
            previous: None,
            last_initiation: None,
            initiations: 0,
            last_sent: Instant::now(),
            unanswered: None,
            unacknowledged: None,
            last_timestamp: None,
            last_handshake: None,
            last_used: Instant::now(),
            keepalive: false,
            preshared_key: [0u8; 32],
            index: 0,
        }
    }

    /// Sets the pre-shared key of the peer, the one of Rosenpass.
    /// Whether the tunnel of the peer is ready.
    pub fn is_up(&self) -> bool {
        self.session.is_some()
    }

    /// The addresses the peer may use as the source.
    pub fn allows(&self, addr: &std::net::IpAddr) -> bool {
        self.allowed_ips
            .iter()
            .any(|(ip, prefix)| prefix_contains(ip, *prefix, addr))
    }

    /// Installs the keys of a new session.
    ///
    /// Every handshake starts its transport counters at zero again, so the
    /// replay state of the previous session cannot be kept.
    fn install_keys(&mut self, send_key: [u8; KEY_SIZE], recv_key: [u8; KEY_SIZE], initiated: bool) {
        let now = Instant::now();
        self.previous = self.session.take();
        self.session = Some(Session {
            send_key,
            recv_key,
            local_index: self.handshake.local_index,
            remote_index: self.handshake.remote_index,
            send_counter: 0,
            replay: ReplayWindow::default(),
            started: now,
            initiated,
        });
        self.initiations = 0;
        self.unanswered = None;
        self.last_handshake = Some(now);
    }

    /// The session whose messages have this index.
    fn session_of(&mut self, index: u32) -> Option<&mut Session> {
        self.session
            .as_mut()
            .into_iter()
            .chain(self.previous.as_mut())
            .find(|s| s.local_index == index)
    }

    /// Whether an initiation may be sent: not more than one in five seconds.
    pub fn may_initiate(&self, now: Instant) -> bool {
        self.last_initiation.is_none_or(|t| passed(t, now, REKEY_TIMEOUT))
    }

    /// Lets the next packet start a handshake at once and with all its tries,
    /// for a peer that is reached in another way.
    pub fn retry_at_once(&mut self) {
        self.last_initiation = None;
        self.initiations = 0;
    }

    /// Ends the sessions that are too old, and tells whether the peer needs a
    /// new handshake.
    fn needs_handshake(&mut self, now: Instant) -> bool {
        for session in [&mut self.session, &mut self.previous] {
            if session.as_ref().is_some_and(|s| passed(s.started, now, REJECT_AFTER)) {
                *session = None;
            }
        }
        let old = self.session.as_ref().is_some_and(|s| {
            s.initiated && passed(s.started, now, REKEY_AFTER) && self.last_sent > s.started
        });
        let silent = self
            .unanswered
            .is_some_and(|t| passed(t, now, KEEPALIVE + REKEY_TIMEOUT));
        if silent {
            self.unanswered = None;
        }
        let waiting = self.handshake.state == State::InitiationCreated
            && self.initiations < MAX_INITIATIONS;
        let wanted = self.session.is_none() && self.keepalive_due(now);
        (old || silent || waiting || wanted) && self.may_initiate(now)
    }

    /// Whether the peer needs an empty packet.
    fn keepalive_due(&self, now: Instant) -> bool {
        self.keepalive && passed(self.last_sent, now, PERSISTENT_KEEPALIVE)
            || self.unacknowledged.is_some_and(|t| passed(t, now, KEEPALIVE))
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

    /// Removes a peer with its session: its packets are not read any more.
    pub fn remove_peer(&mut self, public: &[u8; 32]) {
        self.peers.remove(public);
    }

    /// The peer with the public key, if it is known.
    pub fn peer(&self, public: &[u8; 32]) -> Option<&Peer> {
        self.peers.get(public)
    }

    /// The peer that may use the address as the source.
    ///
    /// A peer owns a set of prefixes, and more than one peer can own a prefix
    /// that contains the address. The peer with the *longest* prefix that
    /// contains it wins, exactly as the trie of the kernel decides it: an exit
    /// node that routes `0.0.0.0/0` must not shadow the `192.168.0.0/16` of a
    /// router for the addresses the router owns. Taking the first peer that
    /// matched sent the traffic of the routed networks to the exit node.
    pub fn peer_by_address(&self, addr: &std::net::IpAddr) -> Option<&Peer> {
        let mut best: Option<(&Peer, u8)> = None;
        for p in self.peers.values() {
            for (ip, prefix) in &p.allowed_ips {
                if prefix_contains(ip, *prefix, addr)
                    && best.map(|(_, b)| *prefix > b).unwrap_or(true)
                {
                    best = Some((p, *prefix));
                }
            }
        }
        best.map(|(p, _)| p)
    }

    /// The peer that may use the address as the source, with its key.
    pub fn peer_by_address_mut(&mut self, addr: &std::net::IpAddr) -> Option<&mut Peer> {
        let key = self.peer_by_address(addr).map(|p| p.public)?;
        self.peers.get_mut(&key)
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
        if crate::debug::on("WG") {
            eprintln!(
                "  wg create_initiation self={} peer={} known={}",
                crate::nacl::base64_encode(&self.public),
                crate::nacl::base64_encode(&peer_public),
                self.peers.contains_key(peer_key)
            );
        }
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
        hs.mix_key(&ephemeral_public);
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
        peer.last_initiation = Some(Instant::now());
        peer.initiations += 1;

        let mut msg = Vec::with_capacity(INITIATION_SIZE);
        msg.extend_from_slice(&MESSAGE_INITIATION.to_le_bytes());
        msg.extend_from_slice(&index.to_le_bytes());
        msg.extend_from_slice(&ephemeral_public);
        msg.extend_from_slice(&static_enc);
        msg.extend_from_slice(&ts_enc);
        // The first message authentication code covers the message up to
        // the place where it is written.
        let mac1 = noise::blake2s128(&noise::mac1_key(&peer_public), &msg);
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
        if crate::debug::on("WG") {
            eprintln!(
                "  wg consume_initiation self={}",
                crate::nacl::base64_encode(&self.public)
            );
        }
        if msg.len() != INITIATION_SIZE {
            if crate::debug::on("WG") {
                eprintln!("  wg consume_initiation: bad length {}", msg.len());
            }
            return None;
        }
        if !self.has_valid_mac1(msg) {
            if crate::debug::on("WG") {
                eprintln!("  wg consume_initiation: bad mac1");
            }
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
        let (mut chain_key, _key) = noise::kdf2(&noise::initial_chain_key(), &ephemeral_public);

        // The static key of the peer, decrypted.
        let ss = match noise::shared_secret(&self.private, &ephemeral_public) {
            Some(s) => s,
            None => {
                if crate::debug::on("WG") {
                    eprintln!("  wg consume_initiation: invalid ephemeral public");
                }
                return None;
            }
        };
        let (chain_key2, enc_key) = noise::kdf2(&chain_key, &ss);
        chain_key = chain_key2;
        let mut peer_public = [0u8; 32];
        match noise::open(&enc_key, &hash, static_enc) {
            Some(v) => peer_public.copy_from_slice(&v),
            None => {
                if crate::debug::on("WG") {
                    eprintln!("  wg consume_initiation: static key does not open");
                }
                return None;
            }
        }

        // Only the peers of the network get an answer.
        if !self.peers.contains_key(&peer_public) {
            if crate::debug::on("WG") {
                eprintln!("  wg consume_initiation: unknown peer");
            }
            return None;
        }

        buf.clear();
        buf.extend_from_slice(&hash);
        buf.extend_from_slice(static_enc);
        hash = noise::blake2s(&buf);

        // The static keys of the two sides.
        let static_static = match noise::shared_secret(&self.private, &peer_public) {
            Some(s) => s,
            None => {
                if crate::debug::on("WG") {
                    eprintln!("  wg consume_initiation: invalid peer static key");
                }
                return None;
            }
        };
        let (chain_key2, enc_key) = noise::kdf2(&chain_key, &static_static);
        chain_key = chain_key2;
        let mut timestamp = [0u8; TIMESTAMP_SIZE];
        match noise::open(&enc_key, &hash, &msg[88..116]) {
            Some(v) => timestamp.copy_from_slice(&v),
            None => {
                if crate::debug::on("WG") {
                    eprintln!("  wg consume_initiation: timestamp does not open");
                }
                return None;
            }
        }
        // A recorded initiation must not replace the session.
        if self.peers.get(&peer_public).and_then(|p| p.last_timestamp) >= Some(timestamp) {
            if crate::debug::on("WG") {
                eprintln!("  wg consume_initiation: the timestamp is not new");
            }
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
        // The ephemeral key of this side. The one of the peer is the outer
        // `ephemeral_public`, read from the initiation: it is the one that
        // goes into the shared secret of the two ephemeral keys.
        let local_ephemeral_public = noise::public_key(&ephemeral_private);

        let mut hs = noise::Handshake::default();
        hs.hash = hash;
        hs.chain_key = chain_key;
        hs.local_ephemeral = ephemeral_private;
        hs.local_index = index;
        hs.remote_index = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
        hs.remote_ephemeral = ephemeral_public;
        hs.mix_hash(&local_ephemeral_public);
        let _ = hs.mix_key(&local_ephemeral_public);

        let ss = noise::shared_secret(&ephemeral_private, &hs.remote_ephemeral)?;
        let _ = hs.mix_key(&ss);
        let ss = noise::shared_secret(&ephemeral_private, &peer_public)?;
        let _ = hs.mix_key(&ss);

        // The pre-shared key of the peer, mixed into the response. It is
        // all zeros when the peer has none, and the handshake mixes the
        // same empty key in both ends, so a keyless peer still negotiates.
        let psk = self
            .peers
            .get(&peer_public)
            .map(|p| p.preshared_key)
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
        response.extend_from_slice(&local_ephemeral_public);
        response.extend_from_slice(&empty);
        let mac1 = noise::blake2s128(&noise::mac1_key(&peer_public), &response);
        response.extend_from_slice(&mac1);
        response.extend_from_slice(&[0u8; MAC_SIZE]);

        // The keys of the session: this side answers, so it receives with
        // the first key and sends with the second.
        let (recv_key, send_key) = noise::kdf2(&hs.chain_key, &[]);

        let peer = self.add_peer(peer_public);
        peer.handshake = hs;
        peer.index = index;
        peer.last_timestamp = Some(timestamp);
        peer.install_keys(send_key, recv_key, false);
        Some((peer_public, response))
    }

    /// Whether the first authentication code of a handshake message is right:
    /// the sender knows the public key of this side.
    fn has_valid_mac1(&self, msg: &[u8]) -> bool {
        let start = msg.len() - 2 * MAC_SIZE;
        let mac1 = noise::blake2s128(&noise::mac1_key(&self.public), &msg[..start]);
        crate::sha1::equal(&mac1, &msg[start..start + MAC_SIZE])
    }

    /// Reads the response of a peer and finishes the handshake.
    pub fn consume_response(&mut self, msg: &[u8], receiver: u32) -> Option<[u8; 32]> {
        if msg.len() != RESPONSE_SIZE || !self.has_valid_mac1(msg) {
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
        let psk = peer.preshared_key;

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

        // The key of the pre-shared key of the peer, which is all zeros when
        // the peer has none.
        let (chain_key2, tau, enc_key) = noise::kdf3(&chain_key, &psk);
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
        peer.install_keys(send_key, recv_key, true);
        Some(key)
    }

    /// Encrypts a packet for a peer.
    pub fn encrypt(&mut self, peer_key: &[u8; 32], packet: &[u8]) -> Option<Vec<u8>> {
        let peer = self.peers.get_mut(peer_key)?;
        let session = peer.session.as_mut()?;
        let (key, remote_index) = (session.send_key, session.remote_index);
        let counter = session.send_counter;
        session.send_counter = session.send_counter.wrapping_add(1);
        let now = Instant::now();
        peer.last_used = now;
        peer.last_sent = now;
        peer.unacknowledged = None;
        if !packet.is_empty() {
            peer.unanswered.get_or_insert(now);
        }

        // The data is padded to the size of the block of the cipher.
        let padded_len = packet.len().div_ceil(16) * 16;
        let mut plain = Vec::with_capacity(padded_len);
        plain.extend_from_slice(packet);
        plain.resize(padded_len, 0);

        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        let enc = crate::cipher::seal(&key, &nonce, &[], &plain);

        let mut out = Vec::with_capacity(TRANSPORT_HEADER + enc.len());
        out.extend_from_slice(&MESSAGE_TRANSPORT.to_le_bytes());
        out.extend_from_slice(&remote_index.to_le_bytes());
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
        let (key, session) = self
            .peers
            .iter_mut()
            .find_map(|(k, p)| p.session_of(receiver).map(|s| (*k, s)))?;
        if !session.replay.is_new(counter) {
            return None;
        }

        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        let plain = crate::cipher::open(&session.recv_key, &nonce, &[], &msg[TRANSPORT_HEADER..])?;
        session.replay.record(counter);
        let peer = self.peers.get_mut(&key)?;
        let now = Instant::now();
        peer.last_used = now;
        peer.unanswered = None;
        if !plain.is_empty() {
            peer.unacknowledged.get_or_insert(now);
        }
        Some((key, plain))
    }

    /// The messages that are due by time: the handshakes that renew a session
    /// and the empty packets that keep it awake.
    pub fn run_timers(&mut self, now: Instant) -> Vec<(SocketAddr, Vec<u8>)> {
        let mut out = Vec::new();
        let keys: Vec<[u8; 32]> = self.peers.keys().copied().collect();
        for key in keys {
            let Some(peer) = self.peers.get_mut(&key) else {
                continue;
            };
            let Some(endpoint) = peer.endpoint else {
                continue;
            };
            let handshake = peer.needs_handshake(now);
            if !peer.is_up() {
                peer.unacknowledged = None;
            }
            let keepalive = peer.is_up() && peer.keepalive_due(now);
            if handshake {
                out.extend(self.create_initiation(&key).map(|m| (endpoint, m)));
            }
            if keepalive {
                out.extend(self.encrypt(&key, &[]).map(|m| (endpoint, m)));
            }
        }
        out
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
    crate::random::fill(&mut key);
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
d0a1dae8d63d992610cc0cfa0a6548ca20fe4594b48d6e69ed416921e617f5b6200620\
f06ce8abe2a7e91e129c9a885226c6a4dd977a15ca29563ff0ee560000000000000000\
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
599829ab5e0811ff038a3641968f6b22e413b761a96813783763d6db6c514685ac3bdf\
ce9d3c24e47ae3b6dc73b630320113c2859619534173ed3027df820000000000000000\
0000000000000000";
        let message: Vec<u8> = message
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .as_bytes()
            .chunks(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect();

        let mut device = Device::new(our_priv);
        device.add_peer(peer_pub);
        if crate::debug::on("WG") {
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

    /// Runs a whole handshake between two devices with the given pre-shared
    /// keys and reports whether the initiator finished it.
    fn handshake(psk_a: [u8; 32], psk_b: [u8; 32]) -> bool {
        let mut a_priv = [0u8; 32];
        for (i, b) in a_priv.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        let mut b_priv = [0u8; 32];
        for (i, b) in b_priv.iter_mut().enumerate() {
            *b = (100 + i) as u8;
        }
        let a_pub = noise::public_key(&a_priv);
        let b_pub = noise::public_key(&b_priv);

        let mut a = Device::new(a_priv);
        let mut b = Device::new(b_priv);
        a.add_peer(b_pub).preshared_key = psk_a;
        b.add_peer(a_pub).preshared_key = psk_b;

        let initiation = match a.create_initiation(&b_pub) {
            Some(m) => m,
            None => return false,
        };
        let (from, response) = match b.consume_initiation(&initiation) {
            Some(v) => v,
            None => return false,
        };
        if from != a_pub {
            return false;
        }
        // The response carries the index of the initiation of this side.
        let receiver = u32::from_le_bytes([response[8], response[9], response[10], response[11]]);
        a.consume_response(&response, receiver).is_some()
    }

    /// Two devices with a session, and the initiation that started it.
    fn session() -> (Device, Device, Vec<u8>) {
        let mut a = Device::new([1u8; 32]);
        let mut b = Device::new([2u8; 32]);
        a.add_peer(b.public);
        b.add_peer(a.public);
        let initiation = a.create_initiation(&b.public).unwrap();
        let (_, response) = b.consume_initiation(&initiation).unwrap();
        let receiver = u32::from_le_bytes(response[8..12].try_into().unwrap());
        a.consume_response(&response, receiver).unwrap();
        (a, b, initiation)
    }

    #[test]
    fn a_repeated_initiation_is_refused() {
        let (mut a, mut b, initiation) = session();
        assert!(b.consume_initiation(&initiation).is_none());
        let msg = a.encrypt(&b.public, b"packet").unwrap();
        assert!(b.decrypt(&msg).is_some());
    }

    #[test]
    fn an_initiation_with_a_wrong_mac_is_refused() {
        let mut a = Device::new([1u8; 32]);
        let mut b = Device::new([2u8; 32]);
        b.add_peer(a.public);
        let mut initiation = a.create_initiation(&b.public).unwrap();
        initiation[INITIATION_SIZE - 2 * MAC_SIZE] ^= 1;
        assert!(b.consume_initiation(&initiation).is_none());
        initiation[INITIATION_SIZE - 2 * MAC_SIZE] ^= 1;
        assert!(b.consume_initiation(&initiation).is_some());
    }

    #[test]
    fn a_forged_packet_does_not_end_the_session() {
        let (mut a, mut b, _) = session();
        let mut forged = a.encrypt(&b.public, b"packet").unwrap();
        forged[8..16].copy_from_slice(&(u64::MAX - 1).to_le_bytes());
        assert!(b.decrypt(&forged).is_none());
        let msg = a.encrypt(&b.public, b"packet").unwrap();
        assert!(b.decrypt(&msg).is_some());
    }

    #[test]
    fn late_packets_are_accepted_once() {
        let (mut a, mut b, _) = session();
        let sent: Vec<Vec<u8>> = (0..WINDOW + 1)
            .map(|_| a.encrypt(&b.public, b"packet").unwrap())
            .collect();
        for i in [5, 3, 4, WINDOW as usize, 6] {
            assert!(b.decrypt(&sent[i]).is_some(), "packet {}", i);
            assert!(b.decrypt(&sent[i]).is_none(), "packet {} again", i);
        }
        assert!(b.decrypt(&sent[0]).is_none(), "older than the window");
    }

    /// Two peers with the same pre-shared key finish the handshake.
    #[test]
    fn handshake_with_the_same_preshared_key_works() {
        let psk = [9u8; 32];
        assert!(handshake(psk, psk));
    }

    /// Two peers with different pre-shared keys never agree on the session:
    /// the response does not open.
    #[test]
    fn handshake_with_a_different_preshared_key_fails() {
        assert!(!handshake([1u8; 32], [2u8; 32]));
    }

    /// A peer without a key is the same as two peers with an empty one.
    #[test]
    fn handshake_with_no_preshared_key_works() {
        assert!(handshake([0u8; 32], [0u8; 32]));
    }

    /// Two devices that know each other, with a session that the first started.
    fn connected() -> (Device, Device) {
        let (mut a, mut b) = (Device::new([1; 32]), Device::new([2; 32]));
        a.add_peer(b.public).endpoint = Some("192.0.2.2:51820".parse().unwrap());
        b.add_peer(a.public).endpoint = Some("192.0.2.1:51820".parse().unwrap());
        let initiation = a.create_initiation(&b.public).unwrap();
        finish(&mut a, &mut b, &initiation);
        (a, b)
    }

    fn finish(a: &mut Device, b: &mut Device, initiation: &[u8]) {
        let (_, response) = b.consume_initiation(initiation).unwrap();
        let index = u32::from_le_bytes(response[8..12].try_into().unwrap());
        a.consume_response(&response, index).unwrap();
    }

    #[test]
    fn a_session_is_renewed_and_goes_on_meanwhile() {
        let (mut a, mut b) = connected();
        let first = a.encrypt(&b.public, b"packet").unwrap();
        b.decrypt(&first).unwrap();
        let start = Instant::now();
        assert!(a.run_timers(start + Duration::from_secs(9)).is_empty());
        a.peers.get_mut(&b.public).unwrap().unanswered = None;

        let due = a.run_timers(start + Duration::from_secs(121));
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].1.len(), INITIATION_SIZE);
        let late = a.encrypt(&b.public, b"packet").unwrap();
        assert!(b.decrypt(&late).is_some());
        let late = a.encrypt(&b.public, b"packet").unwrap();
        finish(&mut a, &mut b, &due[0].1);
        assert!(b.decrypt(&late).is_some());
        let new = a.encrypt(&b.public, b"packet").unwrap();
        assert!(b.decrypt(&new).is_some());
    }

    #[test]
    fn an_old_session_ends() {
        let (mut a, b) = connected();
        a.run_timers(Instant::now() + Duration::from_secs(181));
        assert!(a.encrypt(&b.public, b"packet").is_none());
    }

    #[test]
    fn a_silent_peer_gets_a_new_handshake() {
        let (mut a, b) = connected();
        a.peers.get_mut(&b.public).unwrap().last_initiation = None;
        a.encrypt(&b.public, b"packet").unwrap();
        let due = a.run_timers(Instant::now() + Duration::from_secs(16));
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].1.len(), INITIATION_SIZE);
        assert!(a.run_timers(Instant::now() + Duration::from_secs(1)).is_empty());
    }

    #[test]
    fn the_peer_is_kept_awake() {
        let (mut a, mut b) = connected();
        let packet = a.encrypt(&b.public, b"packet").unwrap();
        b.decrypt(&packet).unwrap();
        let due = b.run_timers(Instant::now() + Duration::from_secs(11));
        assert_eq!(due.len(), 1);
        assert_eq!(a.decrypt(&due[0].1).unwrap().1, b"");

        let (mut a, b) = connected();
        a.add_peer(b.public).keepalive = true;
        assert!(a.run_timers(Instant::now() + Duration::from_secs(20)).is_empty());
        assert_eq!(a.run_timers(Instant::now() + Duration::from_secs(26)).len(), 1);
    }

    /// A rekey starts the transport counters at zero and still decrypts:
    /// the replay state of the old session must not reject the new one.
    #[test]
    fn rekey_resets_transport_counters() {
        let mut a_priv = [0u8; 32];
        let mut b_priv = [0u8; 32];
        for (i, b) in a_priv.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        for (i, b) in b_priv.iter_mut().enumerate() {
            *b = (100 + i) as u8;
        }
        let a_pub = noise::public_key(&a_priv);
        let b_pub = noise::public_key(&b_priv);
        let mut a = Device::new(a_priv);
        let mut b = Device::new(b_priv);
        a.add_peer(b_pub);
        b.add_peer(a_pub);

        let initiation = a.create_initiation(&b_pub).expect("initiation");
        let (_, response) = b.consume_initiation(&initiation).expect("response");
        let receiver = u32::from_le_bytes([response[8], response[9], response[10], response[11]]);
        a.consume_response(&response, receiver).expect("consumed");

        for _ in 0..100 {
            let msg = a.encrypt(&b_pub, b"old session").expect("encrypted");
            b.decrypt(&msg).expect("old session decrypts");
        }

        let initiation = a.create_initiation(&b_pub).expect("rekey initiation");
        let (_, response) = b.consume_initiation(&initiation).expect("rekey response");
        let receiver = u32::from_le_bytes([response[8], response[9], response[10], response[11]]);
        a.consume_response(&response, receiver).expect("rekey consumed");

        let msg = a.encrypt(&b_pub, b"new session").expect("rekey encrypted");
        assert!(b.decrypt(&msg).is_some());
        let msg = b.encrypt(&a_pub, b"new session back").expect("rekey encrypted back");
        assert!(a.decrypt(&msg).is_some());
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
