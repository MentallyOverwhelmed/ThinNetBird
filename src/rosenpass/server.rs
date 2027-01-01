//! The Rosenpass server: the handshake of `server.go`, `handshake.go`,
//! `handshake_initiator.go` and `handshake_responder.go`, plus the UDP
//! runner that drives it.
//!
//! The state machine (`State`) is pure: it turns received datagrams and a
//! clock into outgoing datagrams and events. The `Manager` owns a `State`
//! on a dedicated thread and exposes the add/remove/shutdown calls the
//! client uses.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::rosenpass::crypto::{
    kh, ky_decap, ky_encap, ky_keypair, mc_decap, mc_encap, open, open_x, peer_id, random_bytes,
    random_key, seal, seal_x, Key, KeyExt,
};
use crate::rosenpass::wire::*;

/// Rekey after two minutes (responder) / two minutes ten seconds (initiator).
const REKEY_RESPONDER: Duration = Duration::from_secs(120);
const REKEY_INITIATOR: Duration = Duration::from_secs(130);
/// Discard a handshake that never completes within three minutes.
const REJECT_AFTER: Duration = Duration::from_secs(180);
/// The biscuit key rotates every five minutes.
const BISCUIT_EPOCH: Duration = Duration::from_secs(300);

/// An event for the client, produced when a handshake completes or expires.
#[derive(Debug, Clone)]
pub enum Event {
    /// `HandshakeCompleted`: the output key to program as the WireGuard PSK.
    Completed { wg_key: [u8; 32], key: Key },
    /// `HandshakeExpired`: the renewal did not happen, the key must be
    /// replaced without communication.
    Expired { wg_key: [u8; 32] },
}

/// The message type of the next expected message of an initiator handshake.
const NEXT_RESP_HELLO: u8 = T_RESP_HELLO;
const NEXT_EMPTY_DATA: u8 = T_EMPTY_DATA;

/// The state of one ongoing initiator handshake.
struct Handshake {
    peer_pid: [u8; 32],
    sidi: [u8; 4],
    sidr: [u8; 4],
    ck: Key,
    epki: Vec<u8>,
    eski: Vec<u8>,
    txnm: u64,
    txnt: u64,
    txkm: Key,
    txkt: Key,
    osk: Key,
    next_msg: u8,
    biscuit: Vec<u8>,
    /// `(type, payload)` of the message that is retransmitted, if any.
    retransmit: Option<(u8, Vec<u8>)>,
    retry_count: u32,
    tx_due: Option<Instant>,
    expiry_due: Instant,
}

/// One remote peer.
struct Peer {
    wg_key: [u8; 32],
    spkt: Vec<u8>,
    psk: Key,
    endpoint: Option<SocketAddr>,
    /// The address of the peer inside of the tunnel, when it is known.
    address: Option<IpAddr>,
    biscuit_used: [u8; 12],
    rekey_due: Option<Instant>,
    initialized: bool,
}

/// The pure Rosenpass state machine.
pub struct State {
    spk: Vec<u8>,
    ssk: Vec<u8>,
    peers: HashMap<[u8; 32], Peer>,
    handshakes: HashMap<[u8; 4], Handshake>,
    biscuit_keys: [Key; 2],
    biscuit_ctr: [u8; 12],
    biscuit_rotate_due: Instant,
    out: Vec<(SocketAddr, Vec<u8>)>,
    events: Vec<Event>,
}

impl State {
    pub fn new(spk: Vec<u8>, ssk: Vec<u8>, now: Instant) -> State {
        State {
            spk,
            ssk,
            peers: HashMap::new(),
            handshakes: HashMap::new(),
            biscuit_keys: [random_key(), [0u8; 32]],
            biscuit_ctr: [0u8; 12],
            biscuit_rotate_due: now + BISCUIT_EPOCH,
            out: Vec::new(),
            events: Vec::new(),
        }
    }

    pub fn pub_key(&self) -> &[u8] {
        &self.spk
    }

    pub fn take_out(&mut self) -> Vec<(SocketAddr, Vec<u8>)> {
        std::mem::take(&mut self.out)
    }

    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    pub fn is_initialized(&self, wg_key: &[u8; 32]) -> bool {
        self.peers
            .values()
            .any(|p| &p.wg_key == wg_key && p.initialized)
    }

    /// `AddPeer`: registers a peer and, when an endpoint was configured
    /// (only the side with the lexicographically larger key has one),
    /// starts a handshake immediately.
    pub fn add_peer(
        &mut self,
        wg_key: [u8; 32],
        spkt: Vec<u8>,
        psk: Key,
        endpoint: Option<SocketAddr>,
        address: Option<IpAddr>,
        now: Instant,
    ) {
        let pid = peer_id(&spkt);
        self.peers.insert(
            pid,
            Peer {
                wg_key,
                spkt,
                psk,
                endpoint,
                address,
                biscuit_used: [0u8; 12],
                rekey_due: None,
                initialized: false,
            },
        );
        self.initiate_handshake(&pid, now);
    }

    /// `RemovePeer`.
    pub fn remove_peer(&mut self, wg_key: &[u8; 32]) {
        let pid = self
            .peers
            .iter()
            .find(|(_, p)| &p.wg_key == wg_key)
            .map(|(pid, _)| *pid);
        if let Some(pid) = pid {
            self.peers.remove(&pid);
            self.handshakes.retain(|_, hs| hs.peer_pid != pid);
        }
    }

    /// Starts a handshake with a peer that has an endpoint.
    fn initiate_handshake(&mut self, pid: &[u8; 32], now: Instant) {
        let peer = match self.peers.get(pid) {
            Some(p) => p,
            None => return,
        };
        let endpoint = match peer.endpoint {
            Some(e) => e,
            None => return,
        };
        let spkt = peer.spkt.clone();
        let psk = peer.psk;

        // IHI1: initialize the chaining key, bound to the responder key.
        let mut ck = kh().cki.hash(&[&spkt]);

        // IHI2: fresh session ID.
        let sidi: [u8; 4] = random_bytes(4).try_into().unwrap();

        // IHI3: fresh ephemeral keys.
        let (epki, eski) = ky_keypair();

        // IHI4: mix sidi and epki.
        ck = ck.mix(&[&sidi[..], &epki[..]]);

        // IHI5: key encapsulation with the responder static key.
        let (sctr, shk) = mc_encap(&spkt);
        ck = ck.mix(&[&spkt[..], &shk[..], &sctr[..]]);

        // IHI6: the initiator's peer ID, encrypted.
        let pidi = peer_id(&self.spk);
        let (pidi_c, mut ck) = encrypt_and_mix(ck, &pidi);

        // IHI7: mix our static key and the PSK (the responder sees the same
        // key as `peer.spkt`).
        ck = ck.mix(&[&self.spk[..], &psk[..]]);

        // IHI8: the transcript MAC.
        let (auth, ck) = encrypt_and_mix(ck, &[]);

        let msg = InitHello {
            sidi,
            epki: epki.clone(),
            sctr,
            pidi_c,
            auth,
        };
        let payload = msg.encode();
        let sealed = seal_envelope(&spkt, T_INIT_HELLO, &payload);
        self.out.push((endpoint, sealed));

        let hs = Handshake {
            peer_pid: *pid,
            sidi,
            sidr: [0u8; 4],
            ck,
            epki,
            eski,
            txnm: 0,
            txnt: 0,
            txkm: [0u8; 32],
            txkt: [0u8; 32],
            osk: [0u8; 32],
            next_msg: NEXT_RESP_HELLO,
            biscuit: Vec::new(),
            retransmit: Some((T_INIT_HELLO, payload)),
            retry_count: 0,
            tx_due: Some(now + retransmit_delay(0)),
            expiry_due: now + REJECT_AFTER,
        };
        self.handshakes.insert(sidi, hs);
    }

    /// Handles one received datagram.
    pub fn receive(&mut self, from: SocketAddr, buf: &[u8], now: Instant) {
        // The socket listens on every interface and a handshake is a lot of
        // work, so only the addresses of the peers can ask for one.
        let known = |p: &Peer| p.address.is_none_or(|a| a == from.ip());
        if !self.peers.values().any(known) {
            return;
        }
        let (typ, payload) = match open_envelope(&self.spk, buf) {
            Some(v) => v,
            None => return,
        };
        let payload = payload.to_vec();
        match typ {
            T_INIT_HELLO => self.handle_init_hello(from, &payload, now),
            T_RESP_HELLO => self.handle_resp_hello(from, &payload, now),
            T_INIT_CONF => self.handle_init_conf(from, &payload, now),
            T_EMPTY_DATA => self.handle_empty_data(from, &payload, now),
            _ => {}
        }
    }

    /// The responder half of step 2 and step 3.
    fn handle_init_hello(&mut self, from: SocketAddr, payload: &[u8], now: Instant) {
        let h = match InitHello::decode(payload) {
            Some(h) => h,
            None => return,
        };

        let mut ck = kh().cki.hash(&[&self.spk]);
        ck = ck.mix(&[&h.sidi[..], &h.epki[..]]);

        let (shk, _) = mc_decap(&self.ssk, &h.sctr);
        ck = ck.mix(&[&self.spk[..], &shk[..], &h.sctr[..]]);

        // IHR6: decrypt the initiator's peer ID.
        let k = ck.hash(&[&kh().hs_enc]);
        let pidi = match open(&k, &[0u8; 12], &[], &h.pidi_c) {
            Some(p) if p.len() == 32 => p,
            _ => return,
        };
        ck = ck.mix(&[&h.pidi_c[..]]);

        let pid: [u8; 32] = pidi.try_into().unwrap();
        let (peer_spkt, peer_psk) = match self.peers.get(&pid) {
            Some(p) => (p.spkt.clone(), p.psk),
            None => return,
        };

        // IHR7: mix the peer key and the PSK.
        ck = ck.mix(&[&peer_spkt[..], &peer_psk[..]]);

        // IHR8: verify the transcript MAC.
        let k = ck.hash(&[&kh().hs_enc]);
        if open(&k, &[0u8; 12], &[], &h.auth).is_none() {
            return;
        }
        ck = ck.mix(&[&h.auth[..]]);

        // RHR1: the responder session ID.
        let sidr: [u8; 4] = random_bytes(4).try_into().unwrap();

        // RHR3: mix both session IDs.
        ck = ck.mix(&[&sidr[..], &h.sidi[..]]);

        // RHR4: encapsulate to the ephemeral key.
        let (ecti, shk1) = ky_encap(&h.epki);
        ck = ck.mix(&[&h.epki[..], &shk1[..], &ecti[..]]);

        // RHR5: encapsulate to the initiator static key.
        let (scti, shk2) = mc_encap(&peer_spkt);
        ck = ck.mix(&[&peer_spkt[..], &shk2[..], &scti[..]]);

        // RHR6: store the biscuit.
        let (biscuit, ck) = self.store_biscuit(&pid, &h.sidi, &sidr, ck);

        // RHR7: the transcript MAC.
        let (auth, _ck) = encrypt_and_mix(ck, &[]);

        let msg = RespHello {
            sidr,
            sidi: h.sidi,
            ecti,
            scti,
            auth,
            biscuit,
        };
        let sealed = seal_envelope(&peer_spkt, T_RESP_HELLO, &msg.encode());
        self.out.push((from, sealed));

        let _ = now;
    }

    /// RHR6: seals the responder state into a biscuit.
    fn store_biscuit(
        &mut self,
        pid: &[u8; 32],
        sidi: &[u8; 4],
        sidr: &[u8; 4],
        ck: Key,
    ) -> (Vec<u8>, Key) {
        inc_biscuit_no(&mut self.biscuit_ctr);
        let biscuit_no = self.biscuit_ctr;
        let biscuit_key = self.biscuit_keys[0];

        let nonce: [u8; 24] = random_bytes(24).try_into().unwrap();
        let b = Biscuit {
            pidi: pid.to_vec(),
            biscuit_no,
            ck: ck.to_vec(),
        };
        let ad = kh().biscuit_ad.hash(&[&self.spk, &sidi[..], &sidr[..]]);
        let sealed = seal_x(&biscuit_key, &nonce, &ad, &b.encode());

        let mut nct = Vec::with_capacity(SEALED_BISCUIT);
        nct.extend_from_slice(&nonce);
        nct.extend_from_slice(&sealed);

        let ck2 = ck.mix(&[&nct[..]]);
        (nct, ck2)
    }

    /// Steps 4 and 5: the initiator receives the response.
    fn handle_resp_hello(&mut self, from: SocketAddr, payload: &[u8], now: Instant) {
        let r = match RespHello::decode(payload) {
            Some(r) => r,
            None => return,
        };
        let mut hs = match self.handshakes.remove(&r.sidi) {
            Some(hs) if hs.next_msg == NEXT_RESP_HELLO => hs,
            Some(hs) => {
                self.handshakes.insert(hs.sidi, hs);
                return;
            }
            None => return,
        };

        // RHI3: mix both session IDs.
        let mut ck = hs.ck.mix(&[&r.sidr[..], &r.sidi[..]]);

        // RHI4: decapsulate the ephemeral encapsulation.
        let shk = ky_decap(&hs.eski, &r.ecti);
        ck = ck.mix(&[&hs.epki[..], &shk[..], &r.ecti[..]]);

        // RHI5: decapsulate the static encapsulation.
        let (shk, _) = mc_decap(&self.ssk, &r.scti);
        ck = ck.mix(&[&self.spk[..], &shk[..], &r.scti[..]]);

        // RHI6: mix the biscuit.
        ck = ck.mix(&[&r.biscuit[..]]);

        // RHI7: verify the transcript MAC.
        let k = ck.hash(&[&kh().hs_enc]);
        if open(&k, &[0u8; 12], &[], &r.auth).is_none() {
            self.handshakes.insert(hs.sidi, hs);
            return;
        }
        hs.ck = ck.mix(&[&r.auth[..]]);
        hs.biscuit = r.biscuit.clone();
        hs.sidr = r.sidr;

        hs.tx_due = None;

        // ICI3: mix both session IDs (the other order).
        hs.ck = hs.ck.mix(&[&hs.sidi[..], &hs.sidr[..]]);

        // ICI4: the final transcript MAC.
        let (auth, ck) = encrypt_and_mix(hs.ck, &[]);

        // ICI7: enter the live state.
        hs.txkm = ck.hash(&[&kh().ini_enc]);
        hs.txkt = ck.hash(&[&kh().res_enc]);
        hs.osk = ck.hash(&[&kh().osk]);
        hs.txnm = 0;
        hs.txnt = 0;
        hs.next_msg = NEXT_EMPTY_DATA;

        let msg = InitConf {
            sidi: hs.sidi,
            sidr: hs.sidr,
            biscuit: hs.biscuit.clone(),
            auth,
        };
        let payload = msg.encode();
        let peer_spkt = match self.peers.get(&hs.peer_pid) {
            Some(p) => p.spkt.clone(),
            None => return,
        };
        let sealed = seal_envelope(&peer_spkt, T_INIT_CONF, &payload);
        self.out.push((from_endpoint(&self.peers, &hs.peer_pid, from), sealed));

        hs.retransmit = Some((T_INIT_CONF, payload));
        hs.retry_count = 0;
        hs.tx_due = Some(now + retransmit_delay(0));
        self.handshakes.insert(hs.sidi, hs);
    }

    /// Step 6: the responder receives the confirmation.
    fn handle_init_conf(&mut self, from: SocketAddr, payload: &[u8], now: Instant) {
        let i = match InitConf::decode(payload) {
            Some(i) => i,
            None => return,
        };

        // ICR1: load the biscuit.
        let (pid, bno, mut ck) = match self.load_biscuit(&i.sidi, &i.sidr, &i.biscuit) {
            Some(v) => v,
            None => return,
        };

        // ICR2: recompute RHR7 (it happened after the biscuit was sealed).
        let (_, ck2) = encrypt_and_mix(ck, &[]);
        ck = ck2;

        // ICR3: mix both session IDs.
        ck = ck.mix(&[&i.sidi[..], &i.sidr[..]]);

        // ICR4: verify the final transcript MAC.
        let k = ck.hash(&[&kh().hs_enc]);
        if open(&k, &[0u8; 12], &[], &i.auth).is_none() {
            return;
        }
        ck = ck.mix(&[&i.auth[..]]);

        // ICR5: replay detection.
        let peer = match self.peers.get(&pid) {
            Some(p) => p,
            None => return,
        };
        if cmp_biscuit_no(&bno, &peer.biscuit_used) <= 0 {
            return;
        }

        // ICR6/ICR7: accept the biscuit and enter the live state.
        let (wg_key, spkt) = (peer.wg_key, peer.spkt.clone());
        if let Some(peer) = self.peers.get_mut(&pid) {
            peer.biscuit_used = bno;
        }

        let txkm = ck.hash(&[&kh().res_enc]);
        let _txkt = ck.hash(&[&kh().ini_enc]);
        let osk = ck.hash(&[&kh().osk]);

        // Step 7: the liveness reply.
        let empty = {
            let mut txnm = 0u64;
            txnm += 1;
            let mut n = [0u8; 12];
            n[..8].copy_from_slice(&txnm.to_le_bytes());
            let auth = seal(&txkm, &n, &[], &[]);
            let sid = i.sidi;
            let mut ctr = [0u8; 8];
            ctr.copy_from_slice(&n[..8]);
            EmptyData { sid, ctr, auth }.encode()
        };
        let sealed = seal_envelope(&spkt, T_EMPTY_DATA, &empty);
        self.out.push((from, sealed));

        self.complete_handshake(&pid, wg_key, from, osk, now, REKEY_RESPONDER);
    }

    /// ICR1: opens the biscuit with one of the two biscuit keys.
    fn load_biscuit(
        &mut self,
        sidi: &[u8; 4],
        sidr: &[u8; 4],
        nct: &[u8],
    ) -> Option<([u8; 32], [u8; 12], Key)> {
        if nct.len() != SEALED_BISCUIT {
            return None;
        }
        let nonce: [u8; 24] = nct[..24].try_into().unwrap();
        let ct = &nct[24..];
        let ad = kh().biscuit_ad.hash(&[&self.spk, &sidi[..], &sidr[..]]);

        for key in self.biscuit_keys.iter() {
            let pt = match open_x(key, &nonce, &ad, ct) {
                Some(p) => p,
                None => continue,
            };
            let b = match Biscuit::decode(&pt) {
                Some(b) => b,
                None => return None,
            };
            let pid: [u8; 32] = b.pidi.as_slice().try_into().ok()?;
            let peer = self.peers.get(&pid)?;
            if cmp_biscuit_no(&peer.biscuit_used, &b.biscuit_no) >= 0 {
                return None;
            }
            let mut ck: Key = b.ck.as_slice().try_into().ok()?;
            ck = ck.mix(&[nct]);
            return Some((pid, b.biscuit_no, ck));
        }
        None
    }

    /// Step 8: the initiator receives the liveness reply and finishes.
    fn handle_empty_data(&mut self, from: SocketAddr, payload: &[u8], now: Instant) {
        let e = match EmptyData::decode(payload) {
            Some(e) => e,
            None => return,
        };
        let mut hs = match self.handshakes.remove(&e.sid) {
            Some(hs) if hs.next_msg == NEXT_EMPTY_DATA => hs,
            Some(hs) => {
                self.handshakes.insert(hs.sidi, hs);
                return;
            }
            None => return,
        };

        let txnt = u64::from_le_bytes(e.ctr);
        if txnt < hs.txnt {
            // Stale nonce: keep the handshake around.
            self.handshakes.insert(hs.sidi, hs);
            return;
        }

        let mut n = [0u8; 12];
        n[..8].copy_from_slice(&e.ctr);
        if open(&hs.txkt, &n, &[], &e.auth).is_none() {
            self.handshakes.insert(hs.sidi, hs);
            return;
        }

        hs.txnt = txnt;
        hs.tx_due = None;
        let wg_key = match self.peers.get(&hs.peer_pid) {
            Some(p) => p.wg_key,
            None => return,
        };
        let osk = hs.osk;
        self.complete_handshake(&hs.peer_pid, wg_key, from, osk, now, REKEY_INITIATOR);
    }

    /// `completeHandshake`: learns the endpoint, reports the key and arms the
    /// rekey timer.
    fn complete_handshake(
        &mut self,
        pid: &[u8; 32],
        wg_key: [u8; 32],
        from: SocketAddr,
        osk: Key,
        now: Instant,
        rekey_after: Duration,
    ) {
        if let Some(peer) = self.peers.get_mut(pid) {
            if peer.endpoint != Some(from) {
                peer.endpoint = Some(from);
            }
            peer.rekey_due = Some(now + rekey_after);
            peer.initialized = true;
        }
        self.events.push(Event::Completed { wg_key, key: osk });
    }

    /// Advances the time: retransmissions, expiries, rekeys and the biscuit
    /// rotation.
    pub fn tick(&mut self, now: Instant) {
        if now >= self.biscuit_rotate_due {
            self.biscuit_keys[1] = self.biscuit_keys[0];
            self.biscuit_keys[0] = random_key();
            self.biscuit_rotate_due = now + BISCUIT_EPOCH;
        }

        // Retransmit and expire the initiator handshakes.
        let mut expired: Vec<[u8; 4]> = Vec::new();
        for (sidi, hs) in self.handshakes.iter_mut() {
            if let Some((typ, payload)) = &hs.retransmit {
                if hs.tx_due.map(|d| now >= d).unwrap_or(false) {
                    hs.retry_count += 1;
                    hs.tx_due = Some(now + retransmit_delay(hs.retry_count));
                    let peer_spkt = self.peers.get(&hs.peer_pid).map(|p| p.spkt.clone());
                    let endpoint = self.peers.get(&hs.peer_pid).and_then(|p| p.endpoint);
                    if let (Some(spkt), Some(ep)) = (peer_spkt, endpoint) {
                        let sealed = seal_envelope(&spkt, *typ, payload);
                        self.out.push((ep, sealed));
                    }
                }
            }
            if now >= hs.expiry_due {
                expired.push(*sidi);
            }
        }
        for sidi in expired {
            if let Some(hs) = self.handshakes.remove(&sidi) {
                if let Some(peer) = self.peers.get(&hs.peer_pid) {
                    let wg_key = peer.wg_key;
                    self.events.push(Event::Expired { wg_key });
                }
            }
        }

        // Rekey the peers whose timer is due.
        let due: Vec<[u8; 32]> = self
            .peers
            .iter()
            .filter(|(_, p)| p.endpoint.is_some() && p.rekey_due.map(|d| now >= d).unwrap_or(false))
            .map(|(pid, _)| *pid)
            .collect();
        for pid in due {
            if let Some(peer) = self.peers.get_mut(&pid) {
                peer.rekey_due = None;
            }
            self.initiate_handshake(&pid, now);
        }
    }
}

/// `encryptAndMix`: seals `pt` with `ck.hash(khHsEnc)` and a zero nonce and
/// mixes the ciphertext back into the chaining key.
fn encrypt_and_mix(ck: Key, pt: &[u8]) -> (Vec<u8>, Key) {
    let k = ck.hash(&[&kh().hs_enc]);
    let ct = seal(&k, &[0u8; 12], &[], pt);
    let ck2 = ck.mix(&[&ct]);
    (ct, ck2)
}

/// The retransmission delay: `0.5 s * 2^count`, capped at 10 s, with a
/// jitter of ±0.5 s.
fn retransmit_delay(count: u32) -> Duration {
    let growth = 2.0f64.powi(count as i32);
    let mut seconds = 0.5 * growth;
    if seconds > 10.0 {
        seconds = 10.0;
    }
    // The jitter is `(2*f - 1) * 0.5` with `f` uniform in [0, 1).
    let r = u64::from_le_bytes(random_bytes(8).try_into().unwrap());
    let f = (r >> 11) as f64 / (1u64 << 53) as f64;
    seconds += (2.0 * f - 1.0) * 0.5;
    if seconds < 0.0 {
        seconds = 0.0;
    }
    Duration::from_secs_f64(seconds)
}

/// The endpoint a message to `pid` should go to: the peer's learned endpoint
/// if it has one, the source address otherwise.
fn from_endpoint(peers: &HashMap<[u8; 32], Peer>, pid: &[u8; 32], from: SocketAddr) -> SocketAddr {
    peers
        .get(pid)
        .and_then(|p| p.endpoint)
        .unwrap_or(from)
}

// ------------------------------------------------------------- the runner ---

/// Commands for the server thread.
enum Command {
    AddPeer {
        wg_key: [u8; 32],
        spkt: Vec<u8>,
        psk: Key,
        endpoint: Option<SocketAddr>,
        address: Option<IpAddr>,
    },
    RemovePeer {
        wg_key: [u8; 32],
    },
    Shutdown,
}

/// A socket that can speak both families: it binds the IPv6 wildcard when
/// possible (the same dual-stack socket the Go client opens) and maps IPv4
/// addresses to v4-mapped IPv6.
struct RosSocket {
    socket: UdpSocket,
    v6: bool,
}

impl RosSocket {
    fn bind(port: u16) -> std::io::Result<RosSocket> {
        match UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)) {
            Ok(socket) => {
                let _ = socket.set_read_timeout(Some(Duration::from_millis(50)));
                Ok(RosSocket { socket, v6: true })
            }
            Err(_) => {
                let socket =
                    UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port))?;
                let _ = socket.set_read_timeout(Some(Duration::from_millis(50)));
                Ok(RosSocket { socket, v6: false })
            }
        }
    }

    fn local_port(&self) -> u16 {
        self.socket.local_addr().map(|a| a.port()).unwrap_or(0)
    }

    /// The address as it must be written on the socket.
    fn wire(&self, addr: SocketAddr) -> SocketAddr {
        match (self.v6, addr) {
            (true, SocketAddr::V4(v4)) => {
                SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port())
            }
            _ => addr,
        }
    }

    /// The address as it must be stored and compared (v4-mapped unmapped).
    fn logical(addr: SocketAddr) -> SocketAddr {
        match addr {
            SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
                Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
                None => addr,
            },
            _ => addr,
        }
    }

    fn recv(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        let (n, addr) = self.socket.recv_from(buf)?;
        Ok((n, RosSocket::logical(addr)))
    }

    fn send(&self, buf: &[u8], addr: SocketAddr) -> std::io::Result<()> {
        self.socket.send_to(buf, self.wire(addr)).map(|_| ())
    }
}

/// The threaded Rosenpass server.
pub struct Manager {
    cmd_tx: Sender<Command>,
    port: u16,
    spk: Arc<Vec<u8>>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Manager {
    /// Starts the server on a fresh UDP port. Returns the manager and the
    /// receiver of the handshake events.
    pub fn start(spk: Vec<u8>, ssk: Vec<u8>) -> std::io::Result<(Manager, Receiver<Event>)> {
        let socket = RosSocket::bind(0)?;
        let port = socket.local_port();
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (evt_tx, evt_rx) = mpsc::channel();
        let spk_shared = Arc::new(spk.clone());

        let join = std::thread::spawn(move || {
            run(socket, spk, ssk, cmd_rx, evt_tx);
        });

        Ok((
            Manager {
                cmd_tx,
                port,
                spk: spk_shared,
                join: Some(join),
            },
            evt_rx,
        ))
    }

    /// The local UDP port (advertised as `:` port to the peers).
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The local Rosenpass public key.
    pub fn pub_key(&self) -> &[u8] {
        &self.spk
    }

    /// Registers a peer and starts the handshake when possible.
    pub fn add_peer(
        &self,
        wg_key: [u8; 32],
        spkt: Vec<u8>,
        psk: Key,
        endpoint: Option<SocketAddr>,
        address: Option<IpAddr>,
    ) {
        let _ = self.cmd_tx.send(Command::AddPeer {
            wg_key,
            spkt,
            psk,
            endpoint,
            address,
        });
    }

    /// Removes a peer.
    pub fn remove_peer(&self, wg_key: [u8; 32]) {
        let _ = self.cmd_tx.send(Command::RemovePeer { wg_key });
    }

    /// Stops the server thread.
    pub fn shutdown(&mut self) {
        let _ = self.cmd_tx.send(Command::Shutdown);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for Manager {
    fn drop(&mut self) {
        if self.join.is_some() {
            self.shutdown();
        }
    }
}

/// The server loop: receive, drain commands, advance the clock, send.
fn run(
    socket: RosSocket,
    spk: Vec<u8>,
    ssk: Vec<u8>,
    cmd_rx: Receiver<Command>,
    evt_tx: Sender<Event>,
) {
    let mut state = State::new(spk, ssk, Instant::now());
    let mut buf = vec![0u8; 2048];
    let mut running = true;

    while running {
        match socket.recv(&mut buf) {
            Ok((n, from)) => state.receive(from, &buf[..n], Instant::now()),
            Err(e) => match e.kind() {
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {}
                std::io::ErrorKind::Interrupted => {}
                _ => {
                    // A dead socket (or a shutdown): stop the loop.
                    if cmd_rx.try_recv().is_err() {
                        running = false;
                    }
                }
            },
        }

        loop {
            match cmd_rx.try_recv() {
                Ok(Command::AddPeer {
                    wg_key,
                    spkt,
                    psk,
                    endpoint,
                    address,
                }) => state.add_peer(wg_key, spkt, psk, endpoint, address, Instant::now()),
                Ok(Command::RemovePeer { wg_key }) => state.remove_peer(&wg_key),
                Ok(Command::Shutdown) => {
                    running = false;
                    break;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    running = false;
                    break;
                }
            }
        }

        state.tick(Instant::now());

        for (to, datagram) in state.take_out() {
            let _ = socket.send(&datagram, to);
        }
        for event in state.take_events() {
            if evt_tx.send(event).is_err() {
                running = false;
            }
        }
    }

    let _ = socket;
}

/// The `[::]` mapped view of a public address, for tests.
#[allow(dead_code)]
fn v4_mapped(ip: Ipv4Addr, port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(ip.to_ipv6_mapped()), port)
}

/// Keeps `Mutex` in scope for the public API on platforms without it.
#[allow(dead_code)]
type Shared<T> = Arc<Mutex<T>>;

#[cfg(test)]
mod tests {
    use super::*;

    fn pid_of(spk: &[u8]) -> [u8; 32] {
        peer_id(spk)
    }

    /// A full handshake between two in-process states, without a socket:
    /// the initiator (larger key) drives the four messages.
    #[test]
    fn the_handshake_completes_in_process() {
        let now = Instant::now();
        // Two distinct static keys. The lexicographic order decides who
        // initiates; `spk_a > spk_b` makes A the initiator.
        let (pk_a, sk_a) = crate::rosenpass::crypto::mc_keypair(&[1u8; 32]);
        let (pk_b, sk_b) = crate::rosenpass::crypto::mc_keypair(&[2u8; 32]);
        let (spk_a, ssk_a, spk_b, ssk_b) = if pk_a > pk_b {
            (pk_a, sk_a, pk_b, sk_b)
        } else {
            (pk_b, sk_b, pk_a, sk_a)
        };

        let psk = [9u8; 32];
        let mut a = State::new(spk_a.clone(), ssk_a, now);
        let mut b = State::new(spk_b.clone(), ssk_b, now);

        // A has an endpoint (the larger key); B has none.
        let ep_a = "127.0.0.1:40001".parse().unwrap();
        let ep_b = "127.0.0.1:40002".parse().unwrap();

        // Register each other: A with B's endpoint, B without one.
        a.add_peer([1u8; 32], spk_b.clone(), psk, Some(ep_b), None, now);
        b.add_peer([2u8; 32], spk_a.clone(), psk, None, None, now);

        // Deliver A's initHello to B.
        let out = a.take_out();
        assert_eq!(out.len(), 1);
        b.receive(ep_a, &out[0].1, now);

        // Deliver B's respHello to A.
        let out = b.take_out();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, ep_a);
        a.receive(ep_b, &out[0].1, now);

        // Deliver A's initConf to B.
        let out = a.take_out();
        assert_eq!(out.len(), 1);
        b.receive(ep_a, &out[0].1, now);

        // B must have completed and A must receive its emptyData.
        let ev_b = b.take_events();
        assert_eq!(ev_b.len(), 1, "responder completed");
        let out = b.take_out();
        assert_eq!(out.len(), 1);
        a.receive(ep_b, &out[0].1, now);

        let ev_a = a.take_events();
        assert_eq!(ev_a.len(), 1, "initiator completed");

        let key_a = match &ev_a[0] {
            Event::Completed { key, .. } => *key,
            _ => panic!("expected completion"),
        };
        let key_b = match &ev_b[0] {
            Event::Completed { key, .. } => *key,
            _ => panic!("expected completion"),
        };
        assert_eq!(key_a, key_b, "the two sides derive the same PSK");
        let _ = pid_of(&spk_a);
    }

    /// The state of an initiator, its first message and a responder.
    fn started(seed: u8, address: Option<IpAddr>) -> (State, Vec<u8>, State) {
        let now = Instant::now();
        let (pk_a, sk_a) = crate::rosenpass::crypto::mc_keypair(&[seed; 32]);
        let (pk_b, sk_b) = crate::rosenpass::crypto::mc_keypair(&[seed + 1; 32]);
        let mut a = State::new(pk_a.clone(), sk_a, now);
        let mut b = State::new(pk_b.clone(), sk_b, now);
        let endpoint = "192.0.2.2:4000".parse().unwrap();
        a.add_peer([1; 32], pk_b, [7; 32], Some(endpoint), None, now);
        b.add_peer([2; 32], pk_a, [7; 32], None, address, now);
        let hello = a.take_out().remove(0).1;
        (a, hello, b)
    }

    #[test]
    fn a_forged_response_does_not_end_the_handshake() {
        let now = Instant::now();
        let (mut a, hello, mut b) = started(5, None);
        let from = "192.0.2.1:4000".parse().unwrap();
        b.receive(from, &hello, now);
        let response = b.take_out().remove(0).1;

        let (_, payload) = open_envelope(&a.spk, &response).unwrap();
        let mut forged = RespHello::decode(payload).unwrap();
        forged.auth[0] ^= 1;
        let forged = seal_envelope(&a.spk, T_RESP_HELLO, &forged.encode());
        a.receive(from, &forged, now);
        assert!(a.take_out().is_empty());

        a.receive(from, &response, now);
        assert_eq!(a.take_out().len(), 1);
    }

    #[test]
    fn only_a_peer_can_start_a_handshake() {
        let now = Instant::now();
        let (_, hello, mut b) = started(7, Some("192.0.2.1".parse().unwrap()));
        b.receive("192.0.2.9:4000".parse().unwrap(), &hello, now);
        assert!(b.take_out().is_empty());
        b.receive("192.0.2.1:4000".parse().unwrap(), &hello, now);
        assert_eq!(b.take_out().len(), 1);
    }

    /// A tampered response is rejected: the initiator must not complete.
    #[test]
    fn a_tampered_response_is_rejected() {
        let now = Instant::now();
        let (pk_a, sk_a) = crate::rosenpass::crypto::mc_keypair(&[3u8; 32]);
        let (pk_b, sk_b) = crate::rosenpass::crypto::mc_keypair(&[4u8; 32]);
        let (spk_a, ssk_a, spk_b, ssk_b) = if pk_a > pk_b {
            (pk_a, sk_a, pk_b, sk_b)
        } else {
            (pk_b, sk_b, pk_a, sk_a)
        };
        let psk = [7u8; 32];
        let ep_a = "127.0.0.1:40003".parse().unwrap();
        let ep_b = "127.0.0.1:40004".parse().unwrap();

        let mut a = State::new(spk_a.clone(), ssk_a, now);
        let mut b = State::new(spk_b.clone(), ssk_b, now);
        a.add_peer([1u8; 32], spk_b, psk, Some(ep_b), None, now);
        b.add_peer([2u8; 32], spk_a, psk, None, None, now);

        let out = a.take_out();
        b.receive(ep_a, &out[0].1, now);
        let mut out = b.take_out();
        // Flip a byte of the response payload.
        let len = out[0].1.len();
        out[0].1[len - 40] ^= 1;
        a.receive(ep_b, &out[0].1, now);
        assert!(a.take_events().is_empty());
    }
}
