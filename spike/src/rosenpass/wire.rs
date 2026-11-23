//! The wire format of Rosenpass, as `messages.go` defines it.
//!
//! Every datagram is an envelope: a four-byte header that only carries the
//! message type, the payload, a 16-byte MAC and a 16-byte (unused) cookie.
//! The MAC is the first 16 bytes of `khMAC.hash(recipientPublicKey, buffer)`,
//! so it binds the packet to the recipient's key and to its own bytes (there
//! is no per-peer MAC key until the handshake completes).

use crate::rosenpass::crypto::{kh, KeyExt};

/// The overhead of an envelope (header + MAC + cookie).
pub const ENVELOPE: usize = 4 + 16 + 16;

/// The message types of `types.go`.
pub const T_INIT_HELLO: u8 = 0x81;
pub const T_RESP_HELLO: u8 = 0x82;
pub const T_INIT_CONF: u8 = 0x83;
pub const T_EMPTY_DATA: u8 = 0x84;

/// The size of an `initHello` payload.
pub const INIT_HELLO: usize = 4 + 800 + 188 + 48 + 16;
/// The size of a `respHello` payload.
pub const RESP_HELLO: usize = 4 + 4 + 768 + 188 + 116 + 16;
/// The size of an `initConf` payload.
pub const INIT_CONF: usize = 4 + 4 + 116 + 16;
/// The size of an `emptyData` payload.
pub const EMPTY_DATA: usize = 4 + 8 + 16;

/// The size of a sealed biscuit (24-byte nonce, 76-byte plaintext, 16-byte tag).
pub const SEALED_BISCUIT: usize = 116;
/// The size of the 32-byte peer ID that keys every peer lookup.
pub const PID: usize = 32;

/// Wraps a payload in an envelope and seals it for `spkt`.
pub fn seal_envelope(spkt: &[u8], typ: u8, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(ENVELOPE + payload.len());
    buf.extend_from_slice(&[typ, 0, 0, 0]);
    buf.extend_from_slice(payload);
    buf.extend_from_slice(&[0u8; 32]);
    let mac_offset = buf.len() - 32;
    let mac = kh().mac.hash(&[spkt, &buf[..mac_offset]]);
    buf[mac_offset..mac_offset + 16].copy_from_slice(&mac[..16]);
    buf
}

/// Verifies the MAC of an envelope (with our own public key) and returns
/// `(type, payload)`.
pub fn open_envelope<'a>(spkm: &[u8], buf: &'a [u8]) -> Option<(u8, &'a [u8])> {
    if buf.len() < ENVELOPE {
        return None;
    }
    let mac_offset = buf.len() - 32;
    let mac = kh().mac.hash(&[spkm, &buf[..mac_offset]]);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= mac[i] ^ buf[mac_offset + i];
    }
    if diff != 0 {
        return None;
    }
    let len_payload = buf.len() - ENVELOPE;
    if len_payload == 0 {
        return None;
    }
    Some((buf[0], &buf[4..4 + len_payload]))
}

/// The `initHello` payload (step 1).
pub struct InitHello {
    pub sidi: [u8; 4],
    pub epki: Vec<u8>,
    pub sctr: Vec<u8>,
    pub pidi_c: Vec<u8>,
    pub auth: Vec<u8>,
}

impl InitHello {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(INIT_HELLO);
        b.extend_from_slice(&self.sidi);
        b.extend_from_slice(&self.epki);
        b.extend_from_slice(&self.sctr);
        b.extend_from_slice(&self.pidi_c);
        b.extend_from_slice(&self.auth);
        debug_assert_eq!(b.len(), INIT_HELLO);
        b
    }

    pub fn decode(b: &[u8]) -> Option<InitHello> {
        if b.len() != INIT_HELLO {
            return None;
        }
        Some(InitHello {
            sidi: b[..4].try_into().unwrap(),
            epki: b[4..804].to_vec(),
            sctr: b[804..992].to_vec(),
            pidi_c: b[992..1040].to_vec(),
            auth: b[1040..1056].to_vec(),
        })
    }
}

/// The `respHello` payload (step 3). On the wire the tag comes before the
/// biscuit, even though the struct declares the biscuit first.
pub struct RespHello {
    pub sidr: [u8; 4],
    pub sidi: [u8; 4],
    pub ecti: Vec<u8>,
    pub scti: Vec<u8>,
    pub auth: Vec<u8>,
    pub biscuit: Vec<u8>,
}

impl RespHello {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(RESP_HELLO);
        b.extend_from_slice(&self.sidr);
        b.extend_from_slice(&self.sidi);
        b.extend_from_slice(&self.ecti);
        b.extend_from_slice(&self.scti);
        b.extend_from_slice(&self.auth);
        b.extend_from_slice(&self.biscuit);
        debug_assert_eq!(b.len(), RESP_HELLO);
        b
    }

    pub fn decode(b: &[u8]) -> Option<RespHello> {
        if b.len() != RESP_HELLO {
            return None;
        }
        Some(RespHello {
            sidr: b[..4].try_into().unwrap(),
            sidi: b[4..8].try_into().unwrap(),
            ecti: b[8..776].to_vec(),
            scti: b[776..964].to_vec(),
            auth: b[964..980].to_vec(),
            biscuit: b[980..1096].to_vec(),
        })
    }
}

/// The `initConf` payload (step 5).
pub struct InitConf {
    pub sidi: [u8; 4],
    pub sidr: [u8; 4],
    pub biscuit: Vec<u8>,
    pub auth: Vec<u8>,
}

impl InitConf {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(INIT_CONF);
        b.extend_from_slice(&self.sidi);
        b.extend_from_slice(&self.sidr);
        b.extend_from_slice(&self.biscuit);
        b.extend_from_slice(&self.auth);
        debug_assert_eq!(b.len(), INIT_CONF);
        b
    }

    pub fn decode(b: &[u8]) -> Option<InitConf> {
        if b.len() != INIT_CONF {
            return None;
        }
        Some(InitConf {
            sidi: b[..4].try_into().unwrap(),
            sidr: b[4..8].try_into().unwrap(),
            biscuit: b[8..124].to_vec(),
            auth: b[124..140].to_vec(),
        })
    }
}

/// The `emptyData` payload (step 7).
pub struct EmptyData {
    pub sid: [u8; 4],
    pub ctr: [u8; 8],
    pub auth: Vec<u8>,
}

impl EmptyData {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(EMPTY_DATA);
        b.extend_from_slice(&self.sid);
        b.extend_from_slice(&self.ctr);
        b.extend_from_slice(&self.auth);
        debug_assert_eq!(b.len(), EMPTY_DATA);
        b
    }

    pub fn decode(b: &[u8]) -> Option<EmptyData> {
        if b.len() != EMPTY_DATA {
            return None;
        }
        Some(EmptyData {
            sid: b[..4].try_into().unwrap(),
            ctr: b[4..12].try_into().unwrap(),
            auth: b[12..28].to_vec(),
        })
    }
}

/// The plaintext of a biscuit: the initiator peer ID, the biscuit number and
/// the responder's chaining key.
pub struct Biscuit {
    pub pidi: Vec<u8>,
    pub biscuit_no: [u8; 12],
    pub ck: Vec<u8>,
}

impl Biscuit {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(76);
        b.extend_from_slice(&self.pidi);
        b.extend_from_slice(&self.biscuit_no);
        b.extend_from_slice(&self.ck);
        b
    }

    pub fn decode(b: &[u8]) -> Option<Biscuit> {
        if b.len() != 76 {
            return None;
        }
        Some(Biscuit {
            pidi: b[..32].to_vec(),
            biscuit_no: b[32..44].try_into().unwrap(),
            ck: b[44..76].to_vec(),
        })
    }
}

/// Increments a little-endian biscuit counter in place, like `biscuitNo.Inc`.
pub fn inc_biscuit_no(n: &mut [u8; 12]) {
    let mut c = 1u16;
    for i in 0..12 {
        c += n[i] as u16;
        n[i] = c as u8;
        c >>= 8;
    }
}

/// Compares two little-endian biscuit counters: `-1`, `0` or `1`.
pub fn cmp_biscuit_no(a: &[u8; 12], b: &[u8; 12]) -> i32 {
    for i in (0..12).rev() {
        if a[i] != b[i] {
            return if a[i] > b[i] { 1 } else { -1 };
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_biscuit_counter_wraps_like_the_go_one() {
        let mut n = [0u8; 12];
        inc_biscuit_no(&mut n);
        assert_eq!(n[0], 1);
        n = [0xffu8; 12];
        inc_biscuit_no(&mut n);
        assert_eq!(n, [0u8; 12]);
        assert_eq!(cmp_biscuit_no(&[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), 1);
        // 2^88 is smaller than 2^96 - 1.
        assert_eq!(cmp_biscuit_no(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], &[0xff; 12]), -1);
    }

    #[test]
    fn the_envelope_round_trip() {
        let spk = vec![7u8; 32];
        let payload = vec![9u8; 64];
        let buf = seal_envelope(&spk, T_EMPTY_DATA, &payload);
        let (t, p) = open_envelope(&spk, &buf).unwrap();
        assert_eq!(t, T_EMPTY_DATA);
        assert_eq!(p, &payload[..]);
        // Another key must not be able to open it.
        assert!(open_envelope(&[8u8; 32], &buf).is_none());
        // A flipped bit must be rejected.
        let mut bad = buf.clone();
        bad[5] ^= 1;
        assert!(open_envelope(&spk, &bad).is_none());
    }
}
