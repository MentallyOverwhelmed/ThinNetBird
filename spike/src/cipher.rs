//! The cipher of the tunnel of WireGuard: ChaCha20 and Poly1305.
//!
//! The library of Rust of the ecosystem brings 17 KB of the binary (the
//! ChaCha20, the Poly1305 and the machinery of the AEAD), and the client
//! needs one cipher: the one of Noise_IKpsk2, that is ChaCha20Poly1305
//! with a nonce of 12 bytes and a contador of 4 bytes.
//!
//! The Poly1305 has two flavours: the one of the RFC 8439, that fills the
//! last block with a byte of one, and the one of NaCl, that fills it with
//! zeros. The box of the management server uses the one of NaCl and the
//! tunnel of WireGuard the one of the RFC.

/// The size of the key of the cipher.
pub const KEY_SIZE: usize = 32;
/// The size of the nonce of the tunnel.
pub const NONCE_SIZE: usize = 12;
/// The size of the tag.
pub const TAG_SIZE: usize = 16;

/// The quarter round of ChaCha20.
#[inline(always)]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(7);
}

/// The block of the keystream of ChaCha20.
fn chacha20_block(key: &[u8; KEY_SIZE], counter: u32, nonce: &[u8; NONCE_SIZE]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes([
            key[i * 4],
            key[i * 4 + 1],
            key[i * 4 + 2],
            key[i * 4 + 3],
        ]);
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes([
            nonce[i * 4],
            nonce[i * 4 + 1],
            nonce[i * 4 + 2],
            nonce[i * 4 + 3],
        ]);
    }
    let mut work = state;
    for _ in 0..10 {
        // The rounds of the columns.
        quarter_round(&mut work, 0, 4, 8, 12);
        quarter_round(&mut work, 1, 5, 9, 13);
        quarter_round(&mut work, 2, 6, 10, 14);
        quarter_round(&mut work, 3, 7, 11, 15);
        // The rounds of the diagonals.
        quarter_round(&mut work, 0, 5, 10, 15);
        quarter_round(&mut work, 1, 6, 11, 12);
        quarter_round(&mut work, 2, 7, 8, 13);
        quarter_round(&mut work, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = work[i].wrapping_add(state[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// The block of HChaCha20: the same rounds as ChaCha20 without the final
/// addition and with the output taken from the first and the last words.
///
/// It is the first half of XChaCha20: the 16-byte nonce derives a subkey.
fn hchacha20(key: &[u8; KEY_SIZE], nonce: &[u8; 16]) -> [u8; 32] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes([
            key[i * 4],
            key[i * 4 + 1],
            key[i * 4 + 2],
            key[i * 4 + 3],
        ]);
    }
    for i in 0..4 {
        state[12 + i] = u32::from_le_bytes([
            nonce[i * 4],
            nonce[i * 4 + 1],
            nonce[i * 4 + 2],
            nonce[i * 4 + 3],
        ]);
    }
    let mut work = state;
    for _ in 0..10 {
        quarter_round(&mut work, 0, 4, 8, 12);
        quarter_round(&mut work, 1, 5, 9, 13);
        quarter_round(&mut work, 2, 6, 10, 14);
        quarter_round(&mut work, 3, 7, 11, 15);
        quarter_round(&mut work, 0, 5, 10, 15);
        quarter_round(&mut work, 1, 6, 11, 12);
        quarter_round(&mut work, 2, 7, 8, 13);
        quarter_round(&mut work, 3, 4, 9, 14);
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 4..i * 4 + 4].copy_from_slice(&work[i].to_le_bytes());
    }
    for i in 0..4 {
        out[16 + i * 4..16 + i * 4 + 4].copy_from_slice(&work[12 + i].to_le_bytes());
    }
    out
}

/// The keystream of ChaCha20 applied to the data.
///
/// The counter is the number of blocks that have gone before.
pub fn chacha20_xor(key: &[u8; KEY_SIZE], counter: u32, nonce: &[u8; NONCE_SIZE], data: &mut [u8]) {
    let mut block_counter = counter;
    let mut offset = 0;
    while offset < data.len() {
        let block = chacha20_block(key, block_counter, nonce);
        let end = (offset + 64).min(data.len());
        for i in offset..end {
            data[i] ^= block[i - offset];
        }
        offset = end;
        block_counter = block_counter.wrapping_add(1);
    }
}

/// The tag of Poly1305, the one of RFC 8439.
///
/// The tag covers the additional data, the text, the size of the additional
/// data and the size of the text. Each of those three pieces is padded on
/// its own: the last block, the one that is not full, is filled with zeros
/// and the bit of the 2^128 is added to it, like to all the others.
pub fn poly1305_ietf(key: &[u8; 32], aad: &[u8], text: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(key);
    mac.update_padded(aad);
    mac.update_padded(text);
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lengths[8..].copy_from_slice(&(text.len() as u64).to_le_bytes());
    mac.update_padded(&lengths);
    mac.finalize()
}

/// The tag of Poly1305, the one of NaCl.
///
/// The last block, the one that is not full, is filled with a byte of one
/// and the bit of the 2^128 is not added to it.
pub fn poly1305_nacl(key: &[u8; 32], text: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(key);
    mac.update_nacl(text);
    mac.finalize()
}

/// The state of the tag of Poly1305.
///
/// The number is kept in five limbs of 26 bits, the same way that the
/// reference of Poly1305 does it.
struct Poly1305 {
    r: [u32; 5],
    h: [u32; 5],
    pad: [u32; 4],
}

/// The mask of the limbs: 26 bits.
const LIMB: u32 = 0x3ff_ffff;

impl Poly1305 {
    /// Starts the tag with the key of one time.
    fn new(key: &[u8; 32]) -> Poly1305 {
        // The key: the r is clamped and the s is the rest.
        let t0 = u32::from_le_bytes([key[0], key[1], key[2], key[3]]);
        let t1 = u32::from_le_bytes([key[4], key[5], key[6], key[7]]);
        let t2 = u32::from_le_bytes([key[8], key[9], key[10], key[11]]);
        let t3 = u32::from_le_bytes([key[12], key[13], key[14], key[15]]);
        // The r is clamped: r &= 0xffffffc0ffffffc0ffffffc0fffffff
        let r = [
            t0 & 0x3ff_ffff,
            ((t0 >> 26) | (t1 << 6)) & 0x3ff_ff03,
            ((t1 >> 20) | (t2 << 12)) & 0x3ff_c0ff,
            ((t2 >> 14) | (t3 << 18)) & 0x3f0_3fff,
            (t3 >> 8) & 0x00f_ffff,
        ];
        let pad = [
            u32::from_le_bytes([key[16], key[17], key[18], key[19]]),
            u32::from_le_bytes([key[20], key[21], key[22], key[23]]),
            u32::from_le_bytes([key[24], key[25], key[26], key[27]]),
            u32::from_le_bytes([key[28], key[29], key[30], key[31]]),
        ];
        Poly1305 {
            r,
            h: [0; 5],
            pad,
        }
    }

    /// Adds the data, with the padding of RFC 8439: the last block, the
    /// one that is not full, is filled with zeros and the bit of the 2^128
    /// is added to it, like to all the others.
    fn update_padded(&mut self, data: &[u8]) {
        let mut chunks = data.chunks_exact(16);
        for chunk in &mut chunks {
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);
            self.block(&block, false);
        }
        let rest = chunks.remainder();
        if !rest.is_empty() {
            let mut block = [0u8; 16];
            block[..rest.len()].copy_from_slice(rest);
            self.block(&block, false);
        }
    }

    /// Adds the data, with the padding of NaCl: the last block, the one that
    /// is not full, is filled with a byte of one and the bit of the 2^128
    /// is not added to it.
    fn update_nacl(&mut self, data: &[u8]) {
        let mut chunks = data.chunks_exact(16);
        for chunk in &mut chunks {
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);
            self.block(&block, false);
        }
        let rest = chunks.remainder();
        if !rest.is_empty() {
            let mut block = [0u8; 16];
            block[..rest.len()].copy_from_slice(rest);
            block[rest.len()] = 1;
            self.block(&block, true);
        }
    }

    /// Multiplies the block into the state.
    ///
    /// The `partial` says that the block is the last one and that the bit
    /// of the 2^128 is not added to it.
    fn block(&mut self, block: &[u8; 16], partial: bool) {
        let hibit = if partial { 0 } else { 1 << 24 };
        let t0 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
        let t1 = u32::from_le_bytes([block[4], block[5], block[6], block[7]]);
        let t2 = u32::from_le_bytes([block[8], block[9], block[10], block[11]]);
        let t3 = u32::from_le_bytes([block[12], block[13], block[14], block[15]]);

        // The block is added to the state.
        self.h[0] += t0 & LIMB;
        self.h[1] += ((t0 >> 26) | (t1 << 6)) & LIMB;
        self.h[2] += ((t1 >> 20) | (t2 << 12)) & LIMB;
        self.h[3] += ((t2 >> 14) | (t3 << 18)) & LIMB;
        self.h[4] += (t3 >> 8) | hibit;

        // The multiplication of the state by r, with the schoolbook of the
        // limbs of 26 bits.
        let r = self.r;
        let s = [0u32, r[1] * 5, r[2] * 5, r[3] * 5, r[4] * 5];
        let h = self.h;
        let m = |a: u32, b: u32| (a as u64) * (b as u64);
        let d0 = m(h[0], r[0]) + m(h[1], s[4]) + m(h[2], s[3]) + m(h[3], s[2]) + m(h[4], s[1]);
        let d1 = m(h[0], r[1]) + m(h[1], r[0]) + m(h[2], s[4]) + m(h[3], s[3]) + m(h[4], s[2]);
        let d2 = m(h[0], r[2]) + m(h[1], r[1]) + m(h[2], r[0]) + m(h[3], s[4]) + m(h[4], s[3]);
        let d3 = m(h[0], r[3]) + m(h[1], r[2]) + m(h[2], r[1]) + m(h[3], r[0]) + m(h[4], s[4]);
        let d4 = m(h[0], r[4]) + m(h[1], r[3]) + m(h[2], r[2]) + m(h[3], r[1]) + m(h[4], r[0]);

        // The carry of the limbs.
        let mut c = (d0 >> 26) as u32;
        let h0 = (d0 as u32) & LIMB;
        let d1 = d1 + c as u64;
        c = (d1 >> 26) as u32;
        let h1 = (d1 as u32) & LIMB;
        let d2 = d2 + c as u64;
        c = (d2 >> 26) as u32;
        let h2 = (d2 as u32) & LIMB;
        let d3 = d3 + c as u64;
        c = (d3 >> 26) as u32;
        let h3 = (d3 as u32) & LIMB;
        let d4 = d4 + c as u64;
        c = (d4 >> 26) as u32;
        let h4 = (d4 as u32) & LIMB;

        self.h = [h0, h1, h2, h3, h4];
        self.h[0] += c * 5;
        c = self.h[0] >> 26;
        self.h[0] &= LIMB;
        self.h[1] += c;
    }

    /// Finishes the tag: the reduction of the state and the sum of the s.
    fn finalize(mut self) -> [u8; 16] {
        // The state is carried completely.
        let mut c = self.h[1] >> 26;
        self.h[1] &= LIMB;
        self.h[2] += c;
        c = self.h[2] >> 26;
        self.h[2] &= LIMB;
        self.h[3] += c;
        c = self.h[3] >> 26;
        self.h[3] &= LIMB;
        self.h[4] += c;
        c = self.h[4] >> 26;
        self.h[4] &= LIMB;
        self.h[0] += c * 5;
        c = self.h[0] >> 26;
        self.h[0] &= LIMB;
        self.h[1] += c;

        // The state minus p, to know if the state is bigger than p.
        let mut g = [0u32; 5];
        let mut c2 = 0u32;
        for i in 0..4 {
            let add = if i == 0 { 5 } else { c2 };
            let v = self.h[i].wrapping_add(add);
            g[i] = v & LIMB;
            c2 = v >> 26;
        }
        // The last limb is not masked: its top bit says if the sum went
        // below zero, that is, if the state was smaller than p.
        g[4] = self.h[4].wrapping_add(c2).wrapping_sub(1 << 26);
        let mask = ((g[4] >> 31) & 1).wrapping_sub(1);
        let inverse = !mask;
        for i in 0..5 {
            self.h[i] = (self.h[i] & inverse) | (g[i] & mask);
        }

        // The tag: the state and the s. The limbs are joined with 64 bits,
        // like the reference does with its longs.
        let h0 = ((self.h[0] as u64) | ((self.h[1] as u64) << 26)) & 0xffff_ffff;
        let h1 = (((self.h[1] as u64) >> 6) | ((self.h[2] as u64) << 20)) & 0xffff_ffff;
        let h2 = (((self.h[2] as u64) >> 12) | ((self.h[3] as u64) << 14)) & 0xffff_ffff;
        let h3 = (((self.h[3] as u64) >> 18) | ((self.h[4] as u64) << 8)) & 0xffff_ffff;
        let mut out = [0u8; 16];
        let mut carry = 0u64;
        let mut words = [0u32; 4];
        for (i, (a, b)) in [h0, h1, h2, h3].iter().zip(self.pad.iter()).enumerate() {
            let v = *a + (*b as u64) + carry;
            words[i] = v as u32;
            carry = v >> 32;
        }
        for i in 0..4 {
            out[i * 4..i * 4 + 4].copy_from_slice(&words[i].to_le_bytes());
        }
        out
    }
}

/// Encrypts the text with ChaCha20Poly1305, the AEAD of RFC 8439.
///
/// The nonce is the one of 12 bytes: the contador de 4 bytes and the
/// salt de 8 bytes.
pub fn seal(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    aad: &[u8],
    text: &[u8],
) -> Vec<u8> {
    // The key of the tag: the first 32 bytes of the keystream.
    let mut poly_key = [0u8; 32];
    chacha20_xor(key, 0, nonce, &mut poly_key);
    // The text, with the keystream that follows.
    let mut ct = text.to_vec();
    chacha20_xor(key, 1, nonce, &mut ct);
    let tag = poly1305_ietf(&poly_key, aad, &ct);
    let mut out = Vec::with_capacity(ct.len() + TAG_SIZE);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    out
}

/// Opens the text with ChaCha20Poly1305, the AEAD of RFC 8439.
///
/// It is `None` when the tag does not match.
pub fn open(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    aad: &[u8],
    sealed: &[u8],
) -> Option<Vec<u8>> {
    if sealed.len() < TAG_SIZE {
        return None;
    }
    let (ct, tag) = sealed.split_at(sealed.len() - TAG_SIZE);
    let mut poly_key = [0u8; 32];
    chacha20_xor(key, 0, nonce, &mut poly_key);
    let expected = poly1305_ietf(&poly_key, aad, ct);
    if !constant_time_eq(&expected, tag) {
        return None;
    }
    let mut pt = ct.to_vec();
    chacha20_xor(key, 1, nonce, &mut pt);
    Some(pt)
}

/// The size of the nonce of XChaCha20.
pub const NONCE_SIZE_X: usize = 24;

/// Encrypts the text with XChaCha20Poly1305: the 24-byte nonce derives a
/// subkey with HChaCha20 and the rest is ChaCha20Poly1305.
pub fn seal_x(key: &[u8; KEY_SIZE], nonce: &[u8; NONCE_SIZE_X], aad: &[u8], text: &[u8]) -> Vec<u8> {
    let mut subkey = [0u8; KEY_SIZE];
    let n0: &[u8; 16] = nonce[..16].try_into().unwrap();
    subkey.copy_from_slice(&hchacha20(key, n0));
    // The 12-byte nonce of the inner cipher: four zeros and the rest of the
    // 24-byte nonce.
    let mut n12 = [0u8; NONCE_SIZE];
    n12[4..].copy_from_slice(&nonce[16..]);
    seal(&subkey, &n12, aad, text)
}

/// Opens the text with XChaCha20Poly1305. `None` when the tag does not match.
pub fn open_x(key: &[u8; KEY_SIZE], nonce: &[u8; NONCE_SIZE_X], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let mut subkey = [0u8; KEY_SIZE];
    let n0: &[u8; 16] = nonce[..16].try_into().unwrap();
    subkey.copy_from_slice(&hchacha20(key, n0));
    let mut n12 = [0u8; NONCE_SIZE];
    n12[4..].copy_from_slice(&nonce[16..]);
    open(&subkey, &n12, aad, sealed)
}

/// Compares two arrays without the time of the comparison depending on
/// the data.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The full AEAD, against the Rust library.
    #[test]
    fn the_aead_against_the_library() {
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};

        let key = [0x42u8; 32];
        let nonce = [0x24u8; 12];
        let text = b"the text of the tag";
        let aad = b"the data of the tag";

        let mut ours = super::seal(&key, &nonce, aad, text);
        let cipher = chacha20poly1305::ChaCha20Poly1305::new((&key).into());
        let theirs = cipher
            .encrypt(
                (&nonce).into(),
                Payload { msg: text, aad },
            )
            .unwrap();
        assert_eq!(ours, theirs);

        // Y al abrir.
        let opened = super::open(&key, &nonce, aad, &ours).unwrap();
        assert_eq!(opened, text);
        ours[0] ^= 1;
        assert!(super::open(&key, &nonce, aad, &ours).is_none());
    }

    /// The XChaCha20 AEAD, against the Rust library (the Go client uses
    /// `chacha20poly1305.NewX`).
    #[test]
    fn the_x_aead_against_the_library() {
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};

        let key = [0x37u8; 32];
        let nonce = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        ];
        let text = b"the text of the x tag";
        let aad = b"the data of the x tag";

        let mut ours = super::seal_x(&key, &nonce, aad, text);
        let cipher = chacha20poly1305::XChaCha20Poly1305::new((&key).into());
        let theirs = cipher
            .encrypt((&nonce).into(), Payload { msg: text, aad })
            .unwrap();
        assert_eq!(ours, theirs);

        let opened = super::open_x(&key, &nonce, aad, &ours).unwrap();
        assert_eq!(opened, text);
        ours[0] ^= 1;
        assert!(super::open_x(&key, &nonce, aad, &ours).is_none());
    }

    /// The tag, against the Rust library.
    #[test]
    fn against_the_library() {
        use poly1305::universal_hash::{KeyInit, UniversalHash};

        let key: [u8; 32] = [
            0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5,
            0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0x6a,
            0x3b, 0x7b, 0xbe, 0xe0,
        ];
        for len in [0usize, 1, 15, 16, 17, 32, 33, 64] {
            let text = vec![0xabu8; len];
            let mine = poly1305_ietf(&key, b"", &text);
            let mut mac = poly1305::Poly1305::new((&key).into());
            mac.update_padded(b"");
            mac.update_padded(&text);
            let mut lengths = [0u8; 16];
            lengths[8..].copy_from_slice(&(text.len() as u64).to_le_bytes());
            mac.update_padded(&lengths);
            let theirs = mac.finalize();
            println!("len {}: ours {:02x?} theirs {:02x?}", len, &mine[..4], &theirs[..4]);
            assert_eq!(&mine[..], &theirs[..], "the tag of {} bytes", len);
        }
    }
}
