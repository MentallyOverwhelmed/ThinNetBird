//! The hash of BLAKE2s, the one of the handshake of WireGuard.
//!
//! The handshake uses two sizes: the hash of 256 bits (the chain of the
//! keys and the transcript) and the keyed hash of 128 bits (the codes of
//! the authentication of the messages).

/// The size of the block of the hash: 64 bytes.
const BLOCK: usize = 64;

/// The initial state of the hash, the same as the one of SHA-256.
const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// The mixing of the rounds.
const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

/// The state of the hash of BLAKE2s.
pub struct Blake2s {
    h: [u32; 8],
    t: u64,
    buffer: [u8; BLOCK],
    used: usize,
    /// The size of the digest, in bytes.
    size: usize,
    /// Whether the hash is keyed.
    keyed: bool,
}

impl Blake2s {
    /// Starts the hash with the given size of digest.
    ///
    /// The size of the digest cannot be bigger than the size of the
    /// output of the hash (32 bytes).
    pub fn new(size: usize) -> Blake2s {
        assert!(size > 0 && size <= 32);
        let mut h = IV;
        // The first word of the parameters: the size of the digest in
        // the first byte, the length of the key in the second, the fanout
        // (one) in the third and the depth (one) in the fourth.
        h[0] ^= 0x0101_0000 | (size as u32);
        Blake2s {
            h,
            t: 0,
            buffer: [0; BLOCK],
            used: 0,
            size,
            keyed: false,
        }
    }

    /// Starts the hash with a key.
    pub fn with_key(key: &[u8], size: usize) -> Blake2s {
        assert!(key.len() <= 32);
        // With a key the fanout is zero, and the length of the key goes
        // in the second byte of the parameters.
        let mut h = IV;
        h[0] ^= 0x0101_0000 | (size as u32) | ((key.len() as u32) << 8);
        let mut h = Blake2s {
            h,
            t: 0,
            buffer: [0; BLOCK],
            used: 0,
            size,
            keyed: true,
        };
        // The key is padded to the size of the block and is the first
        // block of the hash.
        let mut block = [0u8; BLOCK];
        block[..key.len()].copy_from_slice(key);
        h.update(&block);
        h
    }

    /// Adds the data to the hash.
    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.used == BLOCK {
                // The last block is not compressed until more data
                // comes, so that the counter is right.
                self.t += BLOCK as u64;
                let block = self.buffer;
                self.compress(&block, false);
                self.used = 0;
            }
            let take = (BLOCK - self.used).min(data.len());
            self.buffer[self.used..self.used + take].copy_from_slice(&data[..take]);
            self.used += take;
            data = &data[take..];
        }
    }

    /// Finishes the hash and returns the digest.
    pub fn finalize(mut self) -> Vec<u8> {
        self.t += self.used as u64;
        for i in self.used..BLOCK {
            self.buffer[i] = 0;
        }
        let block = self.buffer;
        self.compress(&block, true);
        let mut out = Vec::with_capacity(self.size);
        for w in self.h.iter() {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out.truncate(self.size);
        out
    }

    /// The compression of the block.
    fn compress(&mut self, block: &[u8; BLOCK], last: bool) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        let mut v = [0u32; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= self.t as u32;
        v[13] ^= (self.t >> 32) as u32;
        if last {
            v[14] = !v[14];
        }
        for r in 0..10 {
            let s = &SIGMA[r];
            mix(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            mix(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            mix(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            mix(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            mix(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            mix(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            mix(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            mix(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }
}

/// The mixing of the quarter round of G.
fn mix(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

/// The hash of BLAKE2s of 256 bits.
pub fn blake2s256(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2s::new(32);
    h.update(data);
    let out = h.finalize();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

/// The hash of BLAKE2s con clave, of 128 bits.
pub fn blake2s128_mac(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut h = Blake2s::with_key(key, 16);
    h.update(data);
    let out = h.finalize();
    let mut res = [0u8; 16];
    res.copy_from_slice(&out);
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vector of RFC 7693, the empty hash and the one of "abc".
    #[test]
    fn the_vector_of_the_rfc() {
        let empty: Vec<u8> = (0..32)
            .map(|i| {
                let h = "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9";
                u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap()
            })
            .collect();
        assert_eq!(blake2s256(b"").to_vec(), empty);

        let abc: Vec<u8> = (0..32)
            .map(|i| {
                let h = "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982";
                u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap()
            })
            .collect();
        assert_eq!(blake2s256(b"abc").to_vec(), abc);
    }

    /// The keyed hash: the key of 32 bytes (the maximum of BLAKE2s), the
    /// input "abc" and the output of 32 bytes.
    #[test]
    fn the_keyed_hash() {
        let key: Vec<u8> = (0u8..32).collect();
        let mut h = Blake2s::with_key(&key, 32);
        h.update(b"abc");
        let out = h.finalize();
        let expected: Vec<u8> = (0..32)
            .map(|i| {
                let h = "a281f725754969a702f6fe36fc591b7def866e4b70173ece402fc01c064d6b65";
                u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap()
            })
            .collect();
        assert_eq!(out, expected);

        // And the authentication code of 128 bits.
        let mac: Vec<u8> = (0..16)
            .map(|i| {
                let h = "61ba5f165c194692e09d12520cc4c74a";
                u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap()
            })
            .collect();
        assert_eq!(blake2s128_mac(&key, b"abc").to_vec(), mac);
    }
}
