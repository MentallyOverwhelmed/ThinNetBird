//! BLAKE2b, the hash of Rosenpass.
//!
//! Rosenpass labels its keyed hashes "BLAKE2s" but computes them with
//! BLAKE2b-256 (`blake2b.New256` with a 32-byte key), so this is the
//! unkeyed and the keyed BLAKE2b of RFC 7693 with a 32-byte digest.

/// The words of the initialization vector of BLAKE2b.
const IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

/// The message schedule of the twelve rounds.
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

/// A keyed or unkeyed BLAKE2b with a digest of `OUT_LEN` bytes.
pub struct Blake2b {
    h: [u64; 8],
    t: u128,
    buf: [u8; 128],
    len: usize,
    out_len: usize,
}

impl Blake2b {
    /// A BLAKE2b with a digest of `out_len` bytes and an optional key.
    pub fn new(key: &[u8], out_len: usize) -> Blake2b {
        let mut h = IV;
        // The parameter block: digest length, key length, fanout 1, depth 1.
        h[0] ^= 0x0101_0000 ^ ((key.len() as u64) << 8) ^ out_len as u64;
        let mut b = Blake2b {
            h,
            t: 0,
            buf: [0u8; 128],
            len: 0,
            out_len,
        };
        if !key.is_empty() {
            b.buf[..key.len()].copy_from_slice(key);
            b.len = 128;
        }
        b
    }

    fn compress(&mut self, last: bool) {
        let mut m = [0u64; 16];
        for i in 0..16 {
            m[i] = u64::from_le_bytes(self.buf[i * 8..i * 8 + 8].try_into().unwrap());
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= self.t as u64;
        v[13] ^= (self.t >> 64) as u64;
        if last {
            v[14] = !v[14];
        }
        for r in 0..12 {
            let s = &SIGMA[r % 10];
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }

    /// Adds data to the hash.
    pub fn update(&mut self, mut data: &[u8]) {
        if self.len + data.len() > 128 {
            let take = 128 - self.len;
            self.buf[self.len..].copy_from_slice(&data[..take]);
            data = &data[take..];
            self.t += 128;
            self.compress(false);
            self.len = 0;
            while data.len() > 128 {
                self.buf.copy_from_slice(&data[..128]);
                data = &data[128..];
                self.t += 128;
                self.compress(false);
            }
        }
        self.buf[self.len..self.len + data.len()].copy_from_slice(data);
        self.len += data.len();
    }

    /// Finishes the hash: the digest of `out_len` bytes.
    pub fn finalize(mut self) -> Vec<u8> {
        for i in self.len..128 {
            self.buf[i] = 0;
        }
        self.t += self.len as u128;
        self.compress(true);
        let mut out = Vec::with_capacity(64);
        for word in self.h.iter() {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.truncate(self.out_len);
        out
    }
}

/// The mixing function of BLAKE2b.
#[inline(always)]
fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

/// BLAKE2b-256 of the data.
pub fn blake2b256(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2b::new(&[], 32);
    h.update(data);
    h.finalize().try_into().unwrap()
}

/// Keyed BLAKE2b-256: the key is one of at most 32 bytes here.
pub fn blake2b256_keyed(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut h = Blake2b::new(key, 32);
    h.update(data);
    h.finalize().try_into().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    /// The vector of RFC 7693, appendix A (BLAKE2b-512 of "abc").
    #[test]
    fn the_vector_of_the_rfc() {
        let mut h = Blake2b::new(&[], 64);
        h.update(b"abc");
        assert_eq!(
            hex(&h.finalize()),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
    }

    /// The empty message and a message longer than one block: the two edges
    /// of the padding.
    #[test]
    fn the_empty_message_and_a_long_one() {
        assert_eq!(
            hex(&blake2b256(b"")),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
        let long = vec![0x61u8; 300];
        let mut h = Blake2b::new(&[], 32);
        h.update(&long[..100]);
        h.update(&long[100..]);
        assert_eq!(h.finalize(), blake2b256(&long).to_vec());
    }

    /// The HMAC construction of Rosenpass: the two keyed BLAKE2b of the
    /// source (`hmac` of `crypto.go`).
    fn hmac(k: &[u8; 32], d: &[u8]) -> [u8; 32] {
        let mut ik = [0u8; 32];
        let mut ok = [0u8; 32];
        for i in 0..32 {
            ik[i] = k[i] ^ 0x36;
            ok[i] = k[i] ^ 0x5c;
        }
        let outer = blake2b256_keyed(&ik, d);
        blake2b256_keyed(&ok, &outer)
    }

    /// `key.hash(data...)`: the key chained through `hmac`.
    fn khash(k: &[u8; 32], data: &[&[u8]]) -> [u8; 32] {
        let mut k = *k;
        for d in data {
            k = hmac(&k, d);
        }
        k
    }

    /// The precomputed `kh*` of `protocol.go`, cross-checked against the Go
    /// oracle (`rporacle kh`). A mismatch here means the whole Rosenpass
    /// handshake can never interoperate.
    #[test]
    fn the_precomputed_keyed_hashes() {
        let proto = khash(
            &[0u8; 32],
            &[b"Rosenpass v1 mceliece460896 Kyber512 ChaChaPoly1305 BLAKE2s"],
        );
        assert_eq!(
            hex(&proto),
            "314afa43e9d7bf60bb6d54134ab8e115cb2afd4e0a67eada460202b09e6c28f2"
        );

        let cke = khash(&proto, &[b"chaining key extract"]);
        let cki = khash(&proto, &[b"chaining key init"]);
        let mac = khash(&proto, &[b"mac"]);
        let biscuit = khash(&proto, &[b"biscuit additional data"]);
        let peer_id = khash(&proto, &[b"peer id"]);
        assert_eq!(
            hex(&cke),
            "ee012b3f1b77c05465a3195207910d6f7565077a0d611bc72572a138a0bb47cc"
        );
        assert_eq!(
            hex(&cki),
            "abea67e8d16035b6495cda4786bff0d0dad936ded93c54c8b533652ad98a6946"
        );
        assert_eq!(
            hex(&mac),
            "8779e72b17ae66d7e46d93dc16c3b3c4491e54e1c79b0d8bebb8f2817f297e4b"
        );
        assert_eq!(
            hex(&biscuit),
            "4876a3c65dd5d0724438b945c6e6d343e0ee02f573cc774a09045d655a85302a"
        );
        assert_eq!(
            hex(&peer_id),
            "9ff6e4c014424fc123ef6477229c8b761edf65d0d7392cdf85cba84dc1f2cfa7"
        );

        let mix = khash(&cke, &[b"mix"]);
        let osk = khash(&cke, &[b"user", b"rosenpass.eu", b"wireguard psk"]);
        let res = khash(&cke, &[b"responder handshake encryption"]);
        let ini = khash(&cke, &[b"initiator handshake encryption"]);
        let hs = khash(&cke, &[b"handshake encryption"]);
        assert_eq!(
            hex(&mix),
            "41d20e68ac3b0eba4e4d8b3a1a01fe18404d9d30c61ae3ba6739053af8d6049f"
        );
        assert_eq!(
            hex(&osk),
            "0cf2591fd46ab229d5df5a72688ce75801e8e6b8673755189cc36482a7cac9c0"
        );
        assert_eq!(
            hex(&res),
            "c9181f95721584d0018142cb8b6d2791333913b8df77302a2b794de7bee95c6b"
        );
        assert_eq!(
            hex(&ini),
            "d34bb2a7858ed51ac7e824e9f1dc55868eed7cc2bee879e260aee150cd8784b3"
        );
        assert_eq!(
            hex(&hs),
            "1db8ec314788a2f1a70d5a8cae3dbbedb21f682426fdbab810c1adefe6a93375"
        );
    }
}