//! The KEM of the fork of circl that NetBird's Rosenpass uses.
//!
//! The reference KEM of this crate follows the round-2 layout: the
//! ciphertext is only the syndrome (`SYND_BYTES`). The fork adds the 32-byte
//! plaintext confirmation of the round-3 submission, so the ciphertext is
//! `SYND_BYTES + 32` bytes, and the shared key is derived from a preimage
//! that binds the recovered error vector and the whole ciphertext:
//!
//! * `c[..SYND_BYTES] = synd(e)`
//! * `c[SYND_BYTES..] = SHAKE256(0x02 || e)`
//! * `key = SHAKE256(0x01 || e || c)`
//! * on a decoding failure, `e` is replaced by the stored `s` and the
//!   leading byte is cleared, so both sides derive the same (useless) key.
//!
//! It is byte-compatible with `cunicu/circl` `mceliece460896` (the sizes are
//! 524160 / 13608 / 188 / 32).

use crate::api::{CRYPTO_PUBLICKEYBYTES, CRYPTO_SECRETKEYBYTES};
use crate::crypto_hash::shake256;
use crate::decrypt::decrypt;
use crate::encrypt::encrypt;
use crate::params::{COND_BYTES, IRR_BYTES, SYND_BYTES, SYS_N};
use alloc::vec;
use alloc::vec::Vec;
use rand::{CryptoRng, RngCore};

/// The ciphertext of the forked KEM: the syndrome plus the confirmation.
pub const CIPHERTEXT_SIZE: usize = SYND_BYTES + 32;

/// A deterministic random source: SHAKE256 in counter mode over a 32-byte
/// seed. The seed of the key pair is the first 32 bytes the reference
/// implementation asks for, so a given seed regenerates the same key pair as
/// `DeriveKeyPair` of the Go fork.
pub struct SeedRng {
    seed: [u8; 32],
    /// How many bytes of the seed itself were handed out: they are the first
    /// bytes of the stream, so a key generation that asks for 32 bytes gets
    /// the seed verbatim (like `DeriveKeyPair` of the Go fork).
    first_pos: usize,
    counter: u32,
}

impl SeedRng {
    pub fn new(seed: &[u8; 32]) -> SeedRng {
        SeedRng {
            seed: *seed,
            first_pos: 0,
            counter: 0,
        }
    }
}

impl RngCore for SeedRng {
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
        while offset < dest.len() && self.first_pos < 32 {
            dest[offset] = self.seed[self.first_pos];
            self.first_pos += 1;
            offset += 1;
        }
        while offset < dest.len() {
            let mut input = [0u8; 36];
            input[..32].copy_from_slice(&self.seed);
            input[32..].copy_from_slice(&self.counter.to_le_bytes());
            let mut block = [0u8; 64];
            shake256(&mut block, &input);
            let n = core::cmp::min(64, dest.len() - offset);
            dest[offset..offset + n].copy_from_slice(&block[..n]);
            offset += n;
            self.counter = self.counter.wrapping_add(1);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for SeedRng {}

/// Generates a key pair from a 32-byte seed, the way `DeriveKeyPair` of the
/// Go fork does. Returns `(public key, secret key)`.
pub fn keypair(seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let mut pk = vec![0u8; CRYPTO_PUBLICKEYBYTES];
    let mut sk = vec![0u8; CRYPTO_SECRETKEYBYTES];
    {
        let pk_arr: &mut [u8; CRYPTO_PUBLICKEYBYTES] = (&mut pk[..]).try_into().unwrap();
        let sk_arr: &mut [u8; CRYPTO_SECRETKEYBYTES] = (&mut sk[..]).try_into().unwrap();
        let mut rng = SeedRng::new(seed);
        crate::operations::crypto_kem_keypair(pk_arr, sk_arr, &mut rng);
    }
    (pk, sk)
}

/// Encapsulates to a public key: writes the 188-byte ciphertext into `ct`
/// and the 32-byte shared key into `key`.
pub fn encapsulate<R: CryptoRng + RngCore>(
    pk: &[u8],
    ct: &mut [u8; CIPHERTEXT_SIZE],
    key: &mut [u8; 32],
    rng: &mut R,
) {
    let pk: &[u8; CRYPTO_PUBLICKEYBYTES] = pk.try_into().expect("bad public key length");
    let mut e = [0u8; SYS_N / 8];
    let mut synd = [0u8; SYND_BYTES];
    encrypt(&mut synd, pk, &mut e, rng);
    ct[..SYND_BYTES].copy_from_slice(&synd);

    let mut two_e = vec![0u8; 1 + SYS_N / 8];
    two_e[0] = 2;
    two_e[1..].copy_from_slice(&e);
    let mut conf = [0u8; 32];
    shake256(&mut conf, &two_e);
    ct[SYND_BYTES..].copy_from_slice(&conf);

    let mut one_ec = vec![0u8; 1 + SYS_N / 8 + CIPHERTEXT_SIZE];
    one_ec[0] = 1;
    one_ec[1..1 + SYS_N / 8].copy_from_slice(&e);
    one_ec[1 + SYS_N / 8..].copy_from_slice(ct);
    shake256(key, &one_ec);
}

/// Decapsulates a ciphertext with a secret key. Returns whether the
/// confirmation matched; `key` is filled either way, like the Go fork.
pub fn decapsulate(ct: &[u8; CIPHERTEXT_SIZE], sk: &[u8], key: &mut [u8; 32]) -> bool {
    let sk: &[u8; CRYPTO_SECRETKEYBYTES] = sk.try_into().expect("bad secret key length");
    let mut e = [0u8; SYS_N / 8];
    let area: &[u8; IRR_BYTES + COND_BYTES] =
        sk[40..40 + IRR_BYTES + COND_BYTES].try_into().unwrap();
    let synd: &[u8; SYND_BYTES] = ct[..SYND_BYTES].try_into().unwrap();
    let failed = decrypt(&mut e, area, synd);
    let s = &sk[40 + IRR_BYTES + COND_BYTES..40 + IRR_BYTES + COND_BYTES + SYS_N / 8];

    let mut two_e = vec![0u8; 1 + SYS_N / 8];
    two_e[0] = 2;
    two_e[1..].copy_from_slice(&e);
    let mut conf = [0u8; 32];
    shake256(&mut conf, &two_e);
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= conf[i] ^ ct[SYND_BYTES + i];
    }
    let ok = failed == 0 && diff == 0;
    let m = if ok { 1u8 } else { 0u8 };
    let mask = 0u8.wrapping_sub(m);

    let mut pre = vec![0u8; 1 + SYS_N / 8 + CIPHERTEXT_SIZE];
    pre[0] = m;
    for i in 0..SYS_N / 8 {
        pre[1 + i] = (mask & e[i]) | (!mask & s[i]);
    }
    pre[1 + SYS_N / 8..].copy_from_slice(ct);
    shake256(key, &pre);
    ok
}