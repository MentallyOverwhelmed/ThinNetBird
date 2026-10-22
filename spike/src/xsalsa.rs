//! The XSalsa20-Poly1305 of NaCl, the box of the messages of the
//! management server.
//!
//! The library of the ecosystem brings the tables of the curve of the
//! point base with it, 38 KB of the binary, and the box needs one curve
//! only: the implementation of here uses the primitives that the client
//! already has, without the tables.
//!
//! The order of the pieces is the one of Go: the nonce, the tag and the
//! text. The tag is over the text alone, with the key that the first
//! 32 bytes of the keystream give, as `secretbox.Seal` of Go does.

use salsa20::cipher::{KeyIvInit, StreamCipher};
use salsa20::hsalsa;
use typenum::U32;

/// The size of the key of the box.
pub const KEY_SIZE: usize = 32;
/// The size of the nonce of the box.
pub const NONCE_SIZE: usize = 24;
/// The size of the tag of the box.
pub const TAG_SIZE: usize = 16;

/// The key of the stream, derived with HSalsa20.
pub fn hsalsa20_key(key: &[u8; 32], input: &[u8; 16]) -> [u8; 32] {
    let k = generic_array::GenericArray::from_slice(key);
    let i = generic_array::GenericArray::from_slice(input);
    // The number of the rounds is the half, because each one of them
    // has the four rounds of the columns and the four of the diagonals.
    let out: generic_array::GenericArray<u8, U32> = salsa20::hsalsa::<typenum::U10>(&k, &i);
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

/// The tag of Poly1305 of the text, with the padding of NaCl.
///
/// The last block, the one that is not full, is filled with zeros and
/// not with the byte of the RFC, because that is what NaCl does.
fn poly1305_tag(key: &[u8; 32], ciphertext: &[u8]) -> [u8; 16] {
    use poly1305::universal_hash::KeyInit;
    let tag = poly1305::Poly1305::new(key.into()).compute_unpadded(ciphertext);
    let mut res = [0u8; 16];
    res.copy_from_slice(&tag);
    res
}

/// The key of the stream and the key of the tag, for a nonce.
fn stream_keys(key: &[u8; 32], nonce: &[u8; NONCE_SIZE]) -> ([u8; 32], [u8; 32]) {
    let mut sub = [0u8; 16];
    sub.copy_from_slice(&nonce[..16]);
    let stream_key = hsalsa20_key(key, &sub);
    let mut last = [0u8; 8];
    last.copy_from_slice(&nonce[16..]);

    // The keystream: the first 32 bytes are the key of the tag.
    let mut cipher = salsa20::Salsa20::new((&stream_key).into(), (&last).into());
    let mut poly_key = [0u8; 32];
    cipher.apply_keystream(&mut poly_key);
    (stream_key, poly_key)
}

/// Encrypts the message with the key and the nonce of NaCl.
///
/// The result is the nonce, the tag and the text.
pub fn seal(key: &[u8; 32], nonce: &[u8; NONCE_SIZE], message: &[u8]) -> Vec<u8> {
    let (stream_key, poly_key) = stream_keys(key, nonce);
    let mut last = [0u8; 8];
    last.copy_from_slice(&nonce[16..]);

    // The text, with the keystream that follows the key of the tag.
    let mut cipher = salsa20::Salsa20::new((&stream_key).into(), (&last).into());
    let mut skip = [0u8; 32];
    cipher.apply_keystream(&mut skip);
    let mut ct = message.to_vec();
    cipher.apply_keystream(&mut ct);

    let tag = poly1305_tag(&poly_key, &ct);
    let mut out = Vec::with_capacity(NONCE_SIZE + TAG_SIZE + ct.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&ct);
    out
}

/// Decrypts the message with the key and the nonce of NaCl.
///
/// The input is the nonce, the tag and the text.
pub fn open(key: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
    if sealed.len() < NONCE_SIZE + TAG_SIZE {
        return None;
    }
    let mut nonce = [0u8; NONCE_SIZE];
    nonce.copy_from_slice(&sealed[..NONCE_SIZE]);
    let tag = &sealed[NONCE_SIZE..NONCE_SIZE + TAG_SIZE];
    let ct = &sealed[NONCE_SIZE + TAG_SIZE..];

    let (stream_key, poly_key) = stream_keys(key, &nonce);
    let mut last = [0u8; 8];
    last.copy_from_slice(&nonce[16..]);

    // The tag, over the text.
    let expected = poly1305_tag(&poly_key, ct);
    if !constant_time_eq(&expected, tag) {
        return None;
    }

    let mut cipher = salsa20::Salsa20::new((&stream_key).into(), (&last).into());
    let mut skip = [0u8; 32];
    cipher.apply_keystream(&mut skip);
    let mut pt = ct.to_vec();
    cipher.apply_keystream(&mut pt);
    Some(pt)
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
