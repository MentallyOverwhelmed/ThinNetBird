//! The hash of SHA-256, the one of the stack of TLS.
//!
//! The library of Rust costs 9 KB of the binary, and the stack of TLS
//! already has the hash.

mod ffi {
    extern "C" {
        pub fn tnb_sha256(data: *const u8, len: usize, out: *mut u8);
    }
}

/// The SHA-256 of the data.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    unsafe {
        ffi::tnb_sha256(data.as_ptr(), data.len(), out.as_mut_ptr());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vector of the RFC 6234: the hash of "abc".
    #[test]
    fn the_vector_of_the_rfc() {
        let hash = sha256(b"abc");
        let hex: String = hash.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// The hash of the empty data.
    #[test]
    fn the_hash_of_nothing() {
        let hash = sha256(b"");
        let hex: String = hash.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(
            hex,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
