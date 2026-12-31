//! The random bytes of the kernel, for the keys, the nonces and the ids.

use std::io::{self, Read};

/// Fills a buffer with random bytes.
///
/// A key that is not random is worse than no client, so it ends the program
/// when the kernel has none.
pub fn fill(buf: &mut [u8]) {
    if let Err(e) = getrandom(buf).or_else(|_| urandom(buf)) {
        panic!("no random bytes: {}", e);
    }
}

/// An array of random bytes.
pub fn bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    fill(&mut out);
    out
}

fn getrandom(buf: &mut [u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        let rest = &mut buf[done..];
        let n = unsafe { libc::getrandom(rest.as_mut_ptr() as *mut libc::c_void, rest.len(), 0) };
        if n > 0 {
            done += n as usize;
            continue;
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    Ok(())
}

/// The device, for a kernel older than 3.17, which has no getrandom(2).
fn urandom(buf: &mut [u8]) -> io::Result<()> {
    std::fs::File::open("/dev/urandom")?.read_exact(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sources_fill_the_whole_buffer() {
        for source in [getrandom, urandom] {
            let mut buf = [0u8; 4096];
            source(&mut buf).unwrap();
            for part in buf.chunks(64) {
                assert!(part.iter().any(|b| *b != 0));
            }
        }
        assert_ne!(bytes::<32>(), bytes::<32>());
    }
}
