//! The TLS of the client.
//!
//! The stack is the library of mbed TLS, in C, wrapped by
//! `csrc/tls_shim.c`: the client only needs the handshake and the reads
//! and the writes, so the wrapper keeps the structures of the library out
//! of the Rust code. The library is smaller than the one of Rustls with
//! its provider of cryptography, and it does not use instructions that a
//! router with an old processor can not run.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::fd::AsRawFd;

mod ffi {
    extern "C" {
        pub fn tnb_tls_new() -> *mut core::ffi::c_void;
        pub fn tnb_tls_handshake(
            tls: *mut core::ffi::c_void,
            fd: i32,
            host: *const std::os::raw::c_char,
            alpn: *const std::os::raw::c_char,
            verify: i32,
        ) -> i32;
        pub fn tnb_tls_read(
            tls: *mut core::ffi::c_void,
            buf: *mut u8,
            len: usize,
        ) -> core::ffi::c_long;
        pub fn tnb_tls_write(
            tls: *mut core::ffi::c_void,
            buf: *const u8,
            len: usize,
        ) -> core::ffi::c_long;
        pub fn tnb_tls_error(tls: *mut core::ffi::c_void) -> *const std::os::raw::c_char;
        pub fn tnb_tls_free(tls: *mut core::ffi::c_void);
        pub fn tnb_tls_add_root(
            tls: *mut core::ffi::c_void,
            der: *const u8,
            len: usize,
        ) -> i32;
    }
}

/// The state of the connection in the library.
///
/// The pointer is sent to another thread, so it is wrapped: the library
/// does not use it from two threads at the same time.
#[derive(Clone, Copy)]
struct State(*mut core::ffi::c_void);

// The pointer of the library is only used by the thread that owns the
// connection.
unsafe impl Send for State {}

/// A connection with TLS.
pub struct TlsStream {
    /// The state of the connection in the library.
    state: State,
    /// The socket, kept open while the connection lives.
    socket: TcpStream,
}

impl TlsStream {
    /// Connects to a server and does the handshake of TLS.
    ///
    /// The `alpn` is the protocol of the application layer: "h2" for the
    /// management and the signal servers, "http/1.1" for the relay.
    pub fn connect(host: &str, port: u16, alpn: &str) -> io::Result<TlsStream> {
        Self::connect_with(host, port, alpn, true)
    }

    /// Connects to a server, with the choice of verifying the certificate.
    pub fn connect_with(host: &str, port: u16, alpn: &str, verify: bool) -> io::Result<TlsStream> {
        // The traffic of the client does not go through the exit node: the
        // mark goes on the socket *before* it connects, so the route lookup of
        // the first packet skips the rule of the exit node.
        let socket =
            crate::resolve::connect_marked(host, port, crate::firewall::FW_MARK)?;
        let raw = socket.as_raw_fd();
        // Bound the handshake so an unanswered connection cannot hang a login
        // or a reconnect forever.
        let handshake_timeout = std::time::Duration::from_secs(15);
        socket.set_read_timeout(Some(handshake_timeout))?;
        socket.set_write_timeout(Some(handshake_timeout))?;

        let host_c =
            std::ffi::CString::new(host).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let alpn_c =
            std::ffi::CString::new(alpn).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        let state: *mut core::ffi::c_void = unsafe { ffi::tnb_tls_new() };
        if state.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "the state of the connection could not be created",
            ));
        }

        // The certificates of the trust store of the system.
        if verify {
            let roots = system_roots();
            let mut added = 0;
            for der in &roots {
                let rc = unsafe { ffi::tnb_tls_add_root(state, der.as_ptr(), der.len()) };
                if rc == 0 {
                    added += 1;
                }
            }
            if crate::debug::on("TLS") {
                eprintln!("tls: {} roots, {} added", roots.len(), added);
            }
        }

        let rc = unsafe {
            ffi::tnb_tls_handshake(
                state,
                raw,
                host_c.as_ptr(),
                alpn_c.as_ptr(),
                if verify { 1 } else { 0 },
            )
        };
        if rc != 0 {
            let detail = unsafe {
                let msg = ffi::tnb_tls_error(state);
                if msg.is_null() {
                    String::new()
                } else {
                    std::ffi::CStr::from_ptr(msg).to_string_lossy().to_string()
                }
            };
            unsafe {
                ffi::tnb_tls_free(state);
            }
            eprintln!("the handshake of TLS with {} failed: {}", host, detail);
            // `InvalidData` is a certificate that is not trusted.
            let kind = match rc {
                X509_CERT_VERIFY_FAILED | SSL_CA_CHAIN_REQUIRED => io::ErrorKind::InvalidData,
                _ => io::ErrorKind::ConnectionAborted,
            };
            return Err(io::Error::new(kind, "the handshake of TLS failed"));
        }
        // Callers set their own read/write timeouts after the handshake.
        socket.set_read_timeout(None)?;
        socket.set_write_timeout(None)?;
        Ok(TlsStream {
            state: State(state),
            socket,
        })
    }

    /// The address of the server.
    pub fn peer_ip(&self) -> Option<std::net::IpAddr> {
        self.socket.peer_addr().ok().map(|a| a.ip())
    }

    /// Sets the time the reads wait for the server.
    pub fn set_read_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        self.socket.set_read_timeout(timeout)
    }

    /// Sets the time the writes wait for the server.
    pub fn set_write_timeout(&self, timeout: Option<std::time::Duration>) -> io::Result<()> {
        self.socket.set_write_timeout(timeout)
    }

    /// Keeps the TCP connection alive through NAT and notices a dead peer.
    pub fn set_keepalive(&self, idle_secs: u32, interval_secs: u32, count: u32) -> io::Result<()> {
        set_tcp_keepalive(self.socket.as_raw_fd(), idle_secs, interval_secs, count)
    }

    /// Notices within seconds that the path to the server is gone, see
    /// `set_dead_path_timeout`.
    pub fn set_dead_path_timeout(&self) -> io::Result<()> {
        set_dead_path_timeout(self.socket.as_raw_fd())
    }

    /// The last error of the connection.
    pub fn error(&self) -> String {
        unsafe {
            let msg = ffi::tnb_tls_error(self.state.0);
            if msg.is_null() {
                return "no error".to_string();
            }
            std::ffi::CStr::from_ptr(msg).to_string_lossy().to_string()
        }
    }
}

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = unsafe { ffi::tnb_tls_read(self.state.0, buf.as_mut_ptr(), buf.len()) };
        if n < 0 {
            // The library returns a negative value both when the socket has
            // nothing to give yet (the read timed out) and when the connection
            // failed; only the second one has an error to report.
            //
            // Reporting the timeout as `Ok(0)` is a bug with consequences: in
            // `Read` that means end of file, so every read that timed out
            // looked like a closed connection and the caller threw away a
            // healthy TLS session and did the handshake again.  Measured on the
            // router: the writer of the signal channel spent a third of the
            // core doing handshakes.
            let err = self.error();
            if err == "no error" {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "the socket of TLS has nothing to read yet",
                ));
            }
            eprintln!("tls: {}", err);
            return Err(io::Error::new(io::ErrorKind::Other, "tls error"));
        }
        Ok(n as usize)
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = unsafe { ffi::tnb_tls_write(self.state.0, buf.as_ptr(), buf.len()) };
        if n < 0 {
            let err = self.error();
            if err == "no error" {
                // The socket was not ready: the caller has to wait.
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "the socket of TLS is not ready",
                ));
            }
            eprintln!("tls: {}", err);
            return Err(io::Error::new(io::ErrorKind::Other, "tls error"));
        }
        Ok(n as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Enables TCP keepalive on a socket with the given idle, interval and probe count.
pub(crate) fn set_tcp_keepalive(
    fd: std::os::fd::RawFd,
    idle_secs: u32,
    interval_secs: u32,
    count: u32,
) -> io::Result<()> {
    let on: libc::c_int = 1;
    let set = |level: libc::c_int, name: libc::c_int, value: libc::c_int| -> io::Result<()> {
        let rc = unsafe {
            libc::setsockopt(
                fd,
                level,
                name,
                &value as *const _ as *const libc::c_void,
                std::mem::size_of_val(&value) as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    };
    set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, on)?;
    set(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, idle_secs as libc::c_int)?;
    set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, interval_secs as libc::c_int)?;
    set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, count as libc::c_int)?;
    Ok(())
}

/// How long the server may leave data or probes unacknowledged.
const DEAD_PATH_TIMEOUT_MS: libc::c_int = 15_000;

/// Ends a connection whose path is gone: the address of the host changed, or
/// a NAT forgot the mapping.
///
/// The kernel acknowledges on its own, so a server that is only slow to answer
/// keeps its connection. Without this limit the unacknowledged data is sent
/// again for a quarter of an hour before the socket reports an error. An idle
/// connection is probed after 10 s and ends when two probes are lost.
pub(crate) fn set_dead_path_timeout(fd: std::os::fd::RawFd) -> io::Result<()> {
    set_tcp_keepalive(fd, 10, 3, 3)?;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_USER_TIMEOUT,
            &DEAD_PATH_TIMEOUT_MS as *const _ as *const libc::c_void,
            std::mem::size_of_val(&DEAD_PATH_TIMEOUT_MS) as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl Drop for TlsStream {
    fn drop(&mut self) {
        unsafe {
            ffi::tnb_tls_free(self.state.0);
        }
    }
}

/// Connects to a server and does the handshake of TLS.
pub fn connect(host: &str, port: u16, alpn: &str) -> io::Result<TlsStream> {
    TlsStream::connect(host, port, alpn)
}

/// The codes of mbed TLS for a certificate that is not valid and for a host
/// without a trust store.
const X509_CERT_VERIFY_FAILED: i32 = -0x2700;
const SSL_CA_CHAIN_REQUIRED: i32 = -0x7680;

/// Largest answer that is accepted from a web server.
const MAX_ANSWER: u64 = 1024 * 1024;

/// Reads the answer of a web server until it closes the connection.
pub fn read_answer(stream: impl Read) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    stream.take(MAX_ANSWER + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_ANSWER {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the answer of the server is too large",
        ));
    }
    Ok(buf)
}

/// Number of roots available in the system trust store.
pub fn native_roots_count() -> usize {
    system_roots().len()
}

/// The paths of the trust store of the system.
const ROOT_PATHS: [&str; 5] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/ssl/cert.pem",
];

/// The certificates of the trust store of the system, in DER.
///
/// The bundle is read here and not by the stack of TLS: the parser of
/// the PEM of mbed TLS needs the cryptography of PSA, which is a lot of
/// code for a client that only reads certificates.
fn system_roots() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for path in ROOT_PATHS {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(_) => continue,
        };
        for block in text.split("-----END CERTIFICATE-----") {
            let Some(start) = block.find("-----BEGIN CERTIFICATE-----") else {
                continue;
            };
            let body = &block[start + "-----BEGIN CERTIFICATE-----".len()..];
            // The bytes of the base64, without the spaces: the filter of
            // the characters would bring the tables of the Unicode.
            let body: Vec<u8> = body
                .bytes()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            let body = String::from_utf8_lossy(&body).into_owned();
            if body.is_empty() {
                continue;
            }
            if let Some(der) = crate::mgmt::base64_decode(&body) {
                out.push(der);
            }
        }
    }
    out
}

/// The socket of the connection, for the tests.
impl AsRawFd for TlsStream {
    fn as_raw_fd(&self) -> i32 {
        self.socket.as_raw_fd()
    }
}

/// Splits an HTTPS URL into host, port, path and Host header.
pub fn parse_https_url(url: &str) -> Result<(String, u16, String, String), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("URL is not https: {}", url))?;
    let end = rest
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(rest.len());
    let authority = &rest[..end];
    let suffix = &rest[end..];
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let close = after
            .find(']')
            .ok_or_else(|| format!("malformed IPv6 URL {}", url))?;
        let host = &after[..close];
        let tail = &after[close + 1..];
        let port = if tail.is_empty() {
            443
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("bad port in {}", url))?
        } else {
            return Err(format!("malformed IPv6 URL {}", url));
        };
        (host.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(format!("malformed IPv6 URL {}", url));
        }
        let port = p
            .parse::<u16>()
            .map_err(|_| format!("bad port in {}", url))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 443)
    };
    if host.is_empty() {
        return Err(format!("the URL {} has no host", url));
    }
    let path = if suffix.is_empty() || suffix.starts_with('#') {
        "/".to_string()
    } else if suffix.starts_with('/') {
        let path = suffix.split('#').next().unwrap_or(suffix);
        path.to_string()
    } else if suffix.starts_with('?') {
        let path = suffix.split('#').next().unwrap_or(suffix);
        format!("/{}", path)
    } else {
        "/".to_string()
    };
    let host_header = if host.contains(':') {
        if port == 443 {
            format!("[{}]", host)
        } else {
            format!("[{}]:{}", host, port)
        }
    } else if port == 443 {
        host.clone()
    } else {
        format!("{}:{}", host, port)
    };
    Ok((host, port, path, host_header))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dead_path_timeout_is_set() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        set_dead_path_timeout(stream.as_raw_fd()).unwrap();
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_USER_TIMEOUT,
                &mut value as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(value, DEAD_PATH_TIMEOUT_MS);
    }

    #[test]
    fn a_silent_server_ends_the_handshake() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _server = listener.accept().unwrap();
        stream.set_read_timeout(Some(std::time::Duration::from_millis(50))).unwrap();
        let (done, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || unsafe {
            let tls = ffi::tnb_tls_new();
            let rc = ffi::tnb_tls_handshake(tls, stream.as_raw_fd(), c"test".as_ptr(), c"h2".as_ptr(), 0);
            ffi::tnb_tls_free(tls);
            let _ = done.send(rc);
        });
        let rc = result.recv_timeout(std::time::Duration::from_secs(10)).expect("the handshake ends");
        assert_ne!(rc, 0);
    }

    #[test]
    fn an_answer_without_an_end_is_refused() {
        assert_eq!(read_answer(io::Cursor::new(b"abc")).unwrap(), b"abc");
        assert!(read_answer(io::repeat(b'x').take(2 * MAX_ANSWER)).is_err());
    }

    #[test]
    fn tcp_keepalive_is_set() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        set_tcp_keepalive(stream.as_raw_fd(), 30, 10, 3).unwrap();
        let mut on: libc::c_int = 0;
        let mut len = std::mem::size_of_val(&on) as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_KEEPALIVE,
                &mut on as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        assert_ne!(on, 0);
    }
}
