//! Local port forwarding of the client.
//!
//! A simple TCP proxy: it listens on 127.0.0.1 only and forwards every
//! connection to a remote address through the tunnel or the normal routing
//! table. It does not publish the listening port to NetBird peers.
//!
//! The sockets are handled with the calls of the system directly: the
//! machinery of `std::net` pulls 30 KB of the library of C, which would
//! put the client over the limit of 512 KiB.

use std::mem;

/// Starts a loopback-only forwarder for the given specification.
///
/// The specification has the form `local_port:remote_host:remote_port`,
/// like the one of SSH. The listening socket is bound to 127.0.0.1 and is
/// never exposed to other NetBird peers.
pub fn start(spec: &str) -> Result<(), String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 3 {
        return Err(format!("port forward: invalid spec {}", spec));
    }
    let local_port: u16 = parts[0]
        .parse()
        .map_err(|_| format!("port forward: bad local port {}", parts[0]))?;
    // Resolve the remote host with our own resolver: musl's getaddrinfo
    // is not linked.
    let addrs = crate::resolve::resolve(parts[1], 0).unwrap_or_default();
    let remote_ip = match addrs.first() {
        Some(a) => match a {
            std::net::SocketAddr::V4(v4) => v4.ip().octets(),
            std::net::SocketAddr::V6(_) => {
                return Err("port forward: IPv6 not supported".to_string());
            }
        },
        None => {
            // Fall back to parsing as a literal IPv4 address.
            let s = parts[1];
            let mut oct = [0u8; 4];
            let p: Vec<&str> = s.split('.').collect();
            if p.len() != 4 {
                return Err(format!("port forward: cannot resolve {}", s));
            }
            for i in 0..4 {
                oct[i] = p[i].parse().map_err(|_| format!("port forward: bad ip {}", s))?;
            }
            oct
        }
    };
    let remote_port: u16 = parts[2]
        .parse()
        .map_err(|_| format!("port forward: bad remote port {}", parts[2]))?;

    // The listening socket.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err("port forward: socket failed".to_string());
    }
    let reuse: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &reuse as *const _ as *const libc::c_void,
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    let mut addr: libc::sockaddr_in = unsafe { mem::zeroed() };
    addr.sin_family = libc::AF_INET as u16;
    addr.sin_port = local_port.to_be();
    addr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
    let rc = unsafe {
        libc::bind(
            fd,
            &addr as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        unsafe { libc::close(fd) };
        return Err(format!("port forward: bind {}: errno {}", local_port, std::io::Error::last_os_error().raw_os_error().unwrap_or(0)));
    }
    if unsafe { libc::listen(fd, 16) } < 0 {
        unsafe { libc::close(fd) };
        return Err("port forward: listen failed".to_string());
    }

    eprintln!(
        "local port forward: 127.0.0.1:{} -> {}:{} (not exposed to NetBird peers)",
        local_port, parts[1], remote_port
    );

    crate::thread::spawn_named("tnb-portfwd", move || {
        loop {
            let mut peer: libc::sockaddr_in = unsafe { mem::zeroed() };
            let mut plen = mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            let client = unsafe {
                libc::accept(fd, &mut peer as *mut _ as *mut libc::sockaddr, &mut plen)
            };
            if client < 0 {
                continue;
            }
            let ip = remote_ip;
            let port = remote_port;
            crate::thread::spawn_named("tnb-fwdconn", move || {
                proxy(client, ip, port);
            });
        }
    });
    Ok(())
}

/// Proxies a single connection.
fn proxy(client: libc::c_int, remote_ip: [u8; 4], remote_port: u16) {
    // Connect to the remote.
    let remote = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if remote < 0 {
        unsafe { libc::close(client) };
        return;
    }
    let mut addr: libc::sockaddr_in = unsafe { mem::zeroed() };
    addr.sin_family = libc::AF_INET as u16;
    addr.sin_port = remote_port.to_be();
    addr.sin_addr.s_addr = u32::from_ne_bytes(remote_ip);
    if unsafe {
        libc::connect(
            remote,
            &addr as *const _ as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    } < 0
    {
        unsafe {
            libc::close(remote);
            libc::close(client);
        }
        return;
    }

    // Bidirectional proxy with poll.
    let mut fds = [
        libc::pollfd {
            fd: client,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: remote,
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let mut buf = [0u8; 4096];
    loop {
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, 1000) };
        if rc < 0 {
            break;
        }
        // client -> remote
        if fds[0].revents & libc::POLLIN != 0 {
            let n = unsafe { libc::read(client, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n <= 0 {
                break;
            }
            if !write_all(remote, &buf[..n as usize]) {
                break;
            }
        }
        if fds[0].revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            break;
        }
        // remote -> client
        if fds[1].revents & libc::POLLIN != 0 {
            let n = unsafe { libc::read(remote, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n <= 0 {
                break;
            }
            if !write_all(client, &buf[..n as usize]) {
                break;
            }
        }
        if fds[1].revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            break;
        }
    }
    unsafe {
        libc::close(remote);
        libc::close(client);
    }
}

/// Writes the whole buffer, handling EINTR and short writes.
fn write_all(fd: libc::c_int, buf: &[u8]) -> bool {
    let mut done = 0;
    while done < buf.len() {
        let n = unsafe {
            libc::write(
                fd,
                buf[done..].as_ptr() as *const libc::c_void,
                buf.len() - done,
            )
        };
        if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        if n <= 0 {
            return false;
        }
        done += n as usize;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::time::Duration;

    #[test]
    fn forwards_to_literal_loopback_ip() {
        let echo = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let remote_port = echo.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut s, _) = echo.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).unwrap();
            s.write_all(&buf[..n]).unwrap();
        });

        let probe = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let local_port = probe.local_addr().unwrap().port();
        drop(probe);
        start(&format!("{}:127.0.0.1:{}", local_port, remote_port)).unwrap();

        let mut client = None;
        for _ in 0..50 {
            if let Ok(s) = std::net::TcpStream::connect(("127.0.0.1", local_port)) {
                client = Some(s);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut client = client.expect("forwarder did not listen");
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        client.write_all(b"hello").unwrap();
        let mut buf = [0u8; 5];
        client.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hello");
    }
}
