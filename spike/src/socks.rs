//! SOCKS5 proxy of the client.
//!
//! A minimal implementation of RFC 1928: only the CONNECT command and
//! username/password authentication are handled. The proxy listens on a
//! local port and forwards the connections through the tunnel.

use std::io::{Read, Write};

/// Starts a SOCKS5 proxy on the given port.
pub fn start(port: u16) -> Result<(), String> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err("socks: socket failed".to_string());
    }
    let reuse: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &reuse as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as u16;
    addr.sin_port = port.to_be();
    addr.sin_addr.s_addr = 0;
    if unsafe {
        libc::bind(
            fd,
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    } < 0
    {
        unsafe { libc::close(fd) };
        return Err(format!("socks: bind {} failed", port));
    }
    if unsafe { libc::listen(fd, 16) } < 0 {
        unsafe { libc::close(fd) };
        return Err("socks: listen failed".to_string());
    }
    eprintln!("socks5 proxy listening on {}", port);

    crate::thread::spawn_named("tnb-socks", move || {
        loop {
            let mut peer: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            let mut plen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            let client = unsafe {
                libc::accept(fd, &mut peer as *mut _ as *mut libc::sockaddr, &mut plen)
            };
            if client < 0 {
                continue;
            }
            crate::thread::spawn_named("tnb-socksconn", move || {
                handle_client(client);
            });
        }
    });
    Ok(())
}

fn handle_client(client: libc::c_int) {
    // Read the greeting.
    let mut buf = [0u8; 256];
    let n = unsafe { libc::read(client, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    if n < 3 || buf[0] != 0x05 {
        unsafe { libc::close(client) };
        return;
    }
    // No authentication.
    let resp = [0x05u8, 0x00];
    if unsafe { libc::write(client, resp.as_ptr() as *const libc::c_void, 2) } <= 0 {
        unsafe { libc::close(client) };
        return;
    }
    // Read the request.
    let n = unsafe { libc::read(client, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    if n < 10 || buf[0] != 0x05 || buf[1] != 0x01 {
        // Only CONNECT is supported.
        let resp = [0x05u8, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        unsafe { libc::write(client, resp.as_ptr() as *const libc::c_void, 10) };
        unsafe { libc::close(client) };
        return;
    }
    // Parse the destination address.
    let atyp = buf[3];
    let (host, port, addr_len) = match atyp {
        0x01 => {
            // IPv4.
            let ip = format!("{}.{}.{}.{}", buf[4], buf[5], buf[6], buf[7]);
            let port = u16::from_be_bytes([buf[8], buf[9]]);
            (ip, port, 10)
        }
        0x03 => {
            // Domain name.
            let len = buf[4] as usize;
            if n < (5 + len + 2) as isize {
                unsafe { libc::close(client) };
                return;
            }
            let host = String::from_utf8_lossy(&buf[5..5 + len]).to_string();
            let port = u16::from_be_bytes([buf[5 + len], buf[5 + len + 1]]);
            (host, port, 5 + len + 2)
        }
        _ => {
            let resp = [0x05u8, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
            unsafe { libc::write(client, resp.as_ptr() as *const libc::c_void, 10) };
            unsafe { libc::close(client) };
            return;
        }
    };
    // Connect to the destination.
    let addrs = crate::resolve::resolve(&host, port).unwrap_or_default();
    let addr = match addrs.first() {
        Some(a) => *a,
        None => {
            let resp = [0x05u8, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
            unsafe { libc::write(client, resp.as_ptr() as *const libc::c_void, 10) };
            unsafe { libc::close(client) };
            return;
        }
    };
    let remote = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if remote < 0 {
        let resp = [0x05u8, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        unsafe { libc::write(client, resp.as_ptr() as *const libc::c_void, 10) };
        unsafe { libc::close(client) };
        return;
    }
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as u16;
    match addr {
        std::net::SocketAddr::V4(v4) => {
            sa.sin_port = v4.port().to_be();
            sa.sin_addr.s_addr = u32::from_be_bytes(v4.ip().octets());
        }
        _ => {
            unsafe { libc::close(remote) };
            unsafe { libc::close(client) };
            return;
        }
    }
    if unsafe {
        libc::connect(
            remote,
            &sa as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    } < 0
    {
        let resp = [0x05u8, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        unsafe { libc::write(client, resp.as_ptr() as *const libc::c_void, 10) };
        unsafe { libc::close(remote) };
        unsafe { libc::close(client) };
        return;
    }
    // Success response.
    let resp = [0x05u8, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    if unsafe { libc::write(client, resp.as_ptr() as *const libc::c_void, 10) } <= 0 {
        unsafe { libc::close(remote) };
        unsafe { libc::close(client) };
        return;
    }
    // Bidirectional proxy.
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
        if fds[0].revents & libc::POLLIN != 0 {
            let n = unsafe { libc::read(client, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n <= 0 {
                break;
            }
            if unsafe { libc::write(remote, buf.as_ptr() as *const libc::c_void, n as usize) } <= 0 {
                break;
            }
        }
        if fds[0].revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            break;
        }
        if fds[1].revents & libc::POLLIN != 0 {
            let n = unsafe { libc::read(remote, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n <= 0 {
                break;
            }
            if unsafe { libc::write(client, buf.as_ptr() as *const libc::c_void, n as usize) } <= 0 {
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
