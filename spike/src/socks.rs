//! SOCKS5 proxy of the client.
//!
//! Implements RFC 1928 CONNECT and UDP ASSOCIATE. CONNECT forwards a stream
//! through the tunnel; UDP ASSOCIATE lets a peer send and receive datagrams
//! (for example Moonlight's RTSP/video/input sockets) through the same tunnel.
//! No authentication is requested, so the listener binds to loopback only.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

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
    addr.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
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
    eprintln!("socks5 proxy listening on 127.0.0.1:{}", port);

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

fn read_exact(fd: libc::c_int, out: &mut [u8]) -> bool {
    let mut done = 0;
    while done < out.len() {
        let n = unsafe {
            libc::read(
                fd,
                out[done..].as_mut_ptr() as *mut libc::c_void,
                out.len() - done,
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

fn reply(client: libc::c_int, code: u8) -> bool {
    write_all(client, &[0x05, code, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0])
}

fn reply_bound(client: libc::c_int, ip: [u8; 4], port: u16) -> bool {
    let mut resp = [0x05u8, 0x00, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0];
    resp[4..8].copy_from_slice(&ip);
    resp[8..10].copy_from_slice(&port.to_be_bytes());
    write_all(client, &resp)
}

enum Command {
    Connect(Target),
    UdpAssociate(Target),
}

enum Target {
    V4([u8; 4], u16),
    Domain(String, u16),
    V6([u8; 16], u16),
}

impl Target {
    fn port(&self) -> u16 {
        match self {
            Target::V4(_, p) | Target::Domain(_, p) | Target::V6(_, p) => *p,
        }
    }
}

fn parse_request(header: &[u8; 4], client: libc::c_int) -> Option<Command> {
    if header[0] != 0x05 || header[2] != 0x00 {
        return None;
    }
    let take = |n: usize| -> Option<Vec<u8>> {
        let mut out = vec![0u8; n];
        read_exact(client, &mut out).then_some(out)
    };
    let target = match header[3] {
        ATYP_IPV4 => {
            let addr = take(6)?;
            Target::V4([addr[0], addr[1], addr[2], addr[3]], u16::from_be_bytes([addr[4], addr[5]]))
        }
        ATYP_DOMAIN => {
            let len = take(1)?[0] as usize;
            let raw = take(len + 2)?;
            let host = String::from_utf8_lossy(&raw[..len]).to_string();
            let port = u16::from_be_bytes([raw[len], raw[len + 1]]);
            Target::Domain(host, port)
        }
        ATYP_IPV6 => {
            let addr = take(18)?;
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&addr[..16]);
            Target::V6(ip, u16::from_be_bytes([addr[16], addr[17]]))
        }
        _ => return None,
    };
    match header[1] {
        0x01 => Some(Command::Connect(target)),
        0x03 => Some(Command::UdpAssociate(target)),
        _ => None,
    }
}

fn handle_client(client: libc::c_int) {
    let mut greeting = [0u8; 2];
    if !read_exact(client, &mut greeting) || greeting[0] != 0x05 || greeting[1] == 0 {
        unsafe { libc::close(client) };
        return;
    }
    let mut methods = vec![0u8; greeting[1] as usize];
    if !read_exact(client, &mut methods) {
        unsafe { libc::close(client) };
        return;
    }
    // No authentication.
    if !write_all(client, &[0x05, 0x00]) {
        unsafe { libc::close(client) };
        return;
    }
    let mut header = [0u8; 4];
    if !read_exact(client, &mut header) {
        unsafe { libc::close(client) };
        return;
    }
    let command = match parse_request(&header, client) {
        Some(c) => c,
        None => {
            reply(client, 0x07);
            unsafe { libc::close(client) };
            return;
        }
    };
    match command {
        Command::Connect(target) => connect(client, target),
        Command::UdpAssociate(target) => udp_associate(client, target),
    }
}

fn connect(client: libc::c_int, target: Target) {
    let (host, port) = match target {
        Target::V4(ip, port) => (Ipv4Addr::from(ip).to_string(), port),
        Target::V6(ip, port) => (Ipv6Addr::from(ip).to_string(), port),
        Target::Domain(host, port) => (host, port),
    };
    let addrs = crate::resolve::resolve(&host, port).unwrap_or_default();
    let addr = match addrs.first() {
        Some(a) => *a,
        None => {
            reply(client, 0x04);
            unsafe { libc::close(client) };
            return;
        }
    };
    let remote = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if remote < 0 {
        reply(client, 0x01);
        unsafe { libc::close(client) };
        return;
    }
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as u16;
    match addr {
        SocketAddr::V4(v4) => {
            sa.sin_port = v4.port().to_be();
            sa.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
        }
        _ => {
            unsafe {
                libc::close(remote);
                libc::close(client);
            }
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
        reply(client, 0x05);
        unsafe {
            libc::close(remote);
            libc::close(client);
        }
        return;
    }
    if !reply(client, 0x00) {
        unsafe {
            libc::close(remote);
            libc::close(client);
        }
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
        fds[0].revents = 0;
        fds[1].revents = 0;
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, 1000) };
        if rc < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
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

#[derive(Debug, PartialEq, Eq)]
enum UdpTarget<'a> {
    V4([u8; 4], u16),
    Domain(&'a [u8], u16),
    V6([u8; 16], u16),
}

/// Parses a SOCKS5 UDP request datagram (RFC 1928 section 7).
/// Returns the destination and the payload; fragmentation is not supported.
fn parse_udp_datagram(pkt: &[u8]) -> Option<(UdpTarget<'_>, &[u8])> {
    if pkt.len() < 4 + 2 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
        return None;
    }
    let (target, offset) = match pkt[3] {
        ATYP_IPV4 => {
            if pkt.len() < 4 + 4 + 2 {
                return None;
            }
            let ip = [pkt[4], pkt[5], pkt[6], pkt[7]];
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            (UdpTarget::V4(ip, port), 10)
        }
        ATYP_DOMAIN => {
            let len = *pkt.get(4)? as usize;
            if pkt.len() < 5 + len + 2 {
                return None;
            }
            let host = &pkt[5..5 + len];
            let port = u16::from_be_bytes([pkt[5 + len], pkt[6 + len]]);
            (UdpTarget::Domain(host, port), 7 + len)
        }
        ATYP_IPV6 => {
            if pkt.len() < 4 + 16 + 2 {
                return None;
            }
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&pkt[4..20]);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            (UdpTarget::V6(ip, port), 22)
        }
        _ => return None,
    };
    Some((target, &pkt[offset..]))
}

/// Builds a SOCKS5 UDP reply datagram carrying a datagram received from `src`.
fn build_udp_reply(src: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + payload.len());
    out.extend_from_slice(&[0, 0, 0]);
    match src.ip() {
        IpAddr::V4(ip) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&src.port().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn sockaddr_to_std(sa: &libc::sockaddr_in) -> SocketAddr {
    let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
    let port = u16::from_be(sa.sin_port);
    SocketAddr::new(IpAddr::V4(ip), port)
}

fn sockaddr_from_std(addr: SocketAddr) -> Option<libc::sockaddr_in> {
    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            sa.sin_family = libc::AF_INET as u16;
            sa.sin_port = v4.port().to_be();
            sa.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
            Some(sa)
        }
        SocketAddr::V6(_) => None,
    }
}

fn udp_associate(client: libc::c_int, requested: Target) {
    // Bind the relay to the address this client reached us on. A wildcard
    // address would be reported and some clients cannot use it.
    let mut local: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut local_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    if unsafe {
        libc::getsockname(
            client,
            &mut local as *mut _ as *mut libc::sockaddr,
            &mut local_len,
        )
    } < 0
    {
        reply(client, 0x01);
        unsafe { libc::close(client) };
        return;
    }
    let relay = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    let outbound = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if relay < 0 || outbound < 0 {
        reply(client, 0x01);
        unsafe {
            if relay >= 0 {
                libc::close(relay);
            }
            if outbound >= 0 {
                libc::close(outbound);
            }
            libc::close(client);
        }
        return;
    }
    local.sin_port = 0;
    if unsafe {
        libc::bind(
            relay,
            &local as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    } < 0
    {
        reply(client, 0x01);
        unsafe {
            libc::close(relay);
            libc::close(outbound);
            libc::close(client);
        }
        return;
    }
    let mut bound: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut bound_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    if unsafe {
        libc::getsockname(
            relay,
            &mut bound as *mut _ as *mut libc::sockaddr,
            &mut bound_len,
        )
    } < 0
    {
        reply(client, 0x01);
        unsafe {
            libc::close(relay);
            libc::close(outbound);
            libc::close(client);
        }
        return;
    }
    let ip_bytes = bound.sin_addr.s_addr.to_ne_bytes();
    let port = u16::from_be(bound.sin_port);
    if !reply_bound(client, ip_bytes, port) {
        unsafe {
            libc::close(relay);
            libc::close(outbound);
            libc::close(client);
        }
        return;
    }

    // RFC 1928: the client address in the request may be zero; in that case
    // learn the source endpoint from the first datagram. Always require the
    // datagram to come from the TCP client's IP, so this is not an open relay.
    let mut peer: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut peer_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    if unsafe {
        libc::getpeername(
            client,
            &mut peer as *mut _ as *mut libc::sockaddr,
            &mut peer_len,
        )
    } < 0
    {
        unsafe {
            libc::close(relay);
            libc::close(outbound);
            libc::close(client);
        }
        return;
    }
    let client_ip = peer.sin_addr.s_addr;
    let requested_port = requested.port();
    let mut client_port = requested_port;

    let mut fds = [
        libc::pollfd {
            fd: client,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: relay,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: outbound,
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    let mut buf = vec![0u8; 65_536];
    loop {
        for fd in &mut fds {
            fd.revents = 0;
        }
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 3, 1000) };
        if rc < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if fds[0].revents & (libc::POLLHUP | libc::POLLERR) != 0 {
            break;
        }
        if fds[0].revents & libc::POLLIN != 0 {
            let n = unsafe { libc::read(client, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n <= 0 {
                break;
            }
        }
        if fds[0].revents & libc::POLLNVAL != 0 {
            break;
        }
        if fds[1].revents & libc::POLLIN != 0 {
            let mut from: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            let mut from_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            let n = unsafe {
                libc::recvfrom(
                    relay,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                    &mut from as *mut _ as *mut libc::sockaddr,
                    &mut from_len,
                )
            };
            if n > 0 && from.sin_addr.s_addr == client_ip {
                let src_port = u16::from_be(from.sin_port);
                if client_port == 0 {
                    client_port = src_port;
                }
                if src_port == client_port {
                    let pkt = &buf[..n as usize];
                    if let Some((target, payload)) = parse_udp_datagram(pkt) {
                        let dest = match target {
                            UdpTarget::V4(ip, port) => {
                                Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
                            }
                            UdpTarget::V6(ip, port) => {
                                Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port))
                            }
                            UdpTarget::Domain(host, port) => {
                                let host = String::from_utf8_lossy(host);
                                crate::resolve::resolve(&host, port)
                                    .ok()
                                    .and_then(|a| a.into_iter().next())
                            }
                        };
                        if let Some(dest) = dest {
                            if let Some(sa) = sockaddr_from_std(dest) {
                                unsafe {
                                    libc::sendto(
                                        outbound,
                                        payload.as_ptr() as *const libc::c_void,
                                        payload.len(),
                                        0,
                                        &sa as *const _ as *const libc::sockaddr,
                                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        if fds[2].revents & libc::POLLIN != 0 {
            let mut from: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            let mut from_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            let n = unsafe {
                libc::recvfrom(
                    outbound,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                    &mut from as *mut _ as *mut libc::sockaddr,
                    &mut from_len,
                )
            };
            if n > 0 && client_port != 0 {
                let reply_pkt = build_udp_reply(sockaddr_to_std(&from), &buf[..n as usize]);
                let dest: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                let mut dest = dest;
                dest.sin_family = libc::AF_INET as u16;
                dest.sin_addr.s_addr = client_ip;
                dest.sin_port = client_port.to_be();
                unsafe {
                    libc::sendto(
                        relay,
                        reply_pkt.as_ptr() as *const libc::c_void,
                        reply_pkt.len(),
                        0,
                        &dest as *const _ as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    );
                }
            }
        }
    }
    unsafe {
        libc::close(relay);
        libc::close(outbound);
        libc::close(client);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_request_ipv4_is_parsed() {
        let pkt = [
            0, 0, 0, ATYP_IPV4, 100, 64, 1, 2, 0x12, 0x34, b'o', b'k',
        ];
        let (target, payload) = parse_udp_datagram(&pkt).unwrap();
        assert_eq!(target, UdpTarget::V4([100, 64, 1, 2], 0x1234));
        assert_eq!(payload, b"ok");
    }

    #[test]
    fn udp_request_rejects_fragments_and_short_packets() {
        let fragmented = [
            0, 0, 1, ATYP_IPV4, 100, 64, 1, 2, 0, 80, 0, 0,
        ];
        assert!(parse_udp_datagram(&fragmented).is_none());
        assert!(parse_udp_datagram(&[0, 0, 0, ATYP_IPV4, 1, 2]).is_none());
    }

    #[test]
    fn udp_reply_preserves_source_and_payload() {
        let src: SocketAddr = "100.64.1.2:47890".parse().unwrap();
        let pkt = build_udp_reply(src, b"abc");
        let (target, payload) = parse_udp_datagram(&pkt).unwrap();
        assert_eq!(target, UdpTarget::V4([100, 64, 1, 2], 47890));
        assert_eq!(payload, b"abc");
    }

    #[test]
    fn udp_associate_relays_a_datagram() {
        use std::io::{Read, Write};
        use std::time::Duration;

        // Pick a free port for the proxy listener, then let start bind it.
        let probe = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let proxy_port = probe.local_addr().unwrap().port();
        drop(probe);
        start(proxy_port).unwrap();

        // A local echo server stands in for a NetBird peer.
        let echo = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let echo_addr = echo.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = [0u8; 1024];
            let (n, from) = echo.recv_from(&mut buf).unwrap();
            echo.send_to(&buf[..n], from).unwrap();
        });

        let mut tcp = None;
        for _ in 0..50 {
            match std::net::TcpStream::connect(("127.0.0.1", proxy_port)) {
                Ok(s) => {
                    tcp = Some(s);
                    break;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        let mut tcp = tcp.expect("proxy did not listen");
        tcp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        tcp.write_all(&[5, 1, 0]).unwrap();
        let mut resp = [0u8; 2];
        tcp.read_exact(&mut resp).unwrap();
        assert_eq!(resp, [5, 0]);

        // UDP ASSOCIATE with the client endpoint left unspecified.
        tcp.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        let mut bound = [0u8; 10];
        tcp.read_exact(&mut bound).unwrap();
        assert_eq!(bound[..4], [5, 0, 0, 1]);
        let relay = SocketAddr::from(([bound[4], bound[5], bound[6], bound[7]], u16::from_be_bytes([bound[8], bound[9]])));

        let client = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut pkt = vec![0, 0, 0, 1];
        pkt.extend_from_slice(&[127, 0, 0, 1]);
        pkt.extend_from_slice(&echo_addr.port().to_be_bytes());
        pkt.extend_from_slice(b"hello");
        client.send_to(&pkt, relay).unwrap();
        let mut buf = [0u8; 64];
        let (n, from) = client.recv_from(&mut buf).unwrap();
        assert_eq!(from.port(), relay.port());
        let (target, payload) = parse_udp_datagram(&buf[..n]).unwrap();
        assert_eq!(target, UdpTarget::V4([127, 0, 0, 1], echo_addr.port()));
        assert_eq!(payload, b"hello");
        drop(tcp);
    }
}
