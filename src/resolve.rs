//! The resolver of the names, without the one of the C library.
//!
//! The resolver of musl costs 21 KiB of the binary (the resolver, the
//! `qsort` and the table of the hosts) and the client only needs to
//! resolve three or four names: the management server, the signal server
//! and the relay. This module does that with a query of DNS over UDP, the
//! file of the hosts and the file of the resolvers.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::Duration;

/// The type of the query of the addresses of IPv4.
const TYPE_A: u16 = 1;
/// The type of the query of the addresses of IPv6.
const TYPE_AAAA: u16 = 28;
/// The port of the DNS.
const DNS_PORT: u16 = 53;
/// The time that a query waits for the answer.
const TIMEOUT: Duration = Duration::from_secs(3);
/// The size of the buffer of the answer.
const BUFFER: usize = 4096;

/// The addresses of a host, with the port.
///
/// A host that is an address goes out right away. The names of the file
/// of the hosts go before the queries, and the domains of búsqueda of the
/// file of the resolvers go after the name, as the resolver of the system
/// does.
pub fn resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    // An address is not a name.
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    // The file of the hosts.
    let mut out: Vec<SocketAddr> = from_hosts(host)
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect();
    if !out.is_empty() {
        return Ok(out);
    }
    // The queries.
    let config = ResolvConfig::read();
    for name in config.candidates(host) {
        for qtype in [TYPE_A, TYPE_AAAA] {
            if let Some(addrs) = query(&name, qtype, &config.servers) {
                out.extend(addrs.into_iter().map(|ip| SocketAddr::new(ip, port)));
            }
        }
        // The first name that answers is the one that goes.
        if !out.is_empty() {
            break;
        }
    }
    if out.is_empty() {
        eprintln!("the name {} does not resolve", host);
        out = remembered(host, port);
    }
    if out.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "name does not resolve"));
    }
    Ok(out)
}

/// The addresses of a host in the file of the hosts.
fn from_hosts(host: &str) -> Vec<IpAddr> {
    let text = match std::fs::read_to_string("/etc/hosts") {
        Ok(t) => t,
        Err(_) => return Vec::new(),
    };
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut parts = line.split_ascii_whitespace();
        let ip = match parts.next().and_then(|a| a.parse::<IpAddr>().ok()) {
            Some(ip) => ip,
            None => continue,
        };
        for name in parts {
            if name.eq_ignore_ascii_case(host) {
                out.push(ip);
            }
        }
    }
    out
}

/// The configuration of the resolvers, from `/etc/resolv.conf`.
struct ResolvConfig {
    /// The servers of the queries.
    servers: Vec<IpAddr>,
    /// The domains of búsqueda.
    search: Vec<String>,
}

impl ResolvConfig {
    /// Reads the file of the resolvers.
    fn read() -> ResolvConfig {
        let mut servers = Vec::new();
        let mut search = Vec::new();
        if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
            for line in text.lines() {
                let line = line.split('#').next().unwrap_or("").trim_ascii();
                let mut parts = line.split_ascii_whitespace();
                match parts.next() {
                    Some("nameserver") => {
                        if let Some(ip) = parts.next().and_then(|a| a.parse::<IpAddr>().ok()) {
                            servers.push(ip);
                        }
                    }
                    Some("search") => {
                        for domain in parts {
                            search.push(domain.to_string());
                        }
                    }
                    Some("domain") => {
                        if let Some(domain) = parts.next() {
                            if search.is_empty() {
                                search.push(domain.to_string());
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        // Without a file of resolvers, the server of the loopback, the one
        // of the stub of the system, is the one that is tried.
        if servers.is_empty() {
            servers.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        ResolvConfig { servers, search }
    }

    /// The names that are queried, in the order they are tried.
    fn candidates(&self, host: &str) -> Vec<String> {
        let mut out = vec![host.trim_end_matches('.').to_string()];
        for domain in &self.search {
            out.push(format!("{}.{}", host.trim_end_matches('.'), domain));
        }
        out
    }
}

/// Asks a server of the resolvers for the addresses of a name.
fn query(name: &str, qtype: u16, servers: &[IpAddr]) -> Option<Vec<IpAddr>> {
    let id = u16::from_ne_bytes(crate::random::bytes());
    let message = build_query(id, name, qtype);
    let socket = UdpSocket::bind(std::net::SocketAddr::from(([0, 0, 0, 0], 0))).ok()?;
    socket.set_read_timeout(Some(TIMEOUT)).ok()?;

    for server in servers {
        crate::live::beat();
        let to = SocketAddr::new(*server, DNS_PORT);
        if socket.send_to(&message, to).is_err() {
            continue;
        }
        let mut buf = [0u8; BUFFER];
        // The answer of the server has the same id, so the queries of the
        // other names do not confuse it.
        for _ in 0..3 {
            match socket.recv_from(&mut buf) {
                Ok((n, from)) => {
                    if from.ip() != *server || n < 12 {
                        continue;
                    }
                    if buf[0] != (id >> 8) as u8 || buf[1] != id as u8 {
                        continue;
                    }
                    return parse_answers(&buf[..n], qtype);
                }
                Err(_) => break,
            }
        }
    }
    None
}

/// Builds the query of a name.
fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + name.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // the recursion desired
    out.extend_from_slice(&1u16.to_be_bytes()); // one question
    out.extend_from_slice(&0u16.to_be_bytes()); // no answers
    out.extend_from_slice(&0u16.to_be_bytes()); // no authority
    out.extend_from_slice(&0u16.to_be_bytes()); // no additional
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0); // the end of the name
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // the class IN
    out
}

/// Reads the addresses of the answer of a query.
fn parse_answers(msg: &[u8], qtype: u16) -> Option<Vec<IpAddr>> {
    if msg.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([msg[4], msg[5]]) as usize;
    let ancount = u16::from_be_bytes([msg[6], msg[7]]) as usize;
    let mut off = 12;
    // The question.
    for _ in 0..qdcount {
        off = skip_name(msg, off)? + 4;
    }
    // The answers.
    let mut out = Vec::new();
    for _ in 0..ancount {
        off = skip_name(msg, off)?;
        if off + 10 > msg.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([msg[off], msg[off + 1]]);
        let rdlen = u16::from_be_bytes([msg[off + 8], msg[off + 9]]) as usize;
        off += 10;
        if off + rdlen > msg.len() {
            return None;
        }
        if rtype == qtype {
            match (qtype, rdlen) {
                (TYPE_A, 4) => out.push(IpAddr::V4(Ipv4Addr::new(
                    msg[off],
                    msg[off + 1],
                    msg[off + 2],
                    msg[off + 3],
                ))),
                (TYPE_AAAA, 16) => {
                    let mut bytes = [0u8; 16];
                    bytes.copy_from_slice(&msg[off..off + 16]);
                    out.push(IpAddr::V6(Ipv6Addr::from(bytes)));
                }
                _ => {}
            }
        }
        off += rdlen;
    }
    Some(out)
}

/// The place after a name of the message, with the compression of the
/// names.
fn skip_name(msg: &[u8], mut off: usize) -> Option<usize> {
    loop {
        if off >= msg.len() {
            return None;
        }
        let len = msg[off];
        if len & 0xc0 == 0xc0 {
            // A pointer to another name: the name ends here.
            return Some(off + 2);
        }
        if len == 0 {
            return Some(off + 1);
        }
        off += 1 + len as usize;
    }
}

/// The addresses that a server of the client had when it was last reached.
fn remembered(host: &str, port: u16) -> Vec<SocketAddr> {
    let addrs = crate::servers::addresses(host);
    addrs.into_iter().map(|ip| SocketAddr::new(ip, port)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a server that was reached before has an address without the DNS.
    #[test]
    fn a_server_is_found_without_its_name() {
        let addr: IpAddr = "192.0.2.7".parse().unwrap();
        crate::servers::remember("known.invalid", Some(addr));
        assert_eq!(remembered("known.invalid", 443), [SocketAddr::new(addr, 443)]);
        assert!(remembered("other.invalid", 443).is_empty());
    }

    /// The query has the id, the name and the type.
    #[test]
    fn the_query_is_well_formed() {
        let query = build_query(0x1234, "example.com", TYPE_A);
        assert_eq!(&query[0..2], &[0x12, 0x34]);
        assert_eq!(&query[2..4], &[0x01, 0x00]);
        assert_eq!(&query[4..6], &[0x00, 0x01]);
        // The name: 7 "example", 3 "com", 0.
        assert_eq!(&query[12..13], &[7]);
        assert_eq!(&query[13..20], b"example");
        assert_eq!(&query[20..21], &[3]);
        assert_eq!(&query[21..24], b"com");
        assert_eq!(&query[24..25], &[0]);
        // The type and the class.
        assert_eq!(&query[25..27], &[0x00, 0x01]);
        assert_eq!(&query[27..29], &[0x00, 0x01]);
    }

    /// The answer of a server with a record of IPv4.
    #[test]
    fn the_answer_of_a_server() {
        // A message with the id, a question and an answer.
        let mut msg = Vec::new();
        msg.extend_from_slice(&[0x00, 0x2a]); // the id
        msg.extend_from_slice(&[0x81, 0x80]); // the flags
        msg.extend_from_slice(&[0x00, 0x01]); // one question
        msg.extend_from_slice(&[0x00, 0x01]); // one answer
        msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        // The question: "a.com".
        msg.push(1);
        msg.extend_from_slice(b"a");
        msg.push(3);
        msg.extend_from_slice(b"com");
        msg.push(0);
        msg.extend_from_slice(&[0x00, 0x01]); // the type A
        msg.extend_from_slice(&[0x00, 0x01]); // the class IN
        // The answer: the name is a pointer to the question.
        msg.extend_from_slice(&[0xc0, 0x0c]);
        msg.extend_from_slice(&[0x00, 0x01]); // the type A
        msg.extend_from_slice(&[0x00, 0x01]); // the class IN
        msg.extend_from_slice(&[0x00, 0x00, 0x00, 0x3c]); // the time to live
        msg.extend_from_slice(&[0x00, 0x04]); // the size
        msg.extend_from_slice(&[93, 184, 216, 34]); // 93.184.216.34

        let addrs = parse_answers(&msg, TYPE_A).unwrap();
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0], IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
        // The same answer, asked for the type of IPv6, has nothing.
        assert!(parse_answers(&msg, TYPE_AAAA).unwrap().is_empty());
    }
        #[test]
        fn tcp_connect_works_on_loopback_without_nonblocking() {
            use std::io::{Read, Write};
            let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let addr = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4];
                s.read_exact(&mut buf).unwrap();
                s.write_all(&buf).unwrap();
            });
            let mut stream = tcp_connect_timeout(addr, 0, std::time::Duration::from_secs(2)).unwrap();
            stream.write_all(b"ping").unwrap();
            let mut echoed = [0u8; 4];
            stream.read_exact(&mut echoed).unwrap();
            assert_eq!(&echoed, b"ping");
            server.join().unwrap();
        }

}

/// Connects to a server, trying the addresses of the name, marking the
/// socket before the connection.
///
/// The mark has to be set *before* `connect` and not after: the route lookup
/// of the first packet is what picks the table, so a socket marked once it is
/// already open keeps the route it chose. A control-plane connection that
/// reopens while an exit node is installed would otherwise be routed into the
/// tunnel, which needs the very connection that is being opened.
pub fn connect_marked(
    host: &str,
    port: u16,
    mark: u32,
) -> io::Result<std::net::TcpStream> {
    let addrs = resolve(host, port)?;
    let mut last = None;
    for addr in addrs {
        crate::live::beat();
        match tcp_connect(addr, mark) {
            Ok(socket) => return Ok(socket),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| {
        { eprintln!("the name {} does not resolve", host);
          io::Error::new(io::ErrorKind::NotFound, "name does not resolve") }
    }))
}

/// Creates a TCP socket, sets its mark and connects it with a deadline.
///
/// `TcpStream::connect` creates and connects the socket in one step, so there
/// is no place to set `SO_MARK` first: the socket is built by hand here.
fn tcp_connect(addr: SocketAddr, mark: u32) -> io::Result<std::net::TcpStream> {
    tcp_connect_timeout(addr, mark, std::time::Duration::from_secs(10))
}

fn tcp_connect_timeout(
    addr: SocketAddr,
    mark: u32,
    timeout: std::time::Duration,
) -> io::Result<std::net::TcpStream> {
    use std::os::fd::FromRawFd;
    use std::time::Instant;

    const SO_MARK: libc::c_int = 36;

    // The `sockaddr` of the destination, in the bytes the kernel reads.
    let (domain, sa): (libc::c_int, Vec<u8>) = match addr {
        SocketAddr::V4(a) => {
            let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = a.port().to_be();
            sin.sin_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    &sin as *const libc::sockaddr_in as *const u8,
                    std::mem::size_of::<libc::sockaddr_in>(),
                )
            }
            .to_vec();
            (libc::AF_INET, bytes)
        }
        SocketAddr::V6(a) => {
            let mut sin6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = a.port().to_be();
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: a.ip().octets(),
            };
            sin6.sin6_scope_id = a.scope_id();
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    &sin6 as *const libc::sockaddr_in6 as *const u8,
                    std::mem::size_of::<libc::sockaddr_in6>(),
                )
            }
            .to_vec();
            (libc::AF_INET6, bytes)
        }
    };

    unsafe {
        let fd = libc::socket(domain, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        if mark != 0 {
            let rc = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                SO_MARK,
                &mark as *const u32 as *const libc::c_void,
                std::mem::size_of::<u32>() as libc::socklen_t,
            );
            if rc != 0 {
                let e = io::Error::last_os_error();
                libc::close(fd);
                return Err(e);
            }
        }
        let rc = libc::connect(
            fd,
            sa.as_ptr() as *const libc::sockaddr,
            sa.len() as libc::socklen_t,
        );
        if rc != 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::WouldBlock
                && e.raw_os_error() != Some(libc::EINPROGRESS)
                && e.raw_os_error() != Some(libc::EINTR)
            {
                libc::close(fd);
                return Err(e);
            }
            let deadline = Instant::now() + timeout;
            loop {
                let now = Instant::now();
                if now >= deadline {
                    libc::close(fd);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "tcp connect timed out",
                    ));
                }
                let remaining = (deadline - now).as_millis().min(i32::MAX as u128) as i32;
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let pr = libc::poll(&mut pfd, 1, remaining.max(1));
                if pr < 0 {
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    let e = io::Error::last_os_error();
                    libc::close(fd);
                    return Err(e);
                }
                if pr == 0 {
                    libc::close(fd);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "tcp connect timed out",
                    ));
                }
                break;
            }
            let mut err: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            if libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                &mut err as *mut _ as *mut libc::c_void,
                &mut len,
            ) != 0
            {
                let e = io::Error::last_os_error();
                libc::close(fd);
                return Err(e);
            }
            if err != 0 {
                libc::close(fd);
                return Err(io::Error::from_raw_os_error(err));
            }
        }
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) < 0 {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        Ok(std::net::TcpStream::from_raw_fd(fd))
    }

}
