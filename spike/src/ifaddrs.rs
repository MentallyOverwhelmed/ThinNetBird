//! Kernel interface helpers: index lookup, up/down and address assignment.
//!
//! Uses the classic ioctls (same as iproute2) to resolve the interface index
//! and to change its flags: a netlink dump needs a valid `ifi_family` and
//! `ifi_type`, and some kernels reject it.

use std::io;

use libc::{c_int, c_void};

const SIOCGIFINDEX: libc::Ioctl = 0x8933;
const SIOCGIFFLAGS: libc::Ioctl = 0x8913;
const SIOCSIFMTU: libc::c_int = 0x8922;
const SIOCSIFFLAGS: libc::Ioctl = 0x8914;

const IFF_UP: u16 = 0x1;
const IFF_RUNNING: u16 = 0x40;

/// Opens a datagram socket used for the interface ioctls.
fn open_if_socket() -> io::Result<c_int> {
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sock)
}

/// Builds a `struct ifreq` with the interface name.
fn ifreq(name: &str) -> io::Result<[u8; 40]> {
    let mut ifr = [0u8; 40];
    let n = name.as_bytes();
    if n.len() >= 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name too long",
        ));
    }
    ifr[..n.len()].copy_from_slice(n);
    Ok(ifr)
}

/// Returns the index of an interface.
pub fn if_index(ifname: &str) -> io::Result<u32> {
    let sock = open_if_socket()?;
    let mut ifr = ifreq(ifname)?;
    let rc = unsafe {
        libc::ioctl(
            sock,
            SIOCGIFINDEX,
            ifr.as_mut_ptr() as *mut c_void,
        )
    };
    unsafe { libc::close(sock) };
    if rc < 0 {
        let e = io::Error::last_os_error();
        if std::env::var("TNB_DEBUG_NETLINK").is_ok() {
            eprintln!("SIOCGIFINDEX({}) failed: {}", ifname, e);
        }
        return Err(e);
    }
    let idx = i32::from_ne_bytes([ifr[16], ifr[17], ifr[18], ifr[19]]);
    if idx <= 0 {
        eprintln!("interface {} not found", ifname);
        return Err(io::Error::new(io::ErrorKind::NotFound, "interface not found"));
    }
    Ok(idx as u32)
}

/// Brings an interface up or down.
/// Sets the MTU of an interface.
pub fn set_mtu(ifname: &str, mtu: u16) -> io::Result<()> {
    let sock = open_if_socket()?;
    let mut ifr = ifreq(ifname)?;
    // The ifreq has the interface name in the first 16 bytes and the
    // MTU in the union that follows it.
    ifr[16..18].copy_from_slice(&mtu.to_ne_bytes());
    let rc = unsafe {
        libc::ioctl(
            sock,
            SIOCSIFMTU as _,
            ifr.as_ptr() as *const c_void,
        )
    };
    if rc < 0 {
        let e = io::Error::last_os_error();
        unsafe { libc::close(sock) };
        return Err(e);
    }
    unsafe { libc::close(sock) };
    Ok(())
}

pub fn set_link_up(ifname: &str, up: bool) -> io::Result<()> {
    let sock = open_if_socket()?;
    let mut ifr = ifreq(ifname)?;

    // Read the current flags.
    let rc = unsafe {
        libc::ioctl(
            sock,
            SIOCGIFFLAGS,
            ifr.as_mut_ptr() as *mut c_void,
        )
    };
    if rc < 0 {
        let e = io::Error::last_os_error();
        unsafe { libc::close(sock) };
        if std::env::var("TNB_DEBUG_NETLINK").is_ok() {
            eprintln!("SIOCGIFFLAGS({}) failed: {}", ifname, e);
        }
        return Err(e);
    }
    let mut flags = u16::from_ne_bytes([ifr[16], ifr[17]]);
    if up {
        flags |= IFF_UP | IFF_RUNNING;
    } else {
        flags &= !(IFF_UP | IFF_RUNNING);
    }
    ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
    let rc = unsafe {
        libc::ioctl(
            sock,
            SIOCSIFFLAGS,
            ifr.as_mut_ptr() as *mut c_void,
        )
    };
    unsafe { libc::close(sock) };
    if rc < 0 {
        let e = io::Error::last_os_error();
        if std::env::var("TNB_DEBUG_NETLINK").is_ok() {
            eprintln!("SIOCSIFFLAGS({}) failed: {} (flags=0x{:02x})", ifname, e, flags);
        }
        return Err(e);
    }
    Ok(())
}

/// Assigns an IPv4 address to an interface (RTM_NEWADDR).
pub fn set_address(ifname: &str, ip: std::net::Ipv4Addr, prefix: u8) -> io::Result<()> {
    const RTM_NEWADDR: u16 = 20;
    const IFA_LOCAL: u16 = 2;
    const IFA_ADDRESS: u16 = 3;

    let ifindex = if_index(ifname)?;
    let fd = crate::netlink::Fd(crate::netlink::open_netlink_route()?);

    // ifaddrmsg: family(u8) prefixlen(u8) flags(u8) scope(u8) index(i32)
    let mut payload = Vec::new();
    payload.push(libc::AF_INET as u8);
    payload.push(prefix);
    payload.push(0); // flags
    payload.push(0); // scope: universe
    payload.extend_from_slice(&ifindex.to_ne_bytes());
    payload.extend_from_slice(&crate::netlink::nlattr(IFA_LOCAL, &ip.octets()));
    payload.extend_from_slice(&crate::netlink::nlattr(IFA_ADDRESS, &ip.octets()));

    let seq = crate::netlink::next_seq();
    let mut msg = Vec::new();
    msg.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
    msg.extend_from_slice(&RTM_NEWADDR.to_ne_bytes());
    msg.extend_from_slice(
        &(crate::netlink::NLM_F_REQUEST
            | crate::netlink::NLM_F_ACK
            | crate::netlink::NLM_F_CREATE
            | crate::netlink::NLM_F_EXCL)
            .to_ne_bytes(),
    );
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&payload);

    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    let sent = unsafe {
        libc::sendto(
            fd.0,
            msg.as_ptr() as *const c_void,
            msg.len(),
            0,
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut rbuf = [0u8; 1024];
    let n = crate::netlink::recv_timeout(fd.0, &mut rbuf, 2)?;
    // The kernel answers with an error message when it rejects the request.
    if n >= 20 {
        let mtype = u16::from_ne_bytes([rbuf[4], rbuf[5]]);
        if mtype == 2 {
            let errno = i32::from_ne_bytes([rbuf[16], rbuf[17], rbuf[18], rbuf[19]]);
            if errno != 0 {
                return Err(io::Error::from_raw_os_error(-errno));
            }
        }
    }
    Ok(())
}

/// Assigns an IPv6 address to an interface (RTM_NEWADDR).
pub fn set_address6(ifname: &str, ip: std::net::Ipv6Addr, prefix: u8) -> io::Result<()> {
    const RTM_NEWADDR: u16 = 20;
    const IFA_LOCAL: u16 = 2;
    const IFA_ADDRESS: u16 = 3;

    let ifindex = if_index(ifname)?;
    let fd = crate::netlink::Fd(crate::netlink::open_netlink_route()?);

    let mut payload = Vec::new();
    payload.push(libc::AF_INET6 as u8);
    payload.push(prefix);
    payload.push(0); // flags
    payload.push(0); // scope: universe
    payload.extend_from_slice(&ifindex.to_ne_bytes());
    payload.extend_from_slice(&crate::netlink::nlattr(IFA_LOCAL, &ip.octets()));
    payload.extend_from_slice(&crate::netlink::nlattr(IFA_ADDRESS, &ip.octets()));

    let seq = crate::netlink::next_seq();
    let mut msg = Vec::new();
    msg.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
    msg.extend_from_slice(&RTM_NEWADDR.to_ne_bytes());
    msg.extend_from_slice(
        &(crate::netlink::NLM_F_REQUEST
            | crate::netlink::NLM_F_ACK
            | crate::netlink::NLM_F_CREATE
            | crate::netlink::NLM_F_EXCL)
            .to_ne_bytes(),
    );
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&payload);

    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    let sent = unsafe {
        libc::sendto(
            fd.0,
            msg.as_ptr() as *const c_void,
            msg.len(),
            0,
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut rbuf = [0u8; 1024];
    let n = crate::netlink::recv_timeout(fd.0, &mut rbuf, 2)?;
    if n >= 20 {
        let mtype = u16::from_ne_bytes([rbuf[4], rbuf[5]]);
        if mtype == 2 {
            let errno = i32::from_ne_bytes([rbuf[16], rbuf[17], rbuf[18], rbuf[19]]);
            if errno != 0 {
                return Err(io::Error::from_raw_os_error(-errno));
            }
        }
    }
    Ok(())
}
