//! Netlink: creation of the WireGuard interface and peer configuration.
//!
//! On Linux the client does NOT implement WireGuard: it configures the
//! interface via netlink and the kernel handles the cryptography. That is what
//! allows the binary to fit in 1 MB.
//!
//! ## Two netlink layouts coexist
//!
//! * **New** (kernels 6.12+ with the updated wireguard module, and the
//!   current uapi "YNL" of `/usr/include/linux/wireguard.h`):
//!   - interface: `RTM_NEWLINK` with `IFLA_INFO_KIND="wireguard"`
//!   - config: genl `WG_CMD_SET_DEVICE(1)` with `WGDEVICE_A_IFNAME(2)`,
//!     `WGDEVICE_A_PRIVATE_KEY(3)`, `WGDEVICE_A_LISTEN_PORT(6)` and
//!     `WGDEVICE_A_PEERS(8)` nested.
//! * **Legacy** (kernels <= 6.x, OpenWrt 22.03/23.05 with 5.15, etc.):
//!   - interface: genl `WG_CMD_I_DEVICE(0)` or `RTM_NEWLINK`
//!   - config: genl `WG_CMD_SET_DEVICE(1)` with `WGDEVICE_A_IFNAME(1)`,
//!     `WGDEVICE_A_PRIVATE_KEY(4)`, `WGDEVICE_A_LISTEN_PORT(5)`, and peers
//!     in `WG_CMD_SET_PEER(2)` with `WGPEER_A_PUBLIC_KEY(1)`,
//!     `WGPEER_A_ENDPOINT(3)`, `WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL(4)`,
//!     `WGPEER_A_ALLOWED_IP(5)`.
//!
//! The layout is detected at runtime by trying the new one and, if the kernel
//! responds EINVAL, falling back to legacy. Verified with `strace` over `wg set`
//! in both formats.

use std::io;

use crate::ifaddrs::if_index;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

// --- Constants -------------------------------------------------------------

pub const WG_GENL_NAME: &str = "wireguard";
pub const WG_GENL_VERSION: u8 = 1;

// genl commands (identical in both layouts for SET_DEVICE).
const CMD_SET_DEVICE: u8 = 1;

// YNL layout (out-of-tree modules and kernels with WireGuard built in).
// The module's own `nlmsg_type`.
const NLMSG_WIREGUARD: u16 = 4;
// The classic enum of the module: PEERS(10) with peers inside.
// NEW layout (genl with new attributes).
// LEGACY layout.
// Peer attributes (legacy).
// Peer flags (legacy).

// rtnetlink.
const RTM_NEWLINK: u16 = 16;
/// A netlink socket that closes itself when dropped.
///
/// Only one netlink socket per protocol can be bound per process (the port
/// id is the pid), so every socket has to be closed before opening the next
/// one.
pub struct Fd(pub i32);

impl Drop for Fd {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

pub const NLM_F_REQUEST: u16 = 0x001;
pub const NLM_F_DUMP: u16 = 0x300;
pub const NLM_F_ACK: u16 = 0x004;
pub const NLM_F_EXCL: u16 = 0x200;
pub const NLM_F_CREATE: u16 = 0x400;
const IFLA_IFNAME: u16 = 3;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
/// Link-type specific data (rtnetlink path of the new kernel).
#[allow(dead_code)]
const IFLA_INFO_DATA: u16 = 2;

const NLA_F_NESTED: u16 = 0x8000;

/// The netlink layout of a WireGuard kernel module.
///
/// The modules do not agree on the attribute numbers and the ones they do
/// not know are silently ignored, so the client probes them at startup.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Layout {
    /// Uses its own `nlmsg_type` instead of the generic netlink family.
    pub ynl: bool,
    pub ifname: u16,
    pub private_key: u16,
    pub listen_port: u16,
    pub peers: u16,
    pub peer_public_key: u16,
    pub peer_endpoint: u16,
    pub peer_keepalive: u16,
    pub peer_allowed_ip: u16,
    /// The pre-shared key of the peer, the same number in every module.
    pub peer_preshared_key: u16,
    /// The peer flags attribute, zero when the module has none.
    pub peer_flags: u16,
    /// The fwmark attribute of the device, zero when the module has none.
    pub fwmark: u16,
}

impl Layout {
    /// The layout of the current kernel modules: generic netlink with the
    /// current attribute numbers.
    pub const NEW: Layout = Layout {
        ynl: false,
        ifname: 2,
        private_key: 3,
        listen_port: 6,
        peers: 8,
        peer_public_key: 1,
        peer_endpoint: 4,
        peer_keepalive: 5,
        peer_allowed_ip: 9,
        peer_preshared_key: 2,
        peer_flags: 10,
        fwmark: 7,
    };

    /// The layout of the old out-of-tree modules: generic netlink with the
    /// original attribute numbers.
    pub const OLD: Layout = Layout {
        ynl: false,
        ifname: 1,
        private_key: 2,
        listen_port: 3,
        peers: 5,
        peer_public_key: 1,
        peer_endpoint: 3,
        peer_keepalive: 4,
        peer_allowed_ip: 5,
        peer_preshared_key: 2,
        peer_flags: 6,
        fwmark: 4,
    };

    /// Every layout the client knows, in the order they are probed.
    pub fn variants() -> Vec<Layout> {
        let mut out = Vec::new();
        for ynl in [false, true] {
            for dev in [
                (2u16, 3u16, 6u16, 8u16),
                (1, 2, 3, 5),
            ] {
                for peer in [
                    (1u16, 4u16, 5u16, 9u16),
                    (1, 3, 4, 5),
                    (1, 2, 3, 5),
                ] {
                    for flags in [10u16, 3, 6, 0] {
                        for fwmark in [7u16, 4, 5, 0] {
                            out.push(Layout {
                                ynl,
                                ifname: dev.0,
                                private_key: dev.1,
                                listen_port: dev.2,
                                peers: dev.3,
                                peer_public_key: peer.0,
                                peer_endpoint: peer.1,
                                peer_keepalive: peer.2,
                                peer_allowed_ip: peer.3,
                                peer_preshared_key: 2,
                                peer_flags: flags,
                                fwmark,
                            });
                        }
                    }
                }
            }
        }
        out
    }
}

/// Netlink attribute: len(u16) + type(u16) + payload padded to 4 bytes.
pub fn nlattr(ty: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + payload.len() + 3);
    v.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
    v.extend_from_slice(&ty.to_ne_bytes());
    v.extend_from_slice(payload);
    while v.len() % 4 != 0 {
        v.push(0);
    }
    v
}

/// Nested attribute (nla_type |= NLA_F_NESTED).
fn nlattr_nested(ty: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    let len = 4 + payload.len();
    v.extend_from_slice(&(len as u16).to_ne_bytes());
    v.extend_from_slice(&(ty | NLA_F_NESTED).to_ne_bytes());
    v.extend_from_slice(payload);
    while v.len() % 4 != 0 {
        v.push(0);
    }
    v
}

/// Generic netlink socket (family "wireguard").
fn open_netlink() -> io::Result<i32> {
    open_netlink_proto(libc::NETLINK_GENERIC)
}

/// Route netlink socket (rtnetlink: RTM_NEWLINK, RTM_SETLINK...).
pub fn open_netlink_route() -> io::Result<i32> {
    open_netlink_proto(libc::NETLINK_ROUTE)
}

fn open_netlink_proto(proto: libc::c_int) -> io::Result<i32> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            proto,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    if unsafe {
        libc::bind(
            fd,
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

pub fn recv_timeout(fd: i32, buf: &mut [u8], secs: u32) -> io::Result<usize> {
    let tv = libc::timeval {
        tv_sec: secs as _, // time_t: 32 bits on 32-bit musl, 64 on musl 1.2+
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const libc::timeval as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

/// Sends a message and returns the response.
/// Sends a dump request and returns the payload of every message of the
/// reply.
fn send_dump(fd: i32, msg: &[u8], seq: u32) -> io::Result<Vec<Vec<u8>>> {
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    let sent = unsafe {
        libc::sendto(
            fd,
            msg.as_ptr() as *const libc::c_void,
            msg.len(),
            0,
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut out = Vec::new();
    let mut buf = vec![0u8; 16384];
    loop {
        let n = match recv_timeout(fd, &mut buf, 2) {
            Ok(n) => n,
            // The timeout ends the dump: the kernel does not always send
            // the NLMSG_DONE message.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e),
        };
        if n < 16 {
            break;
        }
        let mtype = u16::from_ne_bytes([buf[4], buf[5]]);
        if mtype == 2 {
            // NLMSG_ERROR: the errno comes in the first 4 bytes.
            let errno = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
            if errno != 0 {
                return Err(io::Error::from_raw_os_error(-errno));
            }
            break;
        }
        if mtype == 3 {
            // NLMSG_DONE
            break;
        }
        out.push(buf[16..n].to_vec());
        if out.len() > 128 {
            break;
        }
    }
    Ok(out)
}

/// Sends a message and waits for the ACK. Returns the kernel errno if any.
fn send_and_wait(fd: i32, msg: &[u8], seq: u32) -> io::Result<i32> {
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    let sent = unsafe {
        libc::sendto(
            fd,
            msg.as_ptr() as *const libc::c_void,
            msg.len(),
            0,
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut rbuf = [0u8; 8192];
    loop {
        let n = recv_timeout(fd, &mut rbuf, 2)?;
        if n < 16 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty ACK"));
        }
        let mtype = u16::from_ne_bytes([rbuf[4], rbuf[5]]);
        if mtype == 2 {
            // NLMSG_ERROR: payload[0..4] = errno (negative on error).
            if n < 20 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "error without errno"));
            }
            let errno = i32::from_le_bytes([rbuf[16], rbuf[17], rbuf[18], rbuf[19]]);
            return Ok(if errno == 0 { 0 } else { -errno });
        }
        let rseq = u32::from_ne_bytes([rbuf[8], rbuf[9], rbuf[10], rbuf[11]]);
        if rseq == seq {
            // NLMSG_DONE or similar.
            return Ok(0);
        }
    }
}

// Global sequence to correlate ACKs.
static mut SEQ: u32 = 1;

pub fn next_seq() -> u32 {
    unsafe {
        SEQ += 1;
        SEQ
    }
}

/// Builds the genl message: nlh + genlmsghdr{cmd,version,res} + attrs.
/// Netlink message of the YNL layout: no genl header.
fn ynl_message(msg_type: u16, seq: u32, attrs: &[u8]) -> Vec<u8> {
    ynl_message_with(msg_type, seq, attrs, NLM_F_REQUEST | NLM_F_ACK)
}

/// Same, with custom flags.
fn ynl_message_with(msg_type: u16, seq: u32, attrs: &[u8], flags: u16) -> Vec<u8> {
    let mut msg = Vec::with_capacity(16 + attrs.len());
    msg.extend_from_slice(&((16 + attrs.len()) as u32).to_ne_bytes());
    msg.extend_from_slice(&msg_type.to_ne_bytes());
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(attrs);
    msg
}

fn genl_message(family_id: u16, cmd: u8, seq: u32, attrs: &[u8]) -> Vec<u8> {
    genl_message_with(family_id, cmd, seq, attrs, NLM_F_REQUEST | NLM_F_ACK)
}

/// Same, with custom flags.
fn genl_message_with(
    family_id: u16,
    cmd: u8,
    seq: u32,
    attrs: &[u8],
    flags: u16,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(4 + attrs.len());
    payload.push(cmd);
    payload.push(WG_GENL_VERSION);
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(attrs);

    let mut msg = Vec::with_capacity(16 + payload.len());
    msg.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
    msg.extend_from_slice(&family_id.to_ne_bytes());
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&payload);
    msg
}

// --- Generic netlink family discovery --------------------------------------

/// Resolves the genl family id "wireguard" (CTRL_CMD_GETFAMILY).
fn wireguard_family_id() -> io::Result<u16> {
    const CTRL_CMD_GETFAMILY: u8 = 3;
    const CTRL_ATTR_FAMILY_ID: u16 = 1;
    const CTRL_ATTR_FAMILY_NAME: u16 = 2;

    let fd = match open_netlink() {
        Ok(n) => Fd(n),
        Err(e) => {
            if std::env::var("TNB_DEBUG_NETLINK").is_ok() {
                eprintln!("GETFAMILY: open_netlink failed: {}", e);
            }
            return Err(e);
        }
    };
    // genlmsghdr of control: {cmd=CTRL_CMD_GETFAMILY, version=1, reserved=0}
    // The NUL goes INSIDE the attribute: nla_len = 4 + len(string with NUL).
    let mut name = WG_GENL_NAME.as_bytes().to_vec();
    name.push(0);
    let mut attr = Vec::new();
    attr.extend_from_slice(&((4 + name.len()) as u16).to_ne_bytes());
    attr.extend_from_slice(&CTRL_ATTR_FAMILY_NAME.to_ne_bytes());
    attr.extend_from_slice(&name);
    while attr.len() % 4 != 0 {
        attr.push(0);
    }

    let seq = next_seq();
    let mut payload = Vec::new();
    payload.push(CTRL_CMD_GETFAMILY);
    payload.push(1);
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&attr);

    let mut msg = Vec::new();
    msg.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
    msg.extend_from_slice(&0x10u16.to_ne_bytes()); // GENL_ID_CTRL
    msg.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&payload);

    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    unsafe {
        libc::sendto(
            fd.0,
            msg.as_ptr() as *const libc::c_void,
            msg.len(),
            0,
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    };

    let mut rbuf = [0u8; 8192];
    let n = match recv_timeout(fd.0, &mut rbuf, 2) {
        Ok(n) => n,
        Err(e) => {
            if std::env::var("TNB_DEBUG_NETLINK").is_ok() {
                eprintln!("GETFAMILY: recv failed: {}", e);
            }
            return Err(e);
        }
    };
    if std::env::var("TNB_DEBUG_NETLINK").is_ok() {
        eprintln!("GETFAMILY resp {} bytes: {}", n, hex(&rbuf[..n.min(120)]));
    }
    if n < 20 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "wireguard family not found",
        ));
    }
    // Response: genlmsghdr(4) + attrs.
    let mut off = 20usize;
    while off + 4 <= n {
        let alen = u16::from_ne_bytes([rbuf[off], rbuf[off + 1]]) as usize;
        let aty = u16::from_ne_bytes([rbuf[off + 2], rbuf[off + 3]]) & 0x1fff;
        if alen < 4 {
            break;
        }
        if aty == CTRL_ATTR_FAMILY_ID && alen >= 6 {
            return Ok(u16::from_le_bytes([rbuf[off + 4], rbuf[off + 5]]));
        }
        off += (alen + 3) & !3;
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "wireguard family not found",
    ))
}

// --- Public API ------------------------------------------------------------

/// Creates the WireGuard interface `ifname` via RTM_NEWLINK (works on all
/// modern kernels, including those using the legacy layout).
pub fn create_interface(ifname: &str) -> io::Result<u32> {
    // RTM_NEWLINK goes over NETLINK_ROUTE, not NETLINK_GENERIC.
    let fd = Fd(open_netlink_route()?);
    let mut attrs = Vec::new();
    // Netlink strings must be NUL terminated: with strict validation the
    // kernel SILENTLY drops the message if they are not.
    let mut name = ifname.as_bytes().to_vec();
    name.push(0);
    attrs.extend_from_slice(&nlattr(IFLA_IFNAME, &name));
    let mut linkinfo = Vec::new();
    linkinfo.extend_from_slice(&nlattr(IFLA_INFO_KIND, b"wireguard\0"));
    attrs.extend_from_slice(&nlattr_nested(IFLA_LINKINFO, &linkinfo));

    let mut payload = Vec::new();
    // ifinfomsg: family u8, pad u8, type u16 (network order), rest native.
    payload.push(libc::AF_UNSPEC as u8);
    payload.push(0);
    payload.extend_from_slice(&0u16.to_ne_bytes()); // ifi_type=0 -> ARPHRD_NONE
    payload.extend_from_slice(&0i32.to_ne_bytes()); // ifi_index
    payload.extend_from_slice(&0u32.to_ne_bytes()); // ifi_flags
    payload.extend_from_slice(&0u32.to_ne_bytes()); // ifi_change
    payload.extend_from_slice(&attrs);

    let seq = next_seq();
    let mut msg = Vec::new();
    msg.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
    msg.extend_from_slice(&RTM_NEWLINK.to_ne_bytes());
    msg.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE).to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&payload);

    if std::env::var("TNB_DEBUG_NETLINK").is_ok() {
        eprintln!("RTM_NEWLINK {} bytes: {}", msg.len(), hex(&msg));
    }
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    let sent = unsafe {
        libc::sendto(
            fd.0,
            msg.as_ptr() as *const libc::c_void,
            msg.len(),
            0,
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut rbuf = [0u8; 4096];
    let n = recv_timeout(fd.0, &mut rbuf, 2)?;
    if n < 16 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty rtnetlink response",
        ));
    }
    let mtype = u16::from_ne_bytes([rbuf[4], rbuf[5]]);
    if mtype == 2 {
        let errno = i32::from_le_bytes([rbuf[16], rbuf[17], rbuf[18], rbuf[19]]);
        if errno != 0 {
            // EEXIST: the interface already exists (client restart). It is
            // reconfigured; not an error. NOTE: in NLMSG_ERROR the errno is
            // negative.
            if errno != -(libc::EEXIST as i32) {
                return Err(io::Error::from_raw_os_error(-errno));
            }
            return Ok(0);
        }
    }
    // The RTM_NEWLINK reply carries the ifinfomsg: ifi_index is at offset 4
    // of the ifinfomsg (family u8, pad u8, type u16, index i32), i.e.
    // at offset 20 of the buffer.
    if n >= 32 {
        let idx = i32::from_ne_bytes([rbuf[20], rbuf[21], rbuf[22], rbuf[23]]);
        if idx > 0 {
            return Ok(idx as u32);
        }
    }
    Ok(0)
}



/// Searches a netlink dump for the index of the interface with this name.
/// Deletes an interface (RTM_DELLINK).
pub fn delete_interface(ifname: &str) -> io::Result<()> {
    const RTM_DELLINK: u16 = 17;
    let ifindex = if_index(ifname)?;
    let fd = Fd(open_netlink_route()?);

    let mut payload = Vec::new();
    payload.push(libc::AF_UNSPEC as u8);
    payload.push(0);
    payload.extend_from_slice(&0u16.to_ne_bytes());
    payload.extend_from_slice(&ifindex.to_ne_bytes());
    payload.extend_from_slice(&0u32.to_ne_bytes());
    payload.extend_from_slice(&0u32.to_ne_bytes());

    let seq = next_seq();
    let mut msg = Vec::new();
    msg.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
    msg.extend_from_slice(&RTM_DELLINK.to_ne_bytes());
    msg.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&payload);

    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    let sent = unsafe {
        libc::sendto(
            fd.0,
            msg.as_ptr() as *const libc::c_void,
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
    let n = recv_timeout(fd.0, &mut rbuf, 2)?;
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

/// Reads the private key of the device (if it has one).
///
/// Used to detect the layout: the module only accepts the key with the
/// attributes of its own enumeration.
pub fn device_attrs(layout: Layout, ifname: &str) -> io::Result<Vec<(u16, Vec<u8>)>> {
    let family = wireguard_family_id()?;
    let fd = Fd(open_netlink()?);
    let seq = next_seq();
    let mut attrs = Vec::new();
    attrs.extend_from_slice(&nlattr(layout.ifname, &nul_str(ifname)));
    // The module only answers to dump requests.
    let msg = if layout.ynl {
        ynl_message_with(NLMSG_WIREGUARD, seq, &attrs, NLM_F_REQUEST | NLM_F_DUMP)
    } else {
        genl_message_with(family, 0, seq, &attrs, NLM_F_REQUEST | NLM_F_DUMP)
    };
    for reply in send_dump(fd.0, &msg, seq)? {
        // The generic netlink replies with a 4 byte header before the
        // attributes.
        let body = if layout.ynl {
            reply
        } else if reply.len() >= 4 {
            reply[4..].to_vec()
        } else {
            reply
        };
        let parsed = parse_attrs(&body);
        // The dump returns every device: pick ours.
        if parsed.iter().any(|(_, v)| {
            v.len() == ifname.len() + 1
                && &v[..ifname.len()] == ifname.as_bytes()
                && v[ifname.len()] == 0
        }) {
            return Ok(parsed);
        }
    }
    Ok(Vec::new())
}

/// Reads the private key of the device (if it has one).
pub fn device_private_key(layout: Layout, ifname: &str) -> io::Result<Option<[u8; 32]>> {
    for (ty, val) in device_attrs(layout, ifname)? {
        if ty == layout.private_key && val.len() >= 32 {
            let mut key = [0u8; 32];
            key.copy_from_slice(&val[..32]);
            return Ok(Some(key));
        }
    }
    Ok(None)
}

/// Detects the netlink layout supported by the kernel.
///
/// Tries the new one (IFNAME=2) and, if the kernel responds with an error,
/// falls back to legacy (IFNAME=1). A legacy kernel interprets 2 as IFINDEX
/// (u32) and rejects a string.
/// Splits a buffer of netlink attributes.
fn parse_attrs(buf: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= buf.len() {
        let len = u16::from_ne_bytes([buf[off], buf[off + 1]]) as usize;
        let ty = u16::from_ne_bytes([buf[off + 2], buf[off + 3]]);
        if len < 4 || off + len > buf.len() {
            break;
        }
        out.push((ty & 0x3fff, buf[off + 4..off + len].to_vec()));
        off += len + ((4 - len % 4) % 4);
    }
    out
}

/// Reads the peers of the device and returns their attributes.
pub fn device_peers(layout: Layout, ifname: &str) -> io::Result<Vec<Vec<(u16, Vec<u8>)>>> {
    let mut peers = Vec::new();
    for (ty, val) in device_attrs(layout, ifname)? {
        if ty != layout.peers {
            continue;
        }
        for (_, peer) in parse_attrs(&val) {
            peers.push(parse_attrs(&peer));
        }
    }
    Ok(peers)
}

/// Detects the netlink layout of the kernel module.
///
/// The modules disagree on the attribute numbers and the ones they do not
/// know are silently ignored, so the probe sets the private key, reads it
/// back, adds a throwaway peer and checks that it shows up with its
/// endpoint.
pub fn detect_layout(
    ifname: &str,
    priv_key: &[u8; 32],
    listen_port: u16,
) -> io::Result<Layout> {
    let probe_key = [7u8; 32];
    let probe = Peer {
        preshared_key: None,
        public_key: probe_key,
        allowed_ips: vec![AllowedIp::host(IpAddr::V4(std::net::Ipv4Addr::new(
            10, 99, 99, 99,
        )))],
        endpoint: Some(std::net::SocketAddr::from(([10, 99, 99, 99], 51820))),
        keepalive: 25,
    };
    for layout in Layout::variants() {
        // The kernel rejects a listen port of zero, so the probe uses the
        // real one.
        if set_device(layout, ifname, priv_key, listen_port).is_err() {
            continue;
        }
        // The device does not report the private key, but the listen port
        // shares its enumeration with it, so checking the port validates
        // the whole device layout.
        let port_ok = device_attrs(layout, ifname)
            .map(|attrs| {
                attrs.iter().any(|(t, v)| {
                    *t == layout.listen_port && v.len() == 2 && v == &listen_port.to_le_bytes()
                })
            })
            .unwrap_or(false);
        if !port_ok {
            continue;
        }
        if set_peers(layout, ifname, std::slice::from_ref(&probe)).is_err() {
            continue;
        }
        let peers = match device_peers(layout, ifname) {
            Ok(p) => p,
            Err(_) => continue,
        };
        let found = peers.iter().any(|attrs| {
            let has_key = attrs
                .iter()
                .any(|(t, v)| *t == layout.peer_public_key && v.len() == 32 && v == &probe_key);
            let has_endpoint = attrs
                .iter()
                .any(|(t, v)| *t == layout.peer_endpoint && v.len() >= 16);
            let has_keepalive = attrs
                .iter()
                .any(|(t, v)| *t == layout.peer_keepalive && v.len() == 2);
            let has_allowed = attrs
                .iter()
                .any(|(t, v)| *t == layout.peer_allowed_ip && !v.is_empty());
            has_key && has_endpoint && has_keepalive && has_allowed
        });
        if !found {
            continue;
        }
        // The probe peer is not needed anymore: an empty list of allowed
        // addresses removes it from the device.
        let _ = set_peers(
            layout,
            ifname,
            &[Peer {
                preshared_key: None,
                public_key: probe_key,
                allowed_ips: Vec::new(),
                endpoint: None,
                keepalive: 0,
            }],
        );
        return Ok(layout);
    }
    Ok(Layout::OLD)
}

/// Configures the interface: private key and listen port.
pub fn set_device(
    layout: Layout,
    ifname: &str,
    priv_key: &[u8; 32],
    listen_port: u16,
) -> io::Result<()> {
    let family = wireguard_family_id()?;
    let fd = Fd(open_netlink()?);

    let mut attrs = Vec::new();
    attrs.extend_from_slice(&nlattr(layout.ifname, &nul_str(ifname)));
    attrs.extend_from_slice(&nlattr(layout.private_key, priv_key));
    attrs.extend_from_slice(&nlattr(layout.listen_port, &listen_port.to_le_bytes()));

    let seq = next_seq();
    let msg = if layout.ynl {
        ynl_message(NLMSG_WIREGUARD, seq, &attrs)
    } else {
        genl_message(family, CMD_SET_DEVICE, seq, &attrs)
    };
    match send_and_wait(fd.0, &msg, seq) {
        Ok(0) => Ok(()),
        Ok(e) => Err(io::Error::from_raw_os_error(e)),
        Err(e) => Err(e),
    }
}

/// An address that a peer is allowed to use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllowedIp {
    /// The address of the network.
    pub addr: IpAddr,
    /// The length of the prefix.
    pub prefix: u8,
}

impl AllowedIp {
    /// Builds an allowed IP from the "address/prefix" notation.
    pub fn parse(text: &str) -> Option<AllowedIp> {
        let (addr, prefix) = match text.split_once('/') {
            Some((a, p)) => (a, p.parse().ok()?),
            None => (text, 32),
        };
        let addr: IpAddr = addr.parse().ok()?;
        let prefix = match addr {
            IpAddr::V4(_) => prefix.min(32),
            IpAddr::V6(_) => prefix.min(128),
        };
        Some(AllowedIp { addr, prefix })
    }

    /// Builds a single host allowed IP.
    pub fn host(addr: IpAddr) -> AllowedIp {
        let prefix = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        AllowedIp { addr, prefix }
    }
}

/// Sets the fwmark of the interface.
///
/// The packets that the kernel sends through the interface carry the mark,
/// so the rule that points to the table of the exit node does not catch
/// them: the tunnel would send the traffic of the tunnel through itself.
pub fn set_fwmark(layout: Layout, ifname: &str, mark: u32) -> io::Result<()> {
    if layout.fwmark == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the module has no fwmark attribute",
        ));
    }
    let family = wireguard_family_id()?;
    let fd = Fd(open_netlink()?);

    let mut attrs = Vec::new();
    attrs.extend_from_slice(&nlattr(layout.ifname, &nul_str(ifname)));
    attrs.extend_from_slice(&nlattr(layout.fwmark, &mark.to_ne_bytes()));

    let seq = next_seq();
    let msg = if layout.ynl {
        ynl_message(NLMSG_WIREGUARD, seq, &attrs)
    } else {
        genl_message(family, CMD_SET_DEVICE, seq, &attrs)
    };
    match send_and_wait(fd.0, &msg, seq) {
        Ok(0) => Ok(()),
        Ok(e) => Err(io::Error::from_raw_os_error(e)),
        Err(e) => Err(e),
    }
}

/// A remote peer from the network map.
pub struct Peer {
    pub public_key: [u8; 32],
    pub allowed_ips: Vec<AllowedIp>,
    pub endpoint: Option<SocketAddr>,
    pub keepalive: u16,
    /// The pre-shared key of the peer, the one of Rosenpass.
    pub preshared_key: Option<[u8; 32]>,
}

/// Configures the peers of the interface.
pub fn set_peers(layout: Layout, ifname: &str, peers: &[Peer]) -> io::Result<()> {
    let family = wireguard_family_id()?;
    let fd = Fd(open_netlink()?);

    let result = (|| -> io::Result<()> {
        // The peers go in the PEERS attribute, each one in a nested
        // attribute of type 0.
        let mut peers_attr = Vec::new();
        for p in peers {
            let mut one = Vec::new();
            one.extend_from_slice(&nlattr(layout.peer_public_key, &p.public_key));
            if let Some(ep) = p.endpoint {
                one.extend_from_slice(&nlattr(layout.peer_endpoint, &encode_endpoint(ep)));
            }
            if p.keepalive > 0 {
                one.extend_from_slice(&nlattr(
                    layout.peer_keepalive,
                    &p.keepalive.to_le_bytes(),
                ));
            }
            // The pre-shared key of Rosenpass: without it the handshake of
            // the kernel does not match the one of the peer.
            if let Some(psk) = p.preshared_key {
                one.extend_from_slice(&nlattr(layout.peer_preshared_key, &psk));
            }
            if layout.peer_flags != 0 {
                // FLAGS: REPLACE_ALLOWEDIPS
                one.extend_from_slice(&nlattr(layout.peer_flags, &2u32.to_le_bytes()));
            }
            // ALLOWED IP: each one with FAMILY(1), ADDRESS(2), MASK(3).
            let mut ai = Vec::new();
            for ip in &p.allowed_ips {
                let mut one_ai = Vec::new();
                match ip.addr {
                    IpAddr::V4(v4) => {
                        one_ai.extend_from_slice(&nlattr(1, &2u16.to_le_bytes()));
                        one_ai.extend_from_slice(&nlattr(2, &v4.octets()));
                        one_ai.extend_from_slice(&nlattr(3, &[ip.prefix]));
                    }
                    IpAddr::V6(v6) => {
                        one_ai.extend_from_slice(&nlattr(1, &10u16.to_le_bytes()));
                        one_ai.extend_from_slice(&nlattr(2, &v6.octets()));
                        one_ai.extend_from_slice(&nlattr(3, &[ip.prefix]));
                    }
                }
                ai.extend_from_slice(&nlattr_nested(0, &one_ai));
            }
            one.extend_from_slice(&nlattr_nested(layout.peer_allowed_ip, &ai));
            peers_attr.extend_from_slice(&nlattr_nested(0, &one));
        }
        let mut attrs = Vec::new();
        attrs.extend_from_slice(&nlattr(layout.ifname, &nul_str(ifname)));
        attrs.extend_from_slice(&nlattr_nested(layout.peers, &peers_attr));
        let seq = next_seq();
        let msg = if layout.ynl {
            ynl_message(NLMSG_WIREGUARD, seq, &attrs)
        } else {
            genl_message(family, CMD_SET_DEVICE, seq, &attrs)
        };
        match send_and_wait(fd.0, &msg, seq)? {
            0 => Ok(()),
            e => Err(io::Error::from_raw_os_error(e)),
        }
    })();
    result
}

/// Encodes an endpoint as a `sockaddr_in`/`sockaddr_in6`.
///
/// NOTE: in `sockaddr_in` the family is in HOST byte order (only the port is
/// in network order). Using the wrong one makes the kernel silently ignore
/// the endpoint.
fn encode_endpoint(ep: SocketAddr) -> Vec<u8> {
    let mut v = Vec::with_capacity(20);
    match ep.ip() {
        IpAddr::V4(v4) => {
            v.extend_from_slice(&2u16.to_ne_bytes()); // AF_INET
            v.extend_from_slice(&ep.port().to_be_bytes());
            v.extend_from_slice(&v4.octets());
            v.extend_from_slice(&[0u8; 8]);
        }
        IpAddr::V6(v6) => {
            v.extend_from_slice(&10u16.to_ne_bytes()); // AF_INET6
            v.extend_from_slice(&ep.port().to_be_bytes());
            v.extend_from_slice(&v6.octets());
        }
    }
    v
}

/// Lists the IPs of the interface (for diagnostics).
pub fn interface_ips(ifname: &str) -> io::Result<Vec<IpAddr>> {
    // Minimal implementation: left for the routing phase.
    let _ = ifname;
    Ok(Vec::new())
}

/// Converts an IP into octets + prefix (utility).
pub fn ip_to_cidr(ip: IpAddr) -> Vec<u8> {
    let mut v = Vec::new();
    match ip {
        IpAddr::V4(v4) => {
            v.extend_from_slice(&v4.octets());
            v.push(32);
        }
        IpAddr::V6(v6) => {
            v.extend_from_slice(&v6.octets());
            v.push(128);
        }
    }
    v
}

/// NUL-terminated netlink string.
fn nul_str(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

/// Hex dump for debugging.
fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Public IP utilities.
pub fn parse_ip(s: &str) -> Option<IpAddr> {
    s.parse::<IpAddr>().ok()
}

// Policy rules (FIB rules): the exit node uses an inverted fwmark rule.
// They are sent through netlink directly, because busybox `ip` (alpine,
// openwrt) cannot express the inverted match (`not fwmark`).
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FR_ACT_TO_TBL: u8 = 1;
const FIB_RULE_INVERT: u32 = 2;
/// AF_INET of the rule and the route families.
const AF_INET_RULE: u8 = 2;

/// Builds an RTM_NEW/DELRULE message: nlmsghdr + fib_rule_hdr + attributes.
///
/// The action is FR_ACT_TO_TBL (route through the table). The selectors are
/// empty, so every packet matches: the caller inverts the meaning with
/// `FIB_RULE_INVERT` to make it "not fwmark <mark>".
fn rule_message(
    kind: u16,
    flags: u16,
    seq: u32,
    mark: u32,
    table: u32,
    priority: u32,
    invert: bool,
) -> Vec<u8> {
    // fib_rule_hdr: family, dst_len, src_len, tos, table, res1, res2, action.
    let mut hdr = [0u8; 12];
    hdr[0] = AF_INET_RULE;
    hdr[4] = table as u8;
    hdr[7] = FR_ACT_TO_TBL;
    let rule_flags = if invert { FIB_RULE_INVERT } else { 0 };
    hdr[8..12].copy_from_slice(&rule_flags.to_ne_bytes());

    let mut attrs = Vec::new();
    attrs.extend_from_slice(&nlattr(FRA_PRIORITY, &priority.to_ne_bytes()));
    attrs.extend_from_slice(&nlattr(FRA_FWMARK, &mark.to_ne_bytes()));
    attrs.extend_from_slice(&nlattr(FRA_FWMASK, &u32::MAX.to_ne_bytes()));
    attrs.extend_from_slice(&nlattr(FRA_TABLE, &table.to_ne_bytes()));

    let len = (16 + hdr.len() + attrs.len()) as u32;
    let mut m = Vec::with_capacity(len as usize);
    m.extend_from_slice(&len.to_ne_bytes());
    m.extend_from_slice(&kind.to_ne_bytes());
    m.extend_from_slice(&flags.to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    m.extend_from_slice(&hdr);
    m.extend_from_slice(&attrs);
    m
}

/// Installs the rule of the exit node: every packet that does not carry the
/// mark looks the route table up (`not fwmark <mark> lookup <table>`).
pub fn add_policy_rule(mark: u32, table: u32, priority: u32) -> io::Result<()> {
    let fd = Fd(open_netlink_route()?);
    let seq = next_seq();
    let msg = rule_message(
        RTM_NEWRULE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
        mark,
        table,
        priority,
        true,
    );
    match send_and_wait(fd.0, &msg, seq) {
        Ok(0) => Ok(()),
        Ok(e) => Err(io::Error::from_raw_os_error(e)),
        Err(e) => Err(e),
    }
}

/// Removes the rule of the exit node. A missing rule is not an error: the
/// cleanup runs even when nothing was installed.
pub fn del_policy_rule(mark: u32, table: u32, priority: u32) -> io::Result<()> {
    let fd = Fd(open_netlink_route()?);
    let seq = next_seq();
    let msg = rule_message(
        RTM_DELRULE,
        NLM_F_REQUEST | NLM_F_ACK,
        seq,
        mark,
        table,
        priority,
        true,
    );
    match send_and_wait(fd.0, &msg, seq) {
        Ok(0) | Ok(2) => Ok(()), // 2 = ENOENT
        Ok(e) => Err(io::Error::from_raw_os_error(e)),
        Err(e) => Err(e),
    }
}

/// Placeholders to avoid warnings from unused imports in partial builds.
#[allow(dead_code)]
fn _unused(_: Ipv4Addr, _: Ipv6Addr) {}