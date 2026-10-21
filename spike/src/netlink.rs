//! Netlink: creación de la interfaz WireGuard y configuración de peers.
//!
//! En Linux el cliente NO implementa WireGuard: configura la interfaz por
//! netlink y el kernel se encarga de la criptografía. Eso es lo que permite
//! que el binario quepa en 1 MB.
//!
//! ## Dos layouts de netlink coexisten
//!
//! * **Nuevo** (kernels 6.12+ con el módulo wireguard actualizado, y el
//!   uapi "YNL" actual de `/usr/include/linux/wireguard.h`):
//!   - interfaz: `RTM_NEWLINK` con `IFLA_INFO_KIND="wireguard"`
//!   - config: genl `WG_CMD_SET_DEVICE(1)` con `WGDEVICE_A_IFNAME(2)`,
//!     `WGDEVICE_A_PRIVATE_KEY(3)`, `WGDEVICE_A_LISTEN_PORT(6)` y
//!     `WGDEVICE_A_PEERS(8)` anidado.
//! * **Legacy** (kernels <= 6.x, OpenWrt 22.03/23.05 con 5.15, etc.):
//!   - interfaz: genl `WG_CMD_I_DEVICE(0)` o `RTM_NEWLINK`
//!   - config: genl `WG_CMD_SET_DEVICE(1)` con `WGDEVICE_A_IFNAME(1)`,
//!     `WGDEVICE_A_PRIVATE_KEY(4)`, `WGDEVICE_A_LISTEN_PORT(5)`, y los peers
//!     en `WG_CMD_SET_PEER(2)` con `WGPEER_A_PUBLIC_KEY(1)`,
//!     `WGPEER_A_ENDPOINT(3)`, `WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL(4)`,
//!     `WGPEER_A_ALLOWED_IP(5)`.
//!
//! El layout se detecta en runtime probando el nuevo y, si el kernel
//! responde EINVAL, se cae al legacy. Verificado con `strace` sobre `wg set`
//! en ambos formatos.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

// --- Constantes -------------------------------------------------------------

pub const WG_GENL_NAME: &str = "wireguard";
pub const WG_GENL_VERSION: u8 = 1;

// Comandos genl (idénticos en ambos layouts para SET_DEVICE).
const CMD_SET_DEVICE: u8 = 1;
const CMD_SET_PEER: u8 = 2;

// Layout NUEVO.
const NEW_IFNAME: u16 = 2;
const NEW_PRIVATE_KEY: u16 = 3;
const NEW_LISTEN_PORT: u16 = 6;
const NEW_PEERS: u16 = 8;
// Layout LEGACY.
const OLD_IFNAME: u16 = 1;
const OLD_PRIVATE_KEY: u16 = 4;
const OLD_LISTEN_PORT: u16 = 5;
// Atributos de peer (legacy).
const OLD_PEER_PUBLIC_KEY: u16 = 1;
const OLD_PEER_ENDPOINT: u16 = 3;
const OLD_PEER_KEEPALIVE: u16 = 4;
const OLD_PEER_ALLOWED_IP: u16 = 5;
const OLD_PEER_FLAGS: u16 = 6;
// Flags de peer (legacy).
const OLD_PEER_F_REPLACE_ALLOWEDIPS: u32 = 4;

// rtnetlink.
const RTM_NEWLINK: u16 = 16;
const NLM_F_REQUEST: u16 = 0x001;
const NLM_F_ACK: u16 = 0x004;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const IFLA_IFNAME: u16 = 3;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
/// Datos especificos del tipo de enlace (ruta rtnetlink del kernel nuevo).
#[allow(dead_code)]
const IFLA_INFO_DATA: u16 = 2;

const NLA_F_NESTED: u16 = 0x8000;

/// Layout de netlink soportado por el kernel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Layout {
    New,
    Legacy,
}

// --- Utilidades netlink -----------------------------------------------------

/// Atributo netlink: len(u16) + type(u16) + payload con padding a 4 bytes.
fn nlattr(ty: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + payload.len() + 3);
    v.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
    v.extend_from_slice(&ty.to_ne_bytes());
    v.extend_from_slice(payload);
    while v.len() % 4 != 0 {
        v.push(0);
    }
    v
}

/// Atributo anidado (nla_type |= NLA_F_NESTED).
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

/// Socket netlink genérico (familia "wireguard").
fn open_netlink() -> io::Result<i32> {
    open_netlink_proto(libc::NETLINK_GENERIC)
}

/// Socket netlink de rutas (rtnetlink: RTM_NEWLINK, RTM_SETLINK...).
fn open_netlink_route() -> io::Result<i32> {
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
        unsafe { libc::close(fd) };
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn recv_timeout(fd: i32, buf: &mut [u8], secs: u32) -> io::Result<usize> {
    let tv = libc::timeval {
        tv_sec: secs as _, // time_t: 32 bits en musl 32-bit, 64 en musl 1.2+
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

/// Envía un mensaje y espera el ACK. Devuelve el errno del kernel si lo hay.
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
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "ACK vacio"));
        }
        let mtype = u16::from_ne_bytes([rbuf[4], rbuf[5]]);
        if mtype == 2 {
            // NLMSG_ERROR: payload[0..4] = errno (negativo si error).
            if n < 20 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "error sin errno"));
            }
            let errno = i32::from_le_bytes([rbuf[16], rbuf[17], rbuf[18], rbuf[19]]);
            return Ok(if errno == 0 { 0 } else { -errno });
        }
        let rseq = u32::from_ne_bytes([rbuf[8], rbuf[9], rbuf[10], rbuf[11]]);
        if rseq == seq {
            // NLMSG_DONE o similar.
            return Ok(0);
        }
    }
}

// Secuencia global para correlacionar ACKs.
static mut SEQ: u32 = 1;

fn next_seq() -> u32 {
    unsafe {
        SEQ += 1;
        SEQ
    }
}

/// Construye el mensaje genl: nlh + genlmsghdr{cmd,version,res} + attrs.
fn genl_message(family_id: u16, cmd: u8, seq: u32, attrs: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(4 + attrs.len());
    payload.push(cmd);
    payload.push(WG_GENL_VERSION);
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(attrs);

    let mut msg = Vec::with_capacity(16 + payload.len());
    msg.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
    msg.extend_from_slice(&family_id.to_ne_bytes());
    msg.extend_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&payload);
    msg
}

// --- Descubrimiento de la familia genl --------------------------------------

/// Resuelve el id de la familia genl "wireguard" (CTRL_CMD_GETFAMILY).
fn wireguard_family_id() -> io::Result<u16> {
    const CTRL_CMD_GETFAMILY: u8 = 3;
    const CTRL_ATTR_FAMILY_ID: u16 = 1;
    const CTRL_ATTR_FAMILY_NAME: u16 = 2;

    let fd = match open_netlink() {
        Ok(fd) => fd,
        Err(e) => {
            if std::env::var("TNB_DEBUG_NETLINK").is_ok() {
                eprintln!("GETFAMILY: open_netlink fallo: {}", e);
            }
            return Err(e);
        }
    };
    // genlmsghdr del control: {cmd=CTRL_CMD_GETFAMILY, version=1, reserved=0}
    // El NUL va DENTRO del atributo: nla_len = 4 + len(cadena con NUL).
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
            fd,
            msg.as_ptr() as *const libc::c_void,
            msg.len(),
            0,
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    };

    let mut rbuf = [0u8; 8192];
    let n = match recv_timeout(fd, &mut rbuf, 2) {
        Ok(n) => n,
        Err(e) => {
            if std::env::var("TNB_DEBUG_NETLINK").is_ok() {
                eprintln!("GETFAMILY: recv fallo: {}", e);
            }
            unsafe { libc::close(fd) };
            return Err(e);
        }
    };
    if std::env::var("TNB_DEBUG_NETLINK").is_ok() {
        eprintln!("GETFAMILY resp {} bytes: {}", n, hex(&rbuf[..n.min(120)]));
    }
    unsafe { libc::close(fd) };
    if n < 20 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "familia wireguard no encontrada",
        ));
    }
    // Respuesta: genlmsghdr(4) + attrs.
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
        "familia wireguard no encontrada",
    ))
}

// --- API pública ------------------------------------------------------------

/// Crea la interfaz WireGuard `ifname` vía RTM_NEWLINK (funciona en todos
/// los kernels modernos, incluidos los que usan el layout legacy).
pub fn create_interface(ifname: &str) -> io::Result<u32> {
    // RTM_NEWLINK va por NETLINK_ROUTE, no por NETLINK_GENERIC.
    let fd = open_netlink_route()?;
    let mut attrs = Vec::new();
    // Los strings netlink deben ir terminados en NUL: con validacion estricta
    // el kernel DESCARTA el mensaje en silencio si no lo estan.
    let mut name = ifname.as_bytes().to_vec();
    name.push(0);
    attrs.extend_from_slice(&nlattr(IFLA_IFNAME, &name));
    let mut linkinfo = Vec::new();
    linkinfo.extend_from_slice(&nlattr(IFLA_INFO_KIND, b"wireguard\0"));
    attrs.extend_from_slice(&nlattr_nested(IFLA_LINKINFO, &linkinfo));

    let mut payload = Vec::new();
    // ifinfomsg: familia u8, pad u8, tipo u16 (network order), resto nativo.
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
            fd,
            msg.as_ptr() as *const libc::c_void,
            msg.len(),
            0,
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    };
    if sent < 0 {
        unsafe { libc::close(fd) };
        return Err(io::Error::last_os_error());
    }
    let mut rbuf = [0u8; 4096];
    let n = recv_timeout(fd, &mut rbuf, 2)?;
    unsafe { libc::close(fd) };
    if n < 16 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "respuesta rtnetlink vacia",
        ));
    }
    let mtype = u16::from_ne_bytes([rbuf[4], rbuf[5]]);
    if mtype == 2 {
        let errno = i32::from_le_bytes([rbuf[16], rbuf[17], rbuf[18], rbuf[19]]);
        if errno != 0 {
            // EEXIST: la interfaz ya existe (rearranque del cliente). Se
            // reconfigura; no es un error. OJO: en NLMSG_ERROR el errno va
            // en negativo.
            if errno != -(libc::EEXIST as i32) {
                return Err(io::Error::from_raw_os_error(-errno));
            }
            return Ok(0);
        }
    }
    // La respuesta RTM_NEWLINK lleva el ifinfomsg: el ifindex esta en el
    // campo ifi_index (offset 8 dentro del ifinfomsg, o sea 16+8 en el buffer).
    if n >= 32 {
        let idx = i32::from_ne_bytes([rbuf[24], rbuf[25], rbuf[26], rbuf[27]]);
        if idx > 0 {
            return Ok(idx as u32);
        }
    }
    Ok(0)
}

/// Detecta el layout de netlink que soporta el kernel.
///
/// Prueba el nuevo (IFNAME=2) y, si el kernel responde error, cae al legacy
/// (IFNAME=1). Un kernel legacy interpreta el 2 como IFINDEX (u32) y rechaza
/// una cadena.
pub fn detect_layout(ifname: &str) -> io::Result<Layout> {
    let family = wireguard_family_id()?;
    let fd = open_netlink()?;

    let probe_new = |fd: i32| -> io::Result<i32> {
        let mut attrs = Vec::new();
        attrs.extend_from_slice(&nlattr(NEW_IFNAME, &nul_str(ifname)));
        let seq = next_seq();
        let msg = genl_message(family, CMD_SET_DEVICE, seq, &attrs);
        send_and_wait(fd, &msg, seq)
    };
    let probe_old = |fd: i32| -> io::Result<i32> {
        let mut attrs = Vec::new();
        attrs.extend_from_slice(&nlattr(OLD_IFNAME, &nul_str(ifname)));
        let seq = next_seq();
        let msg = genl_message(family, CMD_SET_DEVICE, seq, &attrs);
        send_and_wait(fd, &msg, seq)
    };

    let res = match probe_new(fd) {
        Ok(0) => Ok(Layout::New),
        Ok(_) => probe_old(fd).map(|_| Layout::Legacy),
        Err(e) => Err(e),
    };
    unsafe { libc::close(fd) };
    res
}

/// Configura la interfaz: clave privada y puerto de escucha.
pub fn set_device(
    layout: Layout,
    ifname: &str,
    priv_key: &[u8; 32],
    listen_port: u16,
) -> io::Result<()> {
    let family = wireguard_family_id()?;
    let fd = open_netlink()?;

    let mut attrs = Vec::new();
    match layout {
        Layout::New => {
            attrs.extend_from_slice(&nlattr(NEW_IFNAME, &nul_str(ifname)));
            attrs.extend_from_slice(&nlattr(NEW_PRIVATE_KEY, priv_key));
            attrs.extend_from_slice(&nlattr(NEW_LISTEN_PORT, &listen_port.to_le_bytes()));
        }
        Layout::Legacy => {
            attrs.extend_from_slice(&nlattr(OLD_IFNAME, &nul_str(ifname)));
            attrs.extend_from_slice(&nlattr(OLD_PRIVATE_KEY, priv_key));
            attrs.extend_from_slice(&nlattr(OLD_LISTEN_PORT, &listen_port.to_le_bytes()));
        }
    }

    let seq = next_seq();
    let msg = genl_message(family, CMD_SET_DEVICE, seq, &attrs);
    let r = send_and_wait(fd, &msg, seq);
    unsafe { libc::close(fd) };
    match r {
        Ok(0) => Ok(()),
        Ok(e) => Err(io::Error::from_raw_os_error(e)),
        Err(e) => Err(e),
    }
}

/// Un peer remoto del network map.
pub struct Peer {
    pub public_key: [u8; 32],
    pub allowed_ips: Vec<IpAddr>,
    pub endpoint: Option<SocketAddr>,
    pub keepalive: u16,
}

/// Configura los peers de la interfaz.
pub fn set_peers(layout: Layout, ifname: &str, peers: &[Peer]) -> io::Result<()> {
    let family = wireguard_family_id()?;
    let fd = open_netlink()?;

    let result = (|| -> io::Result<()> {
        match layout {
            Layout::New => {
                // PEERS (8) anidado, cada peer en un attr anidado tipo 0.
                let mut peers_attr = Vec::new();
                for p in peers {
                    let mut one = Vec::new();
                    one.extend_from_slice(&nlattr(1, &p.public_key)); // WGPEER_A_PUBLIC_KEY
                    if let Some(ep) = p.endpoint {
                        one.extend_from_slice(&nlattr(4, &encode_endpoint(ep))); // ENDPOINT
                    }
                    if p.keepalive > 0 {
                        one.extend_from_slice(&nlattr(5, &p.keepalive.to_le_bytes()));
                    }
                    // FLAGS=3: REPLACE_ALLOWEDIPS(2)
                    one.extend_from_slice(&nlattr(3, &2u32.to_le_bytes()));
                    // ALLOWEDIPS(9) anidado: cada allowed ip con
                    // FAMILY(1)=AF_INET/AF_INET6, IPADDR(2), CIDR_MASK(3).
                    let mut ai = Vec::new();
                    for ip in &p.allowed_ips {
                        let mut one_ai = Vec::new();
                        match ip {
                            IpAddr::V4(v4) => {
                                one_ai.extend_from_slice(&nlattr(1, &2u16.to_le_bytes()));
                                one_ai.extend_from_slice(&nlattr(2, &v4.octets()));
                                one_ai.extend_from_slice(&nlattr(3, &[32]));
                            }
                            IpAddr::V6(v6) => {
                                one_ai.extend_from_slice(&nlattr(1, &10u16.to_le_bytes()));
                                one_ai.extend_from_slice(&nlattr(2, &v6.octets()));
                                one_ai.extend_from_slice(&nlattr(3, &[128]));
                            }
                        }
                        ai.extend_from_slice(&nlattr_nested(0, &one_ai));
                    }
                    one.extend_from_slice(&nlattr_nested(9, &ai));
                    peers_attr.extend_from_slice(&nlattr_nested(0, &one));
                }
                let mut attrs = Vec::new();
                attrs.extend_from_slice(&nlattr(NEW_IFNAME, &nul_str(ifname)));
                attrs.extend_from_slice(&nlattr_nested(NEW_PEERS, &peers_attr));
                let seq = next_seq();
                        let msg = genl_message(family, CMD_SET_DEVICE, seq, &attrs);
                match send_and_wait(fd, &msg, seq)? {
                    0 => Ok(()),
                    e => Err(io::Error::from_raw_os_error(e)),
                }
            }
            Layout::Legacy => {
                // Cada peer va en su propio WG_CMD_SET_PEER.
                for p in peers {
                    let mut one = Vec::new();
                    one.extend_from_slice(&nlattr(OLD_PEER_PUBLIC_KEY, &p.public_key));
                    if let Some(ep) = p.endpoint {
                        one.extend_from_slice(&nlattr(OLD_PEER_ENDPOINT, &encode_endpoint(ep)));
                    }
                    if p.keepalive > 0 {
                        one.extend_from_slice(&nlattr(
                            OLD_PEER_KEEPALIVE,
                            &p.keepalive.to_le_bytes(),
                        ));
                    }
                    // FLAGS: REPLACE_ALLOWEDIPS
                    one.extend_from_slice(&nlattr(
                        OLD_PEER_FLAGS,
                        &OLD_PEER_F_REPLACE_ALLOWEDIPS.to_le_bytes(),
                    ));
                    for ip in &p.allowed_ips {
                        let mut cidr = Vec::new();
                        match ip {
                            IpAddr::V4(v4) => {
                                cidr.extend_from_slice(&v4.octets());
                                cidr.push(32);
                            }
                            IpAddr::V6(v6) => {
                                cidr.extend_from_slice(&v6.octets());
                                cidr.push(128);
                            }
                        }
                        one.extend_from_slice(&nlattr(OLD_PEER_ALLOWED_IP, &cidr));
                    }
                    let mut attrs = Vec::new();
                    attrs.extend_from_slice(&nlattr(OLD_IFNAME, &nul_str(ifname)));
                    attrs.extend_from_slice(&nlattr_nested(0, &one));
                    let seq = next_seq();
                                let msg = genl_message(family, CMD_SET_PEER, seq, &attrs);
                    match send_and_wait(fd, &msg, seq)? {
                        0 => Ok(()),
                        e => Err(io::Error::from_raw_os_error(e)),
                    }?;
                }
                Ok(())
            }
        }
    })();

    unsafe { libc::close(fd) };
    result
}

/// Codifica un endpoint estilo sockaddr: family(u16 BE) + port(u16 BE) + addr.
fn encode_endpoint(ep: SocketAddr) -> Vec<u8> {
    let mut v = Vec::with_capacity(20);
    match ep.ip() {
        IpAddr::V4(v4) => {
            v.extend_from_slice(&2u16.to_be_bytes()); // AF_INET
            v.extend_from_slice(&ep.port().to_be_bytes());
            v.extend_from_slice(&v4.octets());
            v.extend_from_slice(&[0u8; 8]);
        }
        IpAddr::V6(v6) => {
            v.extend_from_slice(&10u16.to_be_bytes()); // AF_INET6
            v.extend_from_slice(&ep.port().to_be_bytes());
            v.extend_from_slice(&v6.octets());
        }
    }
    v
}

/// Lista las IPs de la interfaz (para diagnóstico).
pub fn interface_ips(ifname: &str) -> io::Result<Vec<IpAddr>> {
    // Implementación mínima: se deja para la fase de rutas.
    let _ = ifname;
    Ok(Vec::new())
}

/// Convierte una IP en octetos + prefijo (utilidad).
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

/// String netlink terminado en NUL.
fn nul_str(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

/// Volcado hex para depuración.
fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Utilidades de IP pública.
pub fn parse_ip(s: &str) -> Option<IpAddr> {
    s.parse::<IpAddr>().ok()
}

/// Placeholders para evitar warnings de imports no usados en builds parciales.
#[allow(dead_code)]
fn _unused(_: Ipv4Addr, _: Ipv6Addr) {}
