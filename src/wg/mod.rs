//! The tunnel of the client, in the module of the kernel or in userspace.
//!
//! The module of the kernel is the best: it is faster and the system
//! takes care of the routing. The devices that do not have it (an old
//! router, for example) need the tunnel in userspace, so the client keeps
//! both and picks the one the device can use.
//!
//! In userspace the socket of the ICE is the transport of the tunnel: the
//! traffic of the peers leaves with the same address the connectivity
//! checks announced, which is what the peers expect behind a NAT.

#[cfg(feature = "userspace-wg")]
pub mod device;
#[cfg(feature = "userspace-wg")]
pub mod noise;
#[cfg(feature = "userspace-wg")]
pub mod tun;

use std::net::{IpAddr, SocketAddr};

#[cfg(feature = "userspace-wg")]
use device::Device;

/// The addresses a peer may use as the source of its packets.
pub type AllowedIp = (IpAddr, u8);

/// The tunnel of the client.
pub enum Tunnel {
    /// The tunnel lives in the module of the kernel.
    Kernel {
        /// The netlink layout of the module.
        layout: crate::netlink::Layout,
        /// The name of the interface.
        iface: String,
        /// The port the tunnel listens on.
        port: u16,
    },
    /// The tunnel lives in this program.
    #[cfg(feature = "userspace-wg")]
    Userspace {
        /// The device of the tunnel.
        device: Device,
        /// The TUN device of the tunnel.
        tun: tun::Tun,
    },
}

impl Tunnel {
    /// Whether the tunnel lives in the module of the kernel.
    pub fn is_kernel(&self) -> bool {
        matches!(self, Tunnel::Kernel { .. })
    }

    /// The port the tunnel listens on.
    pub fn port(&self) -> u16 {
        match self {
            Tunnel::Kernel { port, .. } => *port,
            #[cfg(feature = "userspace-wg")]
            Tunnel::Userspace { .. } => 0,
        }
    }

    /// The netlink layout of the module, when the tunnel is in the kernel.
    pub fn layout(&self) -> Option<crate::netlink::Layout> {
        match self {
            Tunnel::Kernel { layout, .. } => Some(*layout),
            #[cfg(feature = "userspace-wg")]
            Tunnel::Userspace { .. } => None,
        }
    }

    /// Configures a peer of the tunnel.
    ///
    /// `preshared_key` is the account key of `--preshared-key` or the
    /// Rosenpass seed, when the peer has one. The kernel module takes it as
    /// an attribute of the peer; the userspace device mixes it into the
    /// handshake.
    pub fn set_peer(
        &mut self,
        public: &[u8; 32],
        allowed: &[AllowedIp],
        endpoint: Option<SocketAddr>,
        keepalive: u16,
        preshared_key: Option<[u8; 32]>,
    ) -> Result<(), String> {
        match self {
            Tunnel::Kernel {
                layout,
                iface,
                ..
            } => {
                let ips: Vec<crate::netlink::AllowedIp> = allowed
                    .iter()
                    .map(|(ip, prefix)| crate::netlink::AllowedIp {
                        addr: *ip,
                        prefix: *prefix,
                    })
                    .collect();
                crate::netlink::set_peers(
                    *layout,
                    iface,
                    &[crate::netlink::Peer {
                        public_key: *public,
                        allowed_ips: ips,
                        endpoint,
                        keepalive,
                        preshared_key,
                    }],
                )
                .map_err(|e| format!("set_peers: {}", e))
            }
            #[cfg(feature = "userspace-wg")]
            Tunnel::Userspace { device, .. } => {
                let peer = device.add_peer(*public);
                peer.allowed_ips = allowed.to_vec();
                if peer.endpoint != endpoint {
                    peer.retry_at_once();
                }
                peer.endpoint = endpoint;
                peer.keepalive = keepalive > 0;
                peer.preshared_key = preshared_key.unwrap_or([0u8; 32]);
                Ok(())
            }
        }
    }

    /// Removes a peer from the tunnel.
    pub fn remove_peer(&mut self, public: &[u8; 32]) -> Result<(), String> {
        match self {
            Tunnel::Kernel { layout, iface, .. } => {
                crate::netlink::remove_peer(*layout, iface, public)
                    .map_err(|e| format!("remove_peer: {}", e))
            }
            #[cfg(feature = "userspace-wg")]
            Tunnel::Userspace { device, .. } => {
                device.remove_peer(public);
                Ok(())
            }
        }
    }

    /// Sets only the pre-shared key of one peer, the `SetPresharedKey` of the
    /// official client. The allowed IPs and the endpoint are not touched.
    ///
    /// `update_only` skips the write when the peer is not configured, the way
    /// the WireGuard `UPDATE_ONLY` flag and the userspace `UpdateOnly` do.
    pub fn set_preshared_key(
        &mut self,
        public: &[u8; 32],
        psk: &[u8; 32],
        update_only: bool,
    ) -> Result<(), String> {
        match self {
            Tunnel::Kernel { layout, iface, .. } => {
                crate::netlink::set_preshared_key(*layout, iface, public, psk, update_only)
                    .map_err(|e| format!("set_preshared_key: {}", e))
            }
            #[cfg(feature = "userspace-wg")]
            Tunnel::Userspace { device, .. } => match device.peers.get_mut(public) {
                Some(peer) => {
                    peer.preshared_key = *psk;
                    Ok(())
                }
                // `UpdateOnly`: a peer that is not configured stays that way.
                None => {
                    if update_only {
                        Ok(())
                    } else {
                        device.add_peer(*public).preshared_key = *psk;
                        Ok(())
                    }
                }
            },
        }
    }

    /// Reads a datagram of a peer.
    ///
    /// It returns the datagram the tunnel has to send back, if any: the
    /// answer of a handshake.
    pub fn receive(&mut self, from: SocketAddr, data: &[u8]) -> Option<(SocketAddr, Vec<u8>)> {
        match self {
            // The module of the kernel owns the socket of the tunnel.
            Tunnel::Kernel { .. } => None,
            #[cfg(feature = "userspace-wg")]
            Tunnel::Userspace { device, tun } => {
                if crate::debug::on("WG") {
                    eprintln!(
                        "  wg recv type={} len={} from={}",
                        data.first().copied().unwrap_or(0),
                        data.len(),
                        from
                    );
                }
                if data.len() < 4 {
                    return None;
                }
                match data[0] {
                    b if b == noise::MESSAGE_INITIATION as u8 => {
                        let (peer, response) = match device.consume_initiation(data) {
                            Some(v) => v,
                            None => return None,
                        };
                        if let Some(p) = device.peers.get_mut(&peer) {
                            p.endpoint = Some(from);
                        }
                        Some((from, response))
                    }
                    b if b == noise::MESSAGE_RESPONSE as u8 => {
                        // The receiver index sits at byte 8: a datagram
                        // shorter than that has no response to read.
                        if data.len() < 12 {
                            return None;
                        }
                        let receiver =
                            u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
                        let peer = match device.consume_response(data, receiver) {
                            Some(p) => p,
                            None => return None,
                        };
                        if let Some(p) = device.peers.get_mut(&peer) {
                            p.endpoint = Some(from);
                        }
                        // The peer uses the session once a packet arrived
                        // with it.
                        device.encrypt(&peer, &[]).map(|m| (from, m))
                    }
                    b if b == noise::MESSAGE_TRANSPORT as u8 => {
                        let (peer, plain) = device.decrypt(data)?;
                        // The source of the packet has to be one of the
                        // addresses of the peer.
                        let source = source_of(&plain)?;
                        let allowed = device
                            .peer(&peer)
                            .map(|p| p.allows(&source))
                            .unwrap_or(false);
                        if allowed {
                            // WireGuard moves the endpoint of a peer to the
                            // source of the last authenticated packet, so a
                            // peer that switches between a direct path and the
                            // relay keeps sending its answers back the same
                            // way.
                            if let Some(p) = device.peers.get_mut(&peer) {
                                p.endpoint = Some(from);
                            }
                            let _ = tun.write(&plain);
                        }
                        None
                    }
                    _ => None,
                }
            }
        }
    }

    /// Encrypts a packet of the network for a peer.
    ///
    /// It returns the datagram to send and the address of the peer. When
    /// the session is not ready yet, the handshake is started.
    pub fn encrypt_for(
        &mut self,
        peer: &[u8; 32],
        packet: &[u8],
    ) -> Option<(SocketAddr, Vec<u8>)> {
        match self {
            // The module of the kernel sends the packet itself.
            Tunnel::Kernel { .. } => None,
            #[cfg(feature = "userspace-wg")]
            Tunnel::Userspace { device, .. } => {
                if crate::debug::on("WG") {
                    let p = device.peer(peer);
                    eprintln!(
                        "  wg encrypt peer={} known={} endpoint={:?} up={}",
                        crate::nacl::base64_encode(peer),
                        p.is_some(),
                        p.and_then(|p| p.endpoint),
                        p.map(|p| p.is_up()).unwrap_or(false)
                    );
                }
                let endpoint = device.peer(peer).and_then(|p| p.endpoint)?;
                if let Some(encrypted) = device.encrypt(peer, packet) {
                    return Some((endpoint, encrypted));
                }
                // The session is not ready: the handshake starts again.
                let now = std::time::Instant::now();
                if !device.peer(peer)?.may_initiate(now) {
                    return None;
                }
                device.peers.get_mut(peer)?.retry_at_once();
                let msg = device.create_initiation(peer)?;
                Some((endpoint, msg))
            }
        }
    }

    /// The messages of the tunnel that are due by time.
    pub fn run_timers(&mut self) -> Vec<(SocketAddr, Vec<u8>)> {
        match self {
            // The module of the kernel has its own timers.
            Tunnel::Kernel { .. } => Vec::new(),
            #[cfg(feature = "userspace-wg")]
            Tunnel::Userspace { device, .. } => device.run_timers(std::time::Instant::now()),
        }
    }

    /// The peer that may use the address as the source of its packets.
    pub fn peer_of_address(&self, addr: &IpAddr) -> Option<[u8; 32]> {
        match self {
            Tunnel::Kernel { .. } => None,
            #[cfg(feature = "userspace-wg")]
            Tunnel::Userspace { device, .. } => device.peer_by_address(addr).map(|p| p.public),
        }
    }

    /// Reads a packet of the network from the TUN device.
    ///
    /// It returns the packet and the address it goes to, so the client
    /// knows which peer has to receive it.
    pub fn read_packet(&mut self, buf: &mut [u8]) -> std::io::Result<Option<(Vec<u8>, IpAddr)>> {
        match self {
            Tunnel::Kernel { .. } => Ok(None),
            #[cfg(feature = "userspace-wg")]
            Tunnel::Userspace { tun, .. } => {
                let n = match tun.read(buf) {
                    Ok(n) => n,
                    Err(e) => {
                        if crate::debug::on("WG") && e.kind() != std::io::ErrorKind::WouldBlock {
                            eprintln!("  wg tun read error kind={:?} ({})", e.kind(), e);
                        }
                        return Err(e);
                    }
                };
                if n == 0 {
                    return Ok(None);
                }
                let packet = buf[..n].to_vec();
                let dest = destination_of(&packet);
                if crate::debug::on("WG") {
                    eprintln!(
                        "  wg tun read n={} first=0x{:02x} dest={:?} tun={}",
                        n,
                        packet[0],
                        dest,
                        tun.name
                    );
                }
                Ok(dest.map(|d| (packet, d)))
            }
        }
    }

    /// The peers of the tunnel, for the diagnostics.
    pub fn peers(&self) -> Vec<([u8; 32], Option<SocketAddr>, bool)> {
        match self {
            Tunnel::Kernel { .. } => Vec::new(),
            #[cfg(feature = "userspace-wg")]
            Tunnel::Userspace { device, .. } => device
                .peers
                .values()
                .map(|p| (p.public, p.endpoint, p.is_up()))
                .collect(),
        }
    }

    /// The time of the last handshake of every peer, in seconds since the
    /// epoch.
    ///
    /// `None` means the peer never handshaked. It is the input of the
    /// watchdog: a peer whose handshake does not advance has a dead tunnel,
    /// whatever the state of the ICE negotiation is (`wg_watcher.go`).
    pub fn handshake_epochs(&self) -> std::io::Result<Vec<([u8; 32], Option<i64>)>> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        Ok(match self {
            Tunnel::Kernel { layout, iface, .. } => {
                crate::netlink::peer_handshakes(*layout, iface)?
                    .into_iter()
                    .map(|(k, secs)| {
                        // Zero means "never": the kernel never reports a
                        // handshake at the epoch.
                        if secs <= 0 || secs > now {
                            (k, None)
                        } else {
                            (k, Some(secs))
                        }
                    })
                    .collect()
            }
            #[cfg(feature = "userspace-wg")]
            Tunnel::Userspace { device, .. } => device
                .peers
                .values()
                .map(|p| {
                    let epoch = p
                        .last_handshake
                        .map(|t| now.saturating_sub(t.elapsed().as_secs() as i64));
                    (p.public, epoch.filter(|s| *s > 0))
                })
                .collect(),
        })
    }
}

/// The source of a packet of the network.
fn source_of(packet: &[u8]) -> Option<IpAddr> {
    match *packet.first()? >> 4 {
        4 if packet.len() >= 16 => {
            let mut ip = [0u8; 4];
            ip.copy_from_slice(&packet[12..16]);
            Some(IpAddr::from(ip))
        }
        6 if packet.len() >= 24 => {
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&packet[8..24]);
            Some(IpAddr::from(ip))
        }
        _ => None,
    }
}

/// The destination of a packet of the network.
fn destination_of(packet: &[u8]) -> Option<IpAddr> {
    match *packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let mut ip = [0u8; 4];
            ip.copy_from_slice(&packet[16..20]);
            Some(IpAddr::from(ip))
        }
        6 if packet.len() >= 40 => {
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&packet[24..40]);
            Some(IpAddr::from(ip))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_source_is_read() {
        let mut p = [0u8; 20];
        p[0] = 0x45;
        p[12..16].copy_from_slice(&[100, 64, 0, 1]);
        assert_eq!(source_of(&p), Some(IpAddr::from([100, 64, 0, 1])));
    }

    #[test]
    fn short_ipv6_source_is_none() {
        // Version 6 needs 24 bytes for the source; 20 is not enough.
        let mut p = [0u8; 20];
        p[0] = 0x60;
        assert_eq!(source_of(&p), None);
    }

    #[test]
    fn ipv4_destination_is_read() {
        let mut p = [0u8; 40];
        p[0] = 0x45;
        p[16..20].copy_from_slice(&[10, 0, 0, 9]);
        assert_eq!(destination_of(&p), Some(IpAddr::from([10, 0, 0, 9])));
    }

    #[test]
    fn short_ipv6_destination_is_none() {
        // Version 6 needs 40 bytes for the destination; 24 is not enough.
        let mut p = [0u8; 24];
        p[0] = 0x60;
        assert_eq!(destination_of(&p), None);
    }

    /// A removed peer has no session any more: neither its packets nor a new
    /// handshake with its key are accepted.
    #[cfg(feature = "userspace-wg")]
    #[test]
    fn a_removed_peer_can_not_use_the_userspace_tunnel() {
        let null = std::fs::File::options().read(true).write(true).open("/dev/null").unwrap();
        let tun = tun::Tun::from_fd(std::os::fd::IntoRawFd::into_raw_fd(null)).unwrap();
        let mut remote = Device::new([1u8; 32]);
        let device = Device::new([2u8; 32]);
        let local_pub = device.public;
        let from: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let mut tunnel = Tunnel::Userspace { device, tun };

        remote.add_peer(local_pub);
        tunnel.set_peer(&remote.public, &[], Some(from), 0, None).unwrap();
        let initiation = remote.create_initiation(&local_pub).unwrap();
        assert!(tunnel.receive(from, &initiation).is_some());
        assert!(tunnel.encrypt_for(&remote.public, b"packet").is_some());

        tunnel.remove_peer(&remote.public).unwrap();
        assert!(tunnel.peers().is_empty());
        assert!(tunnel.encrypt_for(&remote.public, b"packet").is_none());
        let initiation = remote.create_initiation(&local_pub).unwrap();
        assert!(tunnel.receive(from, &initiation).is_none());
    }
}
