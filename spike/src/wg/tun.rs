//! The TUN device, the interface of the tunnel in userspace.
//!
//! The kernel does not need the module of WireGuard to give a program a
//! TUN device: the program reads the packets of the network from it and
//! writes the ones it sends. The routing of the host is the same as with
//! the module, so the exit node and the networks of the map work the
//! same way.

use std::io::{Read, Write};
use std::os::fd::AsRawFd;

/// The flags of the TUN device: no packet information header.
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;

/// The TUN device of the tunnel.
pub struct Tun {
    /// The file of the device.
    file: std::fs::File,
    /// The name of the interface.
    pub name: String,
}

impl Tun {
    /// Opens a TUN device with the name.
    pub fn open(name: &str) -> Result<Tun, String> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .map_err(|e| format!("tun: {}", e))?;

        // The name of the interface and the flags.
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        let name_bytes = name.as_bytes();
        if name_bytes.len() >= libc::IFNAMSIZ {
            return Err(format!("tun: the name {} is too long", name));
        }
        for (i, b) in name_bytes.iter().enumerate() {
            ifr.ifr_name[i] = *b as libc::c_char;
        }
        // The flags live in the union of the structure, right after the
        // name of the interface.
        let flags = (IFF_TUN | IFF_NO_PI) as i16;
        unsafe {
            let base = &mut ifr as *mut libc::ifreq as *mut u8;
            std::ptr::copy_nonoverlapping(
                &flags.to_ne_bytes() as *const u8,
                base.add(std::mem::size_of::<[u8; libc::IFNAMSIZ]>()),
                2,
            );
        }

        let rc = unsafe {
            libc::ioctl(
                file.as_raw_fd(),
                libc::TUNSETIFF,
                &mut ifr as *mut libc::ifreq,
            )
        };
        if rc < 0 {
            return Err(format!("tun: {}", std::io::Error::last_os_error()));
        }
        // The kernel may give another name to the interface.
        let mut actual = String::new();
        for b in ifr.ifr_name.iter() {
            if *b == 0 {
                break;
            }
            actual.push(*b as u8 as char);
        }
        // The device is read in the loop of the client, so it cannot
        // block: a read with no packet returns an error instead of
        // waiting for one.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        if flags >= 0 {
            unsafe {
                libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
        let final_name = if actual.is_empty() {
            name.to_string()
        } else {
            actual
        };
        if crate::debug::on("WG") {
            eprintln!(
                "tun: opened {} as fd={} (requested {})",
                final_name,
                file.as_raw_fd(),
                name
            );
        }
        Ok(Tun {
            file,
            name: final_name,
        })    }

    /// Builds a TUN from a file descriptor that the caller already owns.
    ///
    /// Android gives the descriptor of the TUN interface through the
    /// VpnService, so the client does not open `/dev/net/tun` itself.
    pub fn from_fd(fd: i32) -> Result<Tun, String> {
        use std::os::fd::FromRawFd;
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        // The descriptor has to be non blocking: the loop of the client
        // reads it in a tight loop and waits for the socket otherwise.
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        if flags >= 0 {
            unsafe {
                libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
        Ok(Tun {
            file,
            name: "tun0".to_string(),
        })
    }

    /// Reads a packet from the device.
    pub fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.file.read(buf)
    }

    /// Writes a packet to the device.
    pub fn write(&mut self, packet: &[u8]) -> std::io::Result<usize> {
        self.file.write(packet)
    }

    /// The descriptor of the device, to wait for it in the event loop.
    pub fn fd(&self) -> i32 {
        self.file.as_raw_fd()
    }
}
