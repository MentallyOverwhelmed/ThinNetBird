//! The SSH server of the peer.
//!
//! The official client embeds an SSH server (with the SFTP subsystem and
//! the JWT authentication of the management server). Here the sshd of the
//! system does the same job, configured to listen only on the tunnel
//! interface, and the size of the client does not grow.

use std::io::Write;
use std::net::TcpStream;
use std::process::{Command, Stdio};

/// Starts the SSH server on the tunnel interface.
///
/// The server only listens on the tunnel, so it is not reachable from the
/// local networks.
pub fn start(iface: &str, disable_auth: bool) -> Result<(), String> {
    let config = format!(
        "Port 22\n\
         ListenAddress {}\n\
         HostKey /etc/ssh/ssh_host_ed25519_key\n\
         PidFile /run/thinnetbird-sshd.pid\n\
         UsePAM no\n\
         X11Forwarding no\n\
         AllowTcpForwarding yes\n\
         PermitRootLogin yes\n\
         PasswordAuthentication {}\n\
         PubkeyAuthentication {}\n\
         Subsystem sftp /usr/lib/openssh/sftp-server\n",
        overlay_address(iface),
        if disable_auth { "no" } else { "yes" },
        if disable_auth { "no" } else { "yes" },
    );
    let path = "/run/thinnetbird-sshd.conf";
    let mut file = std::fs::File::create(path).map_err(|e| format!("sshd config: {}", e))?;
    file.write_all(config.as_bytes())
        .map_err(|e| format!("sshd config: {}", e))?;

    // The host key is generated when it does not exist.
    if !std::path::Path::new("/etc/ssh/ssh_host_ed25519_key").exists() {
        let _ = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f", "/etc/ssh/ssh_host_ed25519_key"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    let out = Command::new("/usr/sbin/sshd")
        .arg("-f")
        .arg(path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("sshd: {}", e))?;
    if !out.status.success() {
        return Err(format!(
            "sshd did not start: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// Stops the SSH server.
pub fn stop() {
    let _ = Command::new("/usr/sbin/sshd")
        .arg("-f")
        .arg("/run/thinnetbird-sshd.conf")
        .arg("-o")
        .arg("PidFile=none")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = std::fs::remove_file("/run/thinnetbird-sshd.conf");
}

/// The overlay address of the interface, which is the one the server
/// listens on.
fn overlay_address(iface: &str) -> String {
    // The address is read from the kernel: the interface has it as the
    // first one.
    if let Ok(out) = Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", iface])
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        for token in text.split_whitespace() {
            if token.contains('/')
                && token
                    .split('/')
                    .next()
                    .unwrap_or("")
                    .parse::<std::net::Ipv4Addr>()
                    .is_ok()
            {
                // The mask is not part of the address of the server.
                return token.split('/').next().unwrap_or("").to_string();
            }
        }
    }
    "127.0.0.1".to_string()
}

/// Checks that a port of the tunnel is reachable from the overlay.
pub fn port_open(addr: &str, port: u16) -> bool {
    TcpStream::connect_timeout(
        &format!("{}:{}", addr, port).parse().unwrap_or_else(|_| "127.0.0.1:22".parse().unwrap()),
        std::time::Duration::from_millis(500),
    )
    .is_ok()
}
