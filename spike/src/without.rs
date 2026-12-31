//! The optional parts in a build that leaves them out.
//!
//! Each module has the functions that the rest of the client calls. What the
//! command line can ask for is refused before the client starts
//! (`missing_part` of `main`), so nothing here has to run a part.

#[cfg(not(feature = "rosenpass"))]
pub mod rosenpass {
    pub mod integration {
        pub struct KeyUpdate {
            pub wg_key: [u8; 32],
            pub psk: [u8; 32],
            pub update_only: bool,
        }

        /// An exchange that can not be started, so there is never one.
        pub enum Integration {}

        impl Integration {
            pub fn start(_: String, _: Option<[u8; 32]>) -> std::io::Result<Integration> {
                Err(std::io::ErrorKind::Unsupported.into())
            }

            pub fn pub_key(&self) -> &[u8] {
                match *self {}
            }

            pub fn port(&self) -> u16 {
                match *self {}
            }

            pub fn server_addr(&self) -> String {
                match *self {}
            }

            pub fn is_initialized(&self, _: &[u8; 32]) -> bool {
                match *self {}
            }

            pub fn on_connected(&mut self, _: [u8; 32], _: Vec<u8>, _: &str, _: &str) {
                match *self {}
            }

            pub fn on_disconnected(&mut self, _: [u8; 32]) {
                match *self {}
            }

            pub fn poll(&mut self) -> Vec<KeyUpdate> {
                match *self {}
            }
        }
    }
}

#[cfg(not(feature = "ssh"))]
pub mod sshd {
    pub fn apply(_: &str, _: &crate::client::Options, _: &crate::pb::NetworkMap) {}

    pub fn stop() {}

    pub fn ssh_auth_main(_: &[String]) {
        eprintln!("Error: this build has no ssh");
        std::process::exit(1);
    }
}

#[cfg(not(feature = "socks"))]
pub mod socks {
    pub fn start(_: u16) -> Result<(), String> {
        Err("this build has no socks".into())
    }
}

#[cfg(not(feature = "portfwd"))]
pub mod portfwd {
    pub fn start(_: &str) -> Result<(), String> {
        Err("this build has no portfwd".into())
    }
}

#[cfg(not(feature = "oauth"))]
pub mod oauth {
    pub fn device_flow(_: &mut crate::mgmt::MgmtClient) -> Result<String, String> {
        Err("this build has no oauth".into())
    }
}

#[cfg(not(feature = "netmon"))]
pub mod netmon {
    #[derive(Clone, Copy)]
    pub enum ChangeKind {
        None,
        Address,
        Offline,
        Unknown,
    }

    impl ChangeKind {
        pub fn as_str(self) -> &'static str {
            ""
        }
    }

    pub struct Change {
        pub kind: ChangeKind,
    }

    pub fn spawn(_stop: std::sync::Arc<crate::thread::Stop>) -> std::sync::mpsc::Receiver<Change> {
        std::sync::mpsc::channel().1
    }
}

/// Without the DNS the client runs as with `--disable-dns`, and it does not
/// resolve the domains of its routes for the other peers.
#[cfg(not(feature = "dns"))]
pub mod dns {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::path::Path;
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc::Sender;
    use std::sync::Arc;

    pub const FORWARDER_CLIENT_PORT: u16 = 5353;

    pub type Resolution = (String, Vec<IpAddr>);

    #[derive(Clone, PartialEq)]
    pub struct Group {
        pub domains: Vec<String>,
        pub servers: Vec<SocketAddr>,
        pub primary: bool,
        pub search_enabled: bool,
        pub match_subdomains: bool,
    }

    #[derive(Clone, PartialEq)]
    pub struct ForwarderEntry {
        pub domains: Vec<String>,
        pub set_name: String,
    }

    pub enum Resolver {}

    impl Resolver {
        pub fn start_with_groups(
            _: Ipv4Addr,
            _: u16,
            _: Vec<Group>,
            _: Vec<SocketAddr>,
            _: Arc<AtomicBool>,
        ) -> io::Result<Arc<Resolver>> {
            Err(io::ErrorKind::Unsupported.into())
        }

        pub fn local_port(&self) -> u16 {
            match *self {}
        }

        pub fn set_observer(&self, _: Sender<Resolution>) {
            match *self {}
        }

        pub fn update(&self, _: Vec<Group>, _: Vec<SocketAddr>) {
            match *self {}
        }
    }

    pub enum Forwarder {}

    impl Forwarder {
        pub fn start(
            _: Ipv4Addr,
            _: Vec<ForwarderEntry>,
            _: Vec<SocketAddr>,
            _: Arc<AtomicBool>,
        ) -> io::Result<Arc<Forwarder>> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "this build has no dns",
            ))
        }

        pub fn replay_sets(&self) {
            match *self {}
        }
    }

    pub struct ResolvConf(());

    impl ResolvConf {
        pub fn setup(
            _: &Path,
            _: &str,
            _: Ipv4Addr,
            _: u16,
            _: &[Group],
            _: &[IpAddr],
        ) -> ResolvConf {
            ResolvConf(())
        }

        pub fn update(&self, _: &[Group], _: &[IpAddr]) {}

        pub fn journal(&self) -> (&'static str, String, String) {
            ("", String::new(), String::new())
        }
    }

    pub fn restore_unclean(_: &str, _: &str, path: &str) {
        eprintln!("  the DNS in {} is of a run with another build: check it", path);
    }

    pub fn select_port(_: Ipv4Addr) -> io::Result<u16> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn forwarder_server_port() -> u16 {
        0
    }

    pub fn host_nameservers() -> Vec<SocketAddr> {
        Vec::new()
    }

    pub(crate) fn domain_matches(_: &str, _: &str, _: bool) -> bool {
        false
    }
}
