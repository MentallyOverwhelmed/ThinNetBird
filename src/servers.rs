//! The last good addresses of the servers of the client.
//!
//! The management, the signal and the relay servers have to be found even when
//! no name server answers, such as when the account names one that is down. An
//! address is remembered once a connection with the server worked, and it is
//! only used when its name does not resolve. TLS checks the name of the server
//! in any case.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// How many servers are remembered.
const MAX_SERVERS: usize = 8;
/// How many addresses of one server are remembered.
const MAX_ADDRESSES: usize = 4;

static KNOWN: Mutex<Known> = Mutex::new(Known { path: None, servers: Vec::new() });

/// The known servers, with the last used one first, and the file of them.
struct Known {
    path: Option<PathBuf>,
    servers: Vec<(String, Vec<IpAddr>)>,
}

impl Known {
    fn addresses(&self, host: &str) -> Vec<IpAddr> {
        self.servers
            .iter()
            .find(|(name, _)| name == host)
            .map(|(_, addrs)| addrs.clone())
            .unwrap_or_default()
    }

    /// Puts an address first. Tells whether it is new.
    fn remember(&mut self, host: &str, addr: IpAddr) -> bool {
        let mut addrs = self.addresses(host);
        let new = !addrs.contains(&addr);
        addrs.retain(|a| *a != addr);
        addrs.insert(0, addr);
        addrs.truncate(MAX_ADDRESSES);
        self.servers.retain(|(name, _)| name != host);
        self.servers.insert(0, (host.to_string(), addrs));
        self.servers.truncate(MAX_SERVERS);
        new
    }

    /// One line for each server: `name=address,address`.
    fn serialize(&self) -> String {
        let mut text = String::from("# ThinNetBird: the last good addresses of the servers\n");
        for (host, addrs) in &self.servers {
            let addrs: Vec<String> = addrs.iter().map(|a| a.to_string()).collect();
            text.push_str(&format!("{}={}\n", host, addrs.join(",")));
        }
        text
    }

    /// Reads the lines of `serialize`, without what is not an address.
    fn parse(text: &str) -> Vec<(String, Vec<IpAddr>)> {
        text.lines()
            .filter_map(|line| line.split_once('='))
            .map(|(host, addrs)| {
                let addrs = addrs.split(',').filter_map(|a| a.parse().ok());
                (host.to_string(), addrs.take(MAX_ADDRESSES).collect::<Vec<_>>())
            })
            .filter(|(_, addrs)| !addrs.is_empty())
            .take(MAX_SERVERS)
            .collect()
    }
}

/// Path of the file, next to the state file. It outlives a clean stop.
fn servers_path(state_path: &Path) -> PathBuf {
    state_path.parent().unwrap_or(Path::new(".")).join("servers.conf")
}

/// Reads what the last run remembered, and keeps the file up to date from here.
pub fn load(state_path: &Path) {
    let path = servers_path(state_path);
    let mut known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    known.servers = Known::parse(&std::fs::read_to_string(&path).unwrap_or_default());
    known.path = Some(path);
}

/// Removes the file.
pub fn remove(state_path: &Path) {
    let _ = std::fs::remove_file(servers_path(state_path));
}

/// Remembers the address of a server that a connection worked with.
pub fn remember(host: &str, addr: Option<IpAddr>) {
    let Some(addr) = addr else { return };
    if host.parse::<IpAddr>().is_ok() {
        return;
    }
    let mut known = KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    if !known.remember(host, addr) {
        return;
    }
    let Some(path) = &known.path else { return };
    if let Err(e) = crate::state::replace_file(path, &known.serialize(), false, true) {
        eprintln!("could not write {}: {}", path.display(), e);
    }
}

/// The remembered addresses of a server, the last good one first.
pub fn addresses(host: &str) -> Vec<IpAddr> {
    KNOWN.lock().unwrap_or_else(|e| e.into_inner()).addresses(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    #[test]
    fn the_last_good_address_comes_first() {
        let mut known = Known { path: None, servers: Vec::new() };
        assert!(known.remember("a.example", ip(1)));
        assert!(known.remember("a.example", ip(2)));
        assert!(!known.remember("a.example", ip(1)));
        assert_eq!(known.addresses("a.example"), [ip(1), ip(2)]);
        assert!(known.addresses("b.example").is_empty());
        for n in 0..20 {
            known.remember("a.example", ip(n));
            known.remember(&format!("{}.example", n), ip(n));
        }
        assert_eq!(known.addresses("a.example"), [ip(19), ip(18), ip(17), ip(16)]);
        assert_eq!(known.servers.len(), MAX_SERVERS);
    }

    #[test]
    fn the_servers_round_trip_through_the_text() {
        let mut known = Known { path: None, servers: Vec::new() };
        known.remember("a.example", ip(1));
        known.remember("a.example", "2001:db8::1".parse().unwrap());
        known.remember("b.example", ip(2));
        assert_eq!(Known::parse(&known.serialize()), known.servers);
        assert_eq!(
            Known::parse("a=192.0.2.1,nonsense\nb=nonsense\n=\nhalf a li"),
            [("a".to_string(), vec![ip(1)])]
        );
    }
}
