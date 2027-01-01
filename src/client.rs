//! The NetBird client: bring-up, teardown and status.
//!
//! This is the part that makes the client real: it logs in against
//! the management server, applies the network map to the kernel WireGuard
//! interface and establishes peer to peer connections through the signal
//! server.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::conn::{IceEvent, IceRunner};
use crate::ice::{self, Candidate, CandidateType};
use crate::mgmt::MgmtClient;
use crate::pb;
use crate::netlink;
use crate::signal::SignalClient;
use crate::sigpb;
use crate::stun::IceCredentials;

/// The delay before the next attempt of a reconnection, with the backoff of
/// the official client: an initial interval, a multiplier, a ceiling and a
/// random fraction (`RandomizationFactor = 1`, so the wait is chosen in
/// `[0, interval]`). The management and signal streams use 800 ms ×1.7 up to
/// 10 s (`shared/management/client/grpc.go`); the top-level reconnect uses
/// 1 s ×1.7 up to 15 s (`client/internal/connect.go`).
fn reconnect_delay(failures: u32, initial_ms: f64, max_ms: f64) -> Duration {
    const MULTIPLIER: f64 = 1.7;
    let interval = (initial_ms * MULTIPLIER.powi(failures.min(20) as i32)).min(max_ms);
    // The jitter of the official client (`RandomizationFactor = 1`). A fraction
    // of the nanosecond clock is random enough and costs no dependency.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::from(d.subsec_nanos()))
        .unwrap_or(0);
    let fraction = (nanos as f64) / 1_000_000_000.0;
    Duration::from_millis((interval * fraction) as u64)
}

/// The delay before the next reconnection of the management or signal stream:
/// 800 ms ×1.7 up to 10 s.
pub fn stream_reconnect_delay(failures: u32) -> Duration {
    reconnect_delay(failures, 800.0, 10_000.0)
}

/// The delay before the next top-level reconnection (the whole data plane is
/// rebuilt): 1 s ×1.7 up to 15 s, as `client/internal/connect.go` does.
pub fn top_reconnect_delay(failures: u32) -> Duration {
    reconnect_delay(failures, 1000.0, 15_000.0)
}

/// The readiness of the control plane, shared with the reader threads of the
/// management stream, the signal stream and the relay.
///
/// It is the `controlPlaneReadiness` of the official client: the safety net of
/// a network change (`watchControlPlaneRecovery`) restarts the client when the
/// control plane is not back within `RECOVERY_TIMEOUT`.
#[derive(Default)]
pub struct ControlPlane {
    mgmt: AtomicBool,
    signal: AtomicBool,
    relay: AtomicBool,
    /// The relay instance this client is connected to, and its address.
    relay_home: Mutex<Option<(String, Option<std::net::IpAddr>)>>,
}

impl ControlPlane {
    /// Records that the management stream is up (or went down).
    pub fn mgmt_up(&self, up: bool) {
        self.mgmt.store(up, Ordering::Relaxed);
    }

    /// Records that the signal stream is up (or went down).
    pub fn signal_up(&self, up: bool) {
        self.signal.store(up, Ordering::Relaxed);
    }

    /// Records that the relay is up (or went down).
    pub fn relay_up(&self, up: bool) {
        self.relay.store(up, Ordering::Relaxed);
    }

    /// Records the relay instance the client is connected to.
    fn set_relay_home(&self, home: Option<(String, Option<std::net::IpAddr>)>) {
        if let Ok(mut h) = self.relay_home.lock() {
            *h = home;
        }
    }

    /// The relay instance the client is connected to. The peers are told about
    /// it: they find us there and nowhere else.
    fn relay_home(&self) -> Option<(String, Option<std::net::IpAddr>)> {
        self.relay_home.lock().ok().and_then(|h| h.clone())
    }

    /// Whether every control connection is up. The relay counts only when the
    /// network has one (`controlPlaneReadiness`).
    pub fn ready(&self, relay_configured: bool) -> bool {
        self.mgmt.load(Ordering::Relaxed)
            && self.signal.load(Ordering::Relaxed)
            && (!relay_configured || self.relay.load(Ordering::Relaxed))
    }

    /// Whether the relay connection is up, for the fallback of a lost P2P
    /// path (`MoveMarkedToRelay`).
    pub fn relay_is_up(&self) -> bool {
        self.relay.load(Ordering::Relaxed)
    }
}

/// How long a redial may take before the client restarts
/// (`controlPlaneRecoveryTimeout`).
const RECOVERY_TIMEOUT: Duration = Duration::from_secs(30);
/// The grace before readiness is checked: the sweep closes the stale sockets
/// first (`controlPlaneSweepGrace`).
const RECOVERY_GRACE: Duration = Duration::from_secs(2);
/// The relay of a peer that was moved may still be the one the network change
/// sweeps: the mark waits this long before it moves the peer
/// (`relaySweptAfter` = the sweep delay, 500 ms, plus 500 ms).
const RELAY_SWEPT_AFTER: Duration = Duration::from_millis(1000);

/// The safety net of a redial (`watchControlPlaneRecovery` of the official
/// client): after an underlay change the control connections may be moved in
/// place; when they are not back within `RECOVERY_TIMEOUT`, the client is
/// restarted.
struct Recovery {
    /// Readiness is not checked before this (the sweep settles first).
    grace: Instant,
    /// When the restart is due.
    deadline: Instant,
}

impl Recovery {
    fn arm(now: Instant) -> Self {
        Recovery {
            grace: now + RECOVERY_GRACE,
            deadline: now + RECOVERY_TIMEOUT,
        }
    }
}

/// A P2P path lost to a network change, waiting for its relay to come back
/// (`underlayMark` of the official client).
///
/// Moving the peer to the relay at once would land it on the relay connection
/// the network change is about to sweep; the mark waits for the relay to be
/// back (`not_before`), and expires with the recovery timeout (`until`).
struct UnderlayMark {
    /// The relay of the peer may still be the one the change sweeps until this
    /// moment (`notBefore`).
    not_before: Instant,
    /// The mark is dropped after this, leaving the path to ICE (`until`).
    until: Instant,
}

/// What to do with a lost P2P path (`markVerdict` of the official client).
#[derive(PartialEq, Eq, Debug)]
enum MarkVerdict {
    /// Keep the mark: the relay of the peer is not back yet, or may still be
    /// the one the network change sweeps.
    Wait,
    /// Discard the mark: it expired, or the path is gone already.
    Drop,
    /// Move the peer to the relay now.
    Move,
}

/// Decides what to do with a mark given the connection state now
/// (`underlayMark.verdict`).
fn mark_verdict(
    not_before: Instant,
    until: Instant,
    still_p2p: bool,
    relay_up: bool,
    now: Instant,
) -> MarkVerdict {
    if now >= until || !still_p2p {
        return MarkVerdict::Drop;
    }
    if now < not_before || !relay_up {
        return MarkVerdict::Wait;
    }
    MarkVerdict::Move
}

/// The ICE attempts the guard makes while only the relay carries the traffic,
/// before it drops to one attempt an hour (`maxICERetries`).
const GUARD_MAX_ICE_RETRIES: u32 = 3;
/// The attempt an hour of a peer that is only reachable through the relay
/// (`iceRetryInterval`).
const GUARD_HOURLY: Duration = Duration::from_secs(3600);
/// WireGuard rekeys within this period, so a handshake that old is stale
/// (`wgHandshakePeriod`).
const WG_HANDSHAKE_PERIOD: Duration = Duration::from_secs(180);
/// The margin the official allows for a slow network (`wgHandshakeOvertime`).
const WG_HANDSHAKE_OVERTIME: Duration = Duration::from_secs(30);
/// The period of the handshake check (`wgHandshakePeriod + wgHandshakeOvertime`).
const WG_CHECK_PERIOD: Duration = WG_HANDSHAKE_PERIOD.saturating_add(WG_HANDSHAKE_OVERTIME);
/// How often the handshakes of the peers are read (one dump for all peers).
const WG_SCAN_INTERVAL: Duration = Duration::from_secs(10);

/// The selected ICE pair of a peer that has not answered for this long is
/// disconnected (`iceDisconnectedTimeoutDefault`): the checks are sent every
/// two seconds, so three missed rounds mean the path is really gone.
const ICE_DISCONNECTED_TIMEOUT: Duration = Duration::from_secs(6);
/// The pair is failed after this without an answer (`iceFailedTimeoutDefault`).
const ICE_FAILED_TIMEOUT: Duration = Duration::from_secs(6);

/// The disconnect timeout of the official client, overridable with the same
/// environment variable (`NB_ICE_DISCONNECTED_TIMEOUT_SEC`, in seconds).
fn ice_disconnected_timeout() -> Duration {
    ice_timeout_env("NB_ICE_DISCONNECTED_TIMEOUT_SEC", ICE_DISCONNECTED_TIMEOUT)
}

/// The failed timeout of the official client (`NB_ICE_FAILED_TIMEOUT_SEC`).
fn ice_failed_timeout() -> Duration {
    ice_timeout_env("NB_ICE_FAILED_TIMEOUT_SEC", ICE_FAILED_TIMEOUT)
}

/// Reads an `NB_ICE_*` timeout: a positive number of seconds, or the default
/// when it is unset or invalid, like `client/internal/peer/ice/env.go`.
fn ice_timeout_env(var: &str, default: Duration) -> Duration {
    match std::env::var(var) {
        Ok(v) => match v.trim().parse::<u64>() {
            Ok(secs) if secs > 0 => Duration::from_secs(secs),
            _ => default,
        },
        Err(_) => default,
    }
}

/// The period of the WireGuard handshake watchdog.
///
/// It is the period of the official client (3 m) plus its overtime (30 s).
/// `TNB_WG_CHECK_SECS` shortens it for the live tests; without it the parity
/// value is used.
fn wg_check_period() -> Duration {
    std::env::var("TNB_WG_CHECK_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(WG_CHECK_PERIOD)
}

/// The seconds without a WireGuard handshake after which the tunnel of a peer
/// is considered dead (`wgHandshakePeriod + wgHandshakeOvertime`).
///
/// It follows `wg_check_period`, so `TNB_WG_CHECK_SECS` shortens both.
fn wg_stale_secs() -> i64 {
    wg_check_period().as_secs() as i64
}

/// A random `u32`, for the jitter of the backoff and the timeout of a peer.
fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    crate::random::fill(&mut b);
    u32::from_le_bytes(b)
}

/// `ms` with the ±10 % of jitter of the official backoff
/// (`RandomizationFactor = 0.1`), which is `[0.9, 1.1] × ms`.
fn jittered(ms: f64) -> Duration {
    let factor = 0.9 + 0.2 * (f64::from(random_u32()) / f64::from(u32::MAX));
    Duration::from_millis((ms * factor) as u64)
}

/// The seconds since the epoch of the wall clock.
fn epoch_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The guard of the connection with one peer (the `guard.Guard` of the
/// official client).
///
/// It offers the peer a new negotiation while there is no working transport,
/// with the backoff of the official guard, and it watches the WireGuard
/// handshake so a tunnel that looks established but is dead is noticed.
struct PeerGuard {
    /// The attempts of the current backoff.
    failures: u32,
    /// The base of the backoff: 3 s at first, 800 ms after a transport event
    /// (`initialTicker` / `newReconnectTicker`).
    base_ms: f64,
    /// The ceiling of the backoff: the official picks 30-45 s per peer.
    timeout: Duration,
    /// When the next offer is due.
    next: Instant,
    /// The attempts made while only the relay carries the traffic.
    retries: u32,
    /// Whether the ICE attempts are exhausted and only the hourly one is
    /// left, so a peer with a working relay path is not flooded.
    hourly: bool,
    /// Whether the peer had a transport on the previous pass: a peer that
    /// loses it rebuilds the ticker (`SetICEConnDisconnected`).
    had_transport: bool,
    /// The last WireGuard handshake that was seen, in seconds since the epoch.
    wg_last: Option<i64>,
    /// When the WireGuard handshake is checked again; `None` while the
    /// watchdog of the peer is not running (no transport, or just reset).
    wg_deadline: Option<Instant>,
    /// Consecutive WireGuard handshake timeouts.
    wg_timeouts: u32,
    /// The interval that the last schedule chose, for the diagnostics.
    last_interval: Duration,
}

impl PeerGuard {
    fn new() -> Self {
        let now = Instant::now();
        // The timeout of the peer is randomized 30-45 s, like the official
        // client: `rand.Intn(45000-30000) + 30000` ms.
        let timeout = Duration::from_millis(30_000 + u64::from(random_u32() % 15_000));
        // The initial ticker (`initialTicker`) is not consumed: the first
        // offer is due one interval after the guard is created.
        let first = jittered(3_000.0);
        Self {
            failures: 0,
            // The first ticker of the official guard starts at 3 s, to give
            // ICE a chance before the peer is offered again (`initialTicker`).
            base_ms: 3_000.0,
            timeout,
            next: now + first,
            retries: 0,
            hourly: false,
            had_transport: false,
            wg_last: None,
            wg_deadline: None,
            wg_timeouts: 0,
            last_interval: first,
        }
    }

    /// Starts the backoff from the base: an offer is due at once.
    fn reset(&mut self) {
        self.failures = 0;
        self.retries = 0;
        self.hourly = false;
        self.next = Instant::now();
    }

    /// A transport was lost (or the signal stream came back, or the candidates
    /// changed): the official guard rebuilds its ticker with a base of 800 ms
    /// and the ICE budget from scratch (`newReconnectTicker`).
    ///
    /// `newReconnectTicker` consumes the first tick of the ticker before the
    /// loop starts, so the first offer comes one interval later.
    fn on_transport_event(&mut self) {
        self.base_ms = 800.0;
        self.failures = 0;
        self.retries = 0;
        self.hourly = false;
        self.schedule();
        let consumed = self.last_interval;
        self.schedule();
        self.next = Instant::now() + consumed + self.last_interval;
    }

    /// Schedules the next offer with the backoff of the official guard:
    /// the base (3 s the first time, 800 ms after a transport event), doubling
    /// up to the timeout of the peer, with 10 % of jitter
    /// (`RandomizationFactor`).
    fn schedule(&mut self) {
        let interval = (self.base_ms * 2f64.powi(self.failures.min(20) as i32))
            .min(self.timeout.as_millis() as f64);
        self.last_interval = jittered(interval);
        self.failures = self.failures.saturating_add(1);
        self.next = Instant::now() + self.last_interval;
    }

    /// Whether an offer is due, scheduling the next one when it is.
    ///
    /// A peer that is only reachable through the relay retries a few times
    /// and then once an hour, the way `iceRetryState` does.
    fn due(&mut self, now: Instant, relayed: bool) -> bool {
        if now < self.next {
            return false;
        }
        if self.hourly {
            self.next = now + GUARD_HOURLY;
            return true;
        }
        if relayed {
            if self.retries >= GUARD_MAX_ICE_RETRIES {
                self.hourly = true;
                self.next = now + GUARD_HOURLY;
                return false;
            }
            self.retries += 1;
        }
        self.schedule();
        true
    }
}

/// A peer of the network map.
#[derive(Clone, Debug)]
pub struct PeerInfo {
    pub wg_pubkey: String,
    pub allowed_ips: Vec<String>,
    pub fqdn: String,
    pub endpoint: Option<SocketAddr>,
    pub connected: bool,
    pub last_handshake: Option<Duration>,
}

/// The client state.
pub struct Client {
    /// The key of the peer: the connection with the management server
    /// lives in the thread that reads the updates of the network map.
    pub mgmt_key: crate::nacl::PeerKey,
    /// The updates of the network map that the management server sends.
    pub sync_events: Receiver<pb::SyncResponse>,
    pub signal: SignalClient,
    pub ice: IceRunner,
    pub iface: String,
    pub wg_port: u16,
    /// The tunnel of the client, in the kernel module or in userspace.
    pub tunnel: crate::wg::Tunnel,
    pub our_ip: String,
    pub our_ip6: String,
    pub dns: String,
    pub mtu: u16,
    pub fqdn: String,
    pub peers: Vec<PeerInfo>,
    pub routes: Vec<(String, String)>,
    /// The networks that every peer routes, by public key.
    pub routed: HashMap<String, Vec<String>>,
    /// The peers that can route every network, by network.
    pub candidates: HashMap<String, Vec<String>>,
    pub dns_servers: Vec<String>,
    pub relay_urls: Vec<String>,
    /// The token that authenticates this peer with the relay server.
    pub relay_token: RelayToken,
    /// The handle of the relay server, when it is connected.
    pub relay: Option<crate::relay::Handle>,
    /// The events that come from the relay server.
    pub relay_events: Option<Receiver<RelayEvent>>,
    /// The connections with the relay servers of other peers, by URL.
    foreign_relays: HashMap<String, ForeignRelay>,
    /// The peers that are reached through the relay server of their own.
    peer_relays: HashMap<String, String>,
    /// The local proxy of the peers that go through the relay.
    pub relay_proxies: HashMap<String, crate::relay::Proxy>,
    pub stun_servers: Vec<String>,
    pub signal_host: String,
    pub signal_port: u16,
    pub state: String,
    /// Peers that answered a connectivity check.
    connected: HashMap<String, SocketAddr>,
    /// The local address of the path of every connected peer: whether it is
    /// still configured tells if the P2P path survived a network change
    /// (`p2pPathLost` of the official client).
    local_endpoints: HashMap<String, std::net::IpAddr>,
    /// The P2P paths lost to a network change, waiting for their relay.
    marks: HashMap<String, UnderlayMark>,
    /// The safety net of the last redial, when one is armed.
    recovery: Option<Recovery>,
    /// The readiness of the control plane, shared with the reader threads.
    pub control: Arc<ControlPlane>,
    /// The cancellation flag of the reader threads: it is tripped when the
    /// client is dropped, so a reader in its backoff ends at once and the
    /// teardown does not wait for it.
    pub stop: Arc<crate::thread::Stop>,
    /// The reconnection guard of every peer (`guard.Guard` of the official).
    guards: HashMap<String, PeerGuard>,
    /// The last handshake of every peer, in seconds since the epoch, cached
    /// for the watchdog (one dump serves every peer).
    wg_ages: Vec<([u8; 32], Option<i64>)>,
    /// When the handshakes were read for the last time.
    last_wg_scan: Instant,
    /// Our public address and mapped port, discovered with STUN.
    public_addr: Option<SocketAddr>,
    /// Our session id for every peer. The recent versions of NetBird only
    /// start the ICE negotiation when the offer carries one, and they start it
    /// again when it changes.
    session_ids: HashMap<String, Vec<u8>>,
    /// Events coming from the ICE socket reader thread.
    ice_events: Receiver<IceEvent>,
    /// Pending STUN transaction used to discover the reflexive address.
    pending_stun: Option<StunRequest>,
    /// Fingerprint of the candidate list already queued for every peer, so the
    /// trickle does not become a flood.
    sent_candidates: HashMap<String, u64>,
    /// When the offer was last queued for every peer.
    last_offer_to: HashMap<String, std::time::Instant>,
    /// The last offer answered for every peer (its ufrag and session id) and
    /// when, so a peer that repeats it does not get a new answer.
    answered: HashMap<String, (u64, std::time::Instant)>,
    /// Last time the endpoint of a peer was restored.
    last_refresh: HashMap<String, std::time::Instant>,
    /// Whether the route of the exit node is already installed.
    exit_node_installed: bool,
    /// The peer of the exit node of the map: only one is applied at a time.
    exit_node_peer: Option<String>,
    /// Whether the exit node of the map also routes `::/0`.
    exit_node_v6: bool,
    /// Whether the overlay has an IPv6 address, so the router also forwards
    /// IPv6.
    pub has_v6: bool,
    /// Whether the routing of the networks that this peer serves is applied.
    router_active: bool,
    /// The DNS forwarder of the domains of the routed networks, when it is
    /// running (the `dnsfwd` of the official client).
    forwarder: Option<Arc<crate::dns::Forwarder>>,
    /// The stop flag of the forwarder, to bring it down on a map that no
    /// longer serves any domain.
    forwarder_stop: Option<Arc<AtomicBool>>,
    /// The domains the forwarder is serving, so a new map only restarts it
    /// when they changed.
    forwarder_domains: Vec<crate::dns::ForwarderEntry>,
    /// The groups of the resolver that send the queries of the domains of the
    /// routed networks to the peer that owns them.
    route_dns_groups: Vec<crate::dns::Group>,
    /// The names that the resolver answered, with the addresses of the answer,
    /// for the routes defined by domains: the client adds them to the peer
    /// that owns the domain (the `DnsInterceptor` of the official client).
    domain_events: Receiver<crate::dns::Resolution>,
    /// The domains of the routes of the map, with the peer that owns them.
    route_domains: Vec<(String, String)>,
    /// The addresses that the domains of the routes resolved to, per peer:
    /// each one is a route in the table of the tunnel and an allowed IP of the
    /// peer, so the traffic goes through the tunnel.
    dynamic_routed: HashMap<String, Vec<String>>,
    /// The domain and the peer each dynamic prefix came from, so a map that
    /// drops the route takes the prefix away.
    dynamic_owner: HashMap<String, (String, String)>,
    /// The options of the connection.
    pub options: Options,
    /// The public key of this peer.
    pub public_key: String,
    /// The resolver of the DNS, when it is running.
    pub resolver: Option<Arc<crate::dns::Resolver>>,
    /// The `resolv.conf` of the host, while it points to our resolver.
    pub resolv_conf: Option<crate::dns::ResolvConf>,
    /// The groups and the servers of the DNS in force, so a new map only
    /// touches the resolver when the DNS of the network changed.
    pub dns_groups: Vec<crate::dns::Group>,
    pub dns_upstreams: Vec<std::net::SocketAddr>,
    /// Whether the last signal message of a peer carried a Rosenpass public
    /// key, so `peer_preshared_key` knows which branch applies. Every peer
    /// starts as "no Rosenpass".
    remote_rosenpass: HashMap<String, bool>,
    /// The route selector: the routes the user selected or deselected
    /// (`routeselector.RouteSelector` of the official client).
    selector: crate::selector::RouteSelector,
    /// Where the selector is persisted, so the `networks` command of another
    /// process shares it.
    selector_path: std::path::PathBuf,
    /// The stamp of the selector file when it was last read, so a change made
    /// by another process is noticed.
    selector_stamp: Option<(u64, u64)>,
    /// The last map of the network, so a selection change re-applies the
    /// routes without waiting for the management server to send it again.
    last_map: Option<pb::NetworkMap>,
    /// The post-quantum exchange of Rosenpass, when `--enable-rosenpass` is
    /// on: the server, the per-peer recovery state and the events channel.
    rosenpass: Option<crate::rosenpass::integration::Integration>,
}

/// Tells which peers of the map are new and which ones are gone.
///
/// The state of the peers that stay (the address, the last handshake) is
/// kept: only the list of the allowed IPs and the name are updated.
pub fn merge_peers(old: &mut Vec<PeerInfo>, fresh: &[PeerInfo]) -> (Vec<String>, Vec<String>) {
    let mut added = Vec::new();
    for p in fresh {
        match old.iter_mut().find(|k| k.wg_pubkey == p.wg_pubkey) {
            Some(k) => {
                k.allowed_ips = p.allowed_ips.clone();
                k.fqdn = p.fqdn.clone();
            }
            None => {
                added.push(p.wg_pubkey.clone());
                let mut k = p.clone();
                k.endpoint = None;
                k.connected = false;
                k.last_handshake = None;
                old.push(k);
            }
        }
    }
    let gone: Vec<String> = old
        .iter()
        .filter(|k| !fresh.iter().any(|n| n.wg_pubkey == k.wg_pubkey))
        .map(|k| k.wg_pubkey.clone())
        .collect();
    old.retain(|k| fresh.iter().any(|n| n.wg_pubkey == k.wg_pubkey));
    (added, gone)
}

/// A fingerprint of the selector file (length and FNV-1a of the bytes), so a
/// change made by another process is noticed without trusting the mtime
/// resolution of the filesystem.
fn selector_stamp(path: &std::path::Path) -> Option<(u64, u64)> {
    let data = std::fs::read(path).ok()?;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in &data {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    Some((data.len() as u64, h))
}

/// The prefix length of a network, for the order of the `networks` list.
fn prefix_bits(network: &str) -> i32 {
    // A merged entry is "0.0.0.0/0, ::/0": the first prefix decides.
    let first = network.split(',').next().unwrap_or(network).trim();
    match first.split_once('/') {
        Some((_, n)) => n.trim().parse::<i32>().unwrap_or(-1),
        // A route defined only by domains has no network: `netip.Prefix`
        // zero value, whose `Bits()` is -1 (it sorts first).
        None => -1,
    }
}

/// Builds the list of networks of a map, the way `ListNetworks` of the
/// official daemon does.
///
/// Every route of the map becomes an entry (even a deselected one, so it can
/// be selected again), except the v6 half of an exit pair, which is merged
/// into its v4 entry and marked hidden. `resolved` are the addresses that the
/// domains of the routes resolved to, by prefix (`dynamic_owner` of the
/// client).
pub fn networks_from_map(
    nm: &pb::NetworkMap,
    sel: &crate::selector::RouteSelector,
    resolved: &HashMap<String, (String, String)>,
) -> Vec<crate::state::NetworkEntry> {
    // The first route of every NetID: the group of the official map.
    let mut first: std::collections::BTreeMap<&str, &pb::Route> =
        std::collections::BTreeMap::new();
    for r in &nm.routes {
        first.entry(r.net_id.as_str()).or_insert(r);
    }
    // The v6 halves of an exit pair: hidden and merged into the v4 entry.
    let mut merged_v6: Vec<&str> = Vec::new();
    for (id, r) in &first {
        if let Some(base) = id.strip_suffix("-v6") {
            if r.network == "::/0"
                && first.get(base).map(|b| b.network == "0.0.0.0/0").unwrap_or(false)
            {
                merged_v6.push(id);
            }
        }
    }

    let mut entries: Vec<crate::state::NetworkEntry> = Vec::new();
    for (id, r) in &first {
        let hidden = merged_v6.contains(id);
        // The v6 prefix of an exit pair extends the range of the v4 entry.
        let network = if hidden {
            r.network.clone()
        } else if !r.domains.is_empty() {
            // A route defined by domains has no network: the official client
            // leaves the prefix zero when the protobuf carries domains
            // (`toRoutes` in `client/internal/engine.go`), so it sorts first
            // and its range is never printed (the network of the database is
            // not used even when one is set).
            String::new()
        } else {
            let paired = format!("{}-v6", id);
            if merged_v6.contains(&paired.as_str()) {
                if let Some(v6) = first.get(paired.as_str()) {
                    format!("{}, {}", r.network, v6.network)
                } else {
                    r.network.clone()
                }
            } else {
                r.network.clone()
            }
        };
        // The addresses the domains of the route resolved to, with their
        // domain (the `GetResolvedDomainsStates` of the official).
        let mut by_domain: std::collections::BTreeMap<&str, Vec<String>> =
            std::collections::BTreeMap::new();
        for d in &r.domains {
            let ips = by_domain.entry(d.as_str()).or_default();
            for (prefix, (domain, peer)) in resolved {
                if domain == d && peer == &r.peer {
                    let addr = prefix.split('/').next().unwrap_or(prefix).to_string();
                    if !ips.contains(&addr) {
                        ips.push(addr);
                    }
                }
            }
        }
        entries.push(crate::state::NetworkEntry {
            id: id.to_string(),
            network,
            domains: r.domains.clone(),
            resolved: by_domain
                .into_iter()
                // A domain that did not resolve has no entry in the map of
                // the official daemon (`ResolvedIPs`), so the route prints
                // "Resolved IPs: -" instead of an empty list.
                .filter(|(_, ips)| !ips.is_empty())
                .map(|(d, ips)| (d.to_string(), ips))
                .collect(),
            selected: sel.is_selected(id),
            hidden,
        });
    }

    // The order of `ListNetworks`: by prefix length, then address, then ID.
    entries.sort_by(|a, b| {
        prefix_bits(&a.network)
            .cmp(&prefix_bits(&b.network))
            .then_with(|| a.network.cmp(&b.network))
            .then_with(|| a.id.cmp(&b.id))
    });
    entries
}

/// The destination ports of a route ACL, as the tokens of an nftables set.
///
/// The management sends either a single port or a range
/// (`mgmProto.PortInfo`), and the official converts both into the same
/// `firewall.Port` (`acl/manager.go:667-686`).
fn port_tokens(info: Option<&pb::PortInfo>) -> Vec<String> {
    let selection = match info.and_then(|i| i.port_selection.as_ref()) {
        Some(s) => s,
        None => return Vec::new(),
    };
    match selection {
        pb::port_info::PortSelection::Port(p) => vec![p.to_string()],
        pb::port_info::PortSelection::Range(r) => vec![format!("{}-{}", r.start, r.end)],
    }
}

/// The networks of the peers that a rule of the map names.
///
/// The current servers send `sourcePrefixes` and the old ones only the address
/// of the peer, where the unspecified one means every peer. `None` is a rule
/// that can not be read.
#[allow(deprecated)]
fn rule_peers(rule: &pb::FirewallRule) -> Option<Vec<netlink::AllowedIp>> {
    if rule.source_prefixes.is_empty() {
        let addr: std::net::IpAddr = rule.peer_ip.parse().ok()?;
        let mut peer = netlink::AllowedIp::host(addr);
        if addr.is_unspecified() {
            peer.prefix = 0;
        }
        return Some(vec![peer]);
    }
    rule.source_prefixes
        .iter()
        .map(|raw| {
            let (prefix, addr) = raw.split_last()?;
            let addr = if let Ok(v4) = <[u8; 4]>::try_from(addr) {
                std::net::IpAddr::from(v4)
            } else {
                std::net::IpAddr::from(<[u8; 16]>::try_from(addr).ok()?)
            };
            let max = netlink::AllowedIp::host(addr).prefix;
            (*prefix <= max).then_some(netlink::AllowedIp { addr, prefix: *prefix })
        })
        .collect()
}

/// The destination port of a rule of the map: a port, a range or, for every
/// port, an empty text. `None` is a rule that can not be read.
///
/// The text of the server never goes to the firewall, only the numbers in it.
/// A server that means every port may send the range 0-0.
fn rule_port(rule: &pb::FirewallRule) -> Option<String> {
    let (start, end) = match rule.port_info.as_ref().and_then(|i| i.port_selection.as_ref()) {
        Some(pb::port_info::PortSelection::Port(p)) if *p != 0 => (*p, *p),
        Some(pb::port_info::PortSelection::Range(r)) if r.start == 0 && r.end == 0 => {
            return Some(String::new());
        }
        Some(pb::port_info::PortSelection::Range(r)) => (r.start, r.end),
        _ if rule.port.is_empty() => return Some(String::new()),
        _ => {
            let port = rule.port.parse().ok()?;
            (port, port)
        }
    };
    let named = rule.protocol == pb::RuleProtocol::Tcp as i32
        || rule.protocol == pb::RuleProtocol::Udp as i32;
    if !named || start == 0 || start > end || end > 65535 {
        return None;
    }
    Some(if start == end { start.to_string() } else { format!("{}-{}", start, end) })
}

/// The firewall rules of the map, with the ones of the options of this host.
///
/// `rosenpass` is the port of the post-quantum exchange, when it is on. It and
/// the DNS forwarder of a routing peer are services of the client itself, which
/// no rule of the map names.
fn firewall_rules(
    nm: &pb::NetworkMap,
    opts: &Options,
    public_key: &str,
    rosenpass: Option<u16>,
) -> crate::firewall::FirewallRules {
    let rule = |direction: &str, protocol: &str, port: String, action: &str| {
        crate::firewall::FirewallRule {
            direction: direction.to_string(),
            protocol: protocol.to_string(),
            port,
            action: action.to_string(),
            peers: Vec::new(),
            destination: String::new(),
        }
    };
    let mut forward = Vec::new();
    let mut input: Vec<crate::firewall::FirewallRule> = Vec::new();
    if let Some(port) = rosenpass {
        input.push(rule("in", "udp", port.to_string(), "accept"));
    }
    if opts.block_inbound {
        forward.push(rule("in", "any", String::new(), "drop"));
        return crate::firewall::FirewallRules { forward, input };
    }
    // A server without access rules says so by leaving the flag out: every
    // peer has access, as in the official client.
    if nm.firewall_rules.is_empty() && !nm.firewall_rules_is_empty {
        input.push(rule("in", "any", String::new(), "accept"));
    }
    for r in &nm.firewall_rules {
        let drop = r.action == pb::RuleAction::Drop as i32;
        // A rule that can not be read never opens anything: one that accepts
        // is skipped, and one that drops takes in every protocol, port and peer.
        let protocol = match r.protocol {
            x if x == pb::RuleProtocol::Tcp as i32 => "tcp",
            x if x == pb::RuleProtocol::Udp as i32 => "udp",
            x if x == pb::RuleProtocol::Icmp as i32 => "icmp",
            x if x == pb::RuleProtocol::All as i32 || drop => "any",
            _ => continue,
        };
        let port = match rule_port(r) {
            Some(port) => port,
            None if drop => String::new(),
            None => continue,
        };
        let peers = match rule_peers(r) {
            Some(peers) => peers,
            None if drop => Vec::new(),
            None => continue,
        };
        let inbound = r.direction == pb::RuleDirection::In as i32;
        let direction = if inbound { "in" } else { "out" };
        let rule = rule(direction, protocol, port, if drop { "drop" } else { "accept" });
        forward.push(rule.clone());
        if !inbound {
            continue;
        }
        if peers.is_empty() {
            input.push(rule.clone());
        }
        // The server sends a rule per peer: the ones that only differ in the
        // address become one.
        for peer in peers {
            let whole = peer.prefix == netlink::AllowedIp::host(peer.addr).prefix;
            let text = if whole {
                peer.addr.to_string()
            } else {
                format!("{}/{}", peer.addr, peer.prefix)
            };
            let same = input.iter_mut().find(|i| {
                whole
                    && i.protocol == rule.protocol
                    && i.port == rule.port
                    && i.action == rule.action
                    && i.peers.first().is_some_and(|p| {
                        !p.contains('/') && p.contains(':') == peer.addr.is_ipv6()
                    })
            });
            match same {
                Some(i) if i.peers.contains(&text) => {}
                Some(i) => i.peers.push(text),
                None => input.push(crate::firewall::FirewallRule {
                    peers: vec![text],
                    ..rule.clone()
                }),
            }
        }
    }
    // Block access to the local networks from the tunnel.
    if opts.block_lan_access {
        for net in &[
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "fc00::/7",
            "fe80::/10",
        ] {
            forward.push(crate::firewall::FirewallRule {
                destination: net.to_string(),
                ..rule("in", "any", String::new(), "drop")
            });
        }
    }
    let resolves_domains = nm
        .peer_config
        .as_ref()
        .is_some_and(|c| c.routing_peer_dns_resolution_enabled)
        && nm.routes.iter().any(|r| r.peer == public_key && !r.domains.is_empty());
    if resolves_domains && !opts.disable_server_routes {
        for protocol in ["udp", "tcp"] {
            let port = crate::dns::forwarder_server_port().to_string();
            input.push(rule("in", protocol, port, "accept"));
        }
    }
    crate::firewall::FirewallRules { forward, input }
}

/// Options of the connection, taken from the command line.
#[derive(Clone, Debug)]
pub struct Options {
    /// Name of the WireGuard interface.
    pub interface: String,
    /// MTU of the interface: zero takes the one of the peer configuration.
    pub mtu: u16,
    /// WireGuard listen port: zero picks a free one.
    pub wg_port: u16,
    /// Do not configure the DNS.
    pub disable_dns: bool,
    /// Do not manage the firewall rules.
    pub disable_firewall: bool,
    /// Do not request the IPv6 overlay.
    pub disable_ipv6: bool,
    /// Do not install the routes of the network map.
    pub disable_client_routes: bool,
    /// Do not act as a router for the server routes.
    pub disable_server_routes: bool,
    /// Block the inbound connections.
    pub block_inbound: bool,
    /// Block the access to the local networks.
    pub block_lan_access: bool,
    /// Connect to the peers only when there is traffic.
    pub lazy_connection: bool,
    /// Let the management server enable the SSH server on this peer.
    pub allow_server_ssh: bool,
    /// Watch the underlay network and renegotiate instead of restarting
    /// (`-N`/`--network-monitor`; off by default on Linux).
    pub network_monitor: bool,
    /// The pre-shared key of the account (`--preshared-key`), applied to
    /// every peer. `None` when the flag is absent.
    pub preshared_key: Option<[u8; 32]>,
    /// `--enable-rosenpass`: derive the rendezvous key of every peer from
    /// the pair of WireGuard public keys (`presharedKey` of the official
    /// client) and replace it with the ones of the post-quantum exchange.
    pub enable_rosenpass: bool,
    /// `--rosenpass-permissive`: a peer without Rosenpass keeps the account
    /// key instead of the seed.
    pub rosenpass_permissive: bool,
    /// Descriptor of the TUN interface, when the caller already owns it.
    /// On Android the VpnService provides it, so the client does not open
    /// `/dev/net/tun` itself.
    pub tun_fd: Option<i32>,
    /// Path of the state file. The route selector is persisted next to it, so
    /// the `networks` command of another process shares the selection.
    pub state_path: std::path::PathBuf,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            interface: "thinwg0".to_string(),
            mtu: 0,
            wg_port: 0,
            disable_dns: false,
            disable_firewall: false,
            disable_ipv6: false,
            disable_client_routes: false,
            disable_server_routes: false,
            block_inbound: false,
            block_lan_access: false,
            lazy_connection: false,
            allow_server_ssh: false,
            network_monitor: false,
            preshared_key: None,
            enable_rosenpass: false,
            rosenpass_permissive: false,
            tun_fd: None,
            state_path: std::path::PathBuf::from(crate::state::DEFAULT_PATH),
        }
    }
}

/// The deterministic "seed" pre-shared key of Rosenpass
/// (`rosenpass.DeterministicSeedKey` of the official client).
///
/// Both ends derive the same key from their pair of WireGuard public keys:
/// the keys are ordered as strings and their first 16 bytes (the first 16
/// characters of the base64 key) are concatenated. The official hands those
/// 32 bytes to `wgtypes.NewKey`, which only checks the length and copies them
/// as they are: the key is the literal ASCII of the concatenation, not a
/// base64 decoding of it.
///
/// The key is not quantum-safe: it only seeds WireGuard until the post-
/// quantum exchange of Rosenpass rotates in a real one. It exists so both
/// ends of a keyless Rosenpass pair still negotiate the first handshake.
pub(crate) fn deterministic_seed_key(local_key: &str, remote_key: &str) -> Option<[u8; 32]> {
    let lk = local_key.as_bytes();
    let rk = remote_key.as_bytes();
    if lk.len() < 16 || rk.len() < 16 {
        return None;
    }
    let mut key = [0u8; 32];
    if local_key > remote_key {
        key[..16].copy_from_slice(&lk[..16]);
        key[16..].copy_from_slice(&rk[..16]);
    } else {
        key[..16].copy_from_slice(&rk[..16]);
        key[16..].copy_from_slice(&lk[..16]);
    }
    Some(key)
}

/// The pre-shared key of a peer, the `presharedKey` of the official client
/// (`peer/conn.go`).
///
/// The account key of `--preshared-key` seeds every peer. Without it, a peer
/// of `--enable-rosenpass` uses the deterministic seed of the pair of keys,
/// unless the remote peer has no Rosenpass and this one is permissive: then
/// the account key (none) is kept, the way a permissive peer still accepts a
/// keyless one. Once Rosenpass has completed an exchange for the peer, `None`
/// is returned so the reconfiguration does not overwrite the managed key.
pub(crate) fn peer_preshared_key(
    account: Option<[u8; 32]>,
    enable_rosenpass: bool,
    permissive: bool,
    remote_rosenpass: bool,
    initialized: bool,
    local_key: &str,
    remote_key: &str,
) -> Option<[u8; 32]> {
    // `conn.config.RosenpassConfig.PubKey == nil`: Rosenpass is off here, so
    // the account key (or none) is the key of the peer.
    if !enable_rosenpass {
        return account;
    }
    // A remote peer without Rosenpass keeps the account key in permissive
    // mode; in strict mode it falls through to the seed, which the remote
    // cannot know, so the peer cannot connect at all.
    if !remote_rosenpass && permissive {
        return account;
    }
    // Rosenpass has already set a key for the peer: do not overwrite it.
    if initialized {
        return None;
    }
    if let Some(key) = account {
        return Some(key);
    }
    deterministic_seed_key(local_key, remote_key)
}

/// The 32-byte WireGuard public key of a base64 key, when it is one.
fn peer_key_bytes(key: &str) -> Option<[u8; 32]> {
    let bytes = crate::mgmt::base64_decode(key)?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

/// The type of a UDP name server in the network map; 0 is an invalid one.
const UDP_NAME_SERVER: i64 = 1;

/// The error of a kernel without WireGuard in a build that needs it.
pub const NO_KERNEL_WIREGUARD: &str =
    "the kernel has no usable WireGuard and this build has no userspace-wg";

/// Says why the WireGuard of the kernel is not used. It is an error in a build
/// without the tunnel in userspace.
fn fall_back_to_userspace(reason: &str) -> Result<(), String> {
    if !cfg!(feature = "userspace-wg") {
        eprintln!("  the kernel module is not usable ({})", reason);
        return Err(NO_KERNEL_WIREGUARD.to_string());
    }
    eprintln!(
        "WARNING: the kernel module is not usable ({}): the tunnel runs in userspace, which is slower",
        reason
    );
    Ok(())
}

/// Reads the DNS of the network map.
///
/// Returns the flat list of the addresses (for the state file and the
/// `resolv.conf`) and the groups with their domains. The groups that the
/// official client keeps: only the UDP servers, each with its port.
fn parse_dns(
    nm: &pb::NetworkMap,
    disable: bool,
) -> (Vec<String>, Vec<crate::dns::Group>) {
    let mut flat = Vec::new();
    let mut groups = Vec::new();
    if disable {
        return (flat, groups);
    }
    let dc = match &nm.dns_config {
        Some(dc) => dc,
        None => return (flat, groups),
    };
    // ServiceEnable == false disables the DNS of the network completely,
    // as --disable-dns does: the resolver is not started and the DNS of
    // the host is not touched.
    if !dc.service_enable {
        return (flat, groups);
    }
    // TODO: the CustomZones of the map are not implemented yet.
    for g in &dc.name_server_groups {
        let mut servers: Vec<std::net::SocketAddr> = Vec::new();
        for ns in &g.name_servers {
            // Only the UDP servers are used, as the official client does.
            if ns.ns_type != UDP_NAME_SERVER {
                continue;
            }
            let ip: std::net::IpAddr = match ns.ip.parse() {
                Ok(ip) => ip,
                Err(_) => continue,
            };
            let port = if ns.port > 0 && ns.port <= 65535 {
                ns.port as u16
            } else {
                53
            };
            servers.push(std::net::SocketAddr::new(ip, port));
        }
        if servers.is_empty() {
            continue;
        }
        for ns in &g.name_servers {
            flat.push(ns.ip.clone());
        }
        groups.push(crate::dns::Group {
            domains: g.domains.clone(),
            servers,
            primary: g.primary,
            search_enabled: g.search_domains_enabled,
            // The upstream resolvers of the network answer the subdomains of
            // their domains too (`upstreamResolverBase.MatchSubdomains`).
            match_subdomains: true,
        });
    }
    (flat, groups)
}

/// The groups of the resolver that send the queries of the domains of the
/// routed networks to the peer that owns them.
///
/// A route that carries only domains is a name that another peer resolves
/// (the `dnsfwd` of that peer): the queries of the name have to leave towards
/// the overlay address of that peer at the port the clients use, not to the
/// servers of the network. This is the `DnsInterceptor` of the official
/// client (`client/internal/routemanager/dnsinterceptor`).
/// Reconciles the route selector with a network map
/// (`updateRouteSelectorFromManagement` of the official client).
///
/// The v4/v6 exit pairs are mirrored, and the exit nodes are made mutually
/// exclusive: a persisted user selection wins, otherwise the node management
/// marks for automatic use (`SkipAutoApply=false`), the lexicographically
/// first when several are marked. Without either, no exit node is forced on.
/// An explicit "deselect all" is never overridden.
pub fn sync_selector_from_management(
    sel: &mut crate::selector::RouteSelector,
    nm: &pb::NetworkMap,
) {
    // The v6 half of an exit pair follows its v4 base, so the pair is a
    // single toggle.
    let mut by_id: std::collections::BTreeMap<&str, &pb::Route> =
        std::collections::BTreeMap::new();
    for r in &nm.routes {
        by_id.entry(r.net_id.as_str()).or_insert(r);
    }
    let bases: Vec<&str> = by_id.keys().copied().collect();
    for id in bases {
        if let Some(base) = id.strip_suffix("-v6") {
            if by_id.get(id).map(|r| r.network == "::/0").unwrap_or(false)
                && by_id.get(base).map(|b| b.network == "0.0.0.0/0").unwrap_or(false)
            {
                sel.sync_paired_selection(base, id);
            }
        }
    }

    if sel.is_deselect_all() {
        return;
    }

    // The exit nodes of the map, keyed by their base NetID.
    let mut exits: std::collections::BTreeMap<String, &pb::Route> =
        std::collections::BTreeMap::new();
    for r in &nm.routes {
        let is_exit = r.network == "0.0.0.0/0" || r.network == "::/0";
        if !is_exit || r.net_id.ends_with("-v6") {
            continue;
        }
        exits.entry(r.net_id.clone()).or_insert(r);
    }
    if exits.is_empty() {
        return;
    }

    let all_ids: Vec<String> = exits.keys().cloned().collect();
    let mut user_selected: Vec<String> = Vec::new();
    let mut selected_by_mgmt: Vec<String> = Vec::new();
    for (id, r) in &exits {
        if sel.has_user_selection(id) {
            if sel.is_selected(id) {
                user_selected.push(id.clone());
            }
        } else if !r.skip_auto_apply {
            selected_by_mgmt.push(id.clone());
        }
    }
    let preferred: String = user_selected
        .iter()
        .min()
        .or_else(|| selected_by_mgmt.iter().min())
        .cloned()
        .unwrap_or_default();
    sel.set_exclusive_exit_node(&preferred, &all_ids);
}

fn route_dns_groups(
    nm: &pb::NetworkMap,
    peers: &[PeerInfo],
    selector: &crate::selector::RouteSelector,
) -> Vec<crate::dns::Group> {
    let debug = crate::debug::on("ROUTES");
    let mut groups = Vec::new();
    for r in &nm.routes {
        if r.domains.is_empty() {
            continue;
        }
        // A route the user deselected is not served by the resolver, the way
        // `FilterSelected` drops it from the routes of the client.
        if selector.is_deselected(&r.net_id) {
            continue;
        }
        // The overlay address of the routing peer: the first allowed IP of the
        // peer that carries the route.
        let ip: std::net::IpAddr = match peers
            .iter()
            .find(|p| p.wg_pubkey == r.peer)
            .and_then(|p| p.allowed_ips.first())
            .and_then(|a| a.split('/').next())
            .and_then(|ip| ip.parse().ok())
        {
            Some(ip) => ip,
            None => {
                if debug {
                    eprintln!(
                        "  route-dns: no peer for route {} via {} (domains {:?})",
                        r.network, r.peer, r.domains
                    );
                }
                continue;
            }
        };
        if debug {
            eprintln!("  route-dns: {} -> {} ({:?})", r.domains.join(","), ip, r.domains);
        }
        let servers = vec![std::net::SocketAddr::new(
            ip,
            crate::dns::FORWARDER_CLIENT_PORT,
        )];
        for d in &r.domains {
            groups.push(crate::dns::Group {
                domains: vec![d.clone()],
                servers: servers.clone(),
                primary: false,
                search_enabled: false,
                // A route domain matches only itself unless it is a wildcard:
                // the forwarder of the peer refuses the subdomains of a plain
                // domain (`getMatchingEntries` in `dnsfwd/forwarder.go`).
                match_subdomains: false,
            });
        }
    }
    groups
}

/// The servers the resolver forwards the names it does not own to: the ones of
/// the network or, when the network has none, the ones of the host (the
/// official client forwards to the resolvers of the host in that case).
fn forward_servers(network: &[std::net::SocketAddr]) -> Vec<std::net::SocketAddr> {
    if network.is_empty() {
        crate::dns::host_nameservers()
    } else {
        network.to_vec()
    }
}

/// The groups of the resolver: the ones of the DNS of the network and the
/// ones of the domains of the routed networks.
fn combined_groups(
    network: &[crate::dns::Group],
    routes: &[crate::dns::Group],
) -> Vec<crate::dns::Group> {
    let mut out = network.to_vec();
    out.extend(routes.iter().cloned());
    out
}

/// Connects and brings the tunnel up.
///
/// The `key` is the identity of the peer: resolved from `NB_PRIVATE_KEY` or
/// from the key file of the previous run when the host logs in again as a peer
/// that is already registered, or a fresh one otherwise.  `reuse_identity` says
/// which of the two it is.
pub fn up(
    host: &str,
    setup_key: &str,
    hostname: &str,
    opts: &Options,
    key: crate::nacl::PeerKey,
    reuse_identity: bool,
) -> Result<(Client, Vec<crate::thread::Joined>), String> {
    let iface = opts.interface.as_str();
    let mut opts = opts.clone();
    let mut mgmt = MgmtClient::connect(host, key)?;
    // The capabilities of the peer are announced in the login, the way the
    // official client does: `SourcePrefixes` always, `IPv6Overlay` only when
    // the overlay IPv6 is not disabled (`--disable-ipv6`).
    let mut meta = MgmtClient::peer_meta_v6(hostname, !opts.disable_ipv6);
    if opts.allow_server_ssh {
        meta.flags = Some(pb::Flags {
            server_ssh_allowed: true,
            ..Default::default()
        });
    }
    // The device flow is only for a first registration without a setup key: it
    // prints a URL and waits for a human.  When the key of an already
    // registered peer was restored there is nothing to authenticate - the
    // management recognises the peer by its public key - so running the flow
    // here would block the client on a URL nobody is going to open.
    let jwt = if setup_key.is_empty() && !reuse_identity {
        crate::oauth::device_flow(&mut mgmt)?
    } else {
        String::new()
    };
    let login = mgmt.login(setup_key, &jwt, meta.clone())?;
    let peer_config = login.peer_config.clone().unwrap_or_default();
    let netbird_config = login.netbird_config.clone().unwrap_or_default();

    let our_ip = peer_config.address.split('/').next().unwrap_or("").to_string();
    let our_ip6 = String::new();
    let dns = peer_config.dns.clone();
    let mtu = if opts.mtu > 0 {
        opts.mtu
    } else if peer_config.mtu > 0 {
        peer_config.mtu as u16
    } else {
        1280
    };
    let fqdn = peer_config.fqdn.clone();
    if peer_config.lazy_connection_enabled {
        opts.lazy_connection = true;
    }

    let signal_uri = netbird_config
        .signal
        .as_ref()
        .map(|s| s.uri.clone())
        .unwrap_or_default();
    let (signal_host, signal_port) = ice::split_host_port(&signal_uri, 443);
    let stun_servers: Vec<String> = netbird_config
        .stuns
        .iter()
        .map(|s| s.uri.clone())
        .collect();
    let relay_cfg = netbird_config.relay.clone().unwrap_or_default();
    let relay_urls: Vec<String> = relay_cfg.urls.clone();
    let relay_token = RelayToken::default();
    relay_token.update(&relay_cfg);

    let (sync, sync_stream) = mgmt.sync_stream(&meta)?;
    let nm = sync.network_map.clone().unwrap_or_default();

    // The stream of the management server stays open: it sends the
    // updates of the map of the network, that is, the peers that come
    // and the peers that go. A thread reads them and the main loop
    // applies them.
    //
    // When the stream goes away the thread reopens it in place, with the
    // backoff of the official client, instead of giving up: the data plane
    // (the interface, the routes, the firewall, the DNS) is not touched, the
    // way the official client reconnects inside `Sync`. The thread only ends
    // when the client is gone (the receiver of the updates is dropped).
    let mgmt_key = mgmt.key().clone();
    let priv_key = mgmt_key.private_bytes();
    // A clone for the reader thread: it reconnects and logs in again with the
    // same identity, while the client keeps its own copy.
    let thread_key = mgmt_key.clone();
    // The readiness of the control plane, shared with the reader threads of
    // the management stream, the signal stream and the relay. The initial
    // management stream is up: `sync_stream` just returned.
    let control = Arc::new(ControlPlane::default());
    control.mgmt_up(true);
    // The cancellation flag of the readers of this session.
    let stop = crate::thread::Stop::new();
    let stop_on_error = crate::thread::TripOnDrop::new(stop.clone());
    let (sync_tx, sync_rx) = std::sync::mpsc::channel::<pb::SyncResponse>();
    let mgmt_host = host.to_string();
    let mgmt_control = control.clone();
    let mgmt_stop = stop.clone();

    let peers: Vec<PeerInfo> = nm
        .remote_peers
        .iter()
        .map(|p| PeerInfo {
            wg_pubkey: p.wg_pub_key.clone(),
            allowed_ips: p.allowed_ips.clone(),
            fqdn: p.fqdn.clone(),
            endpoint: None,
            connected: false,
            last_handshake: None,
        })
        .collect();

    let mut routes: Vec<(String, String)> = Vec::new();
    // The routes defined by domains, with the peer that owns them: the client
    // resolves the names through that peer and routes their addresses to it
    // (the `DnsInterceptor` of the official client). They are collected here
    // as well, because the first map does not go through `apply_map_update`.
    let mut route_domains: Vec<(String, String)> = Vec::new();
    if !opts.disable_client_routes {
        for r in &nm.routes {
            if crate::debug::on("ROUTES") {
                eprintln!("  route {} via {} domains={:?}", r.network, r.peer, r.domains);
            }
            // A route defined by domains has no prefix of its own: its
            // addresses are learned from the answers of the resolver and
            // installed then (the `DnsInterceptor` of the official client).
            if !r.domains.is_empty() {
                for d in &r.domains {
                    route_domains.push((d.clone(), r.peer.clone()));
                }
                continue;
            }
            routes.push((r.network.clone(), r.peer.clone()));
        }
    }

    // Every peer that announces a network can route it, but only one of
    // them can be the gateway: the kernel checks the destination of every
    // packet against the allowed IPs of the peers and picks the most
    // specific one, so the network has to be in a single peer.
    //
    // The peer that connects first takes it, so the network is assigned
    // when the connections are known and not when the map arrives.
    let mut candidates: HashMap<String, Vec<String>> = HashMap::new();
    for (network, peer) in &routes {
        let entry = candidates.entry(network.clone()).or_default();
        if !entry.contains(peer) {
            entry.push(peer.clone());
        }
    }
    let routed: HashMap<String, Vec<String>> = HashMap::new();
    // The groups of name servers with the domains whose queries go to them:
    // the names of the peers are in the domain of the network, and the
    // server of the network is the one that knows them.
    let (dns_servers, dns_groups) = parse_dns(&nm, opts.disable_dns);

    // The tunnel lives in the module of the kernel when the device has it.
    // The devices that do not have it (an old router, for example) get the
    // tunnel in userspace, over a TUN device: the routing of the host is
    // the same, so every feature of the client works the same way.
    //
    // The listen port has to be free: the kernel WireGuard module creates a
    // UDP socket for it and fails with EADDRINUSE if another process (for
    // example the official client running on the same host) already uses it.
    let wg_port = if opts.wg_port > 0 {
        opts.wg_port
    } else {
        free_udp_port()?
    };
    // The netlink layout depends on the kernel module: the current ones use
    // YNL and the old ones generic netlink with the legacy attributes.
    let priv_key = priv_key;
    #[cfg(target_os = "android")]
    let layout: Option<netlink::Layout> = None;
    #[cfg(not(target_os = "android"))]
    let layout = {
        if let Err(e) = netlink::delete_interface(iface) {
            eprintln!("delete_interface({}): {}", iface, e);
        }
        match netlink::create_interface(iface) {
            Ok(_) => match netlink::detect_layout(iface, &priv_key, wg_port) {
                Ok(l) => {
                    eprintln!("wireguard netlink layout: ok");
                    Some(l)
                }
                Err(e) => {
                    if let Err(ed) = netlink::delete_interface(iface) {
                        eprintln!("  delete_interface({}) after layout failure: {}", iface, ed);
                    }
                    fall_back_to_userspace(&e.to_string())?;
                    None
                }
            },
            Err(e) => {
                fall_back_to_userspace(&e.to_string())?;
                None
            }
        }
    };
    // In userspace the interface is a TUN device of this program: it has
    // to exist before the address and the routes are set.
    #[cfg(feature = "userspace-wg")]
    let tun = if layout.is_none() {
        eprintln!("wireguard: the tunnel runs in userspace");
        #[cfg(target_os = "android")]
        {
            let fd = opts.tun_fd.ok_or("the TUN descriptor of the VpnService is missing")?;
            Some(crate::wg::tun::Tun::from_fd(fd)?)
        }
        #[cfg(not(target_os = "android"))]
        {
            Some(crate::wg::tun::Tun::open(iface)?)
        }
    } else {
        None
    };

    let public_key = mgmt_key.public_base64();
    // The post-quantum exchange, when `--enable-rosenpass` is on: the server
    // starts here, before the first offer, so the offers carry its key.
    let rosenpass = if opts.enable_rosenpass {
        match crate::rosenpass::integration::Integration::start(
            public_key.clone(),
            opts.preshared_key,
        ) {
            Ok(rp) => {
                eprintln!("rosenpass: the post-quantum exchange is on");
                Some(rp)
            }
            Err(e) => {
                eprintln!("  rosenpass: the server does not start: {}", e);
                None
            }
        }
    } else {
        None
    };
    // The firewall of the peers, unless it is disabled. The rules come from
    // the map of the network, and they are in place before the interface is up.
    if !opts.disable_firewall {
        let port = rosenpass.as_ref().map(|rp| rp.port());
        let rules = firewall_rules(&nm, &opts, &public_key, port);
        if let Err(e) = crate::firewall::apply_firewall(&rules, iface) {
            if opts.block_inbound {
                return Err(format!("--block-inbound needs the firewall: {}", e));
            }
            eprintln!("  firewall: the access rules are NOT applied to this host: {}", e);
        }
    }

    // Our overlay address, and bring the interface up so that the kernel
    // installs the routes for the peers allowed IPs.
    #[cfg(not(target_os = "android"))]
    {
        if let Ok(ip) = our_ip.parse::<std::net::Ipv4Addr>() {
            if let Err(e) = crate::ifaddrs::set_address(iface, ip, 16) {
                eprintln!("  set_address({}, {}) failed: {}", iface, ip, e);
            }
        }
        if peer_config.address_v6.len() >= 17 {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&peer_config.address_v6[..16]);
            let prefix = peer_config.address_v6[16];
            let ip = std::net::Ipv6Addr::from(oct);
            if let Err(e) = crate::ifaddrs::set_address6(iface, ip, prefix) {
                eprintln!("  set_address6({}, {}) failed: {}", iface, ip, e);
            }
        }
        crate::ifaddrs::set_link_up(iface, true).map_err(|e| format!("link up: {}", e))?;
        if let Some(l) = layout {
            if let Err(e) = netlink::set_fwmark(l, iface, crate::firewall::FW_MARK) {
                eprintln!("  set_fwmark failed: {}", e);
            }
        }
        if let Err(e) = crate::ifaddrs::set_mtu(iface, mtu) {
            eprintln!("  set_mtu({}) failed: {}", iface, e);
        }
        // The routing of the tunnel: the rules that give the routes of the
        // host precedence and the table where the routes of the network go.
        crate::firewall::setup_routing(iface);
    }
    let _ = (iface, mtu);

    // Peers without endpoint yet: the allowed IPs create the routes.
    for p in &peers {
        // The allowed IPs keep their prefix: the kernel routes the whole
        // network through the peer that routes it.
        let allowed: Vec<netlink::AllowedIp> = p
            .allowed_ips
            .iter()
            .filter_map(|a| netlink::AllowedIp::parse(a))
            .chain(
                routed
                    .get(&p.wg_pubkey)
                    .map(|v| {
                        v.iter()
                            .filter_map(|a| netlink::AllowedIp::parse(a))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default(),
            )
            .collect();
        if allowed.is_empty() {
            continue;
        }
        let mut pubkey = [0u8; 32];
        if let Some(bytes) = crate::mgmt::base64_decode(&p.wg_pubkey) {
            if bytes.len() == 32 {
                pubkey.copy_from_slice(&bytes);
            }
        }
        if let Some(l) = layout {
            // The pre-shared key of the peer. At this point no signal message
            // has arrived, so the remote is assumed without Rosenpass.
            let psk = peer_preshared_key(
                opts.preshared_key,
                opts.enable_rosenpass,
                opts.rosenpass_permissive,
                false,
                false,
                &mgmt_key.public_base64(),
                &p.wg_pubkey,
            );
            let _ = netlink::set_peers(
                l,
                iface,
                &[netlink::Peer {
                    public_key: pubkey,
                    allowed_ips: allowed,
                    endpoint: None,
                    keepalive: 25,
                    preshared_key: psk,
                }],
            );
        }
    }

    // The addresses of the peers go through the tunnel, one route each, so
    // they are not taken by another client of the same network.
    for p in &peers {
        for allowed in &p.allowed_ips {
            if let Some(addr) = allowed
                .split('/')
                .next()
                .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
            {
                let _ = crate::firewall::add_host_route(iface, addr);
            }
            if let Some(addr) = allowed
                .split('/')
                .next()
                .and_then(|ip| ip.parse::<std::net::Ipv6Addr>().ok())
            {
                let _ = crate::firewall::add_host_route6(iface, addr);
            }
        }
    }

    // The routes of the network map are assigned by `assign_routes_at_map`
    // right before this function returns: the peer that routes each network
    // is its gateway, the default routes belong to the exit node, and all of
    // them are installed on the map, not when the peer connects.

    // The SSH server is not launched: there is no management JWT
    // authentication, so system sshd is refused in `cmd_up`.

    // The relay server is used when the peers cannot reach each other
    // directly. The official client keeps the connection to the relay up as
    // the fallback of the peer-to-peer path, so it is opened whenever the
    // management announces a relay (there is no flag to disable it).
    let (relay, relay_events) = if !relay_urls.is_empty() {
        match connect_relay_to(&relay_urls, &relay_token, &mgmt_key, control.clone(), stop.clone()) {
            Ok(h) => (Some(h.0), Some(h.1)),
            Err(e) => {
                eprintln!("  relay: {}", e);
                (None, None)
            }
        }
    } else {
        (None, None)
    };

    // Signal channel (sending) with the same identity as the management one.
    // The receiving side uses a separate connection: the signal server refuses
    // a second registration of the same peer id.
    let signal = SignalClient::connect_sender(&signal_host, signal_port, mgmt_key.clone())?;

    // ICE runner: the socket is shared with the WireGuard traffic.
    let creds = IceCredentials::generate();
    let (ice, events) =
        IceRunner::new(wg_port, our_ip.parse::<std::net::Ipv4Addr>().ok(), creds.clone())
            .map_err(|_| "ice runner failed".to_string())?;

    // The tunnel: the module of the kernel when the device has it, the
    // TUN device of this program when it does not.
    let tunnel = match layout {
        Some(l) => crate::wg::Tunnel::Kernel {
            layout: l,
            iface: iface.to_string(),
            port: wg_port,
        },
        #[cfg(not(feature = "userspace-wg"))]
        None => return Err(NO_KERNEL_WIREGUARD.to_string()),
        #[cfg(feature = "userspace-wg")]
        None => {
            let tun = tun.ok_or("the TUN device of the tunnel is not open")?;
            let mut device = crate::wg::device::Device::new(priv_key);
            // A peer may start its handshake before this side configures it.
            for key in peers.iter().filter_map(|p| peer_key_bytes(&p.wg_pubkey)) {
                device.add_peer(key);
            }
            crate::wg::Tunnel::Userspace { device, tun }
        }
    };

    // The servers of the groups, in the address family and port of each one.
    // The main servers are the ones of the groups without a domain.
    let dns_upstreams: Vec<std::net::SocketAddr> =
        dns_groups.iter().flat_map(|g| g.servers.clone()).collect();
    // The route selector: the routes the user selected or deselected. It is
    // loaded from its file (persisted by the `networks` command) and
    // reconciled with the map before the routes are built.
    let mut selector = crate::selector::RouteSelector::load(&crate::selector::path(&opts.state_path));
    sync_selector_from_management(&mut selector, &nm);
    // The domains that other peers resolve for us (the routes that carry
    // domains): their queries go to the forwarder of the peer that owns them.
    let route_dns_groups = if opts.disable_dns {
        Vec::new()
    } else {
        route_dns_groups(&nm, &peers, &selector)
    };
    // The groups of the resolver: the name servers of the network and the
    // domains of the routed networks. When there is none, there is nothing to
    // resolve and no resolver runs.
    let combined = combined_groups(&dns_groups, &route_dns_groups);
    // The servers the resolver forwards to: the ones of the network or, when
    // the network has none, the ones of the host. A map with only route
    // domains has no server of its own, and the official client forwards the
    // names it does not own to the resolvers of the host.
    let resolver_upstreams: Vec<std::net::SocketAddr> = forward_servers(&dns_upstreams);
    // The resolver of the DNS for the peers: it listens in the address of
    // the peer of the overlay and forwards the queries to the servers of
    // the network, and the resolv.conf of the host points to it. The port
    // is the first free in UDP and TCP (53, then 5053, then a random one)
    // and, when it is not 53, the traffic of the port 53 of the address is
    // redirected to it (the DNAT is installed by `ResolvConf::setup`).
    #[cfg(target_os = "android")]
    let (resolver, resolv_conf): (
        Option<std::sync::Arc<crate::dns::Resolver>>,
        Option<crate::dns::ResolvConf>,
    ) = (None, None);
    #[cfg(not(target_os = "android"))]
    let (resolver, resolv_conf) = if opts.disable_dns || combined.is_empty() {
        (None, None)
    } else {
        let local: std::net::Ipv4Addr = match our_ip.parse() {
            Ok(ip) => ip,
            Err(_) => {
                eprintln!("  the address of the peer is not an address: {}", our_ip);
                return Err("the address of the peer is not an address".into());
            }
        };
        let stop = Arc::new(AtomicBool::new(false));
        let port = match crate::dns::select_port(local) {
            Ok(port) => port,
            Err(e) => {
                eprintln!("  the resolver of the DNS has no free port in {}: {}", local, e);
                return Err("the resolver of the DNS has no free port".into());
            }
        };
        match crate::dns::Resolver::start_with_groups(
            local,
            port,
            combined.clone(),
            resolver_upstreams.clone(),
            stop,
        ) {
            Ok(resolver) => {
                eprintln!(
                    "  the resolver of the DNS listens in {}:{}",
                    local,
                    resolver.local_port()
                );
                let upstream_ips: Vec<std::net::IpAddr> =
                    resolver_upstreams.iter().map(|a| a.ip()).collect();
                let conf = crate::dns::ResolvConf::setup(
                    std::path::Path::new("/etc/resolv.conf"),
                    iface,
                    local,
                    resolver.local_port(),
                    &combined,
                    &upstream_ips,
                );
                (Some(resolver), Some(conf))
            }
            Err(e) => {
                eprintln!(
                    "  the resolver of the DNS does not start in {}:{}: {}",
                    local, port, e
                );
                (None, None)
            }
        }
    };

    // The resolver reports the names it answers, so the routes defined by
    // domains put the traffic to their addresses in the tunnel of the peer
    // that owns the domain.
    let (domain_tx, domain_rx) = std::sync::mpsc::channel();
    if let Some(resolver) = &resolver {
        resolver.set_observer(domain_tx);
    }

    // The management reader starts only after all fallible setup, so a failed
    // start does not leave a reader behind.
    let mgmt_joined = crate::thread::spawn_named_tracked("tnb-mgmt", move || {
        let mut mgmt = Some(mgmt);
        let mut stream = Some(sync_stream);
        let mut failures: u32 = 0;
        loop {
            if mgmt_stop.tripped() {
                return;
            }
            let resp = match (mgmt.as_mut(), stream) {
                (Some(m), Some(id)) => match m.sync_next(id, &mgmt_stop) {
                    Ok(Some(resp)) => {
                        failures = 0;
                        resp
                    }
                    Ok(None) => {
                        if mgmt_stop.tripped() {
                            return;
                        }
                        eprintln!("the stream of the management server was closed by the server");
                        mgmt_control.mgmt_up(false);
                        mgmt = None;
                        stream = None;
                        continue;
                    }
                    Err(e) => {
                        if mgmt_stop.tripped() {
                            return;
                        }
                        eprintln!("the stream of the management server ended: {}", e);
                        mgmt_control.mgmt_up(false);
                        mgmt = None;
                        stream = None;
                        continue;
                    }
                },
                _ => {
                    let wait = stream_reconnect_delay(failures);
                    failures = failures.saturating_add(1);
                    eprintln!(
                        "reconnecting the management stream in {} ms",
                        wait.as_millis()
                    );
                    mgmt_stop.sleep(wait);
                    if mgmt_stop.tripped() {
                        return;
                    }
                    match MgmtClient::connect(&mgmt_host, thread_key.clone()).and_then(|mut m| {
                        let (first, id) = m.sync_stream(&meta)?;
                        Ok((m, first, id))
                    }) {
                        Ok((m, first, id)) => {
                            eprintln!("the management stream is back");
                            failures = 0;
                            mgmt_control.mgmt_up(true);
                            mgmt = Some(m);
                            stream = Some(id);
                            first
                        }
                        Err(e) => {
                            eprintln!("  the management stream could not be reopened: {}", e);
                            continue;
                        }
                    }
                }
            };
            if crate::debug::on("SYNC") {
                let n = resp
                    .network_map
                    .as_ref()
                    .map(|m| m.remote_peers.len())
                    .unwrap_or(0);
                eprintln!("the map of the network was updated: {} peers", n);
            }
            if sync_tx.send(resp).is_err() {
                break;
            }
        }
    });

    // From here on the client itself trips the flag when it goes away.
    stop_on_error.disarm();
    let mut client = Client {
        mgmt_key,
        sync_events: sync_rx,
        signal,
        ice,
        iface: iface.to_string(),
        wg_port,
        tunnel,
        our_ip,
        our_ip6,
        dns,
        mtu,
        fqdn,
        peers,
        routes,
        routed,
        candidates,
        dns_servers,
        relay_urls,
        relay_token,
        relay,
        relay_events,
        foreign_relays: HashMap::new(),
        peer_relays: HashMap::new(),
        relay_proxies: HashMap::new(),
        stun_servers,
        signal_host: signal_host.clone(),
        signal_port,
        state: "connected".to_string(),
        connected: HashMap::new(),
        local_endpoints: HashMap::new(),
        marks: HashMap::new(),
        recovery: None,
        control,
        stop,
        guards: HashMap::new(),
        wg_ages: Vec::new(),
        last_wg_scan: Instant::now(),
        last_refresh: HashMap::new(),
        exit_node_installed: false,
        exit_node_peer: None,
        exit_node_v6: false,
        has_v6: peer_config.address_v6.len() >= 17,
        router_active: false,
        forwarder: None,
        forwarder_stop: None,
        forwarder_domains: Vec::new(),
        route_dns_groups,
        domain_events: domain_rx,
        route_domains,
        dynamic_routed: HashMap::new(),
        dynamic_owner: HashMap::new(),
        session_ids: HashMap::new(),
        public_addr: None,
        ice_events: events,
        pending_stun: None,
        sent_candidates: HashMap::new(),
        last_offer_to: HashMap::new(),
        answered: HashMap::new(),
        options: opts.clone(),
        public_key,
        resolver,
        resolv_conf,
        dns_groups,
        dns_upstreams,
        remote_rosenpass: HashMap::new(),
        selector,
        selector_path: crate::selector::path(&opts.state_path),
        selector_stamp: None,
        last_map: Some(nm.clone()),
        rosenpass,
    };
    client.selector_stamp = selector_stamp(&client.selector_path);
    // The routes of the initial map are chosen with the selector in front, the
    // way the official client picks them on every sync, the first one included.
    client.apply_routes(&nm);
    // The networks that we route for the other peers (the server side).
    client.apply_server_routes(&nm);
    crate::sshd::apply(&client.iface, &client.options, &nm);
    // The relay connection was opened before the map was known, so it has not
    // subscribed to any peer yet. Subscribe now, or the server would only tell
    // us which peers are online after it drops the idle connection and the
    // client reconnects, which can take the whole idle timeout of the server.
    if client.relay.is_some() {
        let relay_peers: Vec<String> =
            client.peers.iter().map(|p| p.wg_pubkey.clone()).collect();
        if let Err(e) = client.relay_subscribe(&relay_peers) {
            eprintln!("  relay subscribe: {}", e);
        }
    }
    // The token of the management reader travels with the client: the teardown
    // waits for it with the bound of the official client.
    Ok((client, vec![mgmt_joined]))
}

/// An address the way the signal messages carry it.
fn ip_bytes(ip: Option<std::net::IpAddr>) -> Option<Vec<u8>> {
    ip.map(|ip| match ip {
        std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
        std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
    })
}

/// The token that authenticates the peer with the relay server.
///
/// The management server sends a new one before the old one expires, so the
/// client and the reader thread of the relay share it: a connection that is
/// reopened uses the last one that came.
#[derive(Clone, Default)]
pub struct RelayToken(Arc<Mutex<Vec<u8>>>);

impl RelayToken {
    /// Takes the token of a configuration of the management server. One
    /// without a token leaves the current one in place.
    ///
    /// The payload is the expiration timestamp and the signature the
    /// management server computed with the secret both servers share.
    fn update(&self, cfg: &pb::RelayConfig) {
        let sig = match crate::mgmt::base64_decode(&cfg.token_signature) {
            Some(sig) if !sig.is_empty() => sig,
            _ => return,
        };
        let mut token = vec![1u8]; // HMAC-SHA256
        token.extend_from_slice(&sig);
        token.extend_from_slice(cfg.token_payload.as_bytes());
        if let Ok(mut current) = self.0.lock() {
            *current = token;
        }
    }

    /// The token to authenticate with, empty when the network has none.
    fn current(&self) -> Vec<u8> {
        self.0.lock().map(|t| t.clone()).unwrap_or_default()
    }
}

/// Opens the connection with the relay server.
///
/// The connection is owned by the reader thread: the client sends the
/// messages of the peers through a channel, so the socket is never used by
/// two threads at the same time.
fn connect_relay_to(
    urls: &[String],
    token: &RelayToken,
    key: &crate::nacl::PeerKey,
    control: Arc<ControlPlane>,
    stop: Arc<crate::thread::Stop>,
) -> Result<(crate::relay::Handle, Receiver<RelayEvent>), String> {
    if urls.is_empty() {
        return Err("the network has no relay server".into());
    }
    if token.current().is_empty() {
        return Err("the network has no relay token".into());
    }
    // The address of the relay can be overridden, to test the client
    // against a local server.
    let urls = match std::env::var("NB_RELAY_URL") {
        Ok(u) if !u.is_empty() => vec![u],
        _ => urls.to_vec(),
    };
    // A relay that does not answer is not an error of the start: the reader
    // thread keeps trying, as the relay manager of the official client does.
    let relay = match connect_first_relay(&urls, key, &token.current()) {
        Ok(relay) => Some(relay),
        Err(e) => {
            eprintln!("  relay: {}", e);
            None
        }
    };
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let pool = crate::relay::BufferPool::default();
    // The reader thread owns the connection and writes the messages that
    // the client sends through the channel.
    let events = spawn_relay_reader(
        urls,
        key.clone(),
        token.clone(),
        control,
        stop,
        relay,
        rx,
        pool.clone(),
    );
    Ok((crate::relay::Handle::new(tx, pool), events))
}

/// The relay servers that are tried at the same time (`maxConcurrentServers`).
const MAX_RELAY_DIALS: usize = 7;

/// Connects to the relay server that answers first (`ServerPicker.Pick`).
fn connect_first_relay(
    urls: &[String],
    key: &crate::nacl::PeerKey,
    token: &[u8],
) -> Result<crate::relay::Relay, String> {
    let (key, token) = (key.clone(), token.to_vec());
    first_relay(urls, move |url| crate::relay::Relay::connect(url, &key, &token))
}

/// The first relay server that `dial` reaches.
fn first_relay<F>(urls: &[String], dial: F) -> Result<crate::relay::Relay, String>
where
    F: Fn(&str) -> Result<crate::relay::Relay, String> + Clone + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    for url in urls.iter().take(MAX_RELAY_DIALS) {
        let (url, dial, tx) = (url.clone(), dial.clone(), tx.clone());
        crate::thread::spawn_named("tnb-relay-dial", move || {
            // A connection that nobody waits for any more is closed here.
            let _ = tx.send(dial(&url));
        });
    }
    drop(tx);
    let mut errors = Vec::new();
    for opened in rx {
        match opened {
            Ok(relay) => {
                eprintln!("  relay connected: {} ({})", relay.address, relay.instance_url);
                if let Ok((host, _)) = crate::relay::split_relay_url(&relay.address) {
                    crate::servers::remember(&host, relay.server_ip());
                }
                return Ok(relay);
            }
            Err(e) => errors.push(e),
        }
    }
    Err(errors.join("; "))
}

/// The relay servers of other peers that may be connected at the same time.
/// The peers choose their addresses, so the number has a limit.
const MAX_FOREIGN_RELAYS: usize = 8;
/// How long a connection with the relay server of other peers stays open
/// without one of them.
const FOREIGN_RELAY_IDLE: Duration = Duration::from_secs(60);

/// A connection with the relay server of other peers.
///
/// Two peers on different servers meet on one of them. This connection is not
/// reopened by itself: the next offer of a peer does it. Its thread ends when
/// this value is dropped.
struct ForeignRelay {
    /// The messages for the server. They wait here until it is connected.
    tx: crate::relay::Handle,
    events: Receiver<RelayEvent>,
    /// The peers that are online there.
    online: HashSet<String>,
    /// When a peer needed it last.
    used: Instant,
}

impl ForeignRelay {
    fn open<F>(dial: F) -> ForeignRelay
    where
        F: FnOnce() -> Result<crate::relay::Relay, String> + Send + 'static,
    {
        let (tx, outgoing) = mpsc::channel();
        let (events_tx, events) = mpsc::channel();
        let pool = crate::relay::BufferPool::default();
        let thread_pool = pool.clone();
        crate::thread::spawn_named("tnb-relay-peer", move || {
            match dial() {
                Ok(mut relay) => {
                    eprintln!("  relay of a peer connected: {}", relay.address);
                    serve_relay(&mut relay, &outgoing, &events_tx, &thread_pool);
                }
                Err(e) => eprintln!("  relay of a peer: {}", e),
            }
        });
        ForeignRelay {
            tx: crate::relay::Handle::new(tx, pool),
            events,
            online: HashSet::new(),
            used: Instant::now(),
        }
    }
}

/// Where a peer is reached: on its own relay server, or on ours (`None`).
///
/// The peer with the greater key decides, and the other one comes to its
/// server (`preferredRelayServer`).
fn relay_of_peer(home: &str, theirs: &str, peer_decides: bool) -> Option<String> {
    (peer_decides && !theirs.is_empty() && theirs != home).then(|| theirs.to_string())
}

/// Decodes the list of peer ids of a message of the relay server.
fn peer_ids_of(payload: &[u8]) -> Vec<[u8; crate::relay::PEER_ID_SIZE]> {
    let mut out = Vec::new();
    let mut rest = payload;
    while rest.len() >= crate::relay::PEER_ID_SIZE {
        let mut id = [0u8; crate::relay::PEER_ID_SIZE];
        id.copy_from_slice(&rest[..crate::relay::PEER_ID_SIZE]);
        out.push(id);
        rest = &rest[crate::relay::PEER_ID_SIZE..];
    }
    out
}

/// The datagrams that come from the relay server.
pub enum RelayEvent {
    /// A datagram of a peer: the id of the peer and the payload.
    ///
    /// The server only knows the hash of the public key of the peer, so
    /// the id comes as it is and the client translates it.
    Datagram {
        /// The id of the peer that sent it.
        id: [u8; crate::relay::PEER_ID_SIZE],
        /// The payload of the datagram.
        data: crate::relay::PooledBuf,
    },
    /// The peers that are online in the relay server.
    PeersOnline(Vec<[u8; crate::relay::PEER_ID_SIZE]>),
    /// The peers that went offline in the relay server.
    PeersWentOffline(Vec<[u8; crate::relay::PEER_ID_SIZE]>),
    /// The connection with the relay server was lost.
    Disconnected,
    /// The relay came back after it dropped. The client subscribes to the
    /// peers again: the new connection does not know them.
    Reconnected,
}

/// Starts the reader thread of the relay server.
///
/// The thread owns the connection: it reads the messages of the server and
/// writes the ones that the client sends through the channel, so the socket
/// is never used by two threads at the same time.
///
/// The peer id of the server is the hash of the public key, so the datagrams
/// of a peer are matched with the proxy that serves it.
///
/// When the connection drops the thread reopens it in place, with the backoff
/// of the official streams, and tells the client with `Reconnected` so it
/// subscribes to the peers again. Without a connection to start with
/// (`relay` is `None`) the thread begins with that same step, so a relay that
/// comes up after the client is found. The thread ends when the client is gone
/// (the channel of the outgoing messages is dropped), so a session that is
/// rebuilt does not leave it behind.
pub fn spawn_relay_reader(
    urls: Vec<String>,
    key: crate::nacl::PeerKey,
    token: RelayToken,
    control: Arc<ControlPlane>,
    stop: Arc<crate::thread::Stop>,
    relay: Option<crate::relay::Relay>,
    outgoing: Receiver<Vec<u8>>,
    pool: crate::relay::BufferPool,
) -> Receiver<RelayEvent> {
    let (tx, rx) = mpsc::channel();
    crate::thread::spawn_named("tnb-relay", move || {
        let mut failures: u32 = 0;
        // The client subscribes to the peers itself when the relay is up from
        // the start; every connection opened here has to announce itself.
        let mut announce = relay.is_none();
        let mut current = relay;
        loop {
            let mut relay = match current.take() {
                Some(relay) => relay,
                None => {
                    // Reopen with the backoff of the official streams: the
                    // connection is a control connection of the client.
                    let wait = stream_reconnect_delay(failures);
                    failures = failures.saturating_add(1);
                    eprintln!("reconnecting the relay in {} ms", wait.as_millis());
                    stop.sleep(wait);
                    if stop.tripped() {
                        return;
                    }
                    let opened = connect_first_relay(&urls, &key, &token.current());
                    // What the client queued meanwhile is of no use to the new
                    // connection, and would pile up while the relay is away.
                    if !discard_queued(&outgoing) {
                        return;
                    }
                    match opened {
                        Ok(relay) => {
                            failures = 0;
                            relay
                        }
                        Err(e) => {
                            eprintln!("  the relay could not be reopened: {}", e);
                            continue;
                        }
                    }
                }
            };
            control.set_relay_home(Some((relay.instance_url.clone(), relay.server_ip())));
            control.relay_up(true);
            if announce && tx.send(RelayEvent::Reconnected).is_err() {
                return;
            }
            announce = true;

            if !serve_relay(&mut relay, &outgoing, &tx, &pool) {
                return;
            }
            control.set_relay_home(None);
            control.relay_up(false);
            if tx.send(RelayEvent::Disconnected).is_err() {
                return;
            }
        }
    });
    rx
}

/// Serves a connection with a relay server until it fails.
///
/// Returns `false` when the client is gone.
fn serve_relay(
    relay: &mut crate::relay::Relay,
    outgoing: &Receiver<Vec<u8>>,
    tx: &mpsc::Sender<RelayEvent>,
    pool: &crate::relay::BufferPool,
) -> bool {
    loop {
        // The messages that the client sends go first, so the peers do
        // not wait for the server to say something.
        loop {
            match outgoing.try_recv() {
                Ok(msg) => {
                    let result = relay.send(&msg);
                    pool.put(msg);
                    if let Err(e) = result {
                        eprintln!("  relay write: {}", e);
                        break;
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                // The client is gone: the thread ends with it.
                Err(mpsc::TryRecvError::Disconnected) => return false,
            }
        }
        match relay.read_message_view() {
            Ok(Some((kind, payload))) => match kind {
                crate::relay::msg::TRANSPORT => {
                    if payload.len() >= crate::relay::PEER_ID_SIZE {
                        let mut id = [0u8; crate::relay::PEER_ID_SIZE];
                        id.copy_from_slice(&payload[..crate::relay::PEER_ID_SIZE]);
                        let mut data = pool.take();
                        data.extend_from_slice(&payload[crate::relay::PEER_ID_SIZE..]);
                        let data = crate::relay::PooledBuf::new(data, pool.clone());
                        let _ = tx.send(RelayEvent::Datagram { id, data });
                    }
                }
                crate::relay::msg::PEERS_ONLINE => {
                    let _ = tx.send(RelayEvent::PeersOnline(peer_ids_of(payload)));
                }
                crate::relay::msg::PEERS_WENT_OFFLINE => {
                    let _ = tx.send(RelayEvent::PeersWentOffline(peer_ids_of(payload)));
                }
                _ => {}
            },
            Ok(None) => continue,
            Err(e) => {
                eprintln!("  relay: {}", e);
                return true;
            }
        }
    }
}

/// Empties the channel of the outgoing messages of the relay.
///
/// Returns `false` when the client is gone and nobody sends any more.
fn discard_queued(outgoing: &Receiver<Vec<u8>>) -> bool {
    loop {
        match outgoing.try_recv() {
            Ok(_) => {}
            Err(mpsc::TryRecvError::Empty) => return true,
            Err(mpsc::TryRecvError::Disconnected) => return false,
        }
    }
}

/// Events coming from the signal reader thread.
pub enum SignalEvent {
    /// A message from a peer.
    Message {
        from: String,
        body: sigpb::Body,
    },
    /// An error of the stream. It is followed by a reconnection, so it is
    /// only informational.
    Error(String),
    /// The stream was opened again after it dropped. The guard of every peer
    /// uses it to try again from scratch, the way the official client's
    /// `SRWatcher` does when the signal client reconnects: the addresses of
    /// the peers may have changed while the stream was down.
    Reconnected,
}

/// Starts the signal reader thread (a second connection, as the official
/// client does: one to send, one to receive).
///
/// The reader owns the stream and, when it dies, reopens it with the backoff
/// of the official client instead of giving up. It also watches itself: past
/// the inactivity threshold it sends a self-addressed heartbeat, and when the
/// probe is lost it reconnects, so a stream that is transport-alive but no
/// longer delivering messages is detected (`watchReceiveStream` of
/// `shared/signal/client/grpc.go`).
pub fn spawn_signal_reader(
    host: &str,
    port: u16,
    key: crate::nacl::PeerKey,
    probe: Option<crate::signal::ProbeSender>,
    control: Arc<ControlPlane>,
    stop: Arc<crate::thread::Stop>,
) -> (Receiver<SignalEvent>, crate::thread::Joined) {
    let (tx, rx) = mpsc::channel();
    let host = host.to_string();
    let joined = crate::thread::spawn_named_tracked("tnb-signal", move || {
        let mut failures: u32 = 0;
        // Whether the stream was already up once: a stream that comes back
        // after dropping tells the guard of every peer to try again.
        let mut connected_once = false;
        loop {
            let mut sig = match SignalClient::connect_receiver(&host, port, key.clone()) {
                Ok(s) => s,
                Err(e) => {
                    control.signal_up(false);
                    if tx.send(SignalEvent::Error(e)).is_err() {
                        return;
                    }
                    let wait = stream_reconnect_delay(failures);
                    failures = failures.saturating_add(1);
                    std::thread::sleep(wait);
                    continue;
                }
            };
            // A connection is up: the backoff starts from the base again.
            failures = 0;
            control.signal_up(true);
            if connected_once {
                if tx.send(SignalEvent::Reconnected).is_err() {
                    return;
                }
            }
            connected_once = true;
            let mut probe_sent: Option<Instant> = None;
            loop {
                match sig.recv_event() {
                    crate::signal::SignalRecv::Message(from, body) => {
                        // Any message proves the receive direction is alive.
                        probe_sent = None;
                        if tx.send(SignalEvent::Message { from, body }).is_err() {
                            return;
                        }
                    }
                    crate::signal::SignalRecv::Inactive => match probe_sent {
                        // The probe did not come back in time: the receive
                        // direction is dead, reconnect.
                        Some(t) if t.elapsed() >= crate::signal::RECEIVE_PROBE_TIMEOUT => {
                            eprintln!("  signal: the receive stream is stalled, reconnecting");
                            break;
                        }
                        Some(_) => {}
                        None => {
                            let sent = if let Some(tx) = &probe {
                                let me = key.public_base64();
                                let body = sigpb::Body {
                                    r#type: sigpb::body::Type::Heartbeat as i32,
                                    ..Default::default()
                                };
                                tx.try_send((me, body))
                            } else {
                                false
                            };
                            // Only a probe that was really queued starts the
                            // clock: with every sender busy a full queue would
                            // otherwise look like a stalled stream.
                            if sent {
                                probe_sent = Some(Instant::now());
                            }
                        }
                    },
                    crate::signal::SignalRecv::Closed => {
                        if tx
                            .send(SignalEvent::Error("signal stream closed".into()))
                            .is_err()
                        {
                            return;
                        }
                        break;
                    }
                    crate::signal::SignalRecv::Failed(e) => {
                        if tx.send(SignalEvent::Error(e)).is_err() {
                            return;
                        }
                        break;
                    }
                }
            }
            crate::signal::renew_senders();
            let wait = stream_reconnect_delay(failures);
            failures = failures.saturating_add(1);
            control.signal_up(false);
            stop.sleep(wait);
            if stop.tripped() {
                return;
            }
        }
    });
    (rx, joined)
}

/// Runs the client loop for the given duration.
///
/// `on_change` is called every time a peer connects, so the state file
/// stays up to date.
pub fn run(
    client: &mut Client,
    events: Receiver<SignalEvent>,
    netmon_events: Option<Receiver<crate::netmon::Change>>,
    duration: Option<Duration>,
    mut on_change: Option<Box<dyn FnMut(&Client)>>,
) {
    let start = Instant::now();
    let mut last_state = Instant::now() - Duration::from_secs(60);
    // When the selector file was checked for a change of another process.
    let mut last_selector = Instant::now() - Duration::from_secs(60);

    // Per-phase accounting of what the loop leaks, printed every 30 s.  The
    // allocation counter alone says how much; this says where.
    let mut phase = [0i64; 5];   // signal, map, ice, tun, checks
    let mut last_phase = Instant::now();
    let mut pending_ice: Option<IceEvent> = None;

    while duration.map(|d| start.elapsed() < d).unwrap_or(true) && !crate::STOP.load(std::sync::atomic::Ordering::Relaxed) {
        let m0 = crate::counting_alloc::net();
        // Process the signal events (non blocking).
        while let Ok(ev) = events.try_recv() {
            match ev {
                SignalEvent::Message { from, body } => {
                    handle_signal_message(client, &from, &body);
                }
                SignalEvent::Error(e) => {
                    eprintln!("signal error: {}", e);
                }
                SignalEvent::Reconnected => {
                    // The addresses of the peers may have changed while the
                    // stream was down: every guard tries again from scratch.
                    eprintln!("signal reconnected: the peers are offered again");
                    // So may our own public address.
                    client.public_addr = None;
                    client.pending_stun = None;
                    client.reset_guards();
                }
            }
        }

        // The underlay changes of the network monitor: the client renegotiates
        // instead of tearing the tunnel down.
        if let Some(nm) = netmon_events.as_ref() {
            while let Ok(change) = nm.try_recv() {
                client.on_network_change(&change);
            }
        }

        let m1 = crate::counting_alloc::net();

        // The updates of the map of the network: the peers that come and
        // the peers that go. The reader thread reopens the stream in place
        // when it drops, so this channel only disconnects when the client is
        // going down; the data plane is not rebuilt for a stream that drops.
        let mut mgmt_down = false;
        loop {
            match client.sync_events.try_recv() {
                Ok(resp) => client.apply_map_update(resp),
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    mgmt_down = true;
                    break;
                }
            }
        }
        if mgmt_down {
            eprintln!("the stream of the management server is gone for good: reconnecting");
            break;
        }

        // The names the resolver answered for the routes defined by domains:
        // their addresses go to the peer that owns the domain.
        client.drain_domain_events();

        let m1b = crate::counting_alloc::net();

        // Process the ICE socket events.
        loop {
            let ev = match pending_ice.take() {
                Some(ev) => ev,
                None => match client.ice_events.try_recv() {
                    Ok(ev) => ev,
                    Err(_) => break,
                },
            };
            match ev {
                IceEvent::Datagram(data, from) => {
                    if crate::stun::StunMessage::is_stun(&data) {
                        if let Some(msg) = crate::stun::StunMessage::parse(&data) {
                            match msg.msg_type {
                                crate::stun::BINDING_SUCCESS => {
                                    if let Some(request) = &client.pending_stun {
                                        if request.tx_id == msg.tx_id {
                                            if let Some(addr) = msg.xor_mapped_address {
                                                if crate::debug::on("ICE") {
                                                    eprintln!(
                                                        "  srflx candidate: {}:{}",
                                                        addr.ip(),
                                                        addr.port()
                                                    );
                                                }
                                                client.public_addr = Some(addr);
                                                client.pending_stun = None;
                                                // The public address is part of the
                                                // candidate set now: this queues the
                                                // new list for the peers that do not
                                                // have it yet, once.
                                                client.send_candidates();
                                            }
                                        }
                                    }
                                    // The answer to one of our checks: the
                                    // candidate we checked works, so the peer
                                    // is reachable at that address.
                                    if let Some((peer, addr)) = client.ice.on_stun_response(&msg, &data)
                                    {
                                        if crate::debug::on("ICE") {
                                            eprintln!(
                                                "  ice check answered from {} -> peer {} at {}",
                                                from, peer, addr
                                            );
                                        }
                                        client.mark_connected(&peer, addr, true);
                                    }
                                }
                                crate::stun::BINDING_REQUEST
                                    if client.ice.is_authentic_check(&msg, &data) =>
                                {
                                    // The peer is checking us: answer it and
                                    // learn its endpoint from the source
                                    // address (peer reflexive candidate).
                                    if crate::debug::on("ICE") {
                                        eprintln!(
                                            "  ice check from {} (username {})",
                                            from, msg.username.as_deref().unwrap_or("<none>")
                                        );
                                    }
                                    if let Some(username) = &msg.username {
                                        if let Some(peer) =
                                            client.ice.peer_by_check_username(username)
                                        {
                                            // Use the opposite ICE role, otherwise
                                            // the peer rejects our checks (role
                                            // conflict).
                                            if let Some(ctrl) = msg.is_controlling {
                                                client.ice.set_peer_role(&peer, ctrl);
                                            }
                                        }
                                    }
                                    if let Some(resp) = client.ice.answer_check(&msg, from) {
                                        let _ = client.ice.send(&resp, from);
                                    }
                                    // The source of the check is the address
                                    // the peer really uses to reach us: it is
                                    // the only candidate that works when the
                                    // peer hides its own addresses behind a
                                    // NAT. It is a peer reflexive candidate,
                                    // though, not a proven path: the pair is
                                    // selected only when our own triggered
                                    // check comes back (`on_stun_response`),
                                    // exactly like the ICE agent of the
                                    // official client. Marking every incoming
                                    // check as connected made the client point
                                    // at addresses with no return path (and
                                    // drop a working relay).
                                    if let Some(username) = &msg.username {
                                        if let Some(peer) =
                                            client.ice.peer_by_check_username(username)
                                        {
                                            client.ice.add_reflexive(&peer, from);
                                        }
                                    }
                                }
                                // (binding success is handled in the
                                // outer match above)
                                _ => {}

                            }
                        }
                    } else if !client.tunnel.is_kernel() {
                        // WireGuard traffic of the tunnel in userspace: the
                        // device of the tunnel decrypts it and writes the
                        // packet in the TUN device.
                        if let Some((to, answer)) = client.tunnel.receive(from, &data) {
                            if let Err(e) = client.ice.send(&answer, to) {
                                eprintln!("  wireguard: {}", e);
                            }
                        }
                    } else {
                        // WireGuard traffic: forward it to the kernel interface.
                        // The kernel checks the source address of the packet
                        // against the allowed IPs of the peer, so it has to
                        // keep the address the peer used.
                        match client.ice.forward_to_wg(&data, from) {
                            Ok(n) => {
                                if crate::debug::on("ICE") {
                                    eprintln!(
                                        "  forwarded {} bytes of WireGuard traffic to the kernel (port {})",
                                        n,
                                        client.ice.wg_port
                                    );
                                }
                                // The kernel moves the endpoint of the peer
                                // to the source of the packet, which is our
                                // own address, so it has to be restored.
                                client.refresh_endpoints();
                            }
                            Err(e) => eprintln!("  forward to WireGuard failed: {}", e),
                        }
                    }
                }
            }
        }

        // The datagrams that the kernel sends to the proxies of the relayed
        // peers go to the relay server.
        let relayed: Vec<String> = client.relay_proxies.keys().cloned().collect();
        for peer in relayed {
            let mut buf = [0u8; 2048];
            // Drain every pending datagram: one per loop let the socket fill
            // under a bulk transfer until the ACKs were dropped and the TCP
            // stream stalled.
            loop {
                let n = match client.relay_proxies.get(&peer) {
                    Some(p) => match p.take_datagram(&mut buf) {
                        Ok(n) => n,
                        // No datagram right now: the socket is not ready.
                        Err(_) => break,
                    },
                    None => break,
                };
                if let Err(e) = client.relay_send(&peer, &buf[..n]) {
                    eprintln!("  relay send to {}: {}", peer, e);
                    break;
                }
            }
        }

        // The traffic of the peers that go through the relay.
        while let Some((from, ev)) = client.next_relay_event() {
            match ev {
                RelayEvent::Datagram { id, data } => {
                    if let Some(peer) = client.peer_of_id(&id) {
                        // The proxy of the peer is created on demand: a peer
                        // that reaches us through the relay before we switched
                        // to it (or after a direct path took over) still gets
                        // its traffic delivered, and our answer goes back
                        // through the relay as well (the transport roams to
                        // the address the packet came from).
                        if !client.relay_proxies.contains_key(&peer) {
                            match crate::relay::Proxy::bind() {
                                Ok(proxy) => {
                                    client.relay_proxies.insert(peer.clone(), proxy);
                                    eprintln!("  peer {} goes through the relay", peer);
                                }
                                Err(e) => {
                                    eprintln!("  relay: {}", e);
                                    continue;
                                }
                            }
                        }
                        // The transport of the tunnel: the kernel module
                        // listens on its own port, while the device in
                        // userspace reads from the ICE socket, which is its
                        // transport.
                        let inject_port = if client.tunnel.is_kernel() {
                            client.wg_port
                        } else {
                            client.ice.local_port
                        };
                        if let Some(proxy) = client.relay_proxies.get(&peer) {
                            if let Err(e) = proxy.inject(inject_port, &data) {
                                eprintln!("  relay: {}", e);
                            }
                        }
                        // The kernel sets the endpoint of the peer to the
                        // source of the datagram, which here is the local
                        // proxy: a peer with a validated ICE path would lose
                        // it for good (nothing else re-applies the address).
                        // The direct path wins over the relay, like the proxy
                        // that the official client pauses on `onICEConnected`.
                        client.refresh_endpoint(&peer);
                    }
                }
                RelayEvent::PeersOnline(ids) => {
                    for id in ids {
                        if let Some(peer) = client.peer_of_id(&id) {
                            eprintln!("  relay: {} is online", peer);
                            if !client.peer_seen_on_relay(&peer, from.as_deref(), true) {
                                continue;
                            }
                            // The relay is the fallback of the peer-to-peer
                            // path: a peer with an active ICE path keeps it and
                            // the relay is only remembered (`onRelayConnection
                            // IsReady`: "do not switch to relay because current
                            // priority is ..."). Only a peer without a direct
                            // path is moved to the relay here.
                            if client.connected.contains_key(&peer) {
                                continue;
                            }
                            if let Err(e) = client.use_relay_for(&peer) {
                                eprintln!("  relay: {}", e);
                            }
                        }
                    }
                }
                RelayEvent::PeersWentOffline(ids) => {
                    for id in ids {
                        if let Some(peer) = client.peer_of_id(&id) {
                            eprintln!("  relay: {} went offline", peer);
                            if client.peer_seen_on_relay(&peer, from.as_deref(), false) {
                                client.leave_relay(&peer);
                            }
                        }
                    }
                }
                RelayEvent::Disconnected => {
                    eprintln!("  relay: the connection with the server was lost");
                }
                RelayEvent::Reconnected => {
                    eprintln!("  relay: the connection with the server is back");
                    // The new connection does not know the peers: subscribe
                    // again. The proxies of the peers are still valid, the
                    // server announces them once they are online.
                    let peers: Vec<String> =
                        client.peers.iter().map(|p| p.wg_pubkey.clone()).collect();
                    if let Err(e) = client.relay_subscribe(&peers) {
                        eprintln!("  relay subscribe: {}", e);
                    }
                    // It may be another server: every peer is told where we
                    // are, the connected ones as well.
                    client.last_offer_to.clear();
                    client.reset_guards();
                }
            }
        }

        let m1c = crate::counting_alloc::net();

        // The packets of the network that the TUN device of the tunnel in
        // userspace gives: they go to the peer that may use the
        // destination as the source.
        if !client.tunnel.is_kernel() {
            let mut buf = [0u8; 2048];
            loop {
                match client.tunnel.read_packet(&mut buf) {
                    Ok(Some((packet, dest))) => {
                        if crate::debug::on("WG") {
                            eprintln!("  wg tun packet len={} dest={}", packet.len(), dest);
                        }
                        if let Some(peer) = client.tunnel.peer_of_address(&dest) {
                            if let Some((to, datagram)) =
                                client.tunnel.encrypt_for(&peer, &packet)
                            {
                                if let Err(e) = client.ice.send(&datagram, to) {
                                    eprintln!("  wireguard: {}", e);
                                }
                            }
                        } else if crate::debug::on("WG") {
                            eprintln!("  wg: no peer for the packet to {}", dest);
                        }
                    }
                    Ok(None) => break,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        eprintln!("  tun read: {}", e);
                        break;
                    }
                }
            }
        }

        for (to, datagram) in client.tunnel.run_timers() {
            if let Err(e) = client.ice.send(&datagram, to) {
                eprintln!("  wireguard: {}", e);
            }
        }

        // Send the connectivity checks that are due.
        client.ice.run_checks();
        let m2 = crate::counting_alloc::net();

        // The state file is refreshed here, not on every turn of this loop.
        // The loop runs ten times a second, and the write rebuilds the whole
        // State (2.4 kB, one String per peer) and rewrites the file: measured
        // on the router, that is 24 kB/s of tmpfs writes and about a third of
        // its only core, with no traffic at all.  Five seconds is far faster
        // than anything reads that file.
        if last_state.elapsed() > Duration::from_secs(5) {
            last_state = Instant::now();
            if let Some(cb) = on_change.as_mut() {
                cb(client);
            }
        }

        // A `networks select`/`deselect` of another process is picked up here:
        // the selector file changed, so its selection is reloaded and the
        // routes are re-applied.
        if last_selector.elapsed() > Duration::from_secs(1) {
            last_selector = Instant::now();
            client.poll_selector();
        }

        // The completed and expired exchanges of Rosenpass program the
        // pre-shared keys of the peers.
        client.poll_rosenpass();

        // The peers whose P2P path was lost move to the relay once it is back
        // (`MoveMarkedToRelay`).
        client.move_marked_to_relay(Instant::now());

        // The guard of every peer: it offers a new negotiation with a backoff
        // while a peer has no working transport and watches the WireGuard
        // handshake of the ones that do, so a peer that comes up later and a
        // tunnel that died silently are both handled.
        client.run_guards();
        client.repeat_stun(Instant::now());

        // The safety net of a redial: when the control plane is not back within
        // `RECOVERY_TIMEOUT` after a network change, the client is restarted
        // (`watchControlPlaneRecovery`). Restarting means leaving this loop, so
        // the supervisor rebuilds the tunnel.
        let relay_configured = !client.relay_urls.is_empty();
        if let Some((grace, deadline)) = client.recovery.as_ref().map(|r| (r.grace, r.deadline)) {
            let now = Instant::now();
            if now >= deadline {
                eprintln!(
                    "network monitor: control plane not back within {} s after the network change, restarting the client",
                    RECOVERY_TIMEOUT.as_secs()
                );
                break;
            }
            if now >= grace && client.control.ready(relay_configured) {
                eprintln!("network monitor: control plane is back after the network change");
                client.recovery = None;
            }
        }

        // Wait for a datagram or for the next turn of the timers. A fixed
        // sleep here delayed every incoming packet of the direct path by up
        // to 100 ms.
        match client.ice_events.recv_timeout(Duration::from_millis(100)) {
            Ok(ev) => pending_ice = Some(ev),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {}
        }
        let m3 = crate::counting_alloc::net();
        phase[0] += m1 - m0;      // signal events
        phase[1] += m1b - m1;     // map updates
        phase[2] += m1c - m1b;    // ICE datagrams
        phase[3] += m2 - m1c;     // the TUN read
        phase[4] += m3 - m2;      // the checks and the state file
        if last_phase.elapsed() > Duration::from_secs(30) {
            last_phase = Instant::now();
            eprintln!(
                "phases: signal {} B  map {} B  ice {} B  tun {} B  checks {} B  (worst {})",
                phase[0], phase[1], phase[2], phase[3], phase[4],
                ["signal", "map", "ice", "tun", "checks"]
                    .iter()
                    .zip(phase.iter())
                    .max_by_key(|(_, v)| **v)
                    .map(|(n, v)| format!("{} {}", n, v))
                    .unwrap_or_default()
            );
            // The traffic of the signal channel, which is what the writer
            // thread spends its time on: how many messages leave, how many are
            // lost because the destination peer does not answer, and how many
            // connections (each one a TLS handshake) had to be opened.
            eprintln!(
                "signal: sent {}  timeouts {}  connections {}",
                crate::signal::SENT.load(std::sync::atomic::Ordering::Relaxed),
                crate::signal::TIMEOUTS.load(std::sync::atomic::Ordering::Relaxed),
                crate::signal::REOPENS.load(std::sync::atomic::Ordering::Relaxed),
            );
            phase = [0i64; 5];
        }
    }
}

/// A question for our public address that waits for its answer.
struct StunRequest {
    tx_id: [u8; 12],
    server: SocketAddr,
    /// When it was last sent.
    asked: Instant,
    /// How many times it was sent again.
    repeats: u32,
}

impl StunRequest {
    /// Whether the answer is overdue: 1 s after the first question, twice as
    /// long after each repetition, a minute at most.
    fn overdue(&self, now: Instant) -> bool {
        let wait = Duration::from_secs((1u64 << self.repeats.min(6)).min(60));
        now.saturating_duration_since(self.asked) >= wait
    }
}

impl Drop for Client {
    /// Cancels the reader threads of this session.
    ///
    /// The counterpart of `e.cancel()`, which the official runs before it tears
    /// the engine down: a reader sleeping in its backoff wakes here and ends,
    /// so the bounded wait of the teardown (`shutdownWg`) finds the threads
    /// already gone instead of spending its whole timeout on them.
    fn drop(&mut self) {
        self.stop.trip();
    }
}

/// Builds the server-reflexive candidate from the address and port that STUN
/// saw on the public side. The advertised port must be the mapped one, not
/// the local listening port: behind NAT they differ, and peers send their
/// checks to the advertised pair.
fn srflx_candidate(
    mapped: SocketAddr,
    local_addr: Option<std::net::IpAddr>,
    local_port: u16,
) -> Candidate {
    let mut c = Candidate::new(CandidateType::Srflx, mapped.ip(), mapped.port(), 1);
    c.raddr = local_addr;
    c.rport = Some(local_port);
    c
}

impl Client {
    /// Sends the offer to the peers that need it, once.
    ///
    /// It is used when the map arrives (every peer is offered a fresh
    /// negotiation) and when the signal stream comes back. The periodic
    /// re-offers are the job of the guard, which offers with a backoff while
    /// a peer has no working transport.
    pub fn send_offers(&mut self) {
        let peers: Vec<String> = self.peers.iter().map(|p| p.wg_pubkey.clone()).collect();
        for peer in peers {
            self.offer_peer(&peer);
        }
        self.send_candidates();
    }

    /// The port we advertise as our WireGuard listen port.
    ///
    /// The kernel interface binds its own UDP port, so the peers send their
    /// WireGuard traffic straight to it. The device in userspace has no port
    /// of its own: it reads the WireGuard traffic from the ICE socket, which
    /// is its transport, so the port where the traffic is really accepted is
    /// the ICE port. NetBird advertises the port of its UDP mux, which serves
    /// ICE and WireGuard at once; the userspace device emulates that mux with
    /// the ICE socket. Advertising the (unused) WireGuard port here left the
    /// peers sending their responses to a port nothing reads, and the
    /// handshake never completed.
    fn wg_listen_port(&self) -> u32 {
        if self.tunnel.is_kernel() {
            self.wg_port as u32
        } else {
            self.ice.local_port as u32
        }
    }

    /// The `RosenpassConfig` of the offers and answers, when the exchange is
    /// on: our public key and the port of our server (`buildOfferAnswer`).
    fn rosenpass_config(&self) -> Option<sigpb::RosenpassConfig> {
        self.rosenpass.as_ref().map(|rp| sigpb::RosenpassConfig {
            rosenpass_pub_key: rp.pub_key().to_vec(),
            rosenpass_server_addr: rp.server_addr(),
        })
    }

    /// NetBird assigns the controlling ICE role to the peer with the
    /// lexicographically greater canonical base64 public key (`isController`).
    fn peer_controlling_for(&self, peer: &str) -> bool {
        let canonical = |key: &str| {
            crate::nacl::base64_encode(
                &crate::mgmt::base64_decode(key).unwrap_or_default(),
            )
        };
        let mine = canonical(&self.public_key);
        self.peers
            .iter()
            .find(|p| p.wg_pubkey == peer)
            .is_some_and(|p| canonical(&p.wg_pubkey).as_str() > mine.as_str())
    }

    /// The overlay address of a peer, the first allowed IP without its prefix.
    /// It is the `wireGuardIP` the official passes to `OnConnected`.
    fn peer_overlay_ip(&self, peer: &str) -> Option<String> {
        let p = self.peers.iter().find(|p| p.wg_pubkey == peer)?;
        let first = p.allowed_ips.first()?;
        Some(first.split('/').next().unwrap_or(first).to_string())
    }

    /// Whether Rosenpass has set a managed PSK for the peer.
    fn rosenpass_initialized(&self, peer: &str) -> bool {
        match (self.rosenpass.as_ref(), peer_key_bytes(peer)) {
            (Some(rp), Some(wg_key)) => rp.is_initialized(&wg_key),
            _ => false,
        }
    }

    /// Applies the completed and expired exchanges of Rosenpass to the
    /// tunnel: the exchanged key replaces the rendezvous key, the expiries
    /// advance it by a ratchet step and later fall back.
    fn poll_rosenpass(&mut self) {
        let updates = match self.rosenpass.as_mut() {
            Some(rp) => rp.poll(),
            None => return,
        };
        for u in updates {
            if crate::debug::on("ROSENPASS") {
                eprintln!(
                    "  rosenpass: key for {} (update only {})",
                    crate::nacl::base64_encode(&u.wg_key),
                    u.update_only
                );
            }
            if let Err(e) = self.tunnel.set_preshared_key(&u.wg_key, &u.psk, u.update_only) {
                eprintln!("  rosenpass: {}", e);
            }
        }
    }

    /// Sends the offer of the signal negotiation to one peer.
    ///
    /// Returns whether the message was queued.
    fn offer_peer(&mut self, peer: &str) -> bool {
        let creds = self.ice.creds.clone();
        let payload = format!("{}:{}", creds.ufrag, creds.pwd);
        let rosenpass_config = self.rosenpass_config();
        let relay_home = self.control.relay_home();
        let session_id = session_id_for(&mut self.session_ids, peer);
        let body = sigpb::Body {
            r#type: sigpb::body::Type::Offer as i32,
            payload,
            session_id: Some(session_id),
            // The peers send their WireGuard traffic to this port: it is
            // the port the kernel listens on, or the ICE socket in userspace,
            // so the packets reach the tunnel without any forwarding.
            wg_listen_port: self.wg_listen_port(),
            net_bird_version: "0.81.2".to_string(),
            mode: Some(sigpb::Mode { direct: Some(true) }),
            features_supported: vec![],
            rosenpass_config,
            relay_server_address: relay_home.as_ref().map(|h| h.0.clone()),
            relay_server_ip: relay_home.and_then(|h| ip_bytes(h.1)),
        };
        match self.signal.send_queued(peer, &body) {
            Ok(true) => {
                self.last_offer_to.insert(peer.to_string(), Instant::now());
                true
            }
            // The queue is full: it will be tried again.
            Ok(false) => false,
            Err(e) => {
                eprintln!("offer to {} failed: {}", peer, e);
                false
            }
        }
    }

    /// Resets the guard of every peer, so every one is offered again.
    ///
    /// It is what the official client's `SRWatcher` triggers when the signal
    /// client reconnects or the candidates of the host change: the addresses
    /// may be stale, so the negotiation starts from scratch and the list of
    /// candidates is sent again.
    pub fn reset_guards(&mut self) {
        for guard in self.guards.values_mut() {
            guard.on_transport_event();
        }
        // The candidates of the peers are sent again: the peer that
        // reconnects may have missed them.
        self.sent_candidates.clear();
    }

    /// Applies one underlay change of the network monitor, the way the official
    /// redials the control connections in place (`redialOnUnderlayChange`)
    /// instead of restarting the client.
    fn on_network_change(&mut self, change: &crate::netmon::Change) {
        use crate::netmon::ChangeKind;
        match change.kind {
            // Nothing moved, or the underlay could not be read: nothing to do.
            ChangeKind::None | ChangeKind::Unknown => return,
            // Offline: the streams reconnect on their own and the sessions are
            // kept, so the next change is what renegotiates. The safety net is
            // stopped as well: nothing can come back while there is no network
            // (`stopWatch` of the official loop).
            ChangeKind::Offline => {
                eprintln!("network monitor: no default route, waiting for the network to come back");
                self.recovery = None;
                return;
            }
            _ => {}
        }
        eprintln!(
            "network monitor: underlay {} change, renegotiating without restart",
            change.kind.as_str()
        );
        crate::signal::renew_senders();
        // The connections with the relay servers of other peers belong to the
        // old network. They are opened again when a peer needs them.
        let foreign: Vec<String> = self.foreign_relays.keys().cloned().collect();
        for url in foreign {
            self.close_foreign_relay(&url);
        }
        // The cached STUN answer belongs to the old network: the next offer must
        // advertise the new one.
        self.public_addr = None;
        self.pending_stun = None;
        // Every guard tries again from scratch and the candidates are re-sent.
        self.reset_guards();
        // A P2P path whose local end went with the old network is marked, so it
        // moves to the relay once the relay is back (`markLostP2PPeers`).
        self.mark_lost_p2p();
        // The safety net of the redial: the control plane must be back within
        // 30 s or the client restarts (`watchControlPlaneRecovery`).
        self.recovery = Some(Recovery::arm(Instant::now()));
    }

    /// Marks every P2P peer whose local end is gone from the host, so it moves
    /// to the relay instead of waiting for the timeouts of ICE
    /// (`OnUnderlayChanged` + `markLostP2PPeers` of the official client).
    fn mark_lost_p2p(&mut self) {
        // Without a relay there is nothing to fall back to: the path is left to
        // ICE.
        if self.relay_urls.is_empty() {
            return;
        }
        let present: Vec<std::net::IpAddr> = ice::interface_addresses()
            .into_iter()
            .map(|(_, ip)| ip)
            .collect();
        let now = Instant::now();
        let peers: Vec<String> = self.connected.keys().cloned().collect();
        for peer in peers {
            let local = match self.local_endpoints.get(&peer) {
                Some(a) => *a,
                // The local end is unknown: the path is left to ICE, so a
                // lookup that failed does not move a healthy peer.
                None => continue,
            };
            if present.contains(&local) {
                // The local address is still configured: the path can work.
                continue;
            }
            if crate::debug::on("NETMON") {
                eprintln!(
                    "  network monitor: P2P path to {} lost (local {} gone)",
                    peer, local
                );
            }
            self.marks.insert(
                peer,
                UnderlayMark {
                    // The relay may still be the one the change sweeps.
                    not_before: now + RELAY_SWEPT_AFTER,
                    until: now + RECOVERY_TIMEOUT,
                },
            );
        }
    }

    /// Moves the peers whose P2P path was lost to the relay, once the relay is
    /// back (`MoveMarkedToRelay` of the official client).
    fn move_marked_to_relay(&mut self, now: Instant) {
        if self.marks.is_empty() {
            return;
        }
        let relay_up = self.control.relay_is_up();
        let peers: Vec<String> = self.marks.keys().cloned().collect();
        for peer in peers {
            let (not_before, until) = match self.marks.get(&peer) {
                Some(m) => (m.not_before, m.until),
                None => continue,
            };
            let still_p2p = self.connected.contains_key(&peer);
            match mark_verdict(not_before, until, still_p2p, relay_up, now) {
                MarkVerdict::Wait => continue,
                MarkVerdict::Drop => {
                    self.marks.remove(&peer);
                }
                MarkVerdict::Move => {
                    self.marks.remove(&peer);
                    self.move_to_relay(&peer);
                }
            }
        }
    }

    /// Switches one peer to the relay, closing its ICE path the way an ICE
    /// disconnect does, so the guard renegotiates P2P on the new network
    /// (`moveMarkedToRelayLocked`).
    fn move_to_relay(&mut self, peer: &str) {
        eprintln!(
            "network monitor: relay is back, switching {} to relay while P2P renegotiates",
            peer
        );
        // The ICE path is dropped: the peer uses the relay until ICE reconnects.
        self.connected.remove(peer);
        if let Some(p) = self.peers.iter_mut().find(|p| p.wg_pubkey == peer) {
            p.connected = false;
        }
        if let Err(e) = self.use_relay_for(peer) {
            eprintln!("  relay: {}", e);
        }
        // The guard tries again from scratch: the official's ICE disconnect
        // event (`SetICEConnDisconnected`).
        if let Some(g) = self.guards.get_mut(peer) {
            g.on_transport_event();
        }
        self.sent_candidates.clear();
    }

    /// Detects the ICE pairs that went silent and reacts the way the official
    /// client reacts to `ice.ConnectionStateDisconnected`
    /// (`onConnectionStateChange` -> `onICEStateDisconnected`).
    ///
    /// The pair of a peer is checked every two seconds, so three missed rounds
    /// (`ICE_DISCONNECTED_TIMEOUT`) mean the path is not there any more: the
    /// peer falls back to the relay and its guard renegotiates P2P from
    /// scratch, exactly like the official's `SetICEConnDisconnected` resets
    /// the reconnect ticker.
    fn check_ice_disconnects(&mut self, now: Instant) {
        let disconnected = ice_disconnected_timeout();
        let failed = ice_failed_timeout();
        let peers: Vec<String> = self.connected.keys().cloned().collect();
        for peer in peers {
            if let Some(silent) = self.ice.selected_silence(&peer, now) {
                if silent >= disconnected {
                    self.on_ice_disconnected(&peer, silent, failed);
                }
            }
        }
    }

    /// Handles one peer whose ICE pair went silent (`onICEStateDisconnected`).
    fn on_ice_disconnected(&mut self, peer: &str, silent: Duration, failed_timeout: Duration) {
        let failed = silent >= failed_timeout;
        eprintln!(
            "peer {} ICE disconnected ({} s without an answer{})",
            peer,
            silent.as_secs(),
            if failed { ", failed" } else { "" }
        );
        // The ICE path is gone: the peer is no longer connected through it.
        self.connected.remove(peer);
        if let Some(p) = self.peers.iter_mut().find(|p| p.wg_pubkey == peer) {
            p.connected = false;
        }
        // The pair is dropped, so a peer that answers again nominates from a
        // clean state, and the next offer starts it on the other side too
        // (`closeAgent` renews the session of the official).
        self.ice.reset_selected(peer);
        self.session_ids.remove(peer);
        // The relay takes over while P2P renegotiates (`isReadyToUpgrade`,
        // which resumes `wgProxyRelay`). Without a relay the endpoint of the
        // peer is removed (`RemoveEndpointAddress`).
        if !self.relay_urls.is_empty() {
            // The relay proxy is kept while the direct path is up (the
            // official `wgProxyRelay.Pause()`): it has to be resumed and the
            // endpoint of the peer pointed back at it (`SwitchToRelay`).
            if let Err(e) = self.use_relay_for(peer) {
                eprintln!("  relay: {}", e);
            }
        } else {
            if let Some(p) = self.peers.iter_mut().find(|p| p.wg_pubkey == peer) {
                p.endpoint = None;
            }
            self.configure_peer(peer);
        }
        // The guard restarts its ticker with the fast base and the ICE budget
        // from scratch (`SetICEConnDisconnected` -> `newReconnectTicker`).
        if let Some(g) = self.guards.get_mut(peer) {
            g.on_transport_event();
        }
        self.sent_candidates.clear();
    }

    /// Runs the guard of every peer: offers with a backoff while a peer has
    /// no working transport, and watches the WireGuard handshake.
    ///
    /// Replica of `guard.Guard.reconnectLoopWithRetry` and `WGWatcher`: the
    /// ticker of the official guard is replaced by this call, which the run
    /// loop makes ten times a second.
    pub fn run_guards(&mut self) {
        let now = Instant::now();
        // A pair that stopped answering is a disconnect, whatever the
        // WireGuard watchdog says (`onConnectionStateChange`).
        self.check_ice_disconnects(now);
        // The handshakes are read once for every peer, not once per peer, and
        // at most every `WG_SCAN_INTERVAL`.
        let active = self.connected.len() + self.relay_proxies.len();
        if active > 0 && now.saturating_duration_since(self.last_wg_scan) >= WG_SCAN_INTERVAL {
            self.last_wg_scan = now;
            // The last list stays valid when the kernel cannot give a whole one.
            if let Ok(ages) = self.tunnel.handshake_epochs() {
                self.wg_ages = ages;
            }
        }

        let peers: Vec<String> = self.peers.iter().map(|p| p.wg_pubkey.clone()).collect();
        // Whether an offer left this pass: the candidates are only re-sent
        // when there is something to negotiate, not ten times a second.
        let mut offered = false;
        for peer in &peers {
            if !self.guards.contains_key(peer) {
                self.guards.insert(peer.clone(), PeerGuard::new());
            }
            let ice = self.connected.contains_key(peer);
            let relayed = self.relay_proxies.contains_key(peer);
            let transport = ice || relayed;

            // A peer that lost its transport rebuilds the ticker (800 ms base,
            // ICE budget from scratch), like the official's disconnect events.
            if let Some(g) = self.guards.get_mut(peer) {
                if g.had_transport && !transport {
                    g.on_transport_event();
                }
                g.had_transport = transport;
            }

            if transport {
                // The WireGuard watchdog: a peer with a transport whose
                // handshake does not advance has a dead tunnel, whatever ICE
                // says.
                if self.watch_handshake(peer, now) {
                    self.on_wg_timeout(peer);
                    continue;
                }
            } else if let Some(g) = self.guards.get_mut(peer) {
                // No transport: the watchdog of the peer is not running.
                g.wg_deadline = None;
                g.wg_last = None;
            }

            // A peer with a working ICE path needs no offer, but it is offered
            // again now and then as a safety net for an endpoint that moved
            // without a signal event (the official relies on its network
            // monitor, which this client does not have yet).
            if ice {
                if let Some(g) = self.guards.get_mut(peer) {
                    g.reset();
                }
                let stale = self
                    .last_offer_to
                    .get(peer)
                    .map(|t| now.saturating_duration_since(*t) >= Duration::from_secs(300))
                    .unwrap_or(true);
                if stale && self.offer_peer(peer) {
                    offered = true;
                }
                continue;
            }

            let due = match self.guards.get_mut(peer) {
                Some(g) => g.due(now, relayed),
                None => false,
            };
            if due {
                if crate::debug::on("GUARD") {
                    if let Some(g) = self.guards.get(peer) {
                        eprintln!(
                            "  guard: offer to {} ({}), next in {} ms",
                            peer,
                            if relayed { "relayed" } else { "disconnected" },
                            g.last_interval.as_millis()
                        );
                    }
                }
                if self.offer_peer(peer) {
                    offered = true;
                }
            }
        }

        // The peers that left the map leave their guard.
        self.guards.retain(|k, _| peers.contains(k));
        self.ice.retain_sessions(&peers);
        self.peer_relays.retain(|k, _| peers.contains(k));
        self.close_idle_relays(now);
        // A peer that comes back starts anew: its answer and its candidates
        // are sent again.
        self.local_endpoints.retain(|k, _| peers.contains(k));
        self.sent_candidates.retain(|k, _| peers.contains(k));
        self.last_offer_to.retain(|k, _| peers.contains(k));
        self.answered.retain(|k, _| peers.contains(k));
        self.session_ids.retain(|k, _| peers.contains(k));
        self.last_refresh.retain(|k, _| peers.contains(k));
        self.remote_rosenpass.retain(|k, _| peers.contains(k));
        if offered {
            self.send_candidates();
        }
    }

    /// The handshake of a peer, from the last dump.
    fn peer_handshake(&self, peer: &str) -> Option<Option<i64>> {
        let key = crate::mgmt::base64_decode(peer)?;
        if key.len() != 32 {
            return None;
        }
        let mut k = [0u8; 32];
        k.copy_from_slice(&key);
        if self.wg_ages.is_empty() {
            // No dump yet: the watchdog cannot judge, so it is skipped.
            return None;
        }
        Some(
            self.wg_ages
                .iter()
                .find(|(pk, _)| *pk == k)
                .and_then(|(_, hs)| *hs),
        )
    }

    /// Whether the watchdog of a peer has to declare the tunnel dead.
    ///
    /// Returns `false` while the watchdog is not due yet, and starts it the
    /// first time the peer has a transport. A handshake that is unchanged
    /// since the last check, that is older than `wgHandshakePeriod +
    /// wgHandshakeOvertime`, or that lies in the future, means the tunnel is
    /// dead (`WGWatcher.periodicHandshakeCheck`).
    fn watch_handshake(&mut self, peer: &str, now: Instant) -> bool {
        let hs = match self.peer_handshake(peer) {
            Some(hs) => hs,
            None => return false,
        };
        let now_epoch = epoch_secs();
        let guard = match self.guards.get_mut(peer) {
            Some(g) => g,
            None => return false,
        };
        match guard.wg_deadline {
            // The watchdog starts when the peer first has a transport: the
            // baseline is "no handshake", so the first handshake that is seen
            // counts as new.
            None => {
                guard.wg_last = None;
                guard.wg_deadline = Some(now + WG_HANDSHAKE_OVERTIME);
                if crate::debug::on("GUARD") {
                    eprintln!(
                        "  guard: watching the WireGuard handshake of {} (last {:?})",
                        peer, hs
                    );
                }
                return false;
            }
            Some(d) if now < d => return false,
            _ => {}
        }
        let stale = match hs {
            None => true,
            Some(h) => {
                let too_old = h + wg_stale_secs() < now_epoch;
                h > now_epoch || too_old || Some(h) == guard.wg_last
            }
        };
        if stale {
            guard.wg_timeouts = guard.wg_timeouts.saturating_add(1);
            guard.wg_deadline = None;
            guard.reset();
            if crate::debug::on("GUARD") {
                eprintln!(
                    "  guard: WireGuard handshake timeout for {} ({} in a row)",
                    peer, guard.wg_timeouts
                );
            }
            true
        } else {
            guard.wg_last = hs;
            // The next check is due when the handshake of this one is
            // `wgHandshakePeriod + wgHandshakeOvertime` old, counting from the
            // handshake itself and not from now, exactly like the official
            // watcher re-arms its timer (`handshake.Add(checkPeriod)`).
            if let Some(h) = hs {
                let left = (h + wg_stale_secs() - now_epoch).max(0) as u64;
                guard.wg_deadline = Some(now + Duration::from_secs(left));
            } else {
                guard.wg_deadline = Some(now + wg_check_period());
            }
            false
        }
    }

    /// Drops the transport of a peer whose WireGuard handshake timed out, so
    /// the negotiation starts again (`onWGDisconnected`).
    fn on_wg_timeout(&mut self, peer: &str) {
        eprintln!(
            "peer connected but its WireGuard handshake is dead: reconnecting {}",
            peer
        );
        self.connected.remove(peer);
        // The path is gone for good: a mark on it is dropped.
        self.marks.remove(peer);
        if let Some(p) = self.peers.iter_mut().find(|p| p.wg_pubkey == peer) {
            p.endpoint = None;
            p.connected = false;
        }
        // The relay path, if it was in use, is dropped as well: the tunnel
        // over it is the one that timed out.
        self.leave_relay(peer);
        self.configure_peer(peer);
    }

    /// Restarts the WireGuard handshake watchdog of a peer: its endpoint
    /// changed, so a fresh handshake is expected (`Conn.resetEndpoint` calls
    /// `WGWatcher.Reset`).
    fn reset_handshake_watch(&mut self, peer: &str) {
        if let Some(g) = self.guards.get_mut(peer) {
            g.wg_deadline = None;
            g.wg_last = None;
        }
    }

    /// Sends our candidates to the peers that need them, once.
    ///
    /// Every offer used to re-send the whole list to every peer of the network
    /// (7 peers x 8 candidates = 56 unary gRPC calls, each one waiting for the
    /// destination peer to answer), and the offers arrive every few seconds:
    /// measured on the router that is the thread that keeps a third of the
    /// core busy, and the peer that re-offers never converges because it keeps
    /// receiving the same candidates over and over.
    ///
    /// Two rules make it a trickle, which is what ICE is: a peer without a
    /// session cannot use a candidate (it has no credentials to build a check
    /// with), and a peer that already has this exact list is skipped.
    pub fn send_candidates(&mut self) {
        self.discover_public_addr();
        let candidates = self.local_candidates();
        let fingerprint = candidates_fingerprint(&self.ice.creds.ufrag, &candidates);
        let peers: Vec<String> = self
            .peers
            .iter()
            .map(|p| p.wg_pubkey.clone())
            .filter(|k| self.ice.has_session(k))
            .collect();
        if crate::debug::on("ICE") {
            eprintln!(
                "  send_candidates: {} peers with a session, {} local candidates",
                peers.len(),
                candidates.len()
            );
        }
        for peer in peers {
            if self.sent_candidates.get(&peer).copied() == Some(fingerprint) {
                if crate::debug::on("ICE") {
                    eprintln!("  candidates to {} already sent", peer);
                }
                continue;
            }
            let session_id = session_id_for(&mut self.session_ids, &peer);
            let mut queued = true;
            for c in &candidates {
                let body = sigpb::Body {
                    r#type: sigpb::body::Type::Candidate as i32,
                    payload: c.to_ice_string(),
                    session_id: Some(session_id.clone()),
                    wg_listen_port: self.wg_listen_port(),
                    net_bird_version: "0.81.2".to_string(),
                    mode: Some(sigpb::Mode { direct: Some(true) }),
                    features_supported: vec![],
                    rosenpass_config: None,
                    relay_server_address: None,
                    relay_server_ip: None,
                };
                match self.signal.send_queued(&peer, &body) {
                    Ok(true) => {
                        if crate::debug::on("ICE") {
                            eprintln!("  candidate queued for {}: {}", peer, c.to_ice_string());
                        }
                    }
                    // The queue is full: the list is incomplete, so it does not
                    // count as sent and the next round tries again.
                    Ok(false) => {
                        if crate::debug::on("ICE") {
                            eprintln!("  candidate to {} not queued: the queue is full", peer);
                        }
                        queued = false;
                        break;
                    }
                    Err(e) => {
                        eprintln!("candidate to {} failed: {}", peer, e);
                        queued = false;
                        break;
                    }
                }
            }
            if queued {
                self.sent_candidates.insert(peer, fingerprint);
            }
        }
    }

    /// Our local candidates.
    ///
    /// The addresses of the tunnel itself are left out: they are only reachable
    /// through the tunnel that this negotiation is setting up, so they are
    /// never a usable path and they only add traffic and failed checks.
    fn local_candidates(&self) -> Vec<Candidate> {
        let mut candidates = ice::host_candidates(self.ice.local_port);
        let own: Vec<std::net::IpAddr> = [self.our_ip.as_str(), self.our_ip6.as_str()]
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        candidates.retain(|c| !own.contains(&c.address));
        if let Some(addr) = self.public_addr {
            if !candidates.iter().any(|c| c.address == addr.ip()) {
                candidates.push(srflx_candidate(addr, self.ice.local_addr, self.ice.local_port));
            }
        }
        if crate::debug::on("ICE") {
            for c in &candidates {
                eprintln!("    local candidate {}", c.to_ice_string());
            }
        }
        candidates
    }

    /// Asks the STUN server for our public address, when it is not known yet.
    ///
    /// The answer arrives through the event channel of the ICE socket, which
    /// the reader thread owns.
    fn discover_public_addr(&mut self) {
        if self.pending_stun.is_some() || self.public_addr.is_some() {
            return;
        }
        let stun = match self.stun_servers.first() {
            Some(s) => s,
            None => return,
        };
        match ice::resolve_stun(stun, 3478) {
            Ok(server) => {
                let tx_id = crate::random::bytes();
                let req = ice::srflx_request(&tx_id);
                match self.ice.send(&req, server) {
                    Ok(_) => {
                        if crate::debug::on("ICE") {
                            eprintln!("  stun request sent to {}", server);
                        }
                        self.pending_stun = Some(StunRequest {
                            tx_id,
                            server,
                            asked: Instant::now(),
                            repeats: 0,
                        });
                    }
                    Err(e) => eprintln!("  stun error: {}", e),
                }
            }
            Err(e) => eprintln!("  stun error: {}", e),
        }
    }

    /// Repeats the question for our public address when its answer is overdue:
    /// UDP loses datagrams, and without the address a peer behind another NAT
    /// has no candidate that works.
    fn repeat_stun(&mut self, now: Instant) {
        let Some(request) = self.pending_stun.as_mut() else { return };
        if !request.overdue(now) {
            return;
        }
        request.asked = now;
        request.repeats = request.repeats.saturating_add(1);
        let _ = self
            .ice
            .send(&ice::srflx_request(&request.tx_id), request.server);
    }

    /// Marks a peer as connected and configures its endpoint.
    ///
    /// `direct` tells whether the address comes from an incoming check: the
    /// source of a check is a peer reflexive address, so it is reachable
    /// from the peer side, while the address of our own check response is
    /// the server reflexive one, which needs NAT hairpinning.
    fn mark_connected(&mut self, peer: &str, addr: SocketAddr, direct: bool) {
        let known = self.connected.get(peer).copied();
        if known.is_some() && !direct {
            return;
        }
        // An ICE event is raised for every datagram that selects an address, so
        // this used to reconfigure the peer (routes, tunnel endpoint and the
        // exit node table, each one a spawn of `ip`) every time.  Measured on
        // the router: 327 "peer connected" in a few minutes, all of them with
        // the same endpoint, which is most of the CPU the client was burning
        // and a steady allocation churn.  If the address did not change there is
        // nothing to redo.
        if known == Some(addr) {
            return;
        }
        eprintln!(
            "peer connected: {} at {} (direct={})",
            peer, addr, direct
        );
        self.connected.insert(peer.to_string(), addr);
        // The local end of the path: the address the kernel uses to reach the
        // peer. Whether it is still configured tells if the path survived a
        // network change (`p2pPathLost` of the official client). A new local
        // address after a mark means ICE reconnected: the mark is dropped.
        if let Ok(Some(local)) = netlink::route_source(addr.ip(), crate::firewall::FW_MARK) {
            self.local_endpoints.insert(peer.to_string(), local);
        }
        self.marks.remove(peer);
        if let Some(p) = self.peers.iter_mut().find(|p| p.wg_pubkey == peer) {
            p.endpoint = Some(addr);
            p.connected = true;
        }
        // The routes of the peer were handed to it when the map arrived (the
        // official client installs the system routes on every network map,
        // without waiting for the peer). Here only the endpoint of the tunnel
        // is set; the exit node route is confirmed, which is a no-op when the
        // map already installed it.
        // An ICE path takes precedence over the relay (`wgProxyRelay.Pause()`
        // in `onICEConnected` of the official client): a peer that was on the
        // relay goes back to the direct path as soon as ICE selects one.
        if self.relay_proxies.contains_key(peer) {
            self.leave_relay(peer);
        }
        self.configure_peer(peer);
        // A new endpoint: a fresh handshake is expected.
        self.reset_handshake_watch(peer);
        // The peer may be the exit node: the route goes to a table of its
        // own, so the traffic of the host does not leave through it.
        self.install_exit_node(peer);
    }

    /// Applies an update of the map of the network.
    ///
    /// The management server sends in the stream of the sync the peers
    /// that come and the peers that go. The new ones are added to the
    /// tunnel, their addresses go through it, and the ones that go are
    /// removed.
    pub fn apply_map_update(&mut self, resp: pb::SyncResponse) {
        // The server renews the token of the relay with an update that brings
        // the configuration alone, without a map (`handleRelayUpdate`).
        if let Some(relay) = resp.netbird_config.as_ref().and_then(|c| c.relay.as_ref()) {
            self.relay_token.update(relay);
        }
        let nm = match resp.network_map {
            Some(nm) => nm,
            None => return,
        };
        // The map is kept for a selection change: `networks select` of another
        // process re-applies the routes without a new sync.
        self.last_map = Some(nm.clone());
        // The selector is reconciled with the map before the DNS groups and
        // the routes are built, so both see the same selection.
        sync_selector_from_management(&mut self.selector, &nm);

        // The peers of the map.
        let mut fresh: Vec<PeerInfo> = Vec::new();
        for p in &nm.remote_peers {
            fresh.push(PeerInfo {
                wg_pubkey: p.wg_pub_key.clone(),
                allowed_ips: p.allowed_ips.clone(),
                fqdn: p.fqdn.clone(),
                endpoint: None,
                connected: false,
                last_handshake: None,
            });
        }

        // The peers that come and the ones that go.
        let (added, gone) = merge_peers(&mut self.peers, &fresh);

        // The relay server only announces the peers that the client has
        // subscribed to, and the subscription of the startup happened before
        // the map was known (so it named no peer). Subscribe again whenever
        // the set of peers changes, or the client would only learn which peers
        // are online through the relay after a reconnect of the relay itself,
        // which can take the whole idle timeout of the server.
        if (!added.is_empty() || !gone.is_empty()) && self.relay.is_some() {
            let peers: Vec<String> = self.peers.iter().map(|p| p.wg_pubkey.clone()).collect();
            if let Err(e) = self.relay_subscribe(&peers) {
                eprintln!("  relay subscribe: {}", e);
            }
        }

        for p in self.peers.clone().iter() {
            if !added.contains(&p.wg_pubkey) {
                continue;
            }
            eprintln!("new peer: {} ({})", p.fqdn, p.wg_pubkey);
            let mut pubkey = [0u8; 32];
            if let Some(bytes) = crate::mgmt::base64_decode(&p.wg_pubkey) {
                if bytes.len() == 32 {
                    pubkey.copy_from_slice(&bytes);
                }
            }
            // The tunnel needs the allowed IPs of the peer, or the kernel
            // does not send it any packet.
            let allowed: Vec<netlink::AllowedIp> = p
                .allowed_ips
                .iter()
                .filter_map(|a| netlink::AllowedIp::parse(a))
                .collect();
            if !allowed.is_empty() {
                let ips: Vec<crate::wg::AllowedIp> =
                    allowed.iter().map(|a| (a.addr, a.prefix)).collect();
                let psk = peer_preshared_key(
                    self.options.preshared_key,
                    self.options.enable_rosenpass,
                    self.options.rosenpass_permissive,
                    self.remote_rosenpass
                        .get(&p.wg_pubkey)
                        .copied()
                        .unwrap_or(false),
                    self.rosenpass_initialized(&p.wg_pubkey),
                    &self.public_key,
                    &p.wg_pubkey,
                );
                let _ = self.tunnel.set_peer(&pubkey, &ips, None, 25, psk);
            }
            // The address of the peer goes through the tunnel, one route
            // each, so it is not taken by another client of the network.
            for a in &p.allowed_ips {
                if let Some(addr) = a
                    .split('/')
                    .next()
                    .and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok())
                {
                    let _ = crate::firewall::add_host_route(&self.iface, addr);
                }
                if let Some(addr) = a
                    .split('/')
                    .next()
                    .and_then(|ip| ip.parse::<std::net::Ipv6Addr>().ok())
                {
                    let _ = crate::firewall::add_host_route6(&self.iface, addr);
                }
            }
        }

        // The firewall rules of the network: the management server sends
        // them with the map, and the client applies them with nftables.
        if !self.options.disable_firewall {
            let port = self.rosenpass.as_ref().map(|rp| rp.port());
            let rules = firewall_rules(&nm, &self.options, &self.public_key, port);
            if let Err(e) = crate::firewall::apply_firewall(&rules, &self.iface) {
                eprintln!("  firewall: the rules were not updated: {}", e);
            }
        }

        // The DNS of the network may have changed with the map: the resolver
        // of the client follows the new groups without restarting, and the
        // `resolv.conf` of the host is rewritten with the new servers. The
        // domains of the routed networks are part of the groups even when the
        // DNS of the network is off (`ServiceEnable == false`), because a
        // routing peer may serve a domain with no name server of its own.
        let dns_enabled = nm
            .dns_config
            .as_ref()
            .map(|dc| dc.service_enable)
            .unwrap_or(false);
        if !self.options.disable_dns {
            let (flat, groups) = if dns_enabled {
                parse_dns(&nm, false)
            } else {
                (Vec::new(), Vec::new())
            };
            let upstreams: Vec<std::net::SocketAddr> =
                groups.iter().flat_map(|g| g.servers.clone()).collect();
            let routes = route_dns_groups(&nm, &self.peers, &self.selector);
            if groups != self.dns_groups
                || upstreams != self.dns_upstreams
                || routes != self.route_dns_groups
            {
                self.dns_servers = flat;
                self.dns_groups = groups;
                self.dns_upstreams = upstreams.clone();
                self.route_dns_groups = routes;
                let combined = combined_groups(&self.dns_groups, &self.route_dns_groups);
                let forward = forward_servers(&upstreams);
                if let Some(resolver) = &self.resolver {
                    resolver.update(combined.clone(), forward.clone());
                    eprintln!("the DNS of the network was updated");
                }
                if let Some(conf) = &self.resolv_conf {
                    conf.update(
                        &combined,
                        &forward.iter().map(|a| a.ip()).collect::<Vec<std::net::IpAddr>>(),
                    );
                }
            }
        }

        // The peers that go.
        for peer in gone {
            eprintln!("peer gone: {}", peer);
            self.connected.remove(&peer);
            if let Some(key) = peer_key_bytes(&peer) {
                if let Err(e) = self.tunnel.remove_peer(&key) {
                    eprintln!("  {}", e);
                }
            }
            // `OnDisconnected`: the exchange drops the peer as well.
            if let (Some(rp), Some(wg_key)) =
                (self.rosenpass.as_mut(), peer_key_bytes(&peer))
            {
                rp.on_disconnected(wg_key);
            }
        }

        // The networks of the map may have changed: the exit node can
        // have come, and every route is assigned to its gateway peer here,
        // on the map, the way the official client does. The route selector
        // decides which routes are handed out.
        self.apply_routes(&nm);
        // The networks that this peer serves (the server routes), which do
        // not depend on the client routes.
        self.apply_server_routes(&nm);
        crate::sshd::apply(&self.iface, &self.options, &nm);

        // The peers are told about our offer and our candidates, so they
        // start the negotiation with us.
        self.send_offers();
    }

    /// Applies the routes of a map with the route selector in front
    /// (`FilterSelected`/`FilterSelectedExitNodes` of the official client).
    ///
    /// A route the user deselected is not handed to its peer, and the exit
    /// node is the single one the selector keeps. The map is applied on every
    /// sync and on a selection change, so the routes and the exit node follow
    /// both.
    fn apply_routes(&mut self, nm: &pb::NetworkMap) {
        sync_selector_from_management(&mut self.selector, nm);

        if self.options.disable_client_routes {
            self.exit_node_peer = None;
            self.exit_node_v6 = false;
            return;
        }

        self.routes.clear();
        for r in &nm.routes {
            // A route defined by domains has no prefix of its own: its
            // addresses are learned from the answers of the resolver.
            if !r.domains.is_empty() {
                continue;
            }
            if self.selector.is_deselected(&r.net_id) {
                continue;
            }
            self.routes.push((r.network.clone(), r.peer.clone()));
        }
        // The routes defined by domains, with the peer that owns them: the
        // names of the domains go to that peer (the groups of the resolver)
        // and the addresses they resolve to are routed to it. A deselected
        // domain route is dropped here too.
        self.route_domains.clear();
        for r in &nm.routes {
            if r.domains.is_empty() || self.selector.is_deselected(&r.net_id) {
                continue;
            }
            for d in &r.domains {
                self.route_domains.push((d.clone(), r.peer.clone()));
            }
        }
        if crate::debug::on("DOMAINS") {
            eprintln!("  route_domains: {:?}", self.route_domains);
        }
        self.prune_dynamic_routes();
        self.candidates.clear();
        for (network, peer) in self.routes.clone() {
            let entry = self.candidates.entry(network).or_default();
            if !entry.contains(&peer) {
                entry.push(peer);
            }
        }
        // The exit node of the map is chosen here, and the default routes
        // are handed to it only.
        self.select_exit_node(nm);
        // The routes go to their peer and the exit node installs its default
        // routes, without waiting for the peers to connect.
        self.assign_routes_at_map();
    }

    /// The networks of the last map, for the `networks` command
    /// (`ListNetworks` of the official daemon).
    pub fn networks_inventory(&self) -> Vec<crate::state::NetworkEntry> {
        match &self.last_map {
            Some(nm) => networks_from_map(nm, &self.selector, &self.dynamic_owner),
            None => Vec::new(),
        }
    }

    /// Reloads the selector when the file changed and re-applies the last map,
    /// so a `networks select`/`deselect` of another process takes effect while
    /// the client runs.
    pub fn poll_selector(&mut self) {
        let stamp = selector_stamp(&self.selector_path);
        if stamp == self.selector_stamp {
            return;
        }
        self.selector_stamp = stamp;
        self.selector = crate::selector::RouteSelector::load(&self.selector_path);
        if let Some(nm) = self.last_map.clone() {
            eprintln!("networks: the selection changed, re-applying the routes");
            self.apply_routes(&nm);
        }
    }

    /// Assigns the routes of the map to the peer that carries them.
    ///
    /// The official client installs the system routes on every network map
    /// (`updateSystemRoutes`), taking the peer the management lists first for
    /// the group (`routes[0]`), and it does not wait for the peer to be
    /// reachable: the route in the VPN table plus the allowed IPs of the
    /// wireguard peer are enough, and the endpoint is learned when the tunnel
    /// negotiates. Doing it only when the peer connected (the old
    /// `assign_routes`) left a peer that is only reachable through the relay,
    /// or whose ICE has not finished, without any route, and the exit node
    /// without its default routes.
    fn assign_routes_at_map(&mut self) {
        // The peer that carries each network: the first of its group, the way
        // the management orders it (the official takes `routes[0]`).
        let mut desired: HashMap<String, String> = HashMap::new();
        for (network, peers) in &self.candidates {
            if let Some(peer) = peers.first() {
                desired.insert(network.clone(), peer.clone());
            }
        }

        // The routes that were installed and are not any more (the network
        // left the map or moved to another peer) leave the VPN table. The
        // default routes are not in the table of the VPN: they belong to the
        // exit node and are handled by `install_exit_node`.
        let previous = std::mem::take(&mut self.routed);
        for (peer, networks) in &previous {
            for network in networks {
                if desired.get(network) != Some(peer)
                    && network != "0.0.0.0/0"
                    && network != "::/0"
                {
                    let _ =
                        crate::firewall::del_vpn_route(&self.iface, network, network.contains(':'));
                }
            }
        }

        // The new mapping: the networks of each peer, and the route of each
        // one in the table of the VPN.
        for (network, peer) in &desired {
            let entry = self.routed.entry(peer.clone()).or_default();
            if !entry.contains(network) {
                entry.push(network.clone());
            }
            // The route to the network goes to the table of the tunnel,
            // through the interface and without a gateway: the kernel picks
            // the peer among the allowed IPs. The default routes are not
            // here: they go to the table of the exit node.
            if network == "0.0.0.0/0" || network == "::/0" {
                continue;
            }
            let is_v6 = network.contains(':');
            if let Err(e) = crate::firewall::add_vpn_route(&self.iface, network, is_v6) {
                eprintln!("  route {}: {}", network, e);
            }
        }

        // The peers are given their routes as allowed IPs, and the exit node
        // installs its default routes. Both happen before the peers connect:
        // the endpoint is set later, when the ICE finishes. A peer with no
        // endpoint is still a valid wireguard peer (the kernel learns the
        // address from the handshake).
        let peers: Vec<String> = self.routed.keys().cloned().collect();
        for peer in &peers {
            self.configure_peer(peer);
        }
        for peer in &peers {
            self.install_exit_node(peer);
        }
    }

    /// Takes the dynamic routes of a domain that left the map (or moved to
    /// another peer) out of the table of the tunnel and of the peer.
    fn prune_dynamic_routes(&mut self) {
        let previous = std::mem::take(&mut self.dynamic_owner);
        let mut touched: Vec<String> = Vec::new();
        for (prefix, (domain, peer)) in previous {
            let still = self
                .route_domains
                .iter()
                .any(|(d, p)| d == &domain && p == &peer);
            if still {
                self.dynamic_owner.insert(prefix, (domain, peer));
                continue;
            }
            let _ = crate::firewall::del_vpn_route(&self.iface, &prefix, prefix.contains(':'));
            if let Some(list) = self.dynamic_routed.get_mut(&peer) {
                list.retain(|p| p != &prefix);
            }
            if !touched.contains(&peer) {
                touched.push(peer);
            }
        }
        for peer in touched {
            self.configure_peer(&peer);
        }
    }

    /// Adds the addresses that the names of the routes resolved to as routes
    /// of the peer that owns the domain.
    ///
    /// The official client intercepts the answer of the names of a route
    /// defined by domains and adds the addresses to the peer
    /// (`client/internal/routemanager/dnsinterceptor`): a route in the table
    /// of the tunnel and an allowed IP of the peer, so the traffic to the name
    /// goes through the peer that resolved it. This is the consumer side of a
    /// route of domains; the peer that owns the domain is the server.
    fn drain_domain_events(&mut self) {
        let mut touched: Vec<String> = Vec::new();
        while let Ok((name, ips)) = self.domain_events.try_recv() {
            let (domain, peer) = match self
                .route_domains
                .iter()
                .find(|(d, _)| crate::dns::domain_matches(d, &name, false))
            {
                Some((d, p)) => (d.clone(), p.clone()),
                None => continue,
            };
            if crate::debug::on("DOMAINS") {
                eprintln!("  route-domain: {} ({}) -> {:?} via {}", name, domain, ips, peer);
            }
            for ip in ips {
                let prefix = format!(
                    "{}/{}",
                    ip,
                    if ip.is_ipv6() { 128 } else { 32 }
                );
                if let Some((_, old_peer)) = self.dynamic_owner.get(&prefix) {
                    if old_peer == &peer {
                        continue;
                    }
                    let _ =
                        crate::firewall::del_vpn_route(&self.iface, &prefix, prefix.contains(':'));
                    if let Some(list) = self.dynamic_routed.get_mut(old_peer) {
                        list.retain(|p| p != &prefix);
                    }
                    if !touched.contains(old_peer) {
                        touched.push(old_peer.clone());
                    }
                }
                self.dynamic_owner
                    .insert(prefix.clone(), (domain.clone(), peer.clone()));
                let entry = self.dynamic_routed.entry(peer.clone()).or_default();
                if !entry.contains(&prefix) {
                    entry.push(prefix.clone());
                }
                if let Err(e) =
                    crate::firewall::add_vpn_route(&self.iface, &prefix, prefix.contains(':'))
                {
                    eprintln!("  route-domain {}: {}", prefix, e);
                }
            }
            if !touched.contains(&peer) {
                touched.push(peer);
            }
        }
        for peer in touched {
            self.configure_peer(&peer);
        }
    }

    /// Applies the networks that this peer routes for the other peers.
    ///
    /// A route whose `Peer` is our own public key is a network that we serve:
    /// the kernel forwards it, the traffic is masqueraded when the route asks
    /// for it, and the ACLs of the route filter it. The forwarding is turned
    /// on when there is a network to serve and off when the last one goes.
    /// `--disable-server-routes`, `--disable-firewall` and `--block-inbound`
    /// keep it off.
    fn apply_server_routes(&mut self, nm: &pb::NetworkMap) {
        if self.options.disable_server_routes
            || self.options.disable_firewall
            || self.options.block_inbound
        {
            self.stop_forwarder();
            if self.router_active {
                crate::firewall::teardown_router();
                self.router_active = false;
            }
            return;
        }

        // The feature that makes this peer resolve the domains of its routes
        // (`PeerConfig.RoutingPeerDnsResolutionEnabled`).
        let dns_route = nm
            .peer_config
            .as_ref()
            .map(|c| c.routing_peer_dns_resolution_enabled)
            .unwrap_or(false);

        // The networks that we route (CIDR routes) and the domains that we
        // resolve for the others (the routes that carry only domains).
        let mut pairs: Vec<crate::firewall::RouterPair> = Vec::new();
        let mut entries: Vec<crate::dns::ForwarderEntry> = Vec::new();
        for r in &nm.routes {
            if r.peer != self.public_key {
                continue;
            }
            let source = crate::firewall::default_prefix(&r.network).to_string();
            if !r.domains.is_empty() {
                // A route of domains: its destination is the set of the
                // addresses the names resolve to (the DNS route feature), or
                // the whole family when the feature is off, the way the
                // official's `routeToRouterPair` does.
                if dns_route {
                    entries.push(crate::dns::ForwarderEntry {
                        domains: r.domains.clone(),
                        set_name: crate::firewall::domain_set_name(&r.domains),
                    });
                    pairs.push(crate::firewall::RouterPair {
                        source,
                        destination: r.network.clone(),
                        masquerade: r.masquerade,
                        domains: r.domains.clone(),
                    });
                } else {
                    pairs.push(crate::firewall::RouterPair {
                        source: source.clone(),
                        destination: source,
                        masquerade: r.masquerade,
                        domains: Vec::new(),
                    });
                }
                continue;
            }
            if netlink::AllowedIp::parse(&r.network).is_none() {
                continue;
            }
            pairs.push(crate::firewall::RouterPair {
                source,
                destination: r.network.clone(),
                masquerade: r.masquerade,
                domains: Vec::new(),
            });
        }

        // The DNS forwarder of the routed domains, when the management turned
        // the feature on.
        let mut forwarder_local: Option<String> = None;
        if dns_route && !entries.is_empty() {
            let count: usize = entries.iter().map(|e| e.domains.len()).sum();
            match self.ensure_forwarder(&entries) {
                Ok(local) => {
                    eprintln!("  dnsfwd: serving {} domain(s)", count);
                    forwarder_local = Some(local);
                }
                Err(e) => eprintln!("  dnsfwd: {}", e),
            }
        } else {
            self.stop_forwarder();
        }

        if pairs.is_empty() && forwarder_local.is_none() {
            if self.router_active {
                crate::firewall::teardown_router();
                self.router_active = false;
                eprintln!("  router: no routed network, forwarding off");
            }
            return;
        }

        let acls = self.route_acls(nm, &pairs);

        let family6 = self.has_v6 || pairs.iter().any(|p| p.destination.contains(':'));
        if let Err(e) = crate::firewall::apply_router(
            &pairs,
            &acls,
            &self.iface,
            family6,
            forwarder_local.as_deref(),
        ) {
            eprintln!("  router: {}", e);
            return;
        }
        self.router_active = true;
        // The table was replaced, which emptied the sets of the domains: they
        // are filled again from what the forwarder already resolved.
        if let Some(forwarder) = &self.forwarder {
            forwarder.replay_sets();
        }
        eprintln!(
            "  router: {} routed network(s), {} rule(s), forwarding {}{}",
            pairs.len(),
            acls.len(),
            if family6 { "v4+v6" } else { "v4" },
            if forwarder_local.is_some() { ", dnsfwd on" } else { "" }
        );
    }

    /// Starts or updates the DNS forwarder of the routed domains.
    ///
    /// The forwarder listens in the address of this peer of the overlay and is
    /// reached through the redirect of the port `FORWARDER_CLIENT_PORT`. The
    /// upstream is the resolver of the host, which is what the official uses
    /// (`net.DefaultResolver` in `dnsfwd/forwarder.go`), so the domains of a
    /// route are resolved the way the host would resolve them.
    fn ensure_forwarder(&mut self, entries: &[crate::dns::ForwarderEntry]) -> Result<String, String> {
        if self.forwarder.is_some() && self.forwarder_domains == entries {
            return Ok(self.our_ip.clone());
        }
        self.stop_forwarder();
        let local: std::net::Ipv4Addr = self
            .our_ip
            .parse()
            .map_err(|_| "the address of the peer is not an address".to_string())?;
        let upstreams = crate::dns::host_nameservers();
        let stop = Arc::new(AtomicBool::new(false));
        let forwarder =
            crate::dns::Forwarder::start(local, entries.to_vec(), upstreams, Arc::clone(&stop))
                .map_err(|e| e.to_string())?;
        self.forwarder = Some(forwarder);
        self.forwarder_stop = Some(stop);
        self.forwarder_domains = entries.to_vec();
        Ok(self.our_ip.clone())
    }

    /// Brings the DNS forwarder of the routed domains down.
    fn stop_forwarder(&mut self) {
        if let Some(stop) = self.forwarder_stop.take() {
            stop.store(true, Ordering::Relaxed);
        }
        if self.forwarder.is_some() {
            eprintln!("  dnsfwd: stopped");
        }
        self.forwarder = None;
        self.forwarder_domains.clear();
    }

    /// Stops the DNS of the data plane before the interface goes down.
    ///
    /// The official restores the DNS of the host after the peers are closed
    /// but **before** the interface goes down (`stopDNSForwarder` +
    /// `stopDNSServer` of `stopLocked`), so no lookup is sent to a resolver
    /// that is already gone. The `ResolvConf` puts the original file back when
    /// it is dropped; taking it here drops it at the ordered point of the
    /// teardown instead of at the end of the scope.
    pub fn stop_dataplane_dns(&mut self) {
        self.stop_forwarder();
        self.resolv_conf.take();
    }

    /// Whether this client routes the networks of other peers.
    ///
    /// Read when the host-state record is written: a run that served routes
    /// left the masquerade, the forwarding and the ACLs behind.
    pub fn is_router(&self) -> bool {
        self.router_active
    }

    /// The firewall rules of the routed networks (the route ACLs).
    ///
    /// The official builds them in the ACL manager from
    /// `RoutesFirewallRules` (`client/internal/acl/manager.go:387-461`): the
    /// source ranges are the overlay addresses of the peers the policy lets
    /// in, the destination is the routed network and the action is a final
    /// verdict. A management server that predates the route ACLs sends no
    /// rules and does not mark the list empty; then every routed network is
    /// accepted whole (`engine.go:1637`), which is the legacy behaviour.
    fn route_acls(
        &self,
        nm: &pb::NetworkMap,
        pairs: &[crate::firewall::RouterPair],
    ) -> Vec<crate::firewall::RouteAcl> {
        if crate::debug::on("ACL") {
            eprintln!(
                "  acl: {} route firewall rule(s), isEmpty={}",
                nm.routes_firewall_rules.len(),
                nm.routes_firewall_rules_is_empty
            );
            for r in &nm.routes_firewall_rules {
                eprintln!(
                    "    acl src={:?} dst={:?} proto={} action={} dynamic={} port_info={:?}",
                    r.source_ranges,
                    r.destination,
                    r.protocol,
                    r.action,
                    r.is_dynamic,
                    r.port_info
                );
            }
        }

        // A legacy management server sends no rules at all.
        if nm.routes_firewall_rules.is_empty() && !nm.routes_firewall_rules_is_empty {
            return pairs
                .iter()
                .map(|p| crate::firewall::RouteAcl {
                    sources: vec![p.source.clone()],
                    destination: p.destination.clone(),
                    protocol: String::new(),
                    ports: Vec::new(),
                    action: "accept".to_string(),
                    domains: Vec::new(),
                })
                .collect();
        }

        // The feature that lets this peer resolve the domains of its routes
        // (`dnsRouteFeatureFlag` of the official, `engine.go`): with it on, a
        // dynamic rule is narrowed to the set of the resolved addresses; off,
        // the official falls back to the whole family of the sources.
        let dns_route = nm
            .peer_config
            .as_ref()
            .map(|c| c.routing_peer_dns_resolution_enabled)
            .unwrap_or(false);

        let mut acls = Vec::new();
        for rule in &nm.routes_firewall_rules {
            // A rule without sources or with a range that does not parse is
            // skipped, the way the official does.
            if rule.source_ranges.is_empty()
                || rule
                    .source_ranges
                    .iter()
                    .any(|s| netlink::AllowedIp::parse(s).is_none())
            {
                continue;
            }
            // The protocol: the custom, the unknown and the SSH marker are not
            // applied (the official only understands ALL/TCP/UDP/ICMP).
            let protocol = match pb::RuleProtocol::try_from(rule.protocol) {
                Ok(pb::RuleProtocol::All) => "",
                Ok(pb::RuleProtocol::Tcp) => "tcp",
                Ok(pb::RuleProtocol::Udp) => "udp",
                Ok(pb::RuleProtocol::Icmp) => "icmp",
                _ => continue,
            };
            // The destination: a dynamic (DNS) rule has no fixed prefix. With
            // the DNS route feature on it is the set of the addresses the
            // domains resolve to (`determineDestination` with a `DomainSet`),
            // which the forwarder fills; off, the official uses the whole
            // family of the sources.
            let (domains, destination) = if rule.is_dynamic {
                if dns_route {
                    (rule.domains.clone(), String::new())
                } else {
                    (
                        Vec::new(),
                        crate::firewall::default_prefix(&rule.source_ranges[0]).to_string(),
                    )
                }
            } else if netlink::AllowedIp::parse(&rule.destination).is_none() {
                continue;
            } else {
                (Vec::new(), rule.destination.clone())
            };
            let action = match pb::RuleAction::try_from(rule.action) {
                Ok(pb::RuleAction::Drop) => "drop",
                _ => "accept",
            };
            acls.push(crate::firewall::RouteAcl {
                sources: rule.source_ranges.clone(),
                destination,
                protocol: protocol.to_string(),
                ports: port_tokens(rule.port_info.as_ref()),
                action: action.to_string(),
                domains,
            });
        }
        acls
    }

    /// Chooses the exit node of the map, the way the official client does.
    ///
    /// An exit node is a route to every address (`0.0.0.0/0` or `::/0`). The
    /// routes of one node share the `NetID`, and the IPv6 half of a pair
    /// carries the `-v6` suffix, so the two address families count as one
    /// node. The management marks a node for the automatic use with
    /// `skipAutoApply == false`; among those the smallest `NetID` wins, and
    /// only one node is ever applied. A node marked for the manual choice is
    /// never applied on its own, so a map of only manual nodes leaves no
    /// exit node.
    fn select_exit_node(&mut self, nm: &pb::NetworkMap) {
        // Base NetID -> (peer, has_v4, has_v6, automatic).
        let mut groups: std::collections::BTreeMap<String, (String, bool, bool, bool)> =
            std::collections::BTreeMap::new();
        for r in &nm.routes {
            let v4 = r.network == "0.0.0.0/0";
            let v6 = r.network == "::/0";
            if !v4 && !v6 {
                continue;
            }
            let base = r.net_id.strip_suffix("-v6").unwrap_or(&r.net_id).to_string();
            let e = groups
                .entry(base)
                .or_insert_with(|| (r.peer.clone(), false, false, false));
            if v4 {
                e.0 = r.peer.clone();
                e.1 = true;
            }
            if v6 {
                if !e.1 {
                    e.0 = r.peer.clone();
                }
                e.2 = true;
            }
            if !r.skip_auto_apply {
                e.3 = true;
            }
        }
        // The exit node the selector kept: the official makes the exit nodes
        // mutually exclusive (`SetExclusiveExitNode`), so exactly one is
        // selected, and it is the one here.
        let chosen = groups
            .iter()
            .filter(|(base, _)| self.selector.is_selected(base))
            .map(|(base, g)| (base.clone(), g.0.clone(), g.2))
            .min_by(|a, b| a.0.cmp(&b.0));
        let (peer, v6) = match chosen {
            Some((_, peer, v6)) => (Some(peer), v6),
            None => (None, false),
        };
        if self.exit_node_peer != peer {
            // The old node is not the one any more: its default routes go
            // away. The new one is installed by `assign_routes_at_map`, which
            // runs right after this and hands it the default routes.
            if self.exit_node_installed {
                let _ = crate::firewall::del_vpn_route(&self.iface, "0.0.0.0/0", false);
                let _ = crate::firewall::del_vpn_route(&self.iface, "::/0", true);
                self.exit_node_installed = false;
            }
            eprintln!("  exit node: {}", peer.as_deref().unwrap_or("none"));
            self.exit_node_peer = peer.clone();
        }
        self.exit_node_v6 = v6;
        // The default routes reach the chosen node only: the other peers
        // that could route them are not handed the whole address space.
        let selected = self.exit_node_peer.clone();
        for net in ["0.0.0.0/0", "::/0"] {
            if let Some(c) = self.candidates.get_mut(net) {
                c.retain(|p| Some(p) == selected.as_ref());
            }
        }
    }

    /// Installs the route of the exit node, when the peer routes every
    /// address.
    ///
    /// The routes go to the table of the tunnel, which the rules of
    /// `setup_routing` reach while skipping the traffic that carries the mark:
    /// the packets of the client itself and the packets the kernel sends
    /// through the interface leave the host directly, or the tunnel would send
    /// the traffic of the tunnel through itself.
    fn install_exit_node(&mut self, peer: &str) {
        if self.exit_node_peer.as_deref() != Some(peer) || self.exit_node_installed {
            return;
        }
        let routed = match self.routed.get(peer) {
            Some(v) => v,
            None => return,
        };
        // The peer has to route every address.
        if !routed.iter().any(|n| n == "0.0.0.0/0") {
            return;
        }
        // The IPv6 default route, when the network announces it.
        let has_v6 = routed.iter().any(|n| n == "::/0");
        if let Err(e) = crate::firewall::add_vpn_route(&self.iface, "0.0.0.0/0", false) {
            eprintln!("  exit node: {}", e);
            return;
        }
        if has_v6 {
            if let Err(e) = crate::firewall::add_vpn_route(&self.iface, "::/0", true) {
                eprintln!("  exit node v6: {}", e);
            }
        } else if self.our_ip6.is_empty() {
            // Without an address of the overlay the IPv6 traffic would leave
            // the host without the tunnel: it is blackholed instead.
            if let Err(e) = crate::firewall::add_unreachable_v6() {
                eprintln!("  exit node blackhole: {}", e);
            }
        }
        self.exit_node_installed = true;
        eprintln!("  exit node: {} (routed through the tunnel)", peer);
    }

    /// Configures a peer in the kernel interface.
    ///
    /// The allowed IPs are the overlay addresses of the peer plus the
    /// networks it routes, which are given to it when the map arrives. The
    /// endpoint is set as well when the peer is already reachable; a peer
    /// with no endpoint yet is still configured, so its routes work as soon
    /// as the tunnel negotiates.
    fn configure_peer(&mut self, peer: &str) {
        let (pubkey, allowed, endpoint, fqdn) = {
            let p = match self.peers.iter().find(|p| p.wg_pubkey == peer) {
                Some(p) => p,
                None => return,
            };
            let mut pubkey = [0u8; 32];
            if let Some(bytes) = crate::mgmt::base64_decode(&p.wg_pubkey) {
                if bytes.len() == 32 {
                    pubkey.copy_from_slice(&bytes);
                }
            }
            let mut allowed: Vec<netlink::AllowedIp> = p
                .allowed_ips
                .iter()
                .filter_map(|a| netlink::AllowedIp::parse(a))
                .chain(
                    self.routed
                        .get(&p.wg_pubkey)
                        .map(|v| {
                            v.iter()
                                .filter_map(|a| netlink::AllowedIp::parse(a))
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default(),
                )
                // The addresses that the domains of the routes resolved to:
                // the traffic to a name of the route goes to the peer that
                // owns the domain.
                .chain(
                    self.dynamic_routed
                        .get(&p.wg_pubkey)
                        .map(|v| {
                            v.iter()
                                .filter_map(|a| netlink::AllowedIp::parse(a))
                                .collect::<Vec<_>>()
                        })
                        .unwrap_or_default(),
                )
                .collect();
            // The known endpoint, or the local proxy of the relay when the
            // peer goes through it: a peer that is only reachable through
            // the relay must keep the proxy as its endpoint.
            //
            // An ICE path that has been validated wins over the relay, exactly
            // as the official client pauses the relay proxy when ICE is ready
            // (`onICEConnected` -> `wgProxyRelay.Pause()`). The reverse order
            // kept sending the WireGuard handshake through the relay even
            // though a working direct path had been selected, and the relay
            // round trip is what made the userspace handshake flaky.
            let endpoint = self
                .connected
                .get(&p.wg_pubkey)
                .copied()
                .or_else(|| {
                    self.relay_proxies
                        .get(&p.wg_pubkey)
                        .map(|proxy| proxy.local_addr)
                })
                .or(p.endpoint);
            // The direct connection comes from the public address of the
            // peer, so it has to be allowed as well.
            if let Some(e) = endpoint {
                let host = netlink::AllowedIp::host(e.ip());
                if !allowed.contains(&host) {
                    allowed.push(host);
                }
            }
            (pubkey, allowed, endpoint, p.fqdn.clone())
        };
        let ips: Vec<crate::wg::AllowedIp> = allowed
            .iter()
            .map(|a| (a.addr, a.prefix))
            .collect();
        let psk = peer_preshared_key(
            self.options.preshared_key,
            self.options.enable_rosenpass,
            self.options.rosenpass_permissive,
            self.remote_rosenpass.get(peer).copied().unwrap_or(false),
            self.rosenpass_initialized(peer),
            &self.public_key,
            peer,
        );
        if let Err(e) = self.tunnel.set_peer(&pubkey, &ips, endpoint, 25, psk) {
            eprintln!("  set_peers({}) failed: {}", fqdn, e);
        } else if let Some(endpoint) = endpoint {
            if crate::debug::on("STUN") {
                eprintln!("  peer {} endpoint {}", fqdn, endpoint);
            }
        }
    }

    /// The peers that answered a connectivity check.
    pub fn connected_peers(&self) -> HashMap<String, std::net::SocketAddr> {
        self.connected.clone()
    }

    /// Connects to the relay server, when the peer needs it.
    ///
    /// The relay forwards the traffic of the peers that cannot reach each
    /// other directly, so it is only used when a peer stays unreachable.
    pub fn connect_relay(&mut self) -> Result<(), String> {
        if self.relay.is_some() {
            return Ok(());
        }
        if self.relay_urls.is_empty() {
            return Err("no relay server in the network".into());
        }
        if self.relay_token.current().is_empty() {
            return Err("no relay token in the network".into());
        }
        let control = self.control.clone();
        let stop = self.stop.clone();
        let (handle, events) =
            connect_relay_to(&self.relay_urls, &self.relay_token, &self.mgmt_key, control, stop)?;
        self.relay = Some(handle);
        self.relay_events = Some(events);
        // The state of the peers is watched, so the server tells us which
        // ones can be reached through it.
        let peers: Vec<String> = self.peers.iter().map(|p| p.wg_pubkey.clone()).collect();
        if let Err(e) = self.relay_subscribe(&peers) {
            eprintln!("  relay subscribe: {}", e);
        }
        Ok(())
    }

    /// Sends a packet to a peer through the relay server.
    ///
    /// The message goes through the channel of the reader thread, which
    /// owns the connection with the server.
    pub fn relay_send(&mut self, peer: &str, payload: &[u8]) -> Result<(), String> {
        let dst = crate::relay::hash_peer_id(peer);
        if let Some(url) = self.peer_relays.get(peer) {
            let relay = self
                .foreign_relays
                .get(url)
                .ok_or("the relay of the peer is not connected")?;
            if relay.tx.send_transport(&dst, payload) {
                return Ok(());
            }
            return Err("the connection with the relay of the peer is gone".to_string());
        }
        let relay = self.relay.as_ref().ok_or("the relay is not connected")?;
        if relay.send_transport(&dst, payload) {
            return Ok(());
        }
        Err("the relay connection is gone".to_string())
    }

    /// The public key of the peer with the given relay id.
    ///
    /// The relay server only knows the hash of the public key of a peer,
    /// so the client keeps the table that translates one into the other.
    pub fn peer_of_id(&self, id: &[u8; crate::relay::PEER_ID_SIZE]) -> Option<String> {
        self.peers
            .iter()
            .find(|p| crate::relay::hash_peer_id(&p.wg_pubkey) == *id)
            .map(|p| p.wg_pubkey.clone())
    }

    /// Subscribes to the state of the peers, so the server tells us when
    /// they come online and forwards their traffic.
    pub fn relay_subscribe(&mut self, peers: &[String]) -> Result<(), String> {
        if peers.is_empty() {
            return Ok(());
        }
        let ids: Vec<[u8; crate::relay::PEER_ID_SIZE]> =
            peers.iter().map(|p| crate::relay::hash_peer_id(p)).collect();
        let msg = crate::relay::peer_ids_message(crate::relay::msg::SUBSCRIBE_PEER_STATE, &ids);
        let relay = self.relay.as_ref().ok_or("the relay is not connected")?;
        relay
            .tx
            .send(msg)
            .map_err(|_| "the relay connection is gone".to_string())
    }

    /// The next event of a relay server, with the URL of the server when it is
    /// the one of a peer.
    fn next_relay_event(&mut self) -> Option<(Option<String>, RelayEvent)> {
        if let Some(ev) = self.relay_events.as_ref().and_then(|rx| rx.try_recv().ok()) {
            return Some((None, ev));
        }
        let mut ended = Vec::new();
        let mut next = None;
        for (url, relay) in &self.foreign_relays {
            match relay.events.try_recv() {
                Ok(ev) => {
                    next = Some((Some(url.clone()), ev));
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => ended.push(url.clone()),
            }
        }
        for url in ended {
            self.close_foreign_relay(&url);
        }
        next
    }

    /// Records that a relay server announced a peer or its end.
    ///
    /// Returns whether it is the server the peer is reached through.
    fn peer_seen_on_relay(&mut self, peer: &str, server: Option<&str>, online: bool) -> bool {
        if let Some(relay) = server.and_then(|url| self.foreign_relays.get_mut(url)) {
            if online {
                relay.online.insert(peer.to_string());
            } else {
                relay.online.remove(peer);
            }
        }
        self.peer_relays.get(peer).map(|u| u.as_str()) == server
    }

    /// Takes the relay server that a peer announced (`WorkerRelay.OnNewOffer`).
    fn choose_relay_of(&mut self, peer: &str, theirs: Option<&str>) {
        let Some((home, _)) = self.control.relay_home() else { return };
        let decides = self.peer_controlling_for(peer);
        let chosen = relay_of_peer(&home, theirs.unwrap_or(""), decides);
        let before = self.peer_relays.get(peer).cloned();
        match &chosen {
            Some(url) => {
                self.peer_relays.insert(peer.to_string(), url.clone());
                if let Err(e) = self.open_foreign_relay(url, peer) {
                    eprintln!("  relay: {}", e);
                }
            }
            None => {
                self.peer_relays.remove(peer);
                // The server answers with the peers that are online already.
                if before.is_some() {
                    if let Err(e) = self.relay_subscribe(&[peer.to_string()]) {
                        eprintln!("  relay subscribe: {}", e);
                    }
                }
            }
        }
    }

    /// Opens the connection with the relay server of a peer, when there is
    /// none, and asks for the peer.
    fn open_foreign_relay(&mut self, url: &str, peer: &str) -> Result<(), String> {
        if !self.foreign_relays.contains_key(url) {
            if self.foreign_relays.len() >= MAX_FOREIGN_RELAYS {
                return Err(format!("too many relay servers, {} is not used", url));
            }
            let (key, token) = (self.mgmt_key.clone(), self.relay_token.current());
            let to = url.to_string();
            let relay = ForeignRelay::open(move || {
                crate::relay::Relay::connect(&to, &key, &token)
            });
            self.foreign_relays.insert(url.to_string(), relay);
        }
        let Some(relay) = self.foreign_relays.get_mut(url) else { return Ok(()) };
        relay.used = Instant::now();
        if !relay.online.contains(peer) {
            let id = crate::relay::hash_peer_id(peer);
            let msg = crate::relay::peer_ids_message(crate::relay::msg::SUBSCRIBE_PEER_STATE, &[id]);
            let _ = relay.tx.tx.send(msg);
        }
        Ok(())
    }

    /// Closes the connection with the relay server of other peers. The guards
    /// of the peers that used it negotiate again.
    fn close_foreign_relay(&mut self, url: &str) {
        self.foreign_relays.remove(url);
        let peers: Vec<String> = self
            .peer_relays
            .iter()
            .filter(|(_, u)| u.as_str() == url)
            .map(|(p, _)| p.clone())
            .collect();
        for peer in peers {
            self.leave_relay(&peer);
        }
    }

    /// Closes the relay servers where no peer was online for a while
    /// (`cleanUpUnusedRelays`).
    fn close_idle_relays(&mut self, now: Instant) {
        let mut idle = Vec::new();
        for (url, relay) in self.foreign_relays.iter_mut() {
            let needed = relay.online.iter().any(|p| self.peer_relays.get(p) == Some(url));
            if needed {
                relay.used = now;
            } else if now.saturating_duration_since(relay.used) >= FOREIGN_RELAY_IDLE {
                idle.push(url.clone());
            }
        }
        for url in idle {
            eprintln!("  relay of a peer closed, nobody uses it: {}", url);
            self.close_foreign_relay(&url);
        }
    }

    /// Leaves the relay: the peer goes back to the direct connection.
    pub fn leave_relay(&mut self, peer: &str) {
        self.relay_proxies.remove(peer);
    }

    /// Moves a peer to the relay.
    ///
    /// The kernel interface sends the datagrams to the endpoint of the
    /// peer, so pointing it at a local proxy is enough to divert the
    /// traffic to the relay server.
    pub fn use_relay_for(&mut self, peer: &str) -> Result<(), String> {
        let foreign = self.peer_relays.get(peer).cloned();
        if let Some(url) = &foreign {
            self.open_foreign_relay(url, peer)?;
        }
        if self.relay_proxies.contains_key(peer) {
            // The proxy may be paused because a direct path took over
            // (`wgProxyRelay.Pause()`): pointing the endpoint of the peer at
            // it again resumes it (`Work()`), which is what a lost ICE path
            // needs. Without this the endpoint of the peer stayed on the
            // address that just went silent.
            self.configure_peer(peer);
            return Ok(());
        }
        if foreign.is_none() {
            self.connect_relay()?;
        }
        let proxy = crate::relay::Proxy::bind()?;
        // The proxy is installed before the peer is configured, so the endpoint
        // of the peer becomes the proxy while **all** its allowed IPs (its own
        // address, the routed networks and the resolved domains) are kept:
        // `configure_peer` builds the whole list, so the routes of the peer are
        // not dropped when it moves to the relay.
        self.relay_proxies.insert(peer.to_string(), proxy);
        self.configure_peer(peer);
        eprintln!("  peer {} goes through the relay", peer);
        Ok(())
    }

    /// Restores the endpoints of the connected peers.
    ///
    /// The kernel moves the endpoint of a peer to the source address of the
    /// last packet it received. The packets we forward to the interface
    /// come from our own address, so the endpoint has to be set again. The
    /// refresh is throttled: with a busy link the packets arrive too fast
    /// to reconfigure the interface on every one of them.
    fn refresh_endpoints(&mut self) {
        let peers: Vec<String> = self
            .peers
            .iter()
            .filter(|p| p.connected && p.endpoint.is_some())
            .map(|p| p.wg_pubkey.clone())
            .collect();
        for p in peers {
            self.refresh_endpoint(&p);
        }
    }

    /// Restores the endpoint of one peer, at most every 200 ms.
    ///
    /// Only a peer with a validated direct pair is restored: for a peer that
    /// only has the relay, the endpoint the kernel learned is the proxy, which
    /// is exactly where its traffic has to go.
    fn refresh_endpoint(&mut self, peer: &str) {
        if !self.connected.contains_key(peer) {
            return;
        }
        let now = std::time::Instant::now();
        if let Some(last) = self.last_refresh.get(peer) {
            if now.duration_since(*last) < std::time::Duration::from_millis(200) {
                return;
            }
        }
        self.last_refresh.insert(peer.to_string(), now);
        self.configure_peer(peer);
    }
}

/// Our session id for a peer: the same one until it is removed.
fn session_id_for(ids: &mut HashMap<String, Vec<u8>>, peer: &str) -> Vec<u8> {
    ids.entry(peer.to_string())
        .or_insert_with(random_session_id)
        .clone()
}

/// Generates a random session id (5 bytes, like the upstream client).
fn random_session_id() -> Vec<u8> {
    let mut id = vec![0u8; 5];
    crate::random::fill(&mut id);
    id
}

/// Picks a free UDP port for the WireGuard interface.
fn free_udp_port() -> Result<u16, String> {
    for _ in 0..32 {
        let mut b = [0u8; 2];
        crate::random::fill(&mut b);
        let port = 49152u16 + (u16::from_le_bytes(b) % 16384);
        // Check that the port is free.
        let sock = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if sock < 0 {
            continue;
        }
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as u16;
        addr.sin_port = port.to_be();
        addr.sin_addr.s_addr = libc::INADDR_ANY;
        let rc = unsafe {
            libc::bind(
                sock,
                &addr as *const libc::sockaddr_in as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        unsafe { libc::close(sock) };
        if rc == 0 {
            return Ok(port);
        }
    }
    Err("no free UDP port found".into())
}

/// Whether a message of the signal server comes from a peer that speaks
/// Handles an incoming signal message.
/// Fingerprint of a candidate list: our ufrag and every candidate.
///
/// Two equal fingerprints mean the peer already has exactly this list, so
/// sending it again only costs a round trip through the signal server.
fn candidates_fingerprint(ufrag: &str, candidates: &[Candidate]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    ufrag.hash(&mut h);
    for c in candidates {
        c.to_ice_string().hash(&mut h);
    }
    h.finish()
}

/// Fingerprint of an offer: its ufrag and its session id.
///
/// A peer that repeats the same offer is waiting for the answer it did not
/// get; a peer that restarted (new session id or new ufrag) is a new
/// negotiation and has to be answered.
fn offer_fingerprint(ufrag: &str, session_id: Option<&Vec<u8>>) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    ufrag.hash(&mut h);
    session_id.hash(&mut h);
    h.finish()
}

/// Records whether the last signal message of a peer carried a Rosenpass
/// public key, feeds the exchange and re-applies the pre-shared key of the
/// peer when it changed.
///
/// The pre-shared key of a Rosenpass peer is the deterministic seed of the
/// pair of WireGuard keys, but a permissive peer keeps the account key until
/// it sees a Rosenpass key. The offer and the answer are where that key
/// arrives, so the tunnel is reconfigured here.
fn remember_rosenpass(client: &mut Client, from: &str, body: &sigpb::Body) {
    if !client.options.enable_rosenpass {
        return;
    }
    let config = body.rosenpass_config.as_ref();
    let has = config
        .map(|c| !c.rosenpass_pub_key.is_empty())
        .unwrap_or(false);
    if crate::debug::on("ROSENPASS") {
        eprintln!(
            "  rosenpass: message from {} type={} has={} key_bytes={} overlay={:?} addr={:?}",
            from,
            body.r#type,
            has,
            peer_key_bytes(from).is_some(),
            client.peer_overlay_ip(from),
            config.map(|c| c.rosenpass_server_addr.clone()),
        );
    }
    if has {
        // `OnConnected(remoteKey, remoteRosenpassPubKey, wireGuardIP, addr)`:
        // register the peer of the exchange. The server ignores a repeated
        // key, so the handshake is not restarted by a repeated offer.
        if let (Some(cfg), Some(wg_key), Some(wg_ip)) = (
            config,
            peer_key_bytes(from),
            client.peer_overlay_ip(from),
        ) {
            if let Some(rp) = client.rosenpass.as_mut() {
                rp.on_connected(
                    wg_key,
                    cfg.rosenpass_pub_key.clone(),
                    &wg_ip,
                    &cfg.rosenpass_server_addr,
                );
            }
        }
    }
    if client.remote_rosenpass.insert(from.to_string(), has) != Some(has) {
        client.configure_peer(from);
    }
}

/// Handles a message of the signal server.
///
/// Anybody who knows our public key can send one, so only the peers of the
/// network map are heard. A peer whose message arrives before the map that
/// brings it repeats its offer.
fn handle_signal_message(client: &mut Client, from: &str, body: &sigpb::Body) {
    if !client.peers.iter().any(|p| p.wg_pubkey == from) {
        if crate::debug::on("ICE") {
            eprintln!("signal message from {}: not a peer of the network", from);
        }
        return;
    }
    let r#type = body.r#type;
    // One line per message used to be printed here; with a chatty peer that is
    // thousands of lines an hour and a measurable amount of the core.
    if crate::debug::on("ICE") {
        eprintln!(
            "signal message from {}: type={} payload={} port={}",
            from, r#type, body.payload, body.wg_listen_port
        );
    }
    match r#type {
        t if t == sigpb::body::Type::Offer as i32 => {
            if let Some(creds) = IceCredentials::parse(&body.payload) {
                if crate::debug::on("ICE") {
                    eprintln!(
                        "offer from {}: ufrag={} port={} version={}",
                        from, creds.ufrag, body.wg_listen_port, body.net_bird_version
                    );
                }
                client
                    .ice
                    .add_session(from, creds.clone());
                let peer_ctrl = client.peer_controlling_for(from);
                client.ice.set_peer_role(from, peer_ctrl);
                remember_rosenpass(client, from, body);
                client.choose_relay_of(from, body.relay_server_address.as_deref());
                // Answer with our credentials, once per offer.  The peer
                // repeats the offer while it waits for the answer, and every
                // repetition used to produce a new answer *and* the whole
                // candidate list again: that is the churn that kept the signal
                // writer at a third of the core.
                let fingerprint = offer_fingerprint(&creds.ufrag, body.session_id.as_ref());
                let already = client
                    .answered
                    .get(from)
                    .map(|(f, t)| *f == fingerprint && t.elapsed() < Duration::from_secs(60))
                    .unwrap_or(false);
                if already {
                    if crate::debug::on("ICE") {
                        eprintln!("  offer from {} repeated: already answered", from);
                    }
                } else {
                    let payload = format!("{}:{}", client.ice.creds.ufrag, client.ice.creds.pwd);
                    let rosenpass_config = client.rosenpass_config();
                    let relay_home = client.control.relay_home();
                    let answer = sigpb::Body {
                        r#type: sigpb::body::Type::Answer as i32,
                        payload,
                        session_id: Some(session_id_for(&mut client.session_ids, from)),
                        wg_listen_port: client.wg_listen_port(),
                        net_bird_version: "0.81.2".to_string(),
                        mode: Some(sigpb::Mode { direct: Some(true) }),
                        features_supported: vec![],
                        rosenpass_config,
                        relay_server_address: relay_home.as_ref().map(|h| h.0.clone()),
                        relay_server_ip: relay_home.and_then(|h| ip_bytes(h.1)),
                    };
                    match client.signal.send_queued(from, &answer) {
                        Ok(true) => {
                            client
                                .answered
                                .insert(from.to_string(), (fingerprint, std::time::Instant::now()));
                            if crate::debug::on("ICE") {
                                eprintln!("  answer queued for {}", from);
                            }
                        }
                        // The queue was full: not answered, so it will be.
                        Ok(false) => {}
                        Err(e) => eprintln!("  answer to {} failed: {}", from, e),
                    }
                }
                client.send_candidates();
            }
        }
        t if t == sigpb::body::Type::Answer as i32 => {
            if let Some(creds) = IceCredentials::parse(&body.payload) {
                if crate::debug::on("ICE") {
                    eprintln!(
                        "answer from {}: ufrag={} port={}",
                        from, creds.ufrag, body.wg_listen_port
                    );
                }
                client
                    .ice
                    .add_session(from, creds);
                let peer_ctrl = client.peer_controlling_for(from);
                client.ice.set_peer_role(from, peer_ctrl);
                remember_rosenpass(client, from, body);
                client.choose_relay_of(from, body.relay_server_address.as_deref());
                client.send_candidates();
            }
        }
        t if t == sigpb::body::Type::Candidate as i32 => {
            if let Some(c) = Candidate::parse(&body.payload) {
                if crate::debug::on("ICE") {
                    eprintln!(
                        "candidate from {}: {} {} ({}:{})",
                        from,
                        c.to_ice_string(),
                        match c.kind {
                            CandidateType::Host => "host",
                            CandidateType::Srflx => "srflx",
                            CandidateType::Prflx => "prflx",
                            CandidateType::Relay => "relay",
                        },
                        c.address,
                        c.port
                    );
                }
                client.ice.add_candidate(from, c);
            }
        }
        _ => {}
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_udp_name_servers_are_used() {
        let server = |ip: &str, ns_type| pb::NameServer {
            ip: ip.to_string(),
            ns_type,
            port: 53,
        };
        let nm = pb::NetworkMap {
            dns_config: Some(pb::DnsConfig {
                service_enable: true,
                name_server_groups: vec![pb::NameServerGroup {
                    name_servers: vec![server("192.0.2.1", 1), server("192.0.2.2", 0)],
                    primary: true,
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let (_, groups) = parse_dns(&nm, false);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].servers, ["192.0.2.1:53".parse().unwrap()]);
    }

    #[test]
    fn every_peer_has_its_own_session_id() {
        let mut ids = HashMap::new();
        let a = session_id_for(&mut ids, "a");
        assert_ne!(session_id_for(&mut ids, "b"), a);
        assert_eq!(session_id_for(&mut ids, "a"), a);
        ids.remove("a");
        assert_ne!(session_id_for(&mut ids, "a"), a);
    }

    #[test]
    fn the_tunnel_only_goes_to_userspace_when_it_is_built_in() {
        let result = fall_back_to_userspace("no module");
        assert_eq!(result.is_ok(), cfg!(feature = "userspace-wg"));
    }

    /// The Rosenpass seed key is the same on both ends and matches the one
    /// the official client derives: the first 16 characters of the two keys,
    /// ordered by the key string, taken as the literal 32 bytes of the key.
    #[test]
    fn rosenpass_seed_key_matches_the_official() {
        let a = "a".repeat(32);
        let b = "b".repeat(32);
        let key = deterministic_seed_key(&a, &b).expect("a seed key");
        assert_eq!(
            deterministic_seed_key(&b, &a),
            Some(key),
            "the order of the keys must not matter"
        );
        // `local` ("a"*32) sorts before `remote` ("b"*32), so the remote goes
        // first: the key is the ASCII of "b"*16 followed by "a"*16, copied as
        // it is (`wgtypes.NewKey` never decodes base64).
        let mut expected = [0u8; 32];
        expected[..16].fill(b'b');
        expected[16..].fill(b'a');
        assert_eq!(key, expected);
    }

    /// A key shorter than 16 bytes is refused, as the official client does.
    #[test]
    fn rosenpass_seed_key_of_a_short_key_is_none() {
        assert!(deterministic_seed_key("short", &"x".repeat(32)).is_none());
        assert!(deterministic_seed_key(&"x".repeat(32), "short").is_none());
    }

    /// The account key wins over the seed; without it, the branch of the
    /// official `presharedKey` decides.
    #[test]
    fn the_account_key_wins_over_the_seed() {
        let account = [7u8; 32];
        let local = "a".repeat(32);
        let remote = "b".repeat(32);
        assert_eq!(
            peer_preshared_key(Some(account), true, true, false, false, &local, &remote),
            Some(account)
        );
        // Rosenpass off: no key at all.
        assert_eq!(
            peer_preshared_key(None, false, false, false, false, &local, &remote),
            None
        );
        // Rosenpass on, remote without it and permissive: no key.
        assert_eq!(
            peer_preshared_key(None, true, true, false, false, &local, &remote),
            None
        );
        // Rosenpass on and not permissive: the seed.
        assert_eq!(
            peer_preshared_key(None, true, false, false, false, &local, &remote),
            deterministic_seed_key(&local, &remote)
        );
    }

    /// Once Rosenpass has set a key for the peer, the reconfiguration does
    /// not overwrite it (`rosenpassInitializedPresharedKeyValidator`).
    #[test]
    fn an_initialized_peer_keeps_its_rosenpass_key() {
        let local = "a".repeat(32);
        let remote = "b".repeat(32);
        assert_eq!(
            peer_preshared_key(Some([9u8; 32]), true, false, true, true, &local, &remote),
            None
        );
    }

    fn peer(key: &str, ips: &[&str]) -> PeerInfo {
        PeerInfo {
            wg_pubkey: key.to_string(),
            allowed_ips: ips.iter().map(|s| s.to_string()).collect(),
            fqdn: format!("{}.netbird.selfhosted", key),
            endpoint: None,
            connected: false,
            last_handshake: None,
        }
    }

    #[allow(deprecated)]
    fn acl(peer: &str, protocol: pb::RuleProtocol, port: &str) -> pb::FirewallRule {
        pb::FirewallRule {
            peer_ip: peer.to_string(),
            protocol: protocol as i32,
            port: port.to_string(),
            ..Default::default()
        }
    }

    fn input_of(nm: &pb::NetworkMap, opts: &Options) -> Vec<String> {
        firewall_rules(nm, opts, "own", None)
            .input
            .iter()
            .map(|r| format!("{} {} {} {}", r.peers.join(","), r.protocol, r.port, r.action))
            .collect()
    }

    /// The input rules keep the address of the peer, in the old form and in
    /// the current one, and a rule per peer becomes one with all of them.
    #[test]
    fn the_rules_of_the_map_keep_their_peers() {
        let v6: std::net::Ipv6Addr = "fd00::7".parse().unwrap();
        let mut compact = acl("fd00::7", pb::RuleProtocol::Icmp, "");
        compact.source_prefixes = vec![[&v6.octets()[..], &[128]].concat().into()];
        let mut range = acl("0.0.0.0", pb::RuleProtocol::Udp, "");
        range.source_prefixes = vec![vec![0u8; 5].into()];
        range.port_info = Some(pb::PortInfo {
            port_selection: Some(pb::port_info::PortSelection::Range(pb::port_info::Range {
                start: 1000,
                end: 2000,
            })),
        });
        let mut out = acl("100.64.0.9", pb::RuleProtocol::All, "");
        out.direction = pb::RuleDirection::Out as i32;
        let nm = pb::NetworkMap {
            firewall_rules: vec![
                acl("100.64.0.1", pb::RuleProtocol::Tcp, "22"),
                acl("100.64.0.2", pb::RuleProtocol::Tcp, "22"),
                acl("100.64.0.1", pb::RuleProtocol::Tcp, "22"),
                acl("fd00::1", pb::RuleProtocol::Tcp, "22"),
                compact,
                range,
                out,
            ],
            ..Default::default()
        };
        assert_eq!(
            input_of(&nm, &Options::default()),
            [
                "100.64.0.1,100.64.0.2 tcp 22 accept",
                "fd00::1 tcp 22 accept",
                "fd00::7 icmp  accept",
                "0.0.0.0/0 udp 1000-2000 accept",
            ]
        );
    }

    /// A rule that can not be read never opens the host.
    #[test]
    fn unreadable_rules_do_not_open_the_input() {
        let mut deny = acl("?", pb::RuleProtocol::Custom, "");
        deny.action = pb::RuleAction::Drop as i32;
        let nm = pb::NetworkMap {
            firewall_rules: vec![
                acl("?", pb::RuleProtocol::Tcp, "22"),
                acl("100.64.0.1", pb::RuleProtocol::Custom, ""),
                deny,
            ],
            ..Default::default()
        };
        assert_eq!(input_of(&nm, &Options::default()), [" any  drop"]);
    }

    /// The ports reach the firewall as numbers, and the range 0-0 that the
    /// servers send for a policy without ports is every port.
    #[test]
    fn the_ports_of_the_rules_are_checked() {
        let range = |start, end| {
            let mut rule = acl("100.64.0.1", pb::RuleProtocol::Tcp, "");
            rule.port_info = Some(pb::PortInfo {
                port_selection: Some(pb::port_info::PortSelection::Range(
                    pb::port_info::Range { start, end },
                )),
            });
            rule_port(&rule)
        };
        let port = |text| rule_port(&acl("100.64.0.1", pb::RuleProtocol::Tcp, text));
        assert_eq!(range(0, 0).as_deref(), Some(""));
        assert_eq!(range(0, 1000), None);
        assert_eq!(range(2000, 0), None);
        assert_eq!(range(1000, 2000).as_deref(), Some("1000-2000"));
        assert_eq!(range(22, 22).as_deref(), Some("22"));
        assert_eq!(range(2000, 1000), None);
        assert_eq!(range(1, 70000), None);
        assert_eq!(port("").as_deref(), Some(""));
        assert_eq!(port("22").as_deref(), Some("22"));
        assert_eq!(port("0"), None);
        assert_eq!(port("22 accept"), None);
        // A port without TCP or UDP has no meaning.
        assert_eq!(rule_port(&acl("100.64.0.1", pb::RuleProtocol::All, "22")), None);
    }

    /// `--block-lan-access` blocks the local networks of both families.
    #[test]
    fn block_lan_access_blocks_ipv4_and_ipv6_local_networks() {
        let opts = Options {
            block_lan_access: true,
            ..Default::default()
        };
        let rules = firewall_rules(&pb::NetworkMap::default(), &opts, "own", None);
        let blocked: Vec<&str> = rules
            .forward
            .iter()
            .filter(|r| r.action == "drop" && r.peers.is_empty())
            .map(|r| r.destination.as_str())
            .collect();
        assert_eq!(
            blocked,
            [
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "fc00::/7",
                "fe80::/10",
            ]
        );
        assert!(rules.forward.iter().all(|r| {
            r.direction == "in" && r.protocol == "any" && r.port.is_empty()
        }));
    }

    /// An empty list closes the host only when the server means it, and
    /// `--block-inbound` closes it in any case.
    #[test]
    fn an_empty_list_of_rules_depends_on_the_flag_of_the_server() {
        let mut nm = pb::NetworkMap::default();
        let blocked = Options { block_inbound: true, ..Default::default() };
        assert_eq!(input_of(&nm, &Options::default()), [" any  accept"]);
        assert!(input_of(&nm, &blocked).is_empty());
        nm.firewall_rules_is_empty = true;
        assert!(input_of(&nm, &Options::default()).is_empty());
    }

    /// The peers of the map: the new ones are added and the ones that go
    /// are removed, and the state of the others is kept.
    #[test]
    fn the_peers_of_the_map_are_merged() {
        let mut old = vec![peer("aaa", &["100.126.0.1/16"]), peer("bbb", &["100.126.0.2/16"])];
        old[0].connected = true;

        let fresh = vec![
            peer("aaa", &["100.126.0.1/16"]),
            peer("ccc", &["100.126.0.3/16"]),
        ];
        let (added, gone) = merge_peers(&mut old, &fresh);
        assert_eq!(added, vec!["ccc".to_string()]);
        assert_eq!(gone, vec!["bbb".to_string()]);
        assert_eq!(old.len(), 2);
        // The state of the peer that stays is kept.
        assert!(old[0].connected);
        assert_eq!(old[0].wg_pubkey, "aaa");
    }

    /// The backoff of the guard doubles to the timeout of the peer and stops
    /// there, and it never stops trying: a peer that is not connected is
    /// offered for ever.
    #[test]
    fn the_guard_backoff_caps_at_the_timeout_of_the_peer() {
        let mut g = PeerGuard::new();
        g.timeout = Duration::from_millis(1_000);
        for _ in 0..30 {
            g.schedule();
        }
        assert_eq!(g.failures, 30);
        let ahead = g.next.saturating_duration_since(Instant::now());
        // 1 s timeout plus the 10 % of jitter.
        assert!(ahead <= Duration::from_millis(1_100), "ahead={:?}", ahead);
    }

    /// A peer that is only reachable through the relay is retried a few
    /// times and then once an hour, the way `iceRetryState` does: a working
    /// relay path must not be flooded with ICE offers.
    #[test]
    fn a_relayed_peer_exhausts_its_ice_attempts_and_goes_hourly() {
        let mut g = PeerGuard::new();
        let mut now = Instant::now() + Duration::from_secs(1);
        let mut allowed = 0;
        for _ in 0..10 {
            now += Duration::from_secs(60);
            if g.due(now, true) {
                allowed += 1;
            }
        }
        assert_eq!(allowed, GUARD_MAX_ICE_RETRIES);
        assert!(g.hourly);
        // The hourly attempt is still there, one hour later.
        now += GUARD_HOURLY + Duration::from_secs(1);
        assert!(g.due(now, true));
    }

    /// Resetting the guard starts the backoff over and schedules an offer at
    /// once, which is what a reconnection of the signal stream does.
    #[test]
    fn resetting_the_guard_makes_an_offer_due_at_once() {
        let mut g = PeerGuard::new();
        g.failures = 9;
        g.retries = 3;
        g.hourly = true;
        g.next = Instant::now() + Duration::from_secs(3_600);
        g.reset();
        assert_eq!(g.failures, 0);
        assert_eq!(g.retries, 0);
        assert!(!g.hourly);
        assert!(g.due(Instant::now(), false));
    }

    /// The first ticker of the guard is 3 s (`initialTicker`), and a lost
    /// transport switches it to the 800 ms reconnect ticker
    /// (`newReconnectTicker`), whose first tick is consumed: the first offer
    /// after the event comes one interval later.
    #[test]
    fn the_guard_starts_at_three_seconds_and_switches_to_800ms() {
        let mut g = PeerGuard::new();
        g.timeout = Duration::from_secs(60);
        // The guard is armed at ~3 s but not due yet.
        assert!(
            g.last_interval >= Duration::from_millis(2_700)
                && g.last_interval <= Duration::from_millis(3_300),
            "first={:?}",
            g.last_interval
        );
        assert!(!g.due(Instant::now(), false));
        // A transport event rebuilds the ticker: 800 ms base, first tick
        // consumed, so the first offer is at 800 ms + 1.6 s.
        g.failures = 7;
        g.on_transport_event();
        assert_eq!(g.failures, 2);
        let ahead = g.next.saturating_duration_since(Instant::now());
        assert!(
            ahead >= Duration::from_millis(2_160) && ahead <= Duration::from_millis(2_640),
            "reconnect ahead={:?}",
            ahead
        );
        // The 800 ms -> 1.6 s -> 3.2 s progression is kept.
        let mut now = Instant::now() + Duration::from_secs(1);
        now += ahead + Duration::from_millis(1);
        assert!(g.due(now, false));
        assert!(
            g.last_interval >= Duration::from_millis(2_880)
                && g.last_interval <= Duration::from_millis(3_520),
            "third={:?}",
            g.last_interval
        );
    }

    /// The safety net of a redial waits the grace before it checks readiness
    /// and gives up 30 s after the change (`watchControlPlaneRecovery`).
    #[test]
    fn the_recovery_watch_has_a_grace_and_a_timeout() {
        let now = Instant::now();
        let r = Recovery::arm(now);
        assert_eq!(r.grace, now + RECOVERY_GRACE);
        assert_eq!(r.deadline, now + RECOVERY_TIMEOUT);
        assert!(r.grace < r.deadline);
        assert_eq!(RECOVERY_TIMEOUT, Duration::from_secs(30));
    }

    /// The control plane is ready only with the management stream and the
    /// signal stream up; the relay counts only when the network has one
    /// (`controlPlaneReadiness`).
    #[test]
    fn the_control_plane_needs_the_three_connections() {
        let cp = ControlPlane::default();
        assert!(!cp.ready(false));
        cp.mgmt_up(true);
        assert!(!cp.ready(false));
        cp.signal_up(true);
        assert!(cp.ready(false));
        // With a relay in the network the relay has to be up as well.
        assert!(!cp.ready(true));
        cp.relay_up(true);
        assert!(cp.ready(true));
        // A lost signal takes the readiness away again.
        cp.signal_up(false);
        assert!(!cp.ready(false));
    }

    /// A mark waits for the relay to be back and for the sweep to settle, and
    /// moves the peer when both hold (`underlayMark.verdict`).
    #[test]
    fn a_mark_waits_for_the_relay_and_then_moves() {
        let now = Instant::now();
        let not_before = now + RELAY_SWEPT_AFTER;
        let until = now + RECOVERY_TIMEOUT;

        // The relay is back at once, but the sweep has not settled.
        assert_eq!(
            mark_verdict(not_before, until, true, true, now),
            MarkVerdict::Wait
        );
        // The sweep settled but the relay is not back.
        assert_eq!(
            mark_verdict(not_before, until, true, false, not_before),
            MarkVerdict::Wait
        );
        // Both hold: the peer moves to the relay.
        assert_eq!(
            mark_verdict(not_before, until, true, true, not_before),
            MarkVerdict::Move
        );
        // The path reconnected (not P2P any more) or the mark expired: drop.
        assert_eq!(
            mark_verdict(not_before, until, false, true, not_before),
            MarkVerdict::Drop
        );
        assert_eq!(
            mark_verdict(not_before, until, true, true, until),
            MarkVerdict::Drop
        );
    }
    /// A relay that is away does not collect the messages of the client, and
    /// the reader learns that the client is gone.
    #[test]
    fn the_queue_of_an_absent_relay_is_discarded() {
        let (tx, rx) = mpsc::channel();
        tx.send(vec![1]).unwrap();
        tx.send(vec![2]).unwrap();
        assert!(discard_queued(&rx));
        assert!(matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)));
        drop(tx);
        assert!(!discard_queued(&rx));
    }

    /// Two peers on different servers choose the same one.
    #[test]
    fn two_peers_meet_on_one_relay() {
        let (a, b) = ("rels://a.example:443", "rels://b.example:443");
        assert_eq!(relay_of_peer(a, b, true), Some(b.to_string()));
        assert_eq!(relay_of_peer(b, a, false), None);
        assert_eq!(relay_of_peer(a, a, true), None);
        assert_eq!(relay_of_peer(a, "", true), None);
    }

    /// A relay server for one client: it takes the login, gives its address
    /// and waits until the client closes the connection.
    fn small_relay(instance: &'static str) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("rel://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).unwrap();
            s.write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n").unwrap();
            let _ = s.read(&mut buf).unwrap();
            let kind = crate::relay::msg::AUTH_RESPONSE;
            let mut frame = vec![0x82, instance.len() as u8 + 2, 1, kind];
            frame.extend_from_slice(instance.as_bytes());
            s.write_all(&frame).unwrap();
            while !matches!(s.read(&mut buf), Ok(0) | Err(_)) {}
        });
        (url, server)
    }

    /// Connects like the client, without the mark on the socket: only root may
    /// set it.
    fn small_dial(
        url: &str,
        key: &crate::nacl::PeerKey,
    ) -> Result<crate::relay::Relay, String> {
        let (host, port) = crate::relay::split_relay_url(url)?;
        let socket = std::net::TcpStream::connect((host, port)).map_err(|e| e.to_string())?;
        crate::relay::Relay::login(crate::relay::Socket::Plain(socket), url, key, &[1])
    }

    /// A relay that is away does not keep the client from the next one, and
    /// the address the server gives itself is the one the peers get.
    #[test]
    fn the_relay_that_answers_is_taken() {
        let (url, server) = small_relay("rel://instance:80");
        let urls = ["rel://127.0.0.1:1".to_string(), url];
        let key = crate::nacl::PeerKey::generate();
        let dial = move |url: &str| small_dial(url, &key);
        let relay = first_relay(&urls, dial.clone()).unwrap();
        assert_eq!(relay.instance_url, "rel://instance:80");
        assert_eq!(relay.server_ip(), Some("127.0.0.1".parse().unwrap()));
        drop(relay);
        server.join().unwrap();
        assert!(first_relay(&urls[..1], dial).is_err());
    }

    /// The connection with the relay of a peer ends with its value.
    #[test]
    fn a_dropped_relay_of_a_peer_is_closed() {
        let key = crate::nacl::PeerKey::generate();
        let (url, server) = small_relay("rel://instance:80");
        let relay = ForeignRelay::open(move || small_dial(&url, &key));
        drop(relay);
        server.join().unwrap();
    }

    /// The reader starts without a connection and ends when it is told to.
    #[test]
    fn the_relay_reader_starts_without_a_relay() {
        let stop = crate::thread::Stop::new();
        let control = Arc::new(ControlPlane::default());
        let (_tx, outgoing) = mpsc::channel();
        stop.trip();
        let events = spawn_relay_reader(
            vec!["rel://127.0.0.1:1".to_string()],
            crate::nacl::PeerKey::generate(),
            RelayToken::default(),
            control.clone(),
            stop,
            None,
            outgoing,
            crate::relay::BufferPool::default(),
        );
        assert!(events.recv_timeout(Duration::from_secs(5)).is_err());
        assert!(!control.relay_is_up());
    }

    /// A new token reaches every holder, and a configuration without one
    /// keeps the last.
    #[test]
    fn the_relay_token_is_renewed() {
        let config = |payload: &str, signature: &str| pb::RelayConfig {
            token_payload: payload.to_string(),
            token_signature: signature.to_string(),
            ..Default::default()
        };
        let token = RelayToken::default();
        let of_the_reader = token.clone();
        assert!(token.current().is_empty());
        token.update(&config("100", "AQI="));
        assert_eq!(of_the_reader.current(), [&[1u8, 1, 2][..], b"100"].concat());
        token.update(&config("200", "AwQ="));
        assert_eq!(of_the_reader.current(), [&[1u8, 3, 4][..], b"200"].concat());
        token.update(&config("", ""));
        assert_eq!(of_the_reader.current(), [&[1u8, 3, 4][..], b"200"].concat());
    }

    /// The question for the public address is repeated, less often each time.
    #[test]
    fn an_unanswered_stun_request_is_repeated() {
        let asked = Instant::now();
        let overdue = |repeats: u32, secs: u64| {
            StunRequest {
                tx_id: [0; 12],
                server: "192.0.2.1:3478".parse().unwrap(),
                asked,
                repeats,
            }
            .overdue(asked + Duration::from_secs(secs))
        };
        assert!(!overdue(0, 0));
        assert!(overdue(0, 1));
        assert!(!overdue(2, 3));
        assert!(overdue(2, 4));
        assert!(!overdue(40, 59));
        assert!(overdue(40, 60));
    }

    #[test]
    fn a_reflexive_candidate_advertises_the_mapped_port() {
        let mapped: SocketAddr = "203.0.113.5:45123".parse().unwrap();
        let c = srflx_candidate(mapped, Some("192.168.1.2".parse().unwrap()), 51820);
        assert_eq!(c.port, 45123);
        assert_eq!(c.address, "203.0.113.5".parse::<std::net::IpAddr>().unwrap());
        assert_eq!(c.rport, Some(51820));
        assert_eq!(c.socket_addr(), mapped);
    }
}
