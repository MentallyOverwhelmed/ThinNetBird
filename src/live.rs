//! The state file of a running client, from its start to its end.
//!
//! The file is there before the client joins the network, and it stays when
//! the client ends because of a problem. With `TNB_STATE_BEAT=1` it has a
//! number that grows at least every five seconds while the main thread works,
//! so a supervisor notices a client that hangs.

use crate::state::State;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::thread::ThreadId;
use std::time::{Duration, Instant};

/// How often the number of the beat grows.
const BEAT: Duration = Duration::from_secs(5);

/// What keeps the client from working.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Problem {
    /// The name of the management server does not resolve.
    Name,
    /// No connection with the management server.
    Network,
    /// The certificate of the management server is not valid.
    Certificate,
    /// The management server refuses the setup key.
    SetupKey,
    /// The management server does not know this peer.
    Unknown,
    /// The management server refuses the peer for another reason.
    Refused,
    /// The system has neither WireGuard nor TUN devices.
    Kernel,
    /// The access rules are not applied.
    Firewall,
}

impl Problem {
    /// The word of the state file.
    fn word(self) -> &'static str {
        match self {
            Problem::Name => "name",
            Problem::Network => "network",
            Problem::Certificate => "certificate",
            Problem::SetupKey => "setupkey",
            Problem::Unknown => "unknown",
            Problem::Refused => "refused",
            Problem::Kernel => "kernel",
            Problem::Firewall => "firewall",
        }
    }

    /// The problem behind an error of a call to the management server.
    ///
    /// The server has one code for every refusal, so the text decides.
    pub fn of_call(error: &str) -> Problem {
        let Some(at) = error.find("grpc-status ") else {
            return Problem::Network;
        };
        let answer = &error[at..];
        if answer.contains("setup key is invalid")
            || (answer.contains("setup key") && answer.contains("not found"))
        {
            Problem::SetupKey
        } else if answer.contains("peer is not registered")
            || answer.contains("no peer auth method provided")
        {
            Problem::Unknown
        } else {
            Problem::Refused
        }
    }

    /// The problem behind an error of the connection.
    pub fn of_connection(error: &std::io::Error) -> Problem {
        match error.kind() {
            std::io::ErrorKind::NotFound => Problem::Name,
            std::io::ErrorKind::InvalidData => Problem::Certificate,
            _ => Problem::Network,
        }
    }
}

struct Live {
    path: PathBuf,
    state: State,
    /// The thread whose work the beat shows.
    main: ThreadId,
    beats: bool,
    written: Instant,
}

static LIVE: Mutex<Option<Live>> = Mutex::new(None);

/// The problem with the management server and the one of this host.
static PROBLEMS: Mutex<(Option<Problem>, Option<Problem>)> = Mutex::new((None, None));

/// Records the problem with the management server, or that there is none.
pub fn server(problem: Option<Problem>) {
    if let Ok(mut p) = PROBLEMS.lock() {
        p.0 = problem;
    }
}

/// Records the problem of this host, or that there is none.
pub fn host(problem: Option<Problem>) {
    if let Ok(mut p) = PROBLEMS.lock() {
        p.1 = problem;
    }
}

/// The word for the problems: the one with the server goes first.
fn word((server, host): (Option<Problem>, Option<Problem>)) -> &'static str {
    server.or(host).map(Problem::word).unwrap_or("")
}

/// Starts the state file of this run.
pub fn start(path: &Path, management_url: &str) {
    let live = Live {
        path: path.to_path_buf(),
        state: State {
            management_url: management_url.to_string(),
            ..Default::default()
        },
        main: std::thread::current().id(),
        beats: std::env::var("TNB_STATE_BEAT").is_ok_and(|v| v == "1"),
        written: Instant::now(),
    };
    if let Ok(mut l) = LIVE.lock() {
        *l = Some(live);
    }
    update(|_| {});
}

/// Changes the state and writes the file.
pub fn update(change: impl FnOnce(&mut State)) {
    let Ok(mut live) = LIVE.lock() else { return };
    let Some(live) = live.as_mut() else { return };
    change(&mut live.state);
    live.state.error = PROBLEMS.lock().map(|p| word(*p)).unwrap_or_default().to_string();
    if live.beats {
        live.state.beat += 1;
    }
    live.written = Instant::now();
    if let Err(e) = live.state.save(&live.path) {
        eprintln!("could not write the state file: {}", e);
    }
}

/// Shows that the main thread works. Other threads do not count.
pub fn beat() {
    let due = match LIVE.lock() {
        Ok(live) => live.as_ref().is_some_and(|l| {
            l.beats && l.main == std::thread::current().id() && l.written.elapsed() >= BEAT
        }),
        Err(_) => false,
    };
    if due {
        update(|_| {});
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_answer_of_the_server_names_the_problem() {
        let of = |text: &str| Problem::of_call(text).word();
        assert_eq!(of("grpc-status 7: couldn't add peer: setup key is invalid"), "setupkey");
        assert_eq!(of("grpc-status 5: setup key: Zm9v not found"), "setupkey");
        assert_eq!(of("http2: grpc-status 7: peer is not registered"), "unknown");
        assert_eq!(
            of("grpc-status 7: no peer auth method provided, please use a setup key or interactive SSO login"),
            "unknown"
        );
        assert_eq!(of("grpc-status 7: peer login has expired, please log in once more"), "refused");
        assert_eq!(of("grpc-status 13: failed handling request"), "refused");
        assert_eq!(
            of("grpc-status 9: couldn't add peer: setup key doesn't allow extra DNS labels"),
            "refused"
        );
    }

    /// Text that is not an answer of the server never stops a supervisor.
    #[test]
    fn a_broken_connection_is_not_a_refusal() {
        for text in [
            "io: Connection reset by peer",
            "stream closed without sending data",
            "http2: peer is not registered",
            "io: setup key is invalid",
        ] {
            assert_eq!(Problem::of_call(text), Problem::Network, "{}", text);
        }
    }

    #[test]
    fn the_problem_with_the_server_goes_first() {
        assert_eq!(word((None, None)), "");
        assert_eq!(word((None, Some(Problem::Firewall))), "firewall");
        assert_eq!(word((Some(Problem::Unknown), Some(Problem::Firewall))), "unknown");
    }

    /// The one test of the file itself: the state of the run is global.
    #[test]
    fn the_file_is_there_from_the_start() {
        let dir = std::env::temp_dir().join(format!("tnb-live-{}", std::process::id()));
        let path = dir.join("state.conf");
        start(&path, "netbird.test");
        let read = || State::load(&path).expect("the file is there");
        assert_eq!(read().management_url, "netbird.test");
        assert!(!read().connected && !read().joined && !read().server);
        assert_eq!(read().beat, 0);

        update(|s| s.joined = true);
        assert!(read().joined);

        LIVE.lock().unwrap().as_mut().unwrap().beats = true;
        update(|_| {});
        assert_eq!(read().beat, 1);
        beat();
        assert_eq!(read().beat, 1, "it is not due yet");
        let old = Instant::now() - BEAT;
        LIVE.lock().unwrap().as_mut().unwrap().written = old;
        std::thread::spawn(beat).join().unwrap();
        assert_eq!(read().beat, 1, "another thread does not count");
        beat();
        assert_eq!(read().beat, 2);

        *LIVE.lock().unwrap() = None;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
