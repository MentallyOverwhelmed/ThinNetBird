//! Interoperability tests against the real Go Rosenpass library
//! (`cunicu.li/go-rosenpass` v0.5.42), through the standalone `rppeer`
//! helper. They exercise the exact bytes of a full handshake in both roles.
//!
//! The tests are skipped unless `RP_PEER_BIN` points at the built helper, so
//! the ordinary `cargo test` stays self contained. The validation script sets
//! it and runs the whole suite.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::time::Duration;

use super::crypto::{mc_keypair, Key};
use super::server::{Event, Manager};

/// The path of the Go helper, or `None` to skip.
fn peer_bin() -> Option<String> {
    std::env::var("RP_PEER_BIN").ok().filter(|s| !s.is_empty())
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

fn unhex(s: &str) -> Vec<u8> {
    let s = s.trim();
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let hi = (bytes[i] as char).to_digit(16).expect("hex") as u8;
        let lo = (bytes[i + 1] as char).to_digit(16).expect("hex") as u8;
        out.push((hi << 4) | lo);
        i += 2;
    }
    out
}

/// Reads `SPK <hex>` and `ENDPOINT host:port` from the helper.
fn read_spk_endpoint(reader: &mut impl BufRead) -> (Vec<u8>, String) {
    let mut spk = None;
    let mut ep = None;
    for _ in 0..10 {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap() == 0 {
            break;
        }
        let line = line.trim();
        if let Some(v) = line.strip_prefix("SPK ") {
            spk = Some(unhex(v));
        } else if let Some(v) = line.strip_prefix("ENDPOINT ") {
            ep = Some(v.to_string());
        }
        if spk.is_some() && ep.is_some() {
            break;
        }
    }
    (spk.expect("SPK"), ep.expect("ENDPOINT"))
}

/// Reads the `PSK <hex>` line of the helper.
fn read_psk(reader: &mut impl BufRead) -> Key {
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap() == 0 {
            panic!("the Go peer closed without a key");
        }
        let line = line.trim();
        if let Some(v) = line.strip_prefix("PSK ") {
            let b = unhex(v);
            return b.try_into().expect("32-byte key");
        }
        assert_ne!(line, "TIMEOUT", "the Go peer timed out");
    }
}

struct Peer {
    child: Child,
    stdin: ChildStdin,
    reader: BufReader<std::process::ChildStdout>,
    spk: Vec<u8>,
    endpoint: String,
}

/// Starts the Go helper in `role` and reads its key and endpoint.
fn start_peer(bin: &str, role: &str, psk: &Key) -> Peer {
    let mut child = Command::new(bin)
        .env("RPP_ROLE", role)
        .env("RPP_PSK", hex(psk))
        .env("RPP_LISTEN", "127.0.0.1:0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn rppeer");
    let stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let (spk, endpoint) = read_spk_endpoint(&mut reader);
    Peer {
        child,
        stdin,
        reader,
        spk,
        endpoint,
    }
}

/// Runs one handshake, with the Rust side initiating or responding, and
/// returns the shared key both sides computed.
fn interop(rust_initiates: bool) -> Key {
    let bin = peer_bin().unwrap();
    let psk = [0x42u8; 32];
    let (spk, ssk) = mc_keypair(&[0x11u8; 32]);
    let (manager, events) = Manager::start(spk, ssk).unwrap();

    let role = if rust_initiates { "responder" } else { "initiator" };
    let mut go = start_peer(&bin, role, &psk);

    let wg_key = [0x77u8; 32];
    let endpoint = if rust_initiates {
        Some(go.endpoint.parse().unwrap())
    } else {
        None
    };
    manager.add_peer(wg_key, go.spk.clone(), psk, endpoint, None);

    // Tell the Go peer our key and endpoint; it registers the peer and, when
    // it is the initiator, starts the handshake.
    writeln!(
        go.stdin,
        "PEER {} 127.0.0.1:{}",
        hex(manager.pub_key()),
        manager.port()
    )
    .unwrap();
    go.stdin.flush().unwrap();

    let ours = match events.recv_timeout(Duration::from_secs(60)) {
        Ok(Event::Completed { key, .. }) => key,
        Ok(Event::Expired { .. }) => panic!("the Rust side expired instead of completing"),
        Err(e) => panic!("the Rust side did not complete: {e}"),
    };
    let theirs = read_psk(&mut go.reader);

    let _ = go.child.kill();
    let _ = go.child.wait();
    assert_eq!(ours, theirs, "both sides must derive the same key");
    ours
}

/// The Rust side responds to the Go initiator.
#[test]
fn the_handshake_interops_with_go_as_initiator() {
    if peer_bin().is_none() {
        eprintln!("skipping: RP_PEER_BIN is not set");
        return;
    }
    interop(false);
}

/// The Rust side initiates towards the Go responder.
#[test]
fn the_handshake_interops_with_go_as_responder() {
    if peer_bin().is_none() {
        eprintln!("skipping: RP_PEER_BIN is not set");
        return;
    }
    interop(true);
}

/// The deterministic McEliece key pair derivation matches the Go fork.
#[test]
fn the_mceliece_keypair_matches_go() {
    let Some(bin) = peer_bin() else {
        eprintln!("skipping: RP_PEER_BIN is not set");
        return;
    };
    let seed_hex = std::env::var("RP_KAT_SEED")
        .unwrap_or_else(|_| "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".into());
    let seed: [u8; 32] = unhex(&seed_hex).try_into().expect("32-byte seed");
    let out = Command::new(&bin)
        .env("RPP_KAT", "1")
        .env("RPP_SEED", &seed_hex)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let mut spk = None;
    let mut sk = None;
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("SPK ") {
            spk = Some(unhex(v));
        } else if let Some(v) = line.strip_prefix("SK ") {
            sk = Some(unhex(v));
        }
    }
    let (pk, ssk) = mc_keypair(&seed);
    assert_eq!(hex(&pk), hex(&spk.expect("SPK")), "the public key differs");
    assert_eq!(hex(&ssk), hex(&sk.expect("SK")), "the secret key differs");
}
