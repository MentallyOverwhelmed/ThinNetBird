//! The post-quantum exchange of Rosenpass, as the official NetBird client
//! runs it (`cunicu.li/go-rosenpass` v0.5.42 with the `cunicu/circl` KEMs).
//!
//! * `crypto`: the keyed hashes, the AEADs and the two KEMs.
//! * `wire`: the envelopes, the four handshake messages and the biscuit.
//! * `server`: the state machine, the timers and the UDP runner.

pub mod crypto;
pub mod integration;
#[cfg(test)]
mod interop;
pub mod server;
pub mod wire;
