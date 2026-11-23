//! The build of the client.
//!
//! The protobuf of the protocol is generated with `prost`, and the TLS
//! stack is a library in C (mbed TLS), so the build links the archives
//! that `scripts/build-mbedtls.sh` leaves in `dist/.mbedtls`, with the
//! wrapper of the client, which is compiled there as well.

use std::path::PathBuf;

fn main() {
    // The protobuf of the management server and the signal server.
    let mut cfg = prost_build::Config::new();
    cfg.bytes([".management"]);
    cfg.compile_protos(
        &["proto/netbird.proto", "proto/signalexchange.proto"],
        &["proto"],
    )
    .expect("the protobuf of the protocol does not compile");
    println!("cargo:rerun-if-changed=proto/netbird.proto");
    println!("cargo:rerun-if-changed=proto/signalexchange.proto");

    // The TLS stack.
    let target = std::env::var("TARGET").unwrap_or_default();
    let dir = PathBuf::from("../dist/.mbedtls").join(&target);
    let dir = dir.canonicalize().unwrap_or(dir);
    println!("cargo:rustc-link-search=native={}", dir.display());
    // The wrapper of the library goes first: it depends on mbed TLS, and with
    // static archives a library has to appear before the ones it needs.
    println!("cargo:rustc-link-lib=static=tnbtls");
    println!("cargo:rustc-link-lib=static=mbedtls");
    println!("cargo:rustc-link-lib=static=mbedx509");
    println!("cargo:rustc-link-lib=static=mbedcrypto");
    // The parts of the library that the client does not use go away.
    println!("cargo:rustc-link-arg=-Wl,--gc-sections");
    println!("cargo:rerun-if-changed=csrc/tls_shim.c");
    println!("cargo:rerun-if-changed=csrc/tls_shim.h");
    println!("cargo:rerun-if-changed=csrc/x25519.c");
    println!("cargo:rerun-if-changed=csrc/x25519.h");
    // The archives of the stack: when they change, the client links again.
    for name in ["libmbedtls.a", "libmbedx509.a", "libmbedcrypto.a", "libtnbtls.a"] {
        println!("cargo:rerun-if-changed={}", dir.join(name).display());
    }
}
