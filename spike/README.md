# spike/ — NetBird client in Rust

Minimal NetBird client. Each module is real code (not stubs):

| Module | What it does |
|---|---|
| `tls.rs` | TLS with mbed TLS 3.6 (C), trust store of the OS |
| `nacl.rs` | NaCl box (X25519 + XSalsa20-Poly1305), with Go's convention |
| `cipher.rs` | ChaCha20-Poly1305 (RFC 8439 + NaCl variants) |
| `blake2.rs` | BLAKE2s (hash + keyed MAC) |
| `sha1.rs` | SHA-1 + HMAC-SHA1 for STUN |
| `xsalsa.rs` | XSalsa20 + Poly1305 (NaCl box) |
| `x25519.rs` | X25519 over mbed TLS ECP |
| `h2.rs` / `h2client.rs` | HTTP/2 + gRPC framing by hand |
| `hpack.rs` / `hpack_tables.rs` | HPACK header compression |
| `netlink.rs` | Netlink of WireGuard: create interface, detect layout, configure peers |
| `stun.rs` | STUN binding request with MESSAGE-INTEGRITY (HMAC-SHA1) |
| `ice.rs` | ICE connectivity checks |
| `conn.rs` | UDP socket + packet dispatch |
| `dns.rs` | DNS server with domain-aware groups |
| `resolve.rs` | Own name resolver (no musl getaddrinfo) |
| `mgmt.rs` | Management client (login, sync, device flow) |
| `signal.rs` | Signal client (offer/answer/candidates) |
| `relay.rs` | Relay client |
| `client.rs` | Client state, peers, sync updates, run loop |
| `firewall.rs` | Routes and firewall (nftables + iptables) |
| `ifaddrs.rs` | Interface addresses, MTU, routes via netlink |
| `proc.rs` | Own process module (fork/exec via posix_spawn) |
| `thread.rs` | Own threads (no backtrace trampoline) |
| `state.rs` | State file management |
| `rosenpass` | the post-quantum exchange that renews the pre-shared keys (`--enable-rosenpass`) |
| `portfwd.rs` | TCP port forwarding |
| `socks.rs` | SOCKS5 proxy |
| `oauth.rs` | OAuth 2.0 device authorization grant |
| `main.rs` | CLI and commands |
| `proto/` | Subset of `management.proto` |

## Commands

```bash
thinnetbird up              # connect to the network
TNB_SYNC=1 thinnetbird up   # sync only, no tunnel
thinnetbird selftest        # check the cryptography
thinnetbird peers           # list the peers
thinnetbird version         # print the version
```

## Build

```bash
RUSTFLAGS="-C force-unwind-tables=no -C relocation-model=static -Zunstable-options -Cpanic=immediate-abort -C link-self-contained=no -C target-cpu=x86-64" \\
  cargo +nightly build --release -Zbuild-std=std,panic_abort --target x86_64-unknown-linux-musl
```
