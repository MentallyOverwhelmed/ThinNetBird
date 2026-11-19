# ThinNetBird

NetBird client reimplemented from scratch in Rust, with the goal of
occupying **≤ 512 KiB** (the official client occupies **41 MB**).

Goal: devices with little space (OpenWrt routers, handhelds, containers
in RAM, squashfs images).

## TL;DR

**Yes, it is feasible.** The client speaks the same protocol as the
official one and connects to real NetBird servers.

| Decision | Official client (41 MB) | ThinNetBird |
|---|---|---|
| Language | Go (runtime alone is 1.16 MB) | Rust |
| WireGuard | userspace (`wireguard-go`) | **kernel** via netlink |
| gRPC/protobuf | `grpc-go` + `grpc-gateway` + OTel | **by hand**: HTTP/2 + gRPC framing + partial protobuf |
| TLS | embedded `crypto/tls` | mbed TLS 3.6 (C) |
| Crypto | Go crypto | own ChaCha20, Poly1305, BLAKE2s, SHA-1, X25519 |

## Status: production-ready ✅

The client connects to a NetBird server, authenticates (setup key or
OAuth device flow), brings up a real WireGuard interface in the kernel and
establishes **peer-to-peer** tunnels with the other peers, including the
ICE/STUN connectivity checks, the NAT traversal, the endpoint keepalive,
the relay fallback, the DNS resolver, the exit node, the firewall rules,
the port forwarding and the SOCKS5 proxy.

## Peer identity

The identity of a peer *is* its WireGuard private key, so the client keeps it in
`/var/lib/netbird/peer.key` (next to the state file, `--config` moves both).

* Keep that file: the next `up` logs in **as the same peer** — same overlay IP,
  same entries in the dashboard — even when the setup key that registered it was
  single use.
* Without it a new key is generated and the management server sees a new peer.
  On a machine that restarts the client at every boot that is one stale peer per
  boot, which is why the file is worth persisting (an init script can copy it
  back, or point `--config` at a directory that survives reboots).
* The key is never rotated on reconnect: rotating it would register a new peer
  every time the tunnel is re-established. Use a **reusable** setup key if the
  peer will ever have to register again from scratch.

## Sizes (static musl, stripped)

| Target | Bytes | KiB | Under 512 KiB? |
|---|---:|---:|---|
| `aarch64` | 417.080 | 407,3 | yes |
| `i686` | 433.120 | 423,0 | yes |
| `x86_64` | 473.504 | 462,4 | yes |
| `armv7` (hardfloat) | 492.268 | 480,7 | yes |
| `armv6` (softfloat) | 497.176 | 485,5 | yes |
| `mips` (BE) | 665.216 | 649,6 | no |
| `mipsel` (LE) | 666.256 | 650,6 | no |

The official client occupies **41 MB** on x86_64: this one is **88×**
smaller.

## Features

- Management login (setup key or OAuth device flow)
- Signal channel (offer/answer/candidates)
- ICE connectivity checks (STUN + short-term credentials)
- WireGuard handshake (kernel module) and userspace (TUN)
- Peer-to-peer tunnels (0 % packet loss)
- Exit node (with its own routing table)
- Relay fallback
- DNS resolver with domain-aware groups
- Firewall rules from the network map (nftables + iptables)
- Block LAN access
- Port forwarding (`-L local:remote_host:remote_port`)
- Expose (TCP proxy on the overlay address)
- SOCKS5 proxy (`--socks port`)
- IPv6 dual-stack
- Automatic reconnection with backoff
- Lazy connections (`--lazy-connection`)
- Key rotation on reconnect
- Multiple profiles (`--profile name`)
- Automatic key reuse (saved key file)

## Not supported

- Rosenpass post-quantum exchange (ML-KEM). No pre-shared key is used.
- Expose with public URL (needs a management API not in the proto).
- Multiple simultaneous interfaces.
- Auto-update of the binary.

## Documentation

- **[docs/FEASIBILITY.md](docs/FEASIBILITY.md)**: size budget and decisions.
- **[docs/PROTOCOL.md](docs/PROTOCOL.md)**: protocol to implement.
- **[docs/RESULTS.md](docs/RESULTS.md)**: real measurements.

## Usage

```bash
export NB_SETUP_KEY=<setup key>
thinnetbird up

# Or with OAuth (interactive):
thinnetbird up

# With port forwarding:
thinnetbird up -L 8080:localhost:80 --socks 1080

# Block LAN access:
thinnetbird up --block-lan-access

# Multiple profiles:
thinnetbird up --profile work
```
