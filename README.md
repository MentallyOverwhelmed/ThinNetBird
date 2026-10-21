# ThinNetBird

NetBird client reimplemented from scratch, with the goal of occupying
**≤ 1 MB** (together, the current official client occupies **41 MB**).

Goal: devices with little space (OpenWrt routers, handhelds, containers
in RAM, squashfs images).

## TL;DR

**Yes, it is feasible**, but only if three decisions currently made by the
official client are changed:

| Decision | Official client (41 MB) | ThinNetBird |
|---|---|---|
| Language | Go (runtime alone is 1.16 MB) | Rust |
| WireGuard | userspace (`wireguard-go`) | **kernel** via netlink |
| gRPC/protobuf | `grpc-go` + `grpc-gateway` + OTel | **by hand**: HTTP/2 + gRPC framing + partial protobuf |
| TLS | embedded `crypto/tls` | static `rustls` |

The realistic size budget is in
**[docs/FEASIBILITY.md](docs/FEASIBILITY.md)** and the protocol to be
implemented is detailed in **[docs/PROTOCOL.md](docs/PROTOCOL.md)**.

## Status: working peer-to-peer tunnel ✅

The client connects to a NetBird server, authenticates with the setup key,
brings up a real WireGuard interface in the kernel and establishes
**peer-to-peer** tunnels with the other peers, including the ICE/STUN
connectivity checks, the NAT traversal and the endpoint keepalive.

Measured against a self-hosted NetBird server with three real peers:

| Check | Result |
|---|---|
| Management login + sync | ✅ |
| Signal channel (offer/answer/candidates) | ✅ |
| ICE connectivity checks (STUN + short-term credentials) | ✅ |
| WireGuard handshake (kernel module) | ✅ with 2 peers |
| Packet loss over the tunnel | **0 %** |
| Throughput over the tunnel | **94.7 Mbit/s** (iperf3, 136 MB in 12 s) |
| Latency to the closest peer | 1.1 ms (average 4 ms) |

### Measured binary sizes

Static, stripped, musl, no unwinding tables. Reproduce with
`./scripts/build-matrix.sh`:

| Target | Architecture | Size |
|---|---|---:|
| `i686-unknown-linux-musl` | 386 | 687.7 KiB |
| `arm-unknown-linux-musleabihf` | armv7 hardfloat | 749.1 KiB |
| `arm-unknown-linux-musleabi` | armv6 softfloat | 753.7 KiB |
| `aarch64-unknown-linux-musl` | arm64 | 818.5 KiB |
| `mipsel-unknown-linux-musl` | mips32 LE | 1015.5 KiB |
| `mips-unknown-linux-musl` | mips32 BE | 1015.9 KiB |
| `x86_64-unknown-linux-musl` | x86_64 | 1059.1 KiB |

The official client is **41 MB** on the same architecture: ThinNetBird is
**≈ 40× smaller**.

The binary is built with `panic=immediate-abort`, fat LTO and without the
unwind tables, which already saves ~280 KB.

## Usage

```bash
thinnetbird up --management-url netbird.example.com      # bring the tunnel up
thinnetbird status                                      # peers, routes, DNS
thinnetbird routes                                      # the network map
thinnetbird dns                                         # the DNS servers
thinnetbird relay                                       # the relay servers
thinnetbird down                                        # remove the interface
```

The setup key is read from the `NB_SETUP_KEY` environment variable.

## Documents

- [docs/FEASIBILITY.md](docs/FEASIBILITY.md) — feasibility analysis, byte
  budget per component, risks and roadmap.
- [docs/PROTOCOL.md](docs/PROTOCOL.md) — the real protocol surface to be
  spoken with the NetBird server (RPCs, messages, cryptography).
- [docs/RESULTS.md](docs/RESULTS.md) — measured sizes and test results.

## References

- NetBird `v0.81.3` (2026-10-19), commit `aa0f569`.
- Client-side license: BSD-3-Clause. The `management/`,
  `signal/` and `relay/` directories of upstream (servers) are AGPL-3.0-only: no
  code is copied from there, only the `.proto` files (`shared/`, BSD-3) are used
  as an interoperability specification.
