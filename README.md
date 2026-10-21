# ThinNetBird

NetBird client reimplemented from scratch, with the goal of occupying **≤ 1 MB**
(together, the current official client occupies **41 MB**).

Goal: devices with little space (OpenWrt routers, handhelds, containers
in RAM, squashfs images).

## TL;DR

**Yes, it is feasible**, but only if three decisions currently made by the
official client are changed:

| Decision | Official client (41 MB) | ThinNetBird |
|---|---|---|
| Language | Go (runtime alone is 1.16 MB) | Rust or C |
| WireGuard | userspace (`wireguard-go`) | **kernel** via netlink (or own userspace) |
| gRPC/protobuf | `grpc-go` + `grpc-gateway` + OTel | **by hand**: HTTP/2 + gRPC framing + partial protobuf |
| TLS | embedded `crypto/tls` | static `rustls` or system OpenSSL |

The realistic size budget is in
**[docs/FEASIBILITY.md](docs/FEASIBILITY.md)** and the protocol to be
implemented is detailed in **[docs/PROTOCOL.md](docs/PROTOCOL.md)**.

The **measured results** of the spike (phase 0) are in
**[docs/RESULTS.md](docs/RESULTS.md)**.

### Current status: spike completed ✅

The skeleton already compiles and **runs on all 7 architectures** of NetBird's
matrix, all below 1 MiB:

| Target | Size |
|---|---:|
| i686 (386) | 337,0 KiB |
| armv7 hardfloat | 395,4 KiB |
| armv6 softfloat | 463,8 KiB |
| arm64 | 497,5 KiB |
| mips32 LE | 547,8 KiB |
| mips32 BE | 548,4 KiB |
| x86_64 | 663,5 KiB |

The skeleton already includes TLS 1.3, protobuf, NaCl box (management channel
encryption), HTTP/2 + gRPC framing, WireGuard netlink (creates and configures
real interfaces, verified with `wg(8)`) and STUN/ICE.

## Documents

- [docs/FEASIBILITY.md](docs/FEASIBILITY.md) — feasibility analysis, byte
  budget per component, risks and roadmap.
- [docs/PROTOCOL.md](docs/PROTOCOL.md) — the real protocol surface to be
  spoken with the NetBird server (RPCs, messages, cryptography).

## Status

Pre-planning. The repository is intentionally empty: first the size budget is
validated with a *spike* (see roadmap, phase 0) before writing the complete
client.

## References

- NetBird `v0.81.3` (2026-10-19), commit `aa0f569`.
- Client-side license: BSD-3-Clause. The `management/`,
  `signal/` and `relay/` directories of upstream (servers) are AGPL-3.0-only: no
  code is copied from there, only the `.proto` files (`shared/`, BSD-3) are used
  as an interoperability specification.
