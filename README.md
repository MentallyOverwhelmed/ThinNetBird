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
the port forwarding, the SOCKS5 proxy and the **post-quantum exchange of
Rosenpass** (McEliece 460896 + Kyber-512). It interoperates with the official
client 0.83.1 (both ends program the same pre-shared key).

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

> **Nota (2026-11-22).** Estas cifras son de la última pasada centrada en tamaño.
> El árbol actual (con la paridad de ciclo de vida, el rol router completo, la
> clave precompartida, el pool de envío del signal, el selector de redes y el
> **intercambio post-cuántico de Rosenpass**) ocupa **825 528 B** (**806,2 KiB**)
> en `x86_64` con el `musl-gcc` del banco de pruebas. Rosenpass añade ~74 KiB; la
> vuelta a ≤512 KiB es una **pasada de tamaño pendiente** y no bloquea la paridad
> funcional.

## Features

- Management login (setup key or OAuth device flow)
- Signal channel (offer/answer/candidates)
- ICE connectivity checks (STUN + short-term credentials)
- WireGuard handshake (kernel module) and userspace (TUN)
- WireGuard pre-shared key (`--preshared-key`) and the **post-quantum exchange
  of Rosenpass** (`--enable-rosenpass`, `--rosenpass-permissive`): McEliece
  460896 + Kyber-512, verified against the official client 0.83.1
- Route selector (`thinnetbird networks list|select|deselect`, also `routes`):
  per-route selection persisted next to the state file, with the mutually
  exclusive exit nodes of the official client
- Peer-to-peer tunnels (0 % packet loss)
- Exit node (with its own routing table)
- Relay fallback
- DNS resolver with domain-aware groups
- Firewall rules from the network map (nftables + iptables)
- Block LAN access
- Port forwarding (`ssh -L`; on `up`, the `TNB_PORT_FORWARD` variable takes
  `local:remote_host:remote_port` since the official `up` has no such flag)
- Expose (TCP proxy on the overlay address)
- SOCKS5 proxy (the official `NB_SOCKS5_LISTENER_PORT` variable)
- IPv6 dual-stack
- Automatic reconnection with backoff
- Network monitor (`-N`): an underlay change renegotiates the path in place
  instead of tearing the tunnel down; a lost P2P path moves to the relay
- Ordered teardown with a bounded wait (DNS restored before the interface goes
  down; readers cancelled and joined with a single deadline)
- Host-state journal (`host-state.conf`): a process killed mid-session is undone
  by the next `up` or by `down` (tables, routes, sysctls, the DNS redirect and
  the host resolver itself)
- Hardened parsers: malformed HTTP/2, HPACK, WireGuard or kernel replies are
  rejected, never an abort (safe with `panic = "abort"` on the network path)
- Lazy connections (server-controlled; `--enable-lazy-connection` is accepted)
- Multiple profiles (`--profile name`)
- Automatic key reuse (saved key file); the key is never rotated on reconnect

## Not supported

- Expose with public URL (needs a management API not in the proto).
- Multiple simultaneous interfaces.
- Auto-update of the binary.

## Documentation

- **[docs/FEASIBILITY.md](docs/FEASIBILITY.md)**: size budget and decisions.
- **[docs/PROTOCOL.md](docs/PROTOCOL.md)**: protocol to implement.
- **[docs/RESULTS.md](docs/RESULTS.md)**: real measurements.
- **[docs/PARITY-GAPS.md](docs/PARITY-GAPS.md)**: specification vs. implementation.
- **[docs/REFACTOR-PLAN.md](docs/REFACTOR-PLAN.md)**: the plan of the refactor.

## Usage

```bash
export NB_SETUP_KEY=<setup key>
thinnetbird up

# Or with OAuth (interactive):
thinnetbird up

# With port forwarding and a SOCKS5 proxy (the official variables):
TNB_PORT_FORWARD=8080:localhost:80 NB_SOCKS5_LISTENER_PORT=1080 thinnetbird up

# Block LAN access:
thinnetbird up --block-lan-access

# Manage the client routes (the official `netbird networks`, alias `routes`):
thinnetbird networks list
thinnetbird networks select all
thinnetbird networks deselect tnb-router-lan

# Multiple profiles:
thinnetbird up --profile work
```
