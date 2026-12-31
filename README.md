# ThinNetBird

**A NetBird client reimplemented from scratch in Rust, small enough for a router.**

ThinNetBird speaks the same protocol as the official NetBird client and joins
real NetBird networks, but it is built to fit where the official client cannot:
OpenWrt routers, handhelds, containers pinned in a few MiB of RAM, and read-only
`squashfs` images. The official client (Go, userspace WireGuard) is **41 MB**;
ThinNetBird is a small static binary on the same platform.

[![build](https://github.com/MentallyOverwhelmed/ThinNetBird/actions/workflows/build.yml/badge.svg)](https://github.com/MentallyOverwhelmed/ThinNetBird/actions/workflows/build.yml)
[![license: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)

## Why

- **Size.** One static `musl` binary, no runtime, no dynamic libraries. It
  loads into a router with 32 MiB of RAM and a read-only root filesystem.
- **The kernel does the tunnel.** WireGuard runs in the kernel over netlink
  (with a userspace fallback), so the data path is the same one the kernel
  exposes — no extra copy through a Go goroutine.
- **Protocol, not fork.** It is a reimplementation, not a modified official
  client, and it interoperates with the real thing (verified against NetBird
  **0.83.1**).

## Status

Usable, and exercised against a real self-hosted server: authentication, the
signal channel, ICE/STUN connectivity checks, the relay fallback, the DNS
resolver, exit nodes, route ACLs, port forwarding, the pre-shared key and the
post-quantum Rosenpass exchange all work, in **both roles** (as a plain peer and
as a router/exit node). See [Compatibility](#compatibility) and
[Not supported](#not-supported) for the honest edges.

## Install

Download the archive for your architecture from the
[releases](https://github.com/MentallyOverwhelmed/ThinNetBird/releases) page. The
assets are named `thinnetbird-<version>-<arch>.tar.gz`, for example
`thinnetbird-v0.48.0-x86-64.tar.gz`:

```bash
V=v0.48.0
curl -LO https://github.com/MentallyOverwhelmed/ThinNetBird/releases/download/$V/thinnetbird-$V-x86-64.tar.gz
tar xzf thinnetbird-$V-x86-64.tar.gz
sudo install -m755 thinnetbird-$V-x86-64/thinnetbird /usr/local/bin/
```

Or build from source — see [Building](#building). Requirements: Linux, a
WireGuard kernel module (or the userspace fallback), and `CAP_NET_ADMIN` for the
interface and the routes.

## Quick start

```bash
export NB_SETUP_KEY=<setup key from the dashboard>
sudo thinnetbird up --management-url https://netbird.example.com
```

The client registers the peer, brings up the WireGuard interface and joins the
network:

```text
cleaning up the state of a previous run
wireguard netlink layout: ok
  relay connected: rels://netbird.example.com:443
  ice: local_port=59992 wg_port=65222
  the resolver of the DNS listens in 100.126.153.119:53
connected to netbird.example.com
  interface : thinwg0
  overlay IP: 100.126.153.119
  FQDN      : my-router.netbird.selfhosted
  MTU       : 1280
  signal    : netbird.example.com:443
  relay     : rels://netbird.example.com:443
  peers     : 2
```

Check it and take it down again:

```bash
sudo thinnetbird status
sudo thinnetbird down
```

## Usage

`up` accepts the same flags as the official client. The ones that change what
the client does:

| Flag | Effect |
|---|---|
| `-k, --setup-key` | Register with a setup key (or `NB_SETUP_KEY`). |
| `-m, --management-url` | Management server, e.g. `https://netbird.example.com`. |
| `--preshared-key` | Account-wide WireGuard pre-shared key (base64 of 32 bytes). |
| `--enable-rosenpass` | Turn on the post-quantum Rosenpass exchange. |
| `--rosenpass-permissive` | Accept peers that do not speak Rosenpass. |
| `--interface-name` | WireGuard interface name (default `thinwg0`). |
| `--wireguard-port` | WireGuard listening port (default `51820`). |
| `--mtu` | Interface MTU (default `1280`). |
| `-N, --network-monitor` | Renegotiate the path in place when the underlay changes. |
| `--disable-dns` | Do not touch the host resolver. |
| `--disable-client-routes` | Do not install the client routes. |
| `--disable-firewall` | Do not touch the firewall rules. |
| `--disable-ipv6` | Do not request or use an IPv6 overlay address. |
| `--block-lan-access` | Refuse access to the local LAN when acting as a router. |
| `--block-inbound` | Drop every inbound connection. |
| `--allow-server-ssh` | Let the management service ask this peer to run an SSH server. |
| `--profile` | Use a named profile (several peers from one machine). |
| `--log-level` | Accepted for the scripts of the official client, without effect. |

> `--enable-rosenpass` and `--rosenpass-permissive` are kept for parity: the
> official client marks them deprecated and hides them from `--help`.

### Managing routes and networks

The selector matches the official `netbird networks` (aliased `routes`). It
only writes a small state file next to the client state; the running client
picks the change up and re-applies the routes, without a reconnect.

```bash
sudo thinnetbird networks list
sudo thinnetbird networks select all
sudo thinnetbird networks select tnb-router-lan
sudo thinnetbird networks deselect exit-home-casa
```

Exit nodes are mutually exclusive, exactly as in the official client.

### Environment variables

| Variable | Meaning |
|---|---|
| `NB_SETUP_KEY` | Setup key, if `--setup-key` is not given. |
| `NB_SOCKS5_LISTENER_PORT` | Start a SOCKS5 proxy on that port (official variable). |
| `TNB_PORT_FORWARD` | `local:remote_host:remote_port`, port forwarding on `up`. |
| `TNB_DEBUG_<CATEGORY>` | Per-area debug logs, e.g. `TNB_DEBUG_ROSENPASS=1`. |

## Compatibility

- Management, signal and relay servers of a self-hosted NetBird (checked with
  server **0.83.1**).
- Interoperates with the **official client 0.83.1**, including the Rosenpass
  exchange: both ends negotiate and program the same pre-shared key, and the
  tunnel carries traffic in both directions.
- Setup-key authentication and the OAuth device flow.

## Sizes

Every archive is one static, stripped `musl` binary; the unwind tables are
removed as well, because `panic=abort` never uses them. Current build:

| Target | Bytes | KiB |
|---|---:|---:|
| `x86_64` | 897 960 | 876.9 |
| `i686` | 850 012 | 830.1 |
| `aarch64` | 781 264 | 763.0 |
| `armv7` (hardfloat) | 940 420 | 918.4 |
| `armv6` (softfloat) | 951 536 | 929.2 |
| `mips` (BE) | 1 264 240 | 1 234.6 |
| `mipsel` (LE) | 1 264 336 | 1 234.7 |

Every optional part is compiled in; see [Building](#building) for a smaller
binary without some of them. On `x86_64` the binary is over **45× smaller** than the 41 MB
official client. The build fails a target whose binary goes over 1 MiB, or
over 1.25 MiB for the two `mips` ones.

An earlier size pass, before Rosenpass, put five of the seven targets under
512 KiB; see [RESULTS.md](docs/RESULTS.md) for that history.

## Not supported

- **Expose with a public URL** — needs a management API that is not in the
  protocol surface the client uses.
- **Several interfaces at once** from a single process.
- **Self-update** of the binary.

## Building

Needs `nightly` Rust with the `rust-src` component, `zig` (the C compiler and
the linker, and it ships the `musl` for the targets rustup does not), a protobuf
compiler, and `curl` plus `python3` for the one-time fetch of the TLS stack.
Every target — `x86_64`, `i686`, `aarch64`, `armv7`, `armv6`, `mips` and
`mipsel` — is cross-compiled with the same script the CI uses; it also fails
when a binary goes over the size gate of its architecture:

```bash
./scripts/build-matrix.sh
```

One target:

```bash
./scripts/build-matrix.sh aarch64-unknown-linux-musl
```

The binaries land in `dist/<target>/thinnetbird`. To run the whole build
workflow locally — matrix, x86_64 smoke test, and optionally packaging or
publishing a release — use:

```bash
./scripts/run-workflow.sh
./scripts/run-workflow.sh nightly
./scripts/run-workflow.sh release v0.49.0
```

GitHub Actions only runs its copy of the workflow manually; pushes do not
spend Actions minutes.

The optional parts are Cargo features: `userspace-wg`, `rosenpass`, `ssh`,
`socks`, `portfwd`, `oauth`, `dns` and `netmon`. This build has only the DNS,
and `""` leaves all of them out:

```bash
./scripts/build-matrix.sh --features "dns" aarch64-unknown-linux-musl
```

It lands in `dist/<target>/thinnetbird-custom`. An option whose part is left out
is refused with a message. Without `userspace-wg` the client needs the WireGuard
of the kernel and ends with an error when there is none.

## Branches and releases

`main` is the nightly/integration branch: features, fixes and PRs land there,
and snapshots are published as prereleases tagged `vX.Y.Z-nightly.YYYYMMDD`
(never marked Latest). `stable` only receives promoted commits; normal
releases are tagged `vX.Y.Z` there and marked Latest. Hotfixes start on
`stable` and are merged back into `main`.

`nightly` takes the version from `spike/Cargo.toml` plus the UTC date, builds
and tests the matrix, tags the commit and publishes the prerelease. Any tag
containing `-nightly.` is published with `--prerelease` by `release` too.

## Troubleshooting

- **`operation not permitted` on `up`** — the client needs `CAP_NET_ADMIN`.
  Run it as root or grant the capability to the binary.
- **No interface after `up`** — the kernel WireGuard module is missing. Load it
  (`modprobe wireguard`) or use a build with the userspace fallback.
- **A new peer on every boot** — keep the peer key file: the identity of a peer
  is its WireGuard key, stored in `/var/lib/netbird/peer.key` next to the state
  file (`--config` moves both). Point it at a persistent directory, or register
  with a **reusable** setup key.

## Credits

ThinNetBird implements the protocol of **[NetBird](https://github.com/netbirdio/netbird)**
(`Copyright (c) 2022 NetBird GmbH & AUTHORS`, BSD-3-Clause), which it uses as a
reference for behaviour and output parity. It contains no NetBird code and no
AGPLv3-licensed server code. Third-party components and their licenses are
listed in [NOTICE](NOTICE); the authors are in [AUTHORS](AUTHORS).

## License

[BSD-3-Clause](LICENSE). NetBird and WireGuard are trademarks of their
respective owners.
