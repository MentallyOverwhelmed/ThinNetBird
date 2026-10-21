# spike/ — measurement skeleton (phase 0)

No es el cliente: es un **andamiaje con todas las dependencias realistas** para
measure the real binary size before writing the full client.

Each module contains real code (not stubs), because a stub would give an
optimistic measurement:

| Module | What it exercises | Why |
|---|---|---|
| `tls.rs` | TLS 1.3 con `rustls` + `ring`, trust store del SO | Coste real del stack TLS (~286 KB de `.text` + 148 KB de tabla P-256 en x86_64) |
| `nacl.rs` | NaCl box (X25519 + XSalsa20-Poly1305) | The real encryption of the NetBird management channel (`encryption/encryption.go` in upstream) |
| `h2.rs` | HTTP/2 + framing gRPC escritos a mano | Sustituye a `grpc-go` + `grpc-gateway` |
| `netlink.rs` | Netlink de WireGuard: crear interfaz, detectar layout, configurar peers | El plano de datos con WireGuard del kernel |
| `stun.rs` | STUN binding request con MESSAGE-INTEGRITY (HMAC-SHA1) | Los connectivity checks de ICE del handshake actual |
| `proto/` | Subconjunto real de `management.proto` (65 tipos) | Coste de prost + los mensajes generados |
| `pb` (generated) | Real encoding of `LoginRequest` / `SyncResponse` | Checks that the trimmed proto compiles and encodes |

## Comandos

```bash
./thinnetbird-spike key     # genera un par X25519 (identidad del peer)
./thinnetbird-spike tls     # carga el trust store del sistema
./thinnetbird-spike proto   # codifica un LoginRequest / SyncResponse
./thinnetbird-spike grpc    # builds a gRPC request over HTTP/2
./thinnetbird-spike stun    # construye un STUN binding request con ICE
./thinnetbird-spike wg      # crea y configura una interfaz WireGuard real
./thinnetbird-spike all     # resumen de estado de cada subsistema
```

Variable de entorno `TNB_DEBUG_NETLINK=1` para volcar los mensajes netlink.

## Build

```bash
./scripts/build-matrix.sh              # matriz completa
./scripts/build-matrix.sh aarch64-unknown-linux-musl   # uno solo
```

El script:
1. genera wrappers de Zig (filtra los args que Zig no entiende),
2. compila con `-Zbuild-std=std,panic_abort` (obligatorio para MIPS y para
   `panic=immediate-abort`),
3. quita `.eh_frame` con `objcopy` (con `panic=abort` no se desenrolla).

## Known limitation

`NETLINK_GENERIC` only exists in the initial netns, so the `wg` command
**does not work inside a container** with its own network namespace. On
routers and hosts (the main case) it does.
