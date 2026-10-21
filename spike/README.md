# spike/ — esqueleto de medición (fase 0)

No es el cliente: es un **andamiaje con todas las dependencias realistas** para
medir el tamaño real del binario antes de escribir el cliente completo.

Cada módulo contiene código real (no stubs), porque un stub daría una
medición optimista:

| Módulo | Qué exercises | Por qué |
|---|---|---|
| `tls.rs` | TLS 1.3 con `rustls` + `ring`, trust store del SO | Coste real del stack TLS (~286 KB de `.text` + 148 KB de tabla P-256 en x86_64) |
| `nacl.rs` | NaCl box (X25519 + XSalsa20-Poly1305) | El cifrado real del canal de gestión de NetBird (`encryption/encryption.go` del upstream) |
| `h2.rs` | HTTP/2 + framing gRPC escritos a mano | Sustituye a `grpc-go` + `grpc-gateway` |
| `netlink.rs` | Netlink de WireGuard: crear interfaz, detectar layout, configurar peers | El plano de datos con WireGuard del kernel |
| `stun.rs` | STUN binding request con MESSAGE-INTEGRITY (HMAC-SHA1) | Los connectivity checks de ICE del handshake actual |
| `proto/` | Subconjunto real de `management.proto` (65 tipos) | Coste de prost + los mensajes generados |
| `pb` (generado) | Codificación real de `LoginRequest` / `SyncResponse` | Verifica que el proto recortado compila y codifica |

## Comandos

```bash
./thinnetbird-spike key     # genera un par X25519 (identidad del peer)
./thinnetbird-spike tls     # carga el trust store del sistema
./thinnetbird-spike proto   # codifica un LoginRequest / SyncResponse
./thinnetbird-spike grpc    # construye una petición gRPC sobre HTTP/2
./thinnetbird-spike stun    # construye un STUN binding request con ICE
./thinnetbird-spike wg      # crea y configura una interfaz WireGuard real
./thinnetbird-spike all     # resumen de estado de cada subsistema
```

Variable de entorno `TNB_DEBUG_NETLINK=1` para volcar los mensajes netlink.

## Compilación

```bash
./scripts/build-matrix.sh              # matriz completa
./scripts/build-matrix.sh aarch64-unknown-linux-musl   # uno solo
```

El script:
1. genera wrappers de Zig (filtra los args que Zig no entiende),
2. compila con `-Zbuild-std=std,panic_abort` (obligatorio para MIPS y para
   `panic=immediate-abort`),
3. quita `.eh_frame` con `objcopy` (con `panic=abort` no se desenrolla).

## Limitación conocida

`NETLINK_GENERIC` sólo existe en el netns inicial, así que el comando `wg`
**no funciona dentro de un contenedor** con su propio namespace de red. En
routers y hosts (el caso principal) sí.
