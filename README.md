# ThinNetBird

Cliente NetBird reimplementado desde cero, con el objetivo de ocupar **≤ 1 MB**
(unidos, el actual cliente oficial ocupa **41 MB**).

Objetivo: dispositivos con poco espacio (routers OpenWrt, handheld, contenedores
en RAM, imágenes squashfs).

## TL;DR

**Sí, es factible**, pero solo si se cambian tres decisiones que hoy trae el
cliente oficial:

| Decisión | Cliente oficial (41 MB) | ThinNetBird |
|---|---|---|
| Lenguaje | Go (runtime solo ya son 1.16 MB) | Rust o C |
| WireGuard | userspace (`wireguard-go`) | **kernel** vía netlink (o userspace propio) |
| gRPC/protobuf | `grpc-go` + `grpc-gateway` + OTel | **a mano**: HTTP/2 + framing gRPC + protobuf parcial |
| TLS | `crypto/tls` embebido | `rustls` estático o OpenSSL del sistema |

El presupuesto realista de tamaño está en
**[docs/FEASIBILITY.md](docs/FEASIBILITY.md)** y el protocolo que hay que
implementar está detallado en **[docs/PROTOCOL.md](docs/PROTOCOL.md)**.

Los **resultados medidos** del spike (fase 0) están en
**[docs/RESULTS.md](docs/RESULTS.md)**.

### Estado actual: spike completado ✅

El esqueleto ya compila y **corre en las 7 arquitecturas** de la matriz de
NetBird, todas por debajo de 1 MiB:

| Target | Tamaño |
|---|---:|
| i686 (386) | 337,0 KiB |
| armv7 hardfloat | 395,4 KiB |
| armv6 softfloat | 463,8 KiB |
| arm64 | 497,5 KiB |
| mips32 LE | 547,8 KiB |
| mips32 BE | 548,4 KiB |
| x86_64 | 663,5 KiB |

El esqueleto ya incluye TLS 1.3, protobuf, NaCl box (cifrado del canal de
gestión), HTTP/2 + framing gRPC, netlink de WireGuard (crea y configura
interfaces reales, verificado con `wg(8)`) y STUN/ICE.

## Documentos

- [docs/FEASIBILITY.md](docs/FEASIBILITY.md) — análisis de viabilidad, presupuesto
  de bytes por componente, riesgos y roadmap.
- [docs/PROTOCOL.md](docs/PROTOCOL.md) — la superficie de protocolo real que hay
  que hablar con el servidor de NetBird (RPCs, mensajes, criptografía).

## Estado

Pre-planificación. El repositorio está vacío a propósito: primero se valida el
presupuesto de tamaño con un *spike* (ver roadmap, fase 0) antes de escribir el
cliente completo.

## Referencias

- NetBird `v0.81.3` (2026-10-19), commit `aa0f569`.
- Licencia del lado cliente: BSD-3-Clause. Los directorios `management/`,
  `signal/` y `relay/` del upstream (servidores) son AGPL-3.0-only: no se copia
  código de ahí, solo se usan los `.proto` (`shared/`, BSD-3) como especificación
  de interoperabilidad.
