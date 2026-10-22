#!/usr/bin/env python3
"""Groups the symbols of a binary by the crate they come from.

The mangled names of Rust carry the path of the crate, so the crate of a
symbol is found by looking for the known crate names in its name.
"""

import re
import sys
from collections import defaultdict

# The crates of the client, in the order they are looked for. The first one
# that appears in the name of the symbol is the owner of the symbol.
CRATES = [
    ("thinnetbird_spike", "thinnetbird"),
    ("rustls", "rustls"),
    ("webpki", "rustls-webpki"),
    ("ring_core", "ring"),
    ("curve25519_dalek", "curve25519-dalek"),
    ("salsa20", "crypto_secretbox"),
    ("crypto_secretbox", "crypto_secretbox"),
    ("poly1305", "crypto_secretbox"),
    ("prost_types", "prost"),
    ("prost", "prost"),
    ("rustls_pki_types", "rustls-pki-types"),
    ("rustls_native_certs", "rustls-native-certs"),
    ("x25519_dalek", "x25519-dalek"),
    ("generic_array", "generic-array"),
    ("libc", "libc"),
]

# The symbols of the C libraries and of the runtime.
RUNTIME = [
    (re.compile(r"^ring_core"), "ring"),
    (re.compile(r"^sha256|^sha512|^chacha|^poly1305|^x25519|^hkdf|^aes|^ghash"),
     "ring-crypto"),
    (re.compile(r"^mbedtls_|^mbedtls"), "mbedtls"),
    (re.compile(r"^__|^_ITM|^_init|^_fini|^_start|^_GLOBAL"), "runtime"),
    (re.compile(r"^_ZN4core|^_RNv.*3core"), "core"),
    (re.compile(r"^_ZN3std|^_RNv.*3std"), "std"),
    (re.compile(r"^_ZN5alloc|^_RNv.*5alloc"), "alloc"),
    (re.compile(r"^_ZN4libc|^_RNv.*4libc"), "libc"),
    (re.compile(r"^_ZN2pb|^_RNv.*2pb"), "prost-generated"),
]

STD = re.compile(r"(^_ZN3std|^_RNv[^ ]*?3std)")
CORE = re.compile(r"(^_ZN4core|^_RNv[^ ]*?4core)")
ALLOC = re.compile(r"(^_ZN5alloc|^_RNv[^ ]*?5alloc)")


def owner(name: str) -> str:
    for needle, crate in CRATES:
        if needle in name:
            return crate
    for pattern, crate in RUNTIME:
        if pattern.search(name):
            return crate
    if STD.search(name):
        return "std"
    if CORE.search(name):
        return "core"
    if ALLOC.search(name):
        return "alloc"
    return "other"


def main() -> None:
    sizes = defaultdict(int)
    for line in sys.stdin:
        parts = line.split()
        if len(parts) < 4:
            continue
        try:
            size = int(parts[1])
        except ValueError:
            continue
        sizes[owner(parts[3])] += size

    total = sum(sizes.values())
    for crate, size in sorted(sizes.items(), key=lambda kv: -kv[1]):
        print(f"  {crate:<22} {size:>9}  {size / 1024:>7.1f} KiB  "
              f"{size * 100 / max(total, 1):>5.1f}%")
    print(f"  {'TOTAL':<22} {total:>9}  {total / 1024:>7.1f} KiB")


if __name__ == "__main__":
    main()
