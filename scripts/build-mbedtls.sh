#!/usr/bin/env bash
# Builds the TLS stack of the client (mbed TLS) for a target.
#
# The stack is a library in C, so it is compiled here, with the same
# cross compiler that the rest of the client uses. The sources are
# downloaded once and kept in the cache, so the build is reproducible and
# does not need the network every time.
#
# Usage: scripts/build-mbedtls.sh <rust target> [zig target]
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CACHE="${TNB_MBEDTLS_CACHE:-$ROOT/.cache/mbedtls}"
VERSION="mbedtls-3.6.8"
TARBALL="$VERSION.tar.bz2"
URL="https://github.com/Mbed-TLS/mbedtls/releases/download/$VERSION/$TARBALL"
# From the notes of the release.
SHA256="bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b"

TARGET="${1:?the rust target is needed}"
case "$TARGET" in
  x86_64-*) ZIG_TARGET="x86_64-linux-musl" ;;
  i686-*) ZIG_TARGET="x86-linux-musl" ;;
  aarch64-*) ZIG_TARGET="aarch64-linux-musl" ;;
  arm-unknown-linux-musleabi) ZIG_TARGET="arm-linux-musleabi" ;;
  arm-unknown-linux-musleabihf) ZIG_TARGET="arm-linux-musleabihf" ;;
  mips-unknown-linux-musl) ZIG_TARGET="mips-linux-musleabi" ;;
  mipsel-unknown-linux-musl) ZIG_TARGET="mipsel-linux-musleabi" ;;
  *) ZIG_TARGET="$TARGET" ;;
esac

WRAPDIR="$ROOT/.zigwrap"
CC="$WRAPDIR/cc-$ZIG_TARGET"
if [ ! -x "$CC" ]; then
    echo "the wrapper $CC does not exist: run scripts/build-matrix.sh first" >&2
    exit 1
fi

# The sources of the stack, once.
if [ ! -d "$CACHE/$VERSION" ]; then
    mkdir -p "$CACHE"
    if [ ! -f "$CACHE/$TARBALL" ]; then
        echo "  downloading the TLS stack"
        curl -fsSL "$URL" -o "$CACHE/$TARBALL" || {
            echo "  the download of the TLS stack failed" >&2
            exit 1
        }
    fi
    if ! echo "$SHA256  $CACHE/$TARBALL" | sha256sum -c - > /dev/null 2>&1; then
        echo "  the checksum of $CACHE/$TARBALL is wrong" >&2
        exit 1
    fi
    tar -xjf "$CACHE/$TARBALL" -C "$CACHE" || exit 1
    # The client only verifies the certificate signature: it neither signs nor
    # decrypts with RSA. Removing those two functions frees 4 KB in the
    # binary, and mbed TLS accepts NULL pointers in the table.
    python3 - "$CACHE/$VERSION/library/pk_wrap.c" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
s = s.replace("    .sign_func = rsa_sign_wrap,", "    .sign_func = NULL,")
s = s.replace("    .decrypt_func = rsa_decrypt_wrap,", "    .decrypt_func = NULL,")
open(p, "w").write(s)
PY
fi

OUT="$ROOT/dist/.mbedtls/$TARGET"
mkdir -p "$OUT"

# The configuration of the stack: only what the client needs.
CONFIG="$ROOT/spike/csrc/mbedtls_config.h"

cd "$CACHE/$VERSION/library" || exit 1
make clean > /dev/null 2>&1
make -j"$(nproc)" \
    CC="$CC" AR="zig ar" \
    CFLAGS_LTO="-flto" \
    CFLAGS="-Os -flto -fno-asynchronous-unwind-tables -fno-unwind-tables -DHAVE_GETRANDOM -include sys/random.h -include sys/syscall.h -D__GLIBC__ -DMBEDTLS_CONFIG_FILE='\"$CONFIG\"' -I$CACHE/$VERSION/include" \
    libmbedtls.a libmbedx509.a libmbedcrypto.a > "$OUT/build.log" 2>&1
if [ ! -f libmbedtls.a ]; then
    echo "  the TLS stack did not build: $OUT/build.log" >&2
    tail -5 "$OUT/build.log" >&2
    exit 1
fi
cp libmbedtls.a libmbedx509.a libmbedcrypto.a "$OUT/"

# The table with the names of the errors is 6 KB that the client does not
# need: it has its own names for the errors that it sees. The table goes
# away when nothing of the library asks for it.
if ! nm --undefined-only libmbedtls.a libmbedx509.a libmbedcrypto.a 2>/dev/null |
        grep -q "mbedtls_strerror"; then
    zig ar d libmbedcrypto.a error.o
    cp libmbedcrypto.a "$OUT/"
fi

# The wrapper of the client for the stack, as a library, so the build of
# the client relinks it when it changes.
mkdir -p "$OUT/tls_shim"
"$CC" -Os -flto -fno-asynchronous-unwind-tables -fno-unwind-tables -DHAVE_GETRANDOM -include sys/random.h -include sys/syscall.h -D__GLIBC__ \
    -DMBEDTLS_CONFIG_FILE="\"$CONFIG\"" \
    -I"$CACHE/$VERSION/include" \
    -c "$ROOT/spike/csrc/tls_shim.c" -o "$OUT/tls_shim/tls_shim.o" || exit 1
"$CC" -Os -flto -fno-asynchronous-unwind-tables -fno-unwind-tables -DHAVE_GETRANDOM -include sys/random.h -include sys/syscall.h -D__GLIBC__ \
    -DMBEDTLS_CONFIG_FILE="\"$CONFIG\"" \
    -I"$CACHE/$VERSION/include" \
    -c "$ROOT/spike/csrc/x25519.c" -o "$OUT/tls_shim/x25519.o" || exit 1
rm -f "$OUT/libtnbtls.a"
zig ar rcs "$OUT/libtnbtls.a" "$OUT/tls_shim/tls_shim.o" "$OUT/tls_shim/x25519.o" || exit 1

echo "  the TLS stack of $TARGET is ready in $OUT"
