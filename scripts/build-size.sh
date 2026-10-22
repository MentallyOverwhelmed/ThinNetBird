#!/usr/bin/env bash
# Builds the client with the symbols, to measure where the bytes go.
#
# The binary of the target directory is not stripped, so the sizes of the
# symbols can be measured with nm(1) and grouped by crate.
#
# Usage: scripts/build-size.sh [target]

set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SPIKE="$ROOT/spike"
export PATH="$HOME/.cargo/bin:$PATH"

TARGET="${1:-x86_64-unknown-linux-musl}"
ZIG_TARGET="$TARGET"
case "$TARGET" in
  x86_64-*) ZIG_TARGET="x86_64-linux-musl" ;;
  i686-*) ZIG_TARGET="x86-linux-musl" ;;
  aarch64-*) ZIG_TARGET="aarch64-linux-musl" ;;
  arm-unknown-linux-musleabi) ZIG_TARGET="arm-linux-musleabi" ;;
  arm-unknown-linux-musleabihf) ZIG_TARGET="arm-linux-musleabihf" ;;
  mips-*) ZIG_TARGET="mips-linux-musleabi" ;;
  mipsel-*) ZIG_TARGET="mipsel-linux-musleabi" ;;
esac

WRAPDIR="$ROOT/.zigwrap"
mkdir -p "$WRAPDIR"
cat > "$WRAPDIR/cc-$ZIG_TARGET" <<EOF
#!/usr/bin/env bash
args=(); skip=false
for a in "\$@"; do
  if \$skip; then skip=false; continue; fi
  case "\$a" in
    --target=*) ;;
    -target) skip=true ;;
    -melf_i386) ;;
    -Wl,-melf_i386) ;;
    --fix-cortex-a53-*) ;;
    -Wl,--fix-cortex-a53-*) ;;
    *) args+=("\$a") ;;
  esac
done
ZIG_BIN="zig"
if ! command -v zig >/dev/null 2>&1 && [ -x /opt/zig/zig ]; then
  ZIG_BIN=/opt/zig/zig
fi
exec "\$ZIG_BIN" cc -target $ZIG_TARGET "\${args[@]}"
EOF
chmod +x "$WRAPDIR/cc-$ZIG_TARGET"
cat > "$WRAPDIR/ar-$ZIG_TARGET" <<EOF
#!/usr/bin/env bash
ZIG_BIN="zig"
if ! command -v zig >/dev/null 2>&1 && [ -x /opt/zig/zig ]; then
  ZIG_BIN=/opt/zig/zig
fi
exec "\$ZIG_BIN" ar "\$@"
EOF
chmod +x "$WRAPDIR/ar-$ZIG_TARGET"

up=$(echo "$TARGET" | tr 'a-z-' 'A-Z_')
under=$(echo "$TARGET" | tr '-' '_')
export "CC_${under}=$WRAPDIR/cc-$ZIG_TARGET"
export "AR_${under}=$WRAPDIR/ar-$ZIG_TARGET"
export "RANLIB_${under}=$WRAPDIR/ar-$ZIG_TARGET"
export "CARGO_TARGET_${up}_LINKER=$WRAPDIR/cc-$ZIG_TARGET"
export "CFLAGS_${under}=-fno-asynchronous-unwind-tables"
export RUSTFLAGS="-C force-unwind-tables=no -C relocation-model=static -Zunstable-options -Cpanic=immediate-abort -C link-self-contained=no"

cd "$SPIKE" && cargo +nightly build --release -Zbuild-std=std,panic_abort \
    --target "$TARGET" --config 'profile.release.strip=false'

BIN="$SPIKE/target/$TARGET/release/thinnetbird-spike"
echo "== size of the binary with symbols =="
size "$BIN" 2>/dev/null | tail -1
echo "== biggest symbols =="
nm --print-size --size-sort --radix=d "$BIN" 2>/dev/null | tail -40
