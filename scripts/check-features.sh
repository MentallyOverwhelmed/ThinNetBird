#!/usr/bin/env bash
# Checks that the client compiles with any choice of its optional parts.
#
# The parts are the default features of spike/Cargo.toml. The client is
# checked with all of them, with none and with each one alone; the unit tests
# run with all and with none. The tests of Rosenpass are the slow ones.
#
# Usage: scripts/check-features.sh [target]     # default x86_64-unknown-linux-musl

set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"

TARGET="${1:-x86_64-unknown-linux-musl}"
case "$TARGET" in
    x86_64-*) ZIG_TARGET=x86_64-linux-musl ;;
    aarch64-*) ZIG_TARGET=aarch64-linux-musl ;;
    *) echo "the tests can not run for $TARGET" >&2; exit 2 ;;
esac

PARTS="$(sed -n 's/^default = \[\(.*\)\]$/\1/p' "$ROOT/spike/Cargo.toml" | tr -d '",')"
if [ -z "$PARTS" ]; then
    echo "no default features in spike/Cargo.toml" >&2
    exit 1
fi

# The build of the matrix leaves the linker and the TLS stack of the target.
"$ROOT/scripts/build-matrix.sh" --features "" "$TARGET"

up=$(echo "$TARGET" | tr 'a-z-' 'A-Z_')
export "CARGO_TARGET_${up}_LINKER=$ROOT/.zigwrap/cc-$ZIG_TARGET"
export RUSTFLAGS="-C relocation-model=static -C link-self-contained=no"

run() {
    local command="$1"
    shift
    ( cd "$ROOT/spike" && cargo +nightly "$command" --quiet \
        -Zbuild-std=std,panic_abort,panic_unwind,test --target "$TARGET" "$@" )
}

echo "== check: all parts"
run check
echo "== check: no parts"
run check --no-default-features
for part in $PARTS; do
    echo "== check: $part"
    run check --no-default-features --features "$part"
done
echo "== tests: no parts"
run test --no-default-features
echo "== tests: all parts"
run test
