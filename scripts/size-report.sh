#!/usr/bin/env bash
# Attributes the bytes of the binary to the crates they come from.
#
# The symbols of Rust carry the path of the crate in their name, so the sizes
# can be grouped by the crate they belong to.
#
# Usage: scripts/size-report.sh [target]

set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SPIKE="$ROOT/spike"
TARGET="${1:-x86_64-unknown-linux-musl}"
BIN="$SPIKE/target/$TARGET/release/thinnetbird-spike"

if [ ! -f "$BIN" ]; then
    echo "the binary $BIN does not exist: run scripts/build-size.sh first" >&2
    exit 1
fi

echo "== sections =="
size -A "$BIN" 2>/dev/null | awk '$2 ~ /^[0-9]+$/ {printf "  %-20s %10d\n", $1, $2}'

echo "== bytes by crate =="
nm --print-size --size-sort --radix=d "$BIN" 2>/dev/null | python3 "$ROOT/scripts/size-attr.py"
