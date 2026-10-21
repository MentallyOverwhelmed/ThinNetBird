#!/usr/bin/env bash
# Validates the published release artifacts.
#
# Downloads the release from GitHub, extracts every archive and runs the
# binary inside Docker, so the artifacts that the users download are the ones
# that get tested.
#
# Usage:
#   scripts/test-release.sh [tag]
#   scripts/test-release.sh --local <dir>   test the archives of a directory

set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPO="${TNB_REPO:-MentallyOverwhelmed/ThinNetBird}"
TAG="${1:-}"
LOCAL=""
if [ "${1:-}" = "--local" ]; then
    LOCAL="${2:-}"
    TAG=""
fi
WORK="$ROOT/.release-test"
rm -rf "$WORK"
mkdir -p "$WORK"

if [ -n "$LOCAL" ]; then
    cp "$LOCAL"/*.tar.gz "$WORK/" 2>/dev/null
else
    echo "== downloading $REPO@${TAG:-latest} =="
    gh release download "${TAG:-latest}" --repo "$REPO" --dir "$WORK" || exit 1
fi

IMAGE="${TNB_TEST_IMAGE:-debian:bookworm-slim}"
DOCKER_CMD="${TNB_DOCKER:-podman}"

# archive suffix | docker platform | mode
TARGETS=(
    "x86-64|linux/amd64|native"
    "i386|linux/386|native"
    "arm64|linux/arm64|native"
    "armv7|linux/arm/v7|native"
    "armv6|linux/arm/v6|qemu"
    "mips|linux/mips|qemu"
    "mipsel|linux/mipsle|qemu"
)

qemu_for() {
    case "$1" in
        mips) echo qemu-mips-static ;;
        mipsel) echo qemu-mipsel-static ;;
        i386) echo qemu-i386-static ;;
        arm64) echo qemu-aarch64-static ;;
        armv6 | armv7) echo qemu-arm-static ;;
        *) echo qemu-x86_64-static ;;
    esac
}

ok=0
fail=0
for row in "${TARGETS[@]}"; do
    IFS='|' read -r desc platform mode <<< "$row"
    archive=$(ls "$WORK"/*-"$desc".tar.gz 2>/dev/null | head -1)
    if [ -z "$archive" ]; then
        printf '  %-10s MISSING ARCHIVE\n' "$desc"
        fail=$((fail + 1))
        continue
    fi
    dir="$WORK/$desc"
    mkdir -p "$dir"
    tar xzf "$archive" -C "$dir" --strip-components=1
    bin="$dir/thinnetbird"
    size=$(stat -c%s "$bin")

    if [ "$mode" = "native" ]; then
        out=$($DOCKER_CMD run --rm --platform "$platform" -v "$bin:/tnb:ro" \
            "$IMAGE" /tnb selftest 2>&1)
        rc=$?
    else
        qemu=$(qemu_for "$desc")
        qpath="/usr/lib/qemu/$qemu"
        [ -f "$qpath" ] || qpath=$(command -v "$qemu" 2>/dev/null)
        if [ ! -f "$qpath" ]; then
            printf '  %-10s MISSING %s\n' "$desc" "$qemu"
            fail=$((fail + 1))
            continue
        fi
        out=$($DOCKER_CMD run --rm -v "$bin:/tnb:ro" -v "$qpath:/qemu:ro" \
            "$IMAGE" /qemu /tnb selftest 2>&1)
        rc=$?
    fi

    if [ $rc -eq 0 ] && echo "$out" | grep -q "pubkey"; then
        printf '  %-10s %9s B   OK\n' "$desc" "$size"
        ok=$((ok + 1))
    else
        printf '  %-10s %9s B   FAIL (rc=%s)\n' "$desc" "$size" "$rc"
        echo "$out" | head -5 | sed 's/^/      /'
        fail=$((fail + 1))
    fi
done

echo "== $ok OK, $fail failures =="
[ "$fail" -eq 0 ]
