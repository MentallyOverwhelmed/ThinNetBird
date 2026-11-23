#!/usr/bin/env bash
# Validates cross-compiled binaries by running them inside Docker.
#
# Two modes:
#   * native multi-arch image (linux/arm/v7, linux/arm64, ...) -> uses binfmt_misc
#   * the amd64 image runs the cross binary (for mips/mipsel/armv6, without a
#     multi-arch image on Docker Hub) -> also uses binfmt_misc, registered by
#     docker/setup-qemu-action, so no qemu binary has to be on the host
#
# Usage: scripts/test-docker.sh [target...]

set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SPIKE="$ROOT/spike"
IMAGE="${TNB_TEST_IMAGE:-debian:bookworm-slim}"
# podman (rootless, no special permissions) or docker.
DOCKER_CMD="${TNB_DOCKER:-podman}"
WORK="$ROOT/.docker-test"
mkdir -p "$WORK"

# rust_target | docker platform | mode
TARGETS=(
    "x86_64-unknown-linux-musl|linux/amd64|native"
    "i686-unknown-linux-musl|linux/386|native"
    "aarch64-unknown-linux-musl|linux/arm64|native"
    "arm-unknown-linux-musleabihf|linux/arm/v7|native"
    "arm-unknown-linux-musleabi|linux/arm/v6|binfmt"  # no arm/v6 image on Docker Hub
    "mips-unknown-linux-musl|linux/mips|binfmt"
    "mipsel-unknown-linux-musl|linux/mipsle|binfmt"
)

run_target() {
    local target="$1" platform="$2" mode="$3"
    local bin="$SPIKE/target/$target/release/thinnetbird-spike"
    if [ ! -f "$bin" ]; then
        printf '  %-32s %s\n' "$target" "NO BINARY"
        return 1
    fi
    local size
    size=$(stat -c%s "$bin")

    if [ "$mode" = "native" ]; then
        out=$($DOCKER_CMD run --rm --platform "$platform" -v "$bin:/tnb:ro" \
            "$IMAGE" /tnb selftest 2>&1)
        rc=$?
    else
        # No multi-arch image of this target on Docker Hub: the amd64 image
        # runs the cross binary with the binfmt_misc handler that
        # docker/setup-qemu-action registered. The kernel keeps the
        # interpreter of the handler (the fix-binary flag), so no qemu binary
        # has to be mounted into the container.
        out=$($DOCKER_CMD run --rm -v "$bin:/tnb:ro" \
            "$IMAGE" /tnb selftest 2>&1)
        rc=$?
    fi

    if [ $rc -eq 0 ] && echo "$out" | grep -q "pubkey"; then
        printf '  %-32s %8s B   OK   %s\n' "$target" "$size" "$(echo "$out" | grep -m1 pubkey)"
        return 0
    fi
    printf '  %-32s %8s B   FAIL (rc=%s)\n' "$target" "$size" "$rc"
    echo "$out" | head -5 | sed 's/^/      /'
    return 1
}

echo "== Docker validation ($IMAGE) =="
rc=0
if [ $# -gt 0 ]; then
    for want in "$@"; do
        for row in "${TARGETS[@]}"; do
            IFS='|' read -r t p m <<< "$row"
            if [ "$t" = "$want" ]; then
                run_target "$t" "$p" "$m" || rc=1
            fi
        done
    done
else
    ok=0; fail=0
    for row in "${TARGETS[@]}"; do
        IFS='|' read -r t p m <<< "$row"
        if run_target "$t" "$p" "$m"; then ok=$((ok+1)); else fail=$((fail+1)); rc=1; fi
    done
    echo "== $ok OK, $fail failures =="
fi
exit $rc
