#!/usr/bin/env bash
# Valida los binarios cross-compilados ejecutandolos dentro de Docker.
#
# Dos modos:
#   * imagen multi-arch nativa (linux/arm/v7, linux/arm64, ...) -> usa binfmt_misc
#   * qemu-user-static dentro de un contenedor amd64 (para mips/mipsel, sin
#     imagen multi-arch en Docker Hub)
#
# Uso: scripts/test-docker.sh [target...]

set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SPIKE="$ROOT/spike"
IMAGE="${TNB_TEST_IMAGE:-debian:bookworm-slim}"
# podman (rootless, sin permisos especiales) o docker.
DOCKER_CMD="${TNB_DOCKER:-podman}"
WORK="$ROOT/.docker-test"
mkdir -p "$WORK"

# rust_target | plataforma docker | modo
TARGETS=(
    "x86_64-unknown-linux-musl|linux/amd64|native"
    "i686-unknown-linux-musl|linux/386|native"
    "aarch64-unknown-linux-musl|linux/arm64|native"
    "arm-unknown-linux-musleabihf|linux/arm/v7|native"
    "arm-unknown-linux-musleabi|linux/arm/v6|qemu"  # no hay imagen arm/v6 en Docker Hub
    "mips-unknown-linux-musl|linux/mips|qemu"
    "mipsel-unknown-linux-musl|linux/mipsle|qemu"
)

# binario qemu-user-static por arquitectura
qemu_for() {
    case "$1" in
        mips-unknown-linux-musl) echo qemu-mips-static ;;
        mipsel-unknown-linux-musl) echo qemu-mipsel-static ;;
        i686-unknown-linux-musl) echo qemu-i386-static ;;
        aarch64-unknown-linux-musl) echo qemu-aarch64-static ;;
        arm-unknown-linux-musleabi) echo qemu-arm-static ;;
        arm-unknown-linux-musleabihf) echo qemu-arm-static ;;
        *) echo qemu-x86_64-static ;;
    esac
}

run_target() {
    local target="$1" platform="$2" mode="$3"
    local bin="$SPIKE/target/$target/release/thinnetbird-spike"
    if [ ! -f "$bin" ]; then
        printf '  %-32s %s\n' "$target" "SIN BINARIO"
        return 1
    fi
    local size
    size=$(stat -c%s "$bin")

    if [ "$mode" = "native" ]; then
        out=$($DOCKER_CMD run --rm --platform "$platform" -v "$bin:/tnb:ro" \
            "$IMAGE" /tnb all 2>&1)
        rc=$?
    else
        local qemu
        qemu=$(qemu_for "$target")
        local qpath="/usr/lib/qemu/$qemu"
        [ -f "$qpath" ] || qpath=$(command -v "$qemu" 2>/dev/null)
        if [ ! -f "$qpath" ]; then
            printf '  %-32s %s\n' "$target" "FALTA $qemu"
            return 1
        fi
        out=$($DOCKER_CMD run --rm -v "$bin:/tnb:ro" -v "$qpath:/qemu:ro" \
            "$IMAGE" /qemu /tnb all 2>&1)
        rc=$?
    fi

    if [ $rc -eq 0 ] && echo "$out" | grep -q "pubkey"; then
        printf '  %-32s %8s B   OK   %s\n' "$target" "$size" "$(echo "$out" | head -1)"
        return 0
    fi
    printf '  %-32s %8s B   FALLO (rc=%s)\n' "$target" "$size" "$rc"
    echo "$out" | head -5 | sed 's/^/      /'
    return 1
}

echo "== validacion en Docker ($IMAGE) =="
if [ $# -gt 0 ]; then
    for want in "$@"; do
        for row in "${TARGETS[@]}"; do
            IFS='|' read -r t p m <<< "$row"
            [ "$t" = "$want" ] && run_target "$t" "$p" "$m"
        done
    done
else
    ok=0; fail=0
    for row in "${TARGETS[@]}"; do
        IFS='|' read -r t p m <<< "$row"
        if run_target "$t" "$p" "$m"; then ok=$((ok+1)); else fail=$((fail+1)); fi
    done
    echo "== $ok OK, $fail fallos =="
fi
