#!/usr/bin/env bash
# Cross-compiles ThinNetBird for every architecture NetBird supports.
#
# Zig is used as the C compiler and the linker (it brings musl for the
# architectures that rustup does not ship). The build goes through
# -Zbuild-std=std,panic_abort, which is required for the MIPS targets (they
# are tier 3) and enables panic=immediate-abort.
#
# The resulting binaries are copied to dist/<target>/thinnetbird with the
# unwind tables removed: with panic=abort they are not used, and they cost
# ~95 KB.
#
# Usage: scripts/build-matrix.sh [--features LIST] [target...]
#
# With --features only the optional parts of the list are built in (see the
# features of spike/Cargo.toml; "" is none of them), and the binary is
# dist/<target>/thinnetbird-custom.

set -uo pipefail
NAME=thinnetbird
FEATURES=()
if [ "${1:-}" = "--features" ]; then
    NAME=thinnetbird-custom
    FEATURES=(--no-default-features --features "${2?the list of the features is needed}")
    shift 2
fi
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SPIKE="$ROOT/spike"
export PATH="$HOME/.cargo/bin:$PATH"

WRAPDIR="$ROOT/.zigwrap"
mkdir -p "$WRAPDIR"

# rust target | zig target | description
TARGETS=(
  "x86_64-unknown-linux-musl|x86_64-linux-musl|x86_64"
  "i686-unknown-linux-musl|x86-linux-musl|386"
  "aarch64-unknown-linux-musl|aarch64-linux-musl|arm64"
  "arm-unknown-linux-musleabi|arm-linux-musleabi|armv6 (softfloat)"
  "arm-unknown-linux-musleabihf|arm-linux-musleabihf|armv7 (hardfloat)"
  "mips-unknown-linux-musl|mips-linux-musleabi|mips32 BE"
  "mipsel-unknown-linux-musl|mipsel-linux-musleabi|mips32 LE"
  # NOTE on mips64: musl does not implement the n64 ABI and rustc has no
  # n32/o32 target for mips64, so mips64 hosts run the o32 (32 bit) build,
  # exactly like musl itself does.
)

# Every target has to stay under 1 MiB, except the two mips ones: their
# 32 bit codegen makes them about 200 KiB larger, and the routers they
# are for still have room for that.
LIMIT=1048576
LIMIT_MIPS=1310720   # 1.25 MiB

make_wrappers() {
    local zig_target="$1"
    cat > "$WRAPDIR/cc-$zig_target" <<EOF
#!/usr/bin/env bash
# Zig as the C compiler: rust passes --target=<rust triple>, which zig does
# not understand, so it is filtered out.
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
# Zig is installed in /opt/zig by the CI and can be in the PATH locally.
ZIG_BIN="zig"
if ! command -v zig >/dev/null 2>&1 && [ -x /opt/zig/zig ]; then
    ZIG_BIN=/opt/zig/zig
fi
exec "\$ZIG_BIN" cc -mcpu=baseline -target $zig_target "\${args[@]}"
EOF
    chmod +x "$WRAPDIR/cc-$zig_target"
    cat > "$WRAPDIR/ar-$zig_target" <<EOF
#!/usr/bin/env bash
ZIG_BIN="zig"
if ! command -v zig >/dev/null 2>&1 && [ -x /opt/zig/zig ]; then
    ZIG_BIN=/opt/zig/zig
fi
exec "\$ZIG_BIN" ar "\$@"
EOF
    chmod +x "$WRAPDIR/ar-$zig_target"
}

build_one() {
    local rust_target="$1" zig_target="$2" desc="$3"
    make_wrappers "$zig_target"

    local up under
    up=$(echo "$rust_target" | tr 'a-z-' 'A-Z_')
    under=$(echo "$rust_target" | tr '-' '_')

    export "CC_${under}=$WRAPDIR/cc-$zig_target"
    export "AR_${under}=$WRAPDIR/ar-$zig_target"
    export "RANLIB_${under}=$WRAPDIR/ar-$zig_target"
    export "CARGO_TARGET_${up}_LINKER=$WRAPDIR/cc-$zig_target"
    # No unwind tables in the C code (ring): ~95 KB.
    # The baseline of the architecture: the code of ring has variants with
    # AVX or with ADX, and a router with an old processor can not run them.
    export "CFLAGS_${under}=-fno-asynchronous-unwind-tables -mcpu=baseline"
    # panic=immediate-abort drops the panic formatting machinery (~180 KB).
    # The code is built for the baseline of the architecture: a router
    # with an old processor has to run the client, and the instructions of
    # AVX or of ADX would stop it.
    case "$rust_target" in
        x86_64-*) target_cpu="x86-64" ;;
        # The ABI of the 32 bits needs the SSE2: the target already
        # enables it, and naming the processor would remove it.
        i686-*) target_cpu="" ;;
        aarch64-*) target_cpu="generic" ;;
        arm-*) target_cpu="generic" ;;
        mips*-*) target_cpu="mips32r2" ;;
        *) target_cpu="generic" ;;
    esac
    if [ -n "$target_cpu" ]; then
        export RUSTFLAGS="-C force-unwind-tables=no -C relocation-model=static -Zunstable-options -Cpanic=immediate-abort -C link-self-contained=no -C target-cpu=$target_cpu"
    else
        export RUSTFLAGS="-C force-unwind-tables=no -C relocation-model=static -Zunstable-options -Cpanic=immediate-abort -C link-self-contained=no"
    fi
    case "$rust_target" in
        mips*-*) RUSTFLAGS="$RUSTFLAGS -C link-arg=-Wl,-T,$ROOT/scripts/mips.ld" ;;
    esac

    # The build logs go to a temporary directory that works both locally
    # and in CI. They are kept (not discarded) so a failure in CI can be
    # read from the step output.
    local logdir="${TMPDIR:-/tmp}/thinnetbird-build-$(id -u)"
    mkdir -p "$logdir"

    # The TLS stack is a library in C: it is built for the target first.
    local mbedlog="$logdir/mbedtls-$rust_target.log"
    if ! "$ROOT/scripts/build-mbedtls.sh" "$rust_target" > "$mbedlog" 2>&1; then
        printf '  %-34s FAIL (TLS stack)\n' "$rust_target"
        tail -30 "$mbedlog" | sed 's/^/      /'
        return 1
    fi

    local log="$logdir/build-$rust_target.log"
    if ! ( cd "$SPIKE" && cargo +nightly build --release -Zbuild-std=std,panic_abort \
            --target "$rust_target" ${FEATURES[@]+"${FEATURES[@]}"} ) > "$log" 2>&1; then
        printf '  %-34s FAIL\n' "$rust_target"
        tail -6 "$log" | sed 's/^/      /'
        return 1
    fi

    local bin="$SPIKE/target/$rust_target/release/thinnetbird-spike"
    if [ ! -f "$bin" ]; then
        printf '  %-34s FAIL (no binary)\n' "$rust_target"
        return 1
    fi

    # Copy to dist/ and strip the unwind tables there, so that the target
    # directory keeps the binary cargo expects.
    local out="$ROOT/dist/$rust_target"
    mkdir -p "$out"
    # Unlink first: the destination may still be running, and renaming over
    # a running binary fails with ETXTBSY.
    rm -f "$out/$NAME"
    cp "$bin" "$out/$NAME"
    if command -v objcopy >/dev/null; then
        objcopy --remove-section=.eh_frame --remove-section=.eh_frame_hdr \
            "$out/$NAME" 2>/dev/null || true
    fi

    local size limit status
    size=$(stat -c%s "$out/$NAME")
    limit=$LIMIT
    case "$rust_target" in
        mips*-*) limit=$LIMIT_MIPS ;;
    esac
    if [ "$size" -le "$limit" ]; then
        status=OK
    else
        status="OVER $((limit / 1024))KiB"
    fi
    printf '  %-34s %9s B  %6.1f KiB  %-22s %s\n' \
        "$rust_target" "$size" "$(awk -v s="$size" 'BEGIN{printf "%.1f", s/1024}')" "$desc" \
        "$status"
    [ "$size" -le "$limit" ]
}

echo "== architecture matrix =="
rc=0
if [ $# -gt 0 ]; then
    for want in "$@"; do
        for row in "${TARGETS[@]}"; do
            IFS='|' read -r rt zt desc <<< "$row"
            if [ "$rt" = "$want" ]; then
                build_one "$rt" "$zt" "$desc" || rc=1
            fi
        done
    done
else
    for row in "${TARGETS[@]}"; do
        IFS='|' read -r rt zt desc <<< "$row"
        build_one "$rt" "$zt" "$desc" || rc=1
    done
fi
exit $rc
