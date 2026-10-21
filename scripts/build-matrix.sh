#!/usr/bin/env bash
# Cross-compila ThinNetBird para toda la matriz de arquitecturas de NetBird.
#
# Usa zig como compilador C y linker (musl incluido) con wrappers propios en
# lugar de cargo-zigbuild, para poder controlar RUSTFLAGS (panic=immediate-abort,
# force-unwind-tables, relocation-model) sin que las sobrescriban.
#
# Uso: scripts/build-matrix.sh [target...]   (sin args = matriz completa)

set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SPIKE="$ROOT/spike"
export PATH="$HOME/.cargo/bin:$PATH"

WRAPDIR="$ROOT/.zigwrap"
mkdir -p "$WRAPDIR"


# --- tabla de targets -------------------------------------------------------
# rust_target|zig_target|descripcion
TARGETS=(
  "x86_64-unknown-linux-musl|x86_64-linux-musl|x86_64"
  "i686-unknown-linux-musl|x86-linux-musl|386"
  "aarch64-unknown-linux-musl|aarch64-linux-musl|arm64"
  "arm-unknown-linux-musleabi|arm-linux-musleabi|armv6 (softfloat)"
  "arm-unknown-linux-musleabihf|arm-linux-musleabihf|armv7 (hardfloat)"
  "mips-unknown-linux-musl|mips-linux-musleabi|mips32 BE"
  "mipsel-unknown-linux-musl|mipsel-linux-musleabi|mips32 LE"
  # NOTA mips64: musl no soporta el ABI n64, asi que en hardware mips64 se
  # usa el binario o32 de 32 bits (mips/mipsel), igual que hace musl.
)

make_wrappers() {
    local zig_target="$1"
    local cc="$WRAPDIR/cc-$zig_target"
    # rust pasa --target=<triple-rust> que zig no entiende: se filtra y se
    # usa el target de zig, que es el que manda.
    cat > "$cc" <<EOF
#!/usr/bin/env bash
args=(); skip=false
for a in "\$@"; do
  if \$skip; then skip=false; continue; fi
  case "\$a" in
    --target=*) ;;
    -target) skip=true ;;
    # Args que emite rustc y que zig cc no entiende:
    -melf_i386) ;;
    -Wl,-melf_i386) ;;
    --fix-cortex-a53-*) ;;
    -Wl,--fix-cortex-a53-*) ;;
    *) args+=("\$a") ;;
  esac
done
exec zig cc -target $zig_target "\${args[@]}"
EOF
    chmod +x "$cc"
    local ar="$WRAPDIR/ar-$zig_target"
    cat > "$ar" <<EOF
#!/usr/bin/env bash
exec zig ar "\$@"
EOF
    chmod +x "$ar"
    local ranlib="$WRAPDIR/ranlib-$zig_target"
    cat > "$ranlib" <<EOF
#!/usr/bin/env bash
exec zig ranlib "\$@"
EOF
    chmod +x "$ranlib"
}

build_one() {
    local rust_target="$1" zig_target="$2" desc="$3"
    make_wrappers "$zig_target"

    local up; up=$(echo "$rust_target" | tr 'a-z-' 'A-Z_')
    local under; under=$(echo "$rust_target" | tr '-' '_')

    export "CC_${under}=$WRAPDIR/cc-$zig_target"
    export "AR_${under}=$WRAPDIR/ar-$zig_target"
    export "RANLIB_${under}=$WRAPDIR/ranlib-$zig_target"
    export "CARGO_TARGET_${up}_LINKER=$WRAPDIR/cc-$zig_target"
    # Sin tablas de desenrollado en el código C de ring: ahorra ~90 KB.
    export "CFLAGS_${under}=-fno-asynchronous-unwind-tables"
    export "CFLAGS_${under}_FOR_TARGET=-fno-asynchronous-unwind-tables"
    # Flags de Rust: sin unwind tables, no-PIE y panic inmediato.
    export RUSTFLAGS="-C force-unwind-tables=no -C relocation-model=static -Zunstable-options -Cpanic=immediate-abort -C link-self-contained=no"

    # panic=immediate-abort exige compilar core/std desde cero
    # (-Zbuild-std). Necesario además para los targets mips (tier 3, no
    # distribuidos por rustup).
    local extra=(-Zbuild-std=std,panic_abort)

    ( cd "$SPIKE" && cargo +nightly build --release "${extra[@]}" --target "$rust_target" ) \
        >/tmp/opencode/build-$$.log 2>&1 || {
        echo "  FALLO $rust_target:"; tail -5 /tmp/opencode/build-$$.log | sed 's/^/    /'; return 1; }

    local bin="$SPIKE/target/$rust_target/release/thinnetbird-spike"
    [ -f "$bin" ] || { echo "  FALLO $rust_target: sin binario"; return 1; }

    # Elimina .eh_frame (con panic=immediate-abort no se usa para desenrollar).
    if command -v objcopy >/dev/null; then
        objcopy --remove-section=.eh_frame --remove-section=.eh_frame_hdr "$bin" 2>/dev/null || true
    fi

    local size
    size=$(stat -c%s "$bin")
    printf '  %-34s %9s B  %6.1f KiB  %-22s %s\n' \
        "$rust_target" "$size" "$(awk -v s="$size" 'BEGIN{printf "%.1f", s/1024}')" "$desc" \
        "$([ "$size" -le 1048576 ] && echo 'OK' || echo 'EXCEDE 1MiB')"
}

echo "== matriz de arquitecturas =="
if [ $# -gt 0 ]; then
    for want in "$@"; do
        for row in "${TARGETS[@]}"; do
            IFS='|' read -r rt zt desc <<< "$row"
            [ "$rt" = "$want" ] && build_one "$rt" "$zt" "$desc"
        done
    done
else
    for row in "${TARGETS[@]}"; do
        IFS='|' read -r rt zt desc <<< "$row"
        build_one "$rt" "$zt" "$desc" || true
    done
fi
