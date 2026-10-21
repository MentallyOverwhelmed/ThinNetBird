#!/usr/bin/env bash
# Packages the cross-compiled binaries into the release artifacts.
#
# Every architecture gets its own archive with the binary and a short
# README, so the release can be consumed without the build scripts.
#
# Usage: scripts/package-release.sh [version]

set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$ROOT/dist"
OUT="$ROOT/release"
VERSION="${1:-$(git -C "$ROOT" describe --tags --always 2>/dev/null || echo dev)}"

rm -rf "$OUT"
mkdir -p "$OUT"

# rust target | archive suffix | description
TARGETS=(
  "x86_64-unknown-linux-musl|x86_64|x86-64"
  "i686-unknown-linux-musl|i386|i386"
  "aarch64-unknown-linux-musl|arm64|arm64"
  "arm-unknown-linux-musleabihf|armv7|armv7"
  "arm-unknown-linux-musleabi|armv6|armv6"
  "mips-unknown-linux-musl|mips|mips"
  "mipsel-unknown-linux-musl|mipsel|mipsel"
)

for row in "${TARGETS[@]}"; do
    IFS='|' read -r target suffix desc <<< "$row"
    bin="$DIST/$target/thinnetbird"
    if [ ! -f "$bin" ]; then
        echo "  $target: no binary, skipping" >&2
        continue
    fi
    size=$(stat -c%s "$bin")
    staging="$OUT/thinnetbird-$VERSION-$desc"
    mkdir -p "$staging"
    cp "$bin" "$staging/thinnetbird"
    chmod +x "$staging/thinnetbird"
    cat > "$staging/README.md" <<EOF
# ThinNetBird $VERSION ($desc)

Static \`musl\` binary, no external dependencies.

| File | Size |
|---|---:|
| \`thinnetbird\` | $size bytes |

\`\`\`bash
export NB_SETUP_KEY=<your setup key>
sudo ./thinnetbird up --management-url netbird.example.com
\`\`\`

The client needs \`CAP_NET_ADMIN\` to create the WireGuard interface, and
\`/dev/net/tun\` is not required: the kernel module does the tunnel.
EOF
    (cd "$OUT" && tar -czf "thinnetbird-$VERSION-$desc.tar.gz" "thinnetbird-$VERSION-$desc")
    rm -rf "$staging"
    printf '  %-34s %9s B  %s\n' "$desc" "$size" "thinnetbird-$VERSION-$desc.tar.gz"
done

echo "== artifacts in $OUT =="
ls -1 "$OUT"
