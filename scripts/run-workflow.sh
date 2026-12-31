#!/usr/bin/env bash
# Runs the build workflow locally, without GitHub Actions.
#
# It mirrors .github/workflows/build.yml:
#   build    cross-compile the architecture matrix and run the x86_64 smoke test
#   release  build everything, smoke test, package the artifacts and publish
#
# Usage:
#   scripts/run-workflow.sh                      # whole matrix + smoke test
#   scripts/run-workflow.sh build [target...]    # selected targets + smoke test
#   scripts/run-workflow.sh package <tag>        # package existing dist/ binaries
#   scripts/run-workflow.sh release <tag> [notes-file]
#
# The toolchain prerequisites are the same as the workflow: nightly with
# rust-src, the musl targets, protobuf-compiler, zig in PATH or /opt/zig, and
# gh for publishing.

set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPO="$(git -C "$ROOT" remote get-url origin | sed 's#.*github.com[:/]##; s#\.git$##')"
SMOKE_BIN="$ROOT/dist/x86_64-unknown-linux-musl/thinnetbird"

usage() {
    sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'
}

smoke_test() {
    "$SMOKE_BIN" selftest
}

build() {
    local targets=("$@")
    "$ROOT/scripts/build-matrix.sh" "${targets[@]}"
    if [ "${#targets[@]}" -eq 0 ]; then
        smoke_test
        return
    fi
    local t
    for t in "${targets[@]}"; do
        if [ "$t" = "x86_64-unknown-linux-musl" ]; then
            smoke_test
            return
        fi
    done
}

package() {
    local tag="${1:-}"
    if [ -z "$tag" ]; then
        echo "usage: scripts/run-workflow.sh package <tag>" >&2
        exit 2
    fi
    "$ROOT/scripts/package-release.sh" "$tag"
}

release() {
    local tag="${1:-}" notes="${2:-}"
    if [ -z "$tag" ]; then
        echo "usage: scripts/run-workflow.sh release <tag> [notes-file]" >&2
        exit 2
    fi
    if ! git -C "$ROOT" rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
        echo "tag $tag does not exist; create and push it first" >&2
        exit 1
    fi
    if gh release view "$tag" --repo "$REPO" >/dev/null 2>&1; then
        echo "release $tag already exists" >&2
        exit 1
    fi
    build
    package "$tag"
    local notes_args=(--notes "Automated release.")
    if [ -n "$notes" ]; then
        notes_args=(--notes-file "$notes")
    fi
    gh release create "$tag" "$ROOT"/release/*.tar.gz --repo "$REPO" \
        --title "ThinNetBird $tag" "${notes_args[@]}"
}

case "${1:-build}" in
    -h|--help|help) usage ;;
    build) shift; build "$@" ;;
    package) shift; package "$@" ;;
    release) shift; release "$@" ;;
    *) build "$@" ;;
esac
