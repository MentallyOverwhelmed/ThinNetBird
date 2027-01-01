#!/usr/bin/env bash
# Runs the build workflow locally, without GitHub Actions.
#
# It mirrors .github/workflows/build.yml:
#   build    cross-compile the architecture matrix and run the x86_64 smoke test
#   features check the optional parts of the client (scripts/check-features.sh)
#   release  build everything, smoke test, package the artifacts and publish
#   nightly  package the current commit as a prerelease (never Latest)
#
# Usage:
#   scripts/run-workflow.sh                      # whole matrix + smoke test
#   scripts/run-workflow.sh build [target...]    # selected targets + smoke test
#   scripts/run-workflow.sh features             # optional parts, x86_64
#   scripts/run-workflow.sh package <tag>        # package existing dist/ binaries
#   scripts/run-workflow.sh release <tag> [notes-file]
#   scripts/run-workflow.sh nightly [tag]        # default vX.Y.Z-nightly.YYYYMMDD
#
# `release` marks tags containing `-nightly.` as prereleases. `nightly` creates
# and pushes the tag, then publishes the prerelease.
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

require_clean() {
    if ! git -C "$ROOT" diff --quiet || ! git -C "$ROOT" diff --cached --quiet; then
        echo "working tree has uncommitted changes; commit first" >&2
        exit 1
    fi
}

release_notes() {
    local tag="$1" prev
    printf '## Changes\n\n'
    prev="$(git -C "$ROOT" describe --tags --abbrev=0 "$tag^" 2>/dev/null || true)"
    if [ -n "$prev" ]; then
        git -C "$ROOT" log --format='- %h %s' "$prev..$tag"
    else
        git -C "$ROOT" log --format='- %h %s' -n 50 "$tag"
    fi
}

publish_release() {
    local tag="$1" notes="$2" prerelease="$3"
    local notes_args
    if [ -n "$notes" ]; then
        notes_args=(--notes-file "$notes")
    else
        notes_args=(--notes "$(release_notes "$tag")")
    fi
    if [ "$prerelease" = 1 ]; then
        gh release create "$tag" "$ROOT"/release/*.tar.gz --repo "$REPO" \
            --title "ThinNetBird $tag" --prerelease "${notes_args[@]}"
    else
        gh release create "$tag" "$ROOT"/release/*.tar.gz --repo "$REPO" \
            --title "ThinNetBird $tag" "${notes_args[@]}"
    fi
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
    local tag="${1:-}" notes="${2:-}" prerelease=0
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
    require_clean
    case "$tag" in
        *-nightly.*) prerelease=1 ;;
    esac
    build
    package "$tag"
    publish_release "$tag" "$notes" "$prerelease"
}

nightly() {
    local tag="${1:-}" version
    if [ -z "$tag" ]; then
        version="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$ROOT/Cargo.toml" | head -n1)"
        tag="v${version}-nightly.$(date -u +%Y%m%d)"
    fi
    case "$tag" in
        v*-nightly.*) ;;
        *)
            echo "nightly tag must look like vX.Y.Z-nightly.YYYYMMDD" >&2
            exit 2
            ;;
    esac
    if git -C "$ROOT" rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
        echo "tag $tag already exists" >&2
        exit 1
    fi
    if gh release view "$tag" --repo "$REPO" >/dev/null 2>&1; then
        echo "release $tag already exists" >&2
        exit 1
    fi
    require_clean
    build
    package "$tag"
    git -C "$ROOT" tag -a "$tag" -m "ThinNetBird $tag"
    git -C "$ROOT" push origin "refs/tags/$tag" || return 1
    publish_release "$tag" "" 1
}

case "${1:-build}" in
    -h|--help|help) usage ;;
    build) shift; build "$@" ;;
    features) shift; "$ROOT/scripts/check-features.sh" "$@" ;;
    package) shift; package "$@" ;;
    release) shift; release "$@" ;;
    nightly) shift; nightly "$@" ;;
    *) build "$@" ;;
esac
