#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: `docker build` is the standard builder; this only chooses the derived image and keys its tag on its content so a stale image is never used.
# Sourced by ./dev (POSIX sh). Chooses and builds the wasm test image.
#
# `just ci` and `just wasm` run `cargo test --target wasm32-unknown-unknown` in
# Node and headless Chromium, which the main ./dev image does not carry and must
# not gain (editing tools/dev/Dockerfile rebuilds everyone's image). Those two
# recipes therefore run in a derived image (tools/dev/wasm/Dockerfile) on top of
# the main one; every other ./dev command keeps the main image.
#
# Functions:
#   wasm_image_wanted <args...>   true when ./dev should use the derived image
#   wasm_bindgen_version <lock>   the one wasm-bindgen version in a Cargo.lock
#   wasm_base_id <image>          the content id of a base image
#   wasm_image_tag <repo> <base-id> <wasm-bindgen-version> <dockerfile>
#   wasm_target_present <targets> [toolchain]   fails, naming the target, when it is absent
#   wasm_base_unchanged <id before> <id after> <base> <tag>   fails when the base changed mid-build
#   wasm_toolchain_names <rustup toolchain list output>   the toolchain names, never empty
#   wasm_check_image_targets <image>   every toolchain of the image holds the target
#   wasm_ensure_image <base-image> <root>   builds if missing, prints the tag
# Env: DEV_WASM=1 forces the derived image, DEV_WASM=0 forbids it (then the wasm
# stage fails with a message instead of running); DEV_WASM_IMAGE_REPO renames the
# image (default pigeon-dev-wasm). ./dev's PLATFORM carries over. Docker-free self-test: tools/dev/wasm/selftest.sh.

# True (0) when the command line needs Node and Chromium or the test daemons: `just`
# followed, anywhere, by the recipe `ci`, `wasm` or `secret-service`, or DEV_WASM=1.
wasm_image_wanted() {
  case "${DEV_WASM:-}" in
    1) return 0 ;;
    0) return 1 ;;
    "") ;;
    *) echo "dev: DEV_WASM must be 0 or 1, got '${DEV_WASM}'" >&2; return 2 ;;
  esac
  [ "${1:-}" = "just" ] || return 1
  shift
  for arg in "$@"; do
    case "$arg" in ci|wasm|secret-service) return 0 ;; esac
  done
  return 1
}

# Prints the version of the `wasm-bindgen` package in the Cargo.lock at $1.
# Fails (non-zero, message on stderr) when there is none or more than one: the
# test runner must match the crate exactly, so an ambiguous lock is an error.
wasm_bindgen_version() {
  [ -f "$1" ] || { echo "dev: no Cargo.lock at $1" >&2; return 1; }
  versions=$(awk '
    /^name = / { name = $3; gsub(/"/, "", name) }
    /^version = / && name == "wasm-bindgen" { v = $3; gsub(/"/, "", v); print v; name = "" }
  ' "$1")
  count=$(printf '%s\n' "$versions" | grep -c . || true)
  if [ "$count" -ne 1 ]; then
    echo "dev: expected exactly one wasm-bindgen in $1, found $count" >&2
    return 1
  fi
  printf '%s\n' "$versions"
}

# Prints the content id of base image $1. The derived tag keys on this, not on the
# tag string: a base rebuilt under the same tag must build a new derived image.
wasm_base_id() {
  docker image inspect --format '{{.Id}}' "$1" 2>/dev/null \
    || { echo "dev: cannot read the image id of $1; build it with ./dev first" >&2; return 1; }
}

# Image tag: repo:<12 hex of sha256 over the Dockerfile, the base image id and the
# wasm-bindgen version>, so a rebuilt base under the same tag, or a change of either
# other input, builds a new image.
wasm_image_tag() {
  if command -v shasum >/dev/null 2>&1; then hasher="shasum -a 256"; else hasher=sha256sum; fi
  hash=$({ cat "$4"; printf '%s\n%s\n' "$2" "$3"; } | $hasher | cut -c1-12)
  printf '%s:%s\n' "$1" "$hash"
}

# Fails, naming the target and the toolchain $2, unless $1 (a `rustup target list
# --installed` output) holds wasm32-unknown-unknown.
wasm_target_present() {
  if printf '%s\n' "$1" | grep -x 'wasm32-unknown-unknown' >/dev/null; then return 0; fi
  echo "dev: the ${2:-default} toolchain of the wasm image is missing the wasm32-unknown-unknown target; remove the stale pigeon-dev-wasm image and run ./dev again to rebuild it" >&2
  return 1
}

# Fails, naming the base image $3 and the derived tag $4, unless the base id read before
# a build ($1) equals the one read after it ($2): the tag keys on the first one.
wasm_base_unchanged() {
  [ "$1" = "$2" ] && return 0
  echo "dev: the base image $3 was rebuilt while $4 was building; the new image is removed. Run ./dev again." >&2
  return 1
}

# Prints, one per line, the toolchain names in a `rustup toolchain list` output $1. The
# label after the name differs by toolchain: "(default)", "(active, default)", "(active)"
# or none; only the first field is the name. Fails, with a message, when the output names
# no toolchain: an empty name must never reach `rustup +<name>`.
wasm_toolchain_names() {
  names=$(printf '%s\n' "$1" | awk '/^no installed toolchains/ { next } $1 ~ /^[A-Za-z0-9][A-Za-z0-9._-]*$/ { print $1 }')
  if [ -z "$names" ]; then
    echo "dev: the image lists no rust toolchain (rustup toolchain list printed: '$1')" >&2
    return 1
  fi
  printf '%s\n' "$names"
}

# Fails, naming the toolchain, unless every toolchain of image $1 holds the wasm32 target.
# Every one is checked because two consumers read two toolchains: the wasm test stage runs
# on the stable toolchain of rust-toolchain.toml, and the key-type lint (tools/guards/keylint,
# toolchain stage) runs on the pinned analysis nightly when the image carries it. The base
# differs by command (pigeon-dev has no nightly, pigeon-keylint-nightly has), so the check
# follows the toolchains the image has and never assumes a nightly.
wasm_check_image_targets() {
  # shellcheck disable=SC2086 # PLATFORM is empty or "os/arch", never split further.
  listed=$(docker run --rm ${PLATFORM:+--platform "$PLATFORM"} --entrypoint rustup "$1" toolchain list) \
    || { echo "dev: cannot list the toolchains of $1" >&2; return 1; }
  names=$(wasm_toolchain_names "$listed") || return 1
  for toolchain in $names; do
    # shellcheck disable=SC2086
    targets=$(docker run --rm ${PLATFORM:+--platform "$PLATFORM"} --entrypoint rustup "$1" "+$toolchain" target list --installed) \
      || { echo "dev: cannot list the targets of the $toolchain toolchain in $1" >&2; return 1; }
    wasm_target_present "$targets" "$toolchain" || return 1
  done
}

# Builds the derived image on top of $1 unless it exists, then prints its tag.
# Progress goes to stderr; stdout carries the tag only.
wasm_ensure_image() {
  wasm_dir="$2/tools/dev/wasm"
  version=$(wasm_bindgen_version "$2/Cargo.lock") || return 1
  base_id=$(wasm_base_id "$1") || return 1
  tag=$(wasm_image_tag "${DEV_WASM_IMAGE_REPO:-pigeon-dev-wasm}" "$base_id" "$version" "$wasm_dir/Dockerfile")
  if ! docker image inspect "$tag" >/dev/null 2>&1; then
    echo "dev: building $tag (wasm-bindgen-cli $version compiles from source: several minutes) ..." >&2
    # shellcheck disable=SC2086 # PLATFORM is empty or "os/arch", never split.
    docker build ${PLATFORM:+--platform "$PLATFORM"} -t "$tag" --build-arg "BASE=$1" --build-arg "WASM_BINDGEN_VERSION=$version" \
      -f "$wasm_dir/Dockerfile" "$wasm_dir" >&2 || return 1
    # The build read the base by its tag; a run that retagged the base meanwhile (another
    # tree rebuilding the key-type lint image) would leave $tag naming the old content.
    base_id_after=$(wasm_base_id "$1") || return 1
    wasm_base_unchanged "$base_id" "$base_id_after" "$1" "$tag" || { docker rmi "$tag" >&2 || true; return 1; }
  fi
  wasm_check_image_targets "$tag" || return 1
  printf '%s\n' "$tag"
}
