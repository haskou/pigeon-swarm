#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Sourced by ./dev (POSIX sh). Chooses and builds the wasm test image (card PS-068).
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
#   wasm_image_tag <repo> <base-tag> <wasm-bindgen-version> <dockerfile>
#   wasm_ensure_image <base-image> <root>   builds if missing, prints the tag
# Env: DEV_WASM=1 forces the derived image, DEV_WASM=0 forbids it (then the wasm
# stage fails with a message instead of running); DEV_WASM_IMAGE_REPO renames the
# image (default pigeon-dev-wasm). ./dev's PLATFORM carries over. Docker-free self-test: tools/dev/wasm/selftest.sh.

# True (0) when the command line needs Node and Chromium: `just` followed,
# anywhere, by the recipe `ci` or `wasm`, or DEV_WASM=1.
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
    case "$arg" in ci|wasm) return 0 ;; esac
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

# Image tag: repo:<12 hex of sha256 over the Dockerfile, the base tag and the
# wasm-bindgen version>, so a change of any of the three builds a new image.
wasm_image_tag() {
  if command -v shasum >/dev/null 2>&1; then hasher="shasum -a 256"; else hasher=sha256sum; fi
  hash=$({ cat "$4"; printf '%s\n%s\n' "$2" "$3"; } | $hasher | cut -c1-12)
  printf '%s:%s\n' "$1" "$hash"
}

# Builds the derived image on top of $1 unless it exists, then prints its tag.
# Progress goes to stderr; stdout carries the tag only.
wasm_ensure_image() {
  wasm_dir="$2/tools/dev/wasm"
  version=$(wasm_bindgen_version "$2/Cargo.lock") || return 1
  tag=$(wasm_image_tag "${DEV_WASM_IMAGE_REPO:-pigeon-dev-wasm}" "$1" "$version" "$wasm_dir/Dockerfile")
  if ! docker image inspect "$tag" >/dev/null 2>&1; then
    echo "dev: building $tag (wasm-bindgen-cli $version compiles from source: several minutes) ..." >&2
    # shellcheck disable=SC2086 # PLATFORM is empty or "os/arch", never split.
    docker build ${PLATFORM:+--platform "$PLATFORM"} -t "$tag" --build-arg "BASE=$1" --build-arg "WASM_BINDGEN_VERSION=$version" \
      -f "$wasm_dir/Dockerfile" "$wasm_dir" >&2 || return 1
  fi
  printf '%s\n' "$tag"
}
