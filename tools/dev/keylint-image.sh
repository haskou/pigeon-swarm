#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: `docker build` cache cannot refuse a missing or stale image; ./dev must stop with the line to run instead of building it.
# Sourced by ./dev and by tools/guards/keylint/image.sh (POSIX sh). Chooses the derived analysis
# image of the key-type lint, like tools/dev/wasm/image.sh does for the wasm stage.
#
# `just guards` ends with the key-type lint, which needs rustc-dev and llvm-tools of the pinned
# analysis nightly. The main ./dev image must not gain them (it would rebuild for everyone), so
# `just guards`, `just ci` and `just ci-crate` run in the derived image built from the main one by
# `bash tools/guards/keylint/image.sh`. Unlike the wasm image, ./dev never builds it: a missing or
# stale image stops the command with the line to run, because the lint must never pass by running
# in an image that lacks the driver.
#
# Functions:
#   keylint_image_wanted <args...>        0 when ./dev should use the derived image, 1 when not, 2 on a bad setting
#   keylint_recipe_hash <recipe dir>      hash of the Dockerfile and pin.env: the label of the image
#   keylint_image_tag <base image>        repo:<tag of the base image>
#   keylint_require_image <base> <root>   prints the tag, or stops with the line to run
# Env: DEV_KEYLINT=1 forces the derived image, DEV_KEYLINT=0 forbids it (the lint stage then fails
# closed by itself); KEYLINT_IMAGE_REPO renames the image (default pigeon-keylint-nightly).
# Docker-free self-test: tools/dev/keylint-image-selftest.sh.

# Label that carries the recipe hash on the image.
KEYLINT_RECIPE_LABEL=org.pigeon-swarm.keylint-recipe

# True (0) when the command line runs the lint: `just` followed, anywhere, by the recipe `guards`,
# `guards-keylint`, `guards-card` (the card tier may run the lint), `ci` or `ci-crate`; or
# DEV_KEYLINT=1.
keylint_image_wanted() {
  case "${DEV_KEYLINT:-}" in
    1) return 0 ;;
    0) return 1 ;;
    "") ;;
    *) echo "dev: DEV_KEYLINT must be 0 or 1, got '${DEV_KEYLINT}'" >&2; return 2 ;;
  esac
  [ "${1:-}" = "just" ] || return 1
  shift
  for arg in "$@"; do
    case "$arg" in guards|guards-keylint|guards-card|ci|ci-crate) return 0 ;; esac
  done
  return 1
}

# Prints the hash of the recipe in directory $1: the image is rebuilt when it changes.
keylint_recipe_hash() {
  if command -v shasum >/dev/null 2>&1; then hasher="shasum -a 256"; else hasher=sha256sum; fi
  cat "$1/Dockerfile" "$1/pin.env" | $hasher | cut -c1-16
}

# Prints the tag of the derived image built on the base image $1.
keylint_image_tag() {
  printf '%s:%s\n' "${KEYLINT_IMAGE_REPO:-pigeon-keylint-nightly}" "${1#*:}"
}

# Prints the tag of the derived image for base image $1 and repository root $2 when it exists and
# carries the hash of the current recipe. Otherwise prints the line to run on stderr and fails.
keylint_require_image() {
  tag=$(keylint_image_tag "$1")
  want=$(keylint_recipe_hash "$2/tools/guards/keylint") || return 1
  have=$(docker image inspect --format "{{index .Config.Labels \"$KEYLINT_RECIPE_LABEL\"}}" "$tag" 2>/dev/null || true)
  if [ "$have" != "$want" ]; then
    echo "dev: the key-type lint image $tag is missing or built from another recipe." >&2
    echo "dev: run on the host:  bash tools/guards/keylint/image.sh   (several minutes the first time), then repeat the command." >&2
    return 1
  fi
  printf '%s\n' "$tag"
}
