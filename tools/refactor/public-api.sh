#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Prints the public API of one workspace crate, one item per line, sorted, so a
# refactor can be checked with a plain diff (PS-138):
#
#   tools/refactor/public-api.sh pigeon-crypto > /tmp/before.txt   # before the refactor
#   tools/refactor/public-api.sh pigeon-crypto > /tmp/after.txt    # after
#   diff /tmp/before.txt /tmp/after.txt                            # empty = same API
#
# Also: `just public-api pigeon-crypto` on a host that has just.
#
# How: cargo-public-api reads rustdoc JSON, which needs a nightly toolchain. Both
# are pinned in tools/refactor/Dockerfile, a derived image built on top of the
# ./dev image (the main image is not touched). The image is built on first use
# (several minutes: cargo-public-api compiles from source) and is tagged with the
# hash of the Dockerfile and of the base image tag, so a pin bump rebuilds it.
#
# Run it ON THE HOST: the derived image is started with docker, which ./dev does
# not have. Env: DEV_VOL_REGISTRY / DEV_VOL_GIT share ./dev's caches; the build
# output goes to its own volume (REFACTOR_VOL_TARGET, default
# pigeon-target-refactor) so nightly artifacts never mix with ./dev's stable ones.
# PUBLIC_API_ARGS overrides the extra cargo-public-api flags (default
# "--omit blanket-impls,auto-trait-impls": compiler-generated noise that hides real changes).
# Exit: cargo-public-api's exit code; 2 = bad usage or cannot run.
set -euo pipefail

die() { echo "public-api: $*" >&2; exit 2; }

# Fails unless $1 looks like a cargo package name (it ends up on a command line).
validate_package_name() {
  [[ $1 =~ ^[A-Za-z][A-Za-z0-9_-]*$ ]] || die "invalid package name '$1' (letters, digits, - and _ only)"
}

# Prints the tag of the derived image of tools/refactor/Dockerfile for the repository root $1, built on first use. The tag holds the
# hash of the Dockerfile and of the base image tag. tools/guards/key-bans/recipe.sh sources this file and calls it too.
refactor_image() {
  local root=$1 base hash
  [ -f /.dockerenv ] && die "run this on the host, not inside ./dev (it needs docker)"
  command -v docker >/dev/null 2>&1 || die "docker not found in PATH"
  base=$("$root/dev" @image) || die "cannot resolve the ./dev image"
  "$root/dev" true || die "cannot build or start the ./dev image"
  hash=$(cat "$root/tools/refactor/Dockerfile" <(printf '%s' "$base") | { shasum -a 256 2>/dev/null || sha256sum; } | cut -c1-12)
  if ! docker image inspect "pigeon-refactor:$hash" >/dev/null 2>&1; then
    echo "building pigeon-refactor:$hash (first time takes several minutes) ..." >&2
    docker build -t "pigeon-refactor:$hash" --build-arg "BASE=$base" "$root/tools/refactor" >&2
  fi
  echo "pigeon-refactor:$hash"
}

main() {
  [ $# -eq 1 ] || die "usage: public-api.sh <package>   (for example pigeon-crypto)"
  local package=$1
  validate_package_name "$package"
  local root
  root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
  [ -d "$root/crates/${package#pigeon-}" ] || die "no crate directory crates/${package#pigeon-} for package '$package'"

  local tag
  tag=$(refactor_image "$root")

  # shellcheck disable=SC2086 # PUBLIC_API_ARGS is a flag list on purpose.
  exec docker run --rm --security-opt no-new-privileges -i \
    -e CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}" \
    -e DEV_UID="$(id -u)" -e DEV_GID="$(id -g)" \
    -v "$root":/w \
    -v "${DEV_VOL_REGISTRY:-pigeon-cargo-registry}":/usr/local/cargo/registry \
    -v "${DEV_VOL_GIT:-pigeon-cargo-git}":/usr/local/cargo/git \
    -v "${REFACTOR_VOL_TARGET:-pigeon-target-refactor}":/target \
    -w /w \
    "$tag" cargo public-api --manifest-path Cargo.toml --package "$package" \
      ${PUBLIC_API_ARGS---omit blanket-impls,auto-trait-impls}
}

# Sourced by the self-test: do not run main then.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; fi
