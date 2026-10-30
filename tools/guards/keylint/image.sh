#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Builds the derived analysis image of the key-type lint driver (PS-796) and prints its tag.
#
#   bash tools/guards/keylint/image.sh           # prints pigeon-ps796-nightly:<./dev image tag>
#   ./dev just guards                            # uses it by itself
#
# The tag is the tag of the ./dev image. `./dev just guards` (also `ci`, `ci-crate`) selects this image
# by itself (tools/dev/keylint-image.sh) and stops with the line to run when it is missing. The image
# carries the hash of the recipe (Dockerfile and pin.env) as a label: a changed recipe rebuilds it.
# Run ON THE HOST (docker is not reachable from ./dev). Exit 2 when it cannot run.
set -euo pipefail

die() { echo "keylint-image: $*" >&2; exit 2; }

# Prints the value of KEY in a pin.env file (one KEY=value line, nothing else on it).
pin_value() {
  local value
  value=$(sed -n "s/^$2=\\(.*\\)\$/\\1/p" "$1")
  [ "$(printf '%s\n' "$value" | grep -c .)" = 1 ] || die "pin $2 is missing or repeated in $1"
  printf '%s' "$value"
}

main() {
  local here root base tag nightly commit want have
  here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
  root=$(cd "$here/../../.." && pwd -P)
  # shellcheck source=tools/dev/keylint-image.sh
  . "$root/tools/dev/keylint-image.sh"
  [ -f /.dockerenv ] && die "run this on the host, not inside ./dev (it needs docker)"
  command -v docker >/dev/null 2>&1 || die "docker not found in PATH"
  base=$("$root/dev" @image) || die "cannot resolve the ./dev image"
  "$root/dev" true || die "cannot build or start the ./dev image"
  tag=$(keylint_image_tag "$base")
  nightly=$(pin_value "$here/pin.env" NIGHTLY)
  commit=$(pin_value "$here/pin.env" RUSTC_COMMIT)
  want=$(keylint_recipe_hash "$here")
  have=$(docker image inspect --format "{{index .Config.Labels \"$KEYLINT_RECIPE_LABEL\"}}" "$tag" 2>/dev/null || true)
  if [ "$have" != "$want" ]; then
    echo "keylint-image: building $tag (several minutes the first time) ..." >&2
    docker build -t "$tag" --build-arg "BASE=$base" --build-arg "NIGHTLY=$nightly" --build-arg "RUSTC_COMMIT=$commit" \
      --label "$KEYLINT_RECIPE_LABEL=$want" -f "$here/Dockerfile" "$here" >&2
  fi
  printf '%s\n' "$tag"
}

# Sourced by the self-test: do not run main then.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; fi
