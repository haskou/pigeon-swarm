#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Opt-in Docker access from inside ./dev (PS-013, docs/dev.md "Docker from ./dev").
#
#   e2e/harness/dev-docker.sh prepare   extract a Linux docker CLI + compose/buildx
#                                       plugins into e2e/.cache/docker-cli/
#   e2e/harness/dev-docker.sh args      print the DEV_DOCKER_ARGS value (runs prepare)
#
#   DEV_DOCKER_ARGS="$(e2e/harness/dev-docker.sh args)" ./dev just e2e
#
# WARNING: the Docker socket is root-equivalent on the host. Anything running in
# that ./dev container can start privileged containers and read any file of the
# host Docker VM. Prefer `e2e/harness/run.sh` straight from the host shell.
# Only use this for `just e2e`, and never with untrusted code.
#
# Why a pinned CLI image: the host `docker` binary may be macOS/Windows code, and
# the ./dev image (whose hash inputs we must not touch) has no Docker CLI.
set -eu

CLI_IMAGE="docker:29-cli@sha256:5e6baf67325a79f64ed3bed6863954d5e05d0f3d4e57cbdb14809346814bbfdb"
ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
DIR="$ROOT/e2e/.cache/docker-cli"
STAMP="$DIR/.image"
SOCK="${DEV_DOCKER_SOCK:-/var/run/docker.sock}"

die() { echo "dev-docker: $*" >&2; exit 1; }
command -v docker >/dev/null || die "docker not found on the host"

prepare() {
  if [ -x "$DIR/docker" ] && [ -f "$STAMP" ] && [ "$(cat "$STAMP")" = "$CLI_IMAGE" ]; then return 0; fi
  echo "dev-docker: extracting Linux docker CLI from $CLI_IMAGE" >&2
  mkdir -p "$DIR"
  c=$(docker create --name "pigeon-ps013-clicopy-$$" "$CLI_IMAGE")
  trap 'docker rm -f "$c" >/dev/null || echo "dev-docker: could not remove container $c (docker rm -f $c)" >&2' EXIT
  docker cp "$c:/usr/local/bin/docker" "$DIR/docker" >/dev/null
  docker cp "$c:/usr/local/libexec/docker/cli-plugins/docker-compose" "$DIR/docker-compose" >/dev/null
  docker cp "$c:/usr/local/libexec/docker/cli-plugins/docker-buildx" "$DIR/docker-buildx" >/dev/null
  chmod 0755 "$DIR/docker" "$DIR/docker-compose" "$DIR/docker-buildx"
  echo "$CLI_IMAGE" >"$STAMP"
}

case "${1:-}" in
  prepare) prepare ;;
  args)
    prepare
    case "$DIR" in *[[:space:]]*) die "repo path contains spaces; ./dev splits DEV_DOCKER_ARGS on spaces" ;; esac
    # Group that owns the socket as seen inside a container: ./dev drops to your
    # uid with --clear-groups, so the primary gid must be the socket's group.
    gid=$(docker run --rm --name "pigeon-ps013-sockgid-$$" -v "$SOCK:/s" --entrypoint stat "$CLI_IMAGE" -c %g /s)
    plug=/usr/local/lib/docker/cli-plugins
    printf '%s' "-v $SOCK:/var/run/docker.sock -e DEV_GID=$gid" \
      " -v $DIR/docker:/usr/local/bin/docker:ro" \
      " -v $DIR/docker-compose:$plug/docker-compose:ro" \
      " -v $DIR/docker-buildx:$plug/docker-buildx:ro"
    echo ;;
  *) die "usage: dev-docker.sh prepare | args" ;;
esac
