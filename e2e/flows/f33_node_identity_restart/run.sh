#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# A node keeps its PeerId across a restart on the same /data volume, and a
# start with another operator key refuses and changes nothing: the next start
# with the right key has the same PeerId again (ADR 0031 sections 5.6 item 4
# and 5.8). It needs Docker and the node image of this tree, nothing else of
# the harness:
#
#   e2e/flows/<this flow>/run.sh
#
# Environment:
#   E2E_RESTART_PREFIX=pigeon-e2e-restart  name prefix of every container,
#                                          volume and network of the run
#                                          (`pigeon-`, then lower-case letters,
#                                          digits and hyphens); a run whose
#                                          names exist refuses to start
#   E2E_IMAGE=pigeon-node:e2e              the node image (Dockerfile at the root)
#
# The operator keys are made by the host command `pigeon-node operator-key
# create` in a one-off container as the node's user (65532), in a volume of
# their own that never holds /data, and each node mounts one of them read-only
# as a single file at /run/secrets/pigeon-operator-key. The node container has
# exactly two mounts: the data volume read-write and that one read-only file.
#
# Exit code: 0 all checks passed, 1 a check failed, 2 setup problem.
set -eu

PREFIX=${E2E_RESTART_PREFIX:-pigeon-e2e-restart}
# The label of every volume of the harness (harness/checks.sh); a run on its own has its default.
E2E_VOLUME_LABEL=${E2E_VOLUME_LABEL:-pigeon.e2e=harness}
IMAGE=${E2E_IMAGE:-pigeon-node:e2e}
KEY_MOUNT=/run/secrets/pigeon-operator-key
NODE_USER=65532:65532
WAIT_SECS=180
DATA_VOLUME="$PREFIX-data"
KEY_VOLUME="$PREFIX-keys"
NETWORK="$PREFIX-net"
FAILS=0
CONTAINERS=""

log() { echo "e2e: $*" >&2; }
die() { echo "e2e: $*" >&2; exit 2; }
pass() { echo "e2e: PASS $*" >&2; }
fail() { echo "e2e: FAIL $*" >&2; FAILS=$((FAILS + 1)); }

case $PREFIX in
  pigeon-*) ;;
  *) die "E2E_RESTART_PREFIX='$PREFIX' must start with pigeon-" ;;
esac
case $PREFIX in
  *[!a-z0-9-]*) die "E2E_RESTART_PREFIX='$PREFIX': lower-case letters, digits and hyphens only" ;;
esac

docker info >/dev/null || die "cannot talk to the Docker daemon (reason above)"
docker image inspect "$IMAGE" >/dev/null 2>&1 \
  || die "no image $IMAGE: build the node image of this tree first"
for volume in "$DATA_VOLUME" "$KEY_VOLUME"; do
  if docker volume inspect "$volume" >/dev/null 2>&1; then
    die "volume $volume exists: remove it or choose another prefix"
  fi
done
if docker network inspect "$NETWORK" >/dev/null 2>&1; then
  die "network $NETWORK exists: remove it or choose another prefix"
fi

cleanup() {
  for container in $CONTAINERS; do
    docker rm -f "$container" >/dev/null 2>&1 || true
  done
  docker volume rm "$DATA_VOLUME" "$KEY_VOLUME" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

docker network create --internal "$NETWORK" >/dev/null
docker volume create --label "$E2E_VOLUME_LABEL" "$DATA_VOLUME" >/dev/null
docker volume create --label "$E2E_VOLUME_LABEL" "$KEY_VOLUME" >/dev/null

# The key volume is mounted where the image has a directory of the node's user
# with mode 0700 (/data), so the new volume takes that owner and mode. That
# container holds no data directory: --data-dir names a path that does not
# exist, so the key file cannot lie inside one.
make_key() {
  name=$1
  container="$PREFIX-keygen-$name"
  CONTAINERS="$CONTAINERS $container"
  docker run --rm --name "$container" --user "$NODE_USER" --read-only \
    --cap-drop ALL --security-opt no-new-privileges --network none \
    -v "$KEY_VOLUME:/data" "$IMAGE" \
    --data-dir /run/no-data-here --operator-key-file "/data/$name" \
    operator-key create >/dev/null \
    || die "operator-key create failed for $name (reason above)"
}

# Starts a node in the background on the data volume with the key file $2.
start_node() {
  CONTAINERS="$CONTAINERS $1"
  docker run -d --name "$1" --network "$NETWORK" --read-only --init \
    --cap-drop ALL --security-opt no-new-privileges --user "$NODE_USER" \
    -v "$DATA_VOLUME:/data" \
    --mount "type=volume,src=$KEY_VOLUME,dst=$KEY_MOUNT,volume-subpath=$2,readonly" \
    -e "PIGEON_OPERATOR_KEY_FILE=$KEY_MOUNT" \
    -e PIGEON_LISTEN=/ip4/0.0.0.0/tcp/4001 \
    "$IMAGE" >/dev/null
}

# Prints the PeerId of the first LISTEN line of the container $1; fails when it
# exits first or prints none within WAIT_SECS.
peer_of() {
  waited=0
  while [ "$waited" -lt "$WAIT_SECS" ]; do
    line=$(docker logs "$1" 2>/dev/null | grep -m1 '^LISTEN .*/p2p/' || true)
    if [ -n "$line" ]; then
      echo "${line##*/p2p/}"
      return 0
    fi
    [ "$(docker inspect -f '{{.State.Running}}' "$1")" = true ] || return 1
    sleep 1
    waited=$((waited + 1))
  done
  return 1
}

# The mounts of the container $1, one `type:destination:rw` per line, sorted.
mounts_of() {
  docker inspect -f '{{range .Mounts}}{{.Type}}:{{.Destination}}:{{.RW}}{{"\n"}}{{end}}' "$1" \
    | sed '/^$/d' | sort
}

# Stops the container $1 with SIGTERM and checks that the node exited cleanly.
stop_node() {
  docker stop -t 10 "$1" >/dev/null
  code=$(docker inspect -f '{{.State.ExitCode}}' "$1")
  if [ "$code" = 0 ]; then pass "$1 stopped cleanly"; else fail "$1 exited with $code"; fi
}

make_key key-a
make_key key-b

start_node "$PREFIX-node-1" key-a
first=$(peer_of "$PREFIX-node-1") || die "the first node never listened: $(docker logs "$PREFIX-node-1" 2>&1 | tail -5)"
pass "first start listens as $first"
expected_mounts=$(printf '%s\n' "volume:$KEY_MOUNT:false" "volume:/data:true" | sort)
if [ "$(mounts_of "$PREFIX-node-1")" = "$expected_mounts" ]; then
  pass "mounts: the data volume read-write and exactly one read-only file"
else
  fail "mounts are not the data volume and one read-only file: $(mounts_of "$PREFIX-node-1" | tr '\n' ' ')"
fi
stop_node "$PREFIX-node-1"

start_node "$PREFIX-node-2" key-a
second=$(peer_of "$PREFIX-node-2") || die "the restarted node never listened: $(docker logs "$PREFIX-node-2" 2>&1 | tail -5)"
if [ "$second" = "$first" ]; then pass "the restart keeps the PeerId"; else fail "PeerId $first became $second"; fi
stop_node "$PREFIX-node-2"

start_node "$PREFIX-node-3" key-b
code=$(timeout "$WAIT_SECS" docker wait "$PREFIX-node-3" || echo running)
if [ "$code" = 1 ]; then pass "a start with another operator key refuses"; else fail "a start with another operator key ended with: $code"; fi
if docker logs "$PREFIX-node-3" 2>/dev/null | grep -q '^LISTEN '; then
  fail "the node with another operator key listened"
fi
if docker logs "$PREFIX-node-3" 2>&1 >/dev/null | grep -q 'node-secret.public.v1'; then
  pass "the refusal names the node secret file"
else
  fail "the refusal does not name the node secret file: $(docker logs "$PREFIX-node-3" 2>&1 | tail -3)"
fi

start_node "$PREFIX-node-4" key-a
fourth=$(peer_of "$PREFIX-node-4") || die "the node never listened after the refusal: $(docker logs "$PREFIX-node-4" 2>&1 | tail -5)"
if [ "$fourth" = "$first" ]; then pass "the refused start changed nothing"; else fail "PeerId $first became $fourth after a refusal"; fi
stop_node "$PREFIX-node-4"

if [ "$FAILS" -gt 0 ]; then
  log "node identity restart: $FAILS check(s) failed"
  exit 1
fi
log "node identity restart: all checks passed"
