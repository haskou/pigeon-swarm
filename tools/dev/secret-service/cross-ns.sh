#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: no standard tool runs a bus daemon and a client in two pid namespaces over a shared volume for the cross-namespace test.
# The T1 adapter against a bus in another pid namespace (ADR 0008 section 2.7).
# HOST ONLY: one container has one pid namespace, and the dev container may not make another (no
# CAP_SYS_ADMIN), so this runs beside `just secret-service`, not inside it.
#
#   bash tools/dev/secret-service/cross-ns.sh --prefix pigeon-<card>
#
# 1. The daemon container <prefix>-ss-daemons (the wasm image of ./dev, the caller's uid) runs
#    cross-ns-daemons.sh: `dbus-daemon` on the socket file /bus/bus of the volume <prefix>-ss-bus and
#    `gnome-keyring-daemon` with an unlocked login collection.
# 2. The test container <prefix>-ss-test is ./dev itself (same image, same uid, the target volume of
#    DEV_VOL_TARGET or of the tree) with that volume at /bus and NO --pid flag: its own pid namespace, as a
#    client under Flatpak, bubblewrap or in a container has. It runs the one test of ss_cross_ns_module,
#    which asserts that the peer of the bus has pid 0, then that the store is Present and round-trips a value.
# 3. The count check of count-check.sh: exactly ss_cross_ns_expected_tests tests ran and passed.
#
# Every container and the volume are removed on exit. A name already taken stops the run before anything
# starts: they carry the prefix, so only a run with the same prefix can hold them.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../../.." && pwd -P)
# shellcheck source=tools/dev/secret-service/count-check.sh
source "$here/count-check.sh"
# shellcheck source=tools/dev/wasm/image.sh
source "$root/tools/dev/wasm/image.sh"

if [[ $# -ne 2 || $1 != --prefix ]] || ! ss_cross_ns_prefix_ok "$2"; then
    echo "usage: bash tools/dev/secret-service/cross-ns.sh --prefix pigeon-<card>" >&2
    exit 2
fi
prefix=$2
if ! command -v docker >/dev/null; then
    echo "cross-ns: needs docker on the host; it does not run inside ./dev" >&2
    exit 1
fi

daemons=$prefix-ss-daemons
owner=$prefix-ss-owner
test_container=$prefix-ss-test
bus_volume=$prefix-ss-bus
for name in "$daemons" "$owner" "$test_container"; do
    if docker container inspect "$name" >/dev/null 2>&1; then
        echo "cross-ns: the container $name exists: remove it (docker rm -f $name), then run it again" >&2
        exit 1
    fi
done
if docker volume inspect "$bus_volume" >/dev/null 2>&1; then
    echo "cross-ns: the volume $bus_volume exists: remove it (docker volume rm $bus_volume), then run it again" >&2
    exit 1
fi

log=$(mktemp)
cleanup() {
    local name
    for name in "$daemons" "$owner" "$test_container"; do
        if docker container inspect "$name" >/dev/null 2>&1; then
            docker rm -f "$name" >/dev/null || echo "cross-ns: could not remove the container $name" >&2
        fi
    done
    if docker volume inspect "$bus_volume" >/dev/null 2>&1; then
        docker volume rm "$bus_volume" >/dev/null || echo "cross-ns: could not remove the volume $bus_volume" >&2
    fi
    rm -f "$log"
}
trap cleanup EXIT

cd "$root"
base=$("$root/dev" @image)
image=$(wasm_ensure_image "$base" "$root")
uid=$(id -u)
gid=$(id -g)

docker volume create "$bus_volume" >/dev/null
# A new volume is root's; the daemon runs as the caller.
docker run --rm --name "$owner" --security-opt no-new-privileges -v "$bus_volume:/bus" \
    --entrypoint chown "$image" "$uid:$gid" /bus
docker run -d --name "$daemons" --security-opt no-new-privileges --pids-limit 128 --memory 512m \
    -e DEV_UID="$uid" -e DEV_GID="$gid" -v "$root:/w:ro" -v "$bus_volume:/bus" \
    "$image" bash /w/tools/dev/secret-service/cross-ns-daemons.sh /bus >/dev/null

waited=0
until docker exec "$daemons" test -e /bus/ready; do
    if [[ $(docker container inspect -f '{{.State.Running}}' "$daemons") != true || $waited -ge 300 ]]; then
        docker logs "$daemons" >&2 || true
        echo "cross-ns: the daemon container did not get ready" >&2
        exit 1
    fi
    sleep 0.1
    waited=$((waited + 1))
done

status=0
DEV_WASM=1 DEV_DOCKER_ARGS="--name $test_container -v $bus_volume:/bus" "$root/dev" \
    env PIGEON_SECRET_SERVICE_CROSS_NS=1 DBUS_SESSION_BUS_ADDRESS=unix:path=/bus/bus \
    cargo nextest run --locked --no-fail-fast --test-threads 1 -p pigeon-platform --run-ignored only \
    -E "package(pigeon-platform) & test(/^$(ss_cross_ns_module)/)" 2>&1 | tee "$log" || status=$?
if [[ $status -ne 0 ]]; then
    docker logs "$daemons" >&2 || true
    echo "cross-ns: nextest failed with exit $status" >&2
    exit 1
fi
ss_check_count "$log" "$(ss_cross_ns_expected_tests)"
echo "cross-ns: $(ss_cross_ns_expected_tests) daemon test passed against a bus in another pid namespace"
