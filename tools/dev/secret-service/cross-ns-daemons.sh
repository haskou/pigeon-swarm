#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: the bus side of cross-ns.sh, for the same reason.
# The bus side of cross-ns.sh (`docs/dev.md`, "The cross-namespace test"): runs in the daemon container, under the caller's uid, a
# `dbus-daemon` that listens on the socket file <bus directory>/bus of the shared volume and a `gnome-keyring-daemon` with
# an unlocked login collection (control.py start-keyring), then marks <bus directory>/ready and waits on the bus. Home,
# runtime and data directories are fresh and on a tmpfs as in session.sh, here /dev/shm (no /tmp-tests).
set -euo pipefail

if [[ $# -ne 1 || ! -d $1 ]]; then
    echo "usage: cross-ns-daemons.sh <bus directory>" >&2
    exit 2
fi
bus_directory=$1
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)

scratch=$(mktemp -d /dev/shm/pigeon-cross-ns.XXXXXX)
mkdir -m 700 "$scratch/runtime" "$scratch/home"
export HOME=$scratch/home XDG_RUNTIME_DIR=$scratch/runtime XDG_DATA_HOME=$scratch/home/data \
    XDG_CONFIG_HOME=$scratch/home/config XDG_CACHE_HOME=$scratch/home/cache
export DBUS_SESSION_BUS_ADDRESS="unix:path=$bus_directory/bus"

dbus-daemon --session --nofork --address="$DBUS_SESSION_BUS_ADDRESS" &
bus=$!
waited=0
until [[ -S $bus_directory/bus ]]; do
    if ! kill -0 "$bus" || [[ $waited -ge 200 ]]; then
        echo "cross-ns-daemons: dbus-daemon did not listen on $bus_directory/bus" >&2
        exit 1
    fi
    sleep 0.05
    waited=$((waited + 1))
done
python3 -I "$here/control.py" start-keyring
: >"$bus_directory/ready"
wait "$bus"
