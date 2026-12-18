#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: `dbus-run-session` gives a bus only; the per-test home, runtime directory and tmpfs, and the refusal of a bare run, are this script.
# The per-test session of the Secret Service tests (`docs/dev.md`, "The secret-service stage"), used as the cargo target runner by
# run.sh: every test process gets its own home, its own runtime directory and its own session bus, so no test sees the
# keyring of another test or of a developer. Home and TMPDIR are on the tmpfs /tmp-tests of ./dev: the keyring syncs its
# file on every write, and on the disk one write passed the 2 s call bound under load. A listing (`--list`) runs bare.
#
# The tests start and stop the keyring themselves (tools/dev/secret-service/control.py). They panic
# without PIGEON_SECRET_SERVICE_SESSION, so a run outside this script cannot pass.
set -euo pipefail

for argument in "$@"; do
    if [[ $argument == --list ]]; then
        exec "$@"
    fi
done

# Every keyring daemon left by the test, stopped ones too (SIGKILL needs no SIGCONT). A signal to a
# process of another uid fails, so the listener of the other uid is safe whatever its name. A process that
# ends while the list is read has no comm file any more, which says nothing about a keyring: the redirection
# of stderr comes first, so bash does not print "No such file or directory" for it.
ss_kill_keyrings() {
    local entry name
    for entry in /proc/[0-9]*; do
        if IFS= read -r name 2>/dev/null <"$entry/comm"; then
            if [[ $name == gnome-keyring-d* ]]; then
                kill -KILL "${entry#/proc/}" || true
            fi
        fi
    done
}

# dbus-run-session ends the session bus with SIGTERM and returns before the daemon is gone; while it lives it holds the
# stdout and stderr pipes of the test, and nextest then reports the test as LEAK. A daemon of this run is any dbus-daemon
# whose environment carries this run's runtime directory ($1): the session bus and the private buses of the tests, which
# inherit it. A dbus-daemon of another run never matches. A daemon that is exiting drops its memory, and with it the
# environment (empty, or an open that fails), before it closes its files: so a dbus-daemon of our own user whose
# environment is gone counts as alive until it is a zombie or dead (state Z or X). One of another run that is exiting
# only delays the wait; one of another user is never ours.
SS_BUS_EXIT_POLLS=${SS_BUS_EXIT_POLLS:-200} # polls of 0.05 s each: about 10 s; a smaller value only makes the wait stricter
if [[ ! $SS_BUS_EXIT_POLLS =~ ^[1-9][0-9]{0,2}$ ]] || ((SS_BUS_EXIT_POLLS > 200)); then
    echo "secret-service: SS_BUS_EXIT_POLLS must be a whole number from 1 to 200, got '$SS_BUS_EXIT_POLLS'" >&2
    exit 2
fi
ss_session_bus_alive() {
    local entry name variable stat
    local -a variables
    for entry in /proc/[0-9]*; do
        if IFS= read -r name 2>/dev/null <"$entry/comm" && [[ $name == dbus-daemon ]]; then
            variables=()
            if mapfile -d '' -t variables 2>/dev/null <"$entry/environ"; then
                for variable in "${variables[@]}"; do
                    [[ $variable == "XDG_RUNTIME_DIR=$1" ]] && return 0
                done
                ((${#variables[@]} == 0)) || continue
            elif [[ ! -O $entry ]]; then
                continue
            fi
            # the state is the first field after the ")" that ends the command name
            IFS= read -r stat 2>/dev/null <"$entry/stat" || continue
            [[ ${stat##*) } == [ZX]* ]] || return 0
        fi
    done
    return 1
}

ss_wait_for_session_bus_to_exit() {
    local poll
    for ((poll = 0; poll < SS_BUS_EXIT_POLLS; poll++)); do
        ss_session_bus_alive "$1" || return 0
        sleep 0.05
    done
    echo "secret-service: a dbus-daemon of this run is still alive after $SS_BUS_EXIT_POLLS polls of 0.05 s" >&2
    return 1
}

scratch=$(mktemp -d /tmp-tests/pigeon-secret-service.XXXXXX)
mkdir -m 700 "$scratch/runtime" "$scratch/home"
status=0
env HOME="$scratch/home" \
    XDG_RUNTIME_DIR="$scratch/runtime" \
    XDG_DATA_HOME="$scratch/home/data" \
    XDG_CONFIG_HOME="$scratch/home/config" \
    XDG_CACHE_HOME="$scratch/home/cache" \
    PIGEON_SECRET_SERVICE_SESSION=1 TMPDIR=/tmp-tests \
    dbus-run-session -- "$@" || status=$?
ss_kill_keyrings
if ! ss_wait_for_session_bus_to_exit "$scratch/runtime"; then
    [[ $status -ne 0 ]] || status=1
fi
# What the daemon said about itself (control.py DAEMON_LOG): a client that races it makes it abort with
# CRITICAL lines, and nothing else would name the cause. Test fixtures only; the file goes with the scratch.
if [[ -r $scratch/home/keyring-daemon.log ]]; then
    grep -E 'WARNING|CRITICAL|ERROR' "$scratch/home/keyring-daemon.log" | sed 's/^/secret-service daemon log: /' >&2 || true
fi
rm -rf "$scratch"
exit "$status"
