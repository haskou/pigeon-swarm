#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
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
# What the daemon said about itself (control.py DAEMON_LOG): a client that races it makes it abort with
# CRITICAL lines, and nothing else would name the cause. Test fixtures only; the file goes with the scratch.
if [[ -r $scratch/home/keyring-daemon.log ]]; then
    grep -E 'WARNING|CRITICAL|ERROR' "$scratch/home/keyring-daemon.log" | sed 's/^/secret-service daemon log: /' >&2 || true
fi
rm -rf "$scratch"
exit "$status"
