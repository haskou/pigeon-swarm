#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: nextest runs the tests; no standard tool starts a bus and a keyring per test and refuses a stage that selected nothing.
# `just secret-service` (ADR 0008 section 2.3 rule 5 (d)): the T1 adapter against a real
# dbus-daemon and gnome-keyring-daemon, and the negative control of its bans.
#
# Needs the derived image (tools/dev/wasm/Dockerfile): `DEV_WASM=1 ./dev just secret-service`. Without the
# daemons it fails with that hint, it never skips: a green stage that ran nothing would hide a broken T1
# tier, which users would meet as a silent T2 or a false "restore from seed".
#
# The tests run one at a time (some stop every keyring process) and each in the session of session.sh, the
# cargo target runner. The count check of count-check.sh closes the run.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/dev/secret-service/count-check.sh
source "$here/count-check.sh"
# shellcheck source=tools/dev/secret-service/ban-control.sh
source "$here/ban-control.sh"

# The kinds of daemon test: the unit tests of the adapter and of its bus leaf, the T1 set-up through crypto, a profile on T1
# through the product path of the sdk, and the first-run choice of the binary of the cli
# for `create-identity` and `recover`, and the gate of `approve-link` on a key store that
# stops answering. The test against a bus in another pid
# namespace is cross-ns.sh's: this container has one pid namespace, so the filter leaves it out.
SS_FILTER="(package(pigeon-platform) & test(/^keystore::secret_service::daemon_tests::/) & !test(/^$(ss_cross_ns_module)/)) | (package(pigeon-secret-bus) & binary(bus_daemon)) | (package(pigeon-crypto) & binary(os_keychain_daemon)) | (package(pigeon-libp2p-client) & binary(os_keychain_profile_daemon)) | (package(pigeon-cli) & binary(create_identity_key_store)) | (package(pigeon-cli) & binary(recover_key_store)) | (package(pigeon-cli) & binary(notices) & test(/^linking::key_store::/))"

for tool in dbus-run-session dbus-daemon gnome-keyring-daemon python3; do
    if ! command -v "$tool" >/dev/null; then
        echo "secret-service stage needs the test daemons ($tool is missing): run DEV_WASM=1 ./dev just secret-service" >&2
        exit 1
    fi
done
if ! python3 -I -c 'import dbus'; then
    echo "secret-service stage needs python3-dbus: run DEV_WASM=1 ./dev just secret-service" >&2
    exit 1
fi

# dbus-daemon answers no client whose uid has no password entry: without this check every daemon test fails
# on a bus timeout that does not name the cause.
if ! getent passwd "$(id -u)" >/dev/null; then
    echo "secret-service stage needs a password entry for uid $(id -u): run DEV_WASM=1 ./dev just secret-service" >&2
    exit 1
fi

every_secret_service_ban_fires_once
ss_stage_builds_workspace "$here/run.sh"

host=$(rustc -vV | sed -n 's/^host: //p')
if [[ -z $host ]]; then
    echo "secret-service: rustc names no host triple" >&2
    exit 1
fi
runner_variable=CARGO_TARGET_$(printf '%s' "$host" | tr 'a-z-' 'A-Z_')_RUNNER
log=$(mktemp)
trap 'rm -f "$log"' EXIT
status=0
# `--workspace` and no `-p`: the test binaries are the ones the review's test pass of the same run built (one feature set for every
# member, so cargo finds them fresh; four `-p` flags built them a second time). The filter alone selects the daemon tests, and the
# count check below fails when one is missing.
env "$runner_variable=$here/session.sh" cargo nextest run --locked --no-fail-fast --test-threads 1 \
    --workspace --run-ignored only -E "$SS_FILTER" 2>&1 | tee "$log" || status=$?
if [[ $status -ne 0 ]]; then
    echo "secret-service: nextest failed with exit $status" >&2
    exit 1
fi
ss_check_stage "$log"
echo "secret-service: $(ss_expected_tests) daemon tests passed"
