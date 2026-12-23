#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# The shared runner of the SDK step of the flows (F06, F07, F29, F30, F31 and F34 of
# e2e/flows.yaml): the test runs with real accounts, real profiles (SQLCipher, Argon2id at the test
# cost) and a real `pigeon-node` process on the loopback address. F29 to F31 have no CLI step and
# their test is crates/libp2p-client/tests/it/<test-prefix>.rs; F06 and F07 are test binaries of their
# own (crates/libp2p-client/tests/<test-binary>.rs) and their run.sh runs its cli.sh after this step.
#
# Usage: e2e/harness/sdk_flow.sh <test-prefix> [<test-binary>]   (the flow's own run.sh calls it, from anywhere)
#        e2e/harness/sdk_flow.sh --client <test-binary>
# Without <test-binary> the test is the module <test-prefix> of the `it` binary; with it, every test
# of that binary. With `--client` the tests are the `#[ignore]` tests of that binary of `pigeon-client`
# (apps/client/tests): they spawn no node, so this script starts one and hands them its address in
# the file named by `PIGEON_CLIENT_NODE_FILE`.
# The test files (profiles, databases, the node of `--client`) are written on the tmpfs of ./dev, `/tmp-tests`
# (docs/dev.md "./dev"), not on the container disk, so no test file waits for an fsync to a disk. The build
# of the node before them stays on the disk.
# It runs inside the ./dev container, so it needs Docker and nothing else: the test spawns the
# real `pigeon-node` (or, with `--client`, this script does), so the run builds that node first
# (`just node-prebuild`, docs/dev.md "Prebuilt node and the two passes") and hands the test its
# path, the same two steps `just test` takes.
# The run uses the nextest profile `e2e-sdk` (.config/nextest.toml), whose JUnit output holds the
# result of every test (name, pass, fail or timeout). It is copied beside the other artifacts of the
# flow, in $E2E_ARTIFACTS (default e2e/artifacts, the run directory of harness/run.sh and of the host
# step) as <test-prefix>.junit.xml (the name of the test binary with `--client`), so a red run
# (exit 100) names its failing test and says whether it
# was a TIMEOUT even when the runner log is long or gone.
# Exit code: that of the test run.

set -eu

usage() { echo "usage: sdk_flow.sh <test-prefix> [<test-binary>] | --client <test-binary>" >&2; exit 2; }
ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
cd "$ROOT"
client=
if [ "${1:-}" = --client ]; then client=1; shift; [ $# -eq 1 ] || usage; else [ $# -eq 1 ] || [ $# -eq 2 ] || usage; fi
# the prefix and the binary are the flow folder's own names, so they can only be plain identifiers
for name in "$@"; do
    case $name in *[!a-z0-9_]* | '') echo "sdk_flow.sh: bad name: $name" >&2; exit 2 ;; esac
done
package=pigeon-libp2p-client
if [ -n "$client" ]; then package=pigeon-client; filter="binary($1)"
elif [ $# -eq 2 ]; then filter="binary($2)"; else filter="binary(it) & test(/^$1::/)"; fi
# The body of `sh -c` in the container: $1 package, $2 filter, $3 `1` (--client) or empty.
# The node takes the flags of `NodeProcess::busy_identities_and_mailboxes` (crates/libp2p-client/tests/support/node_process.rs)
# with 64 identities and room for 64 mailboxes: the tests make more than 32 accounts, which the 10 and 16 of
# the test helper would refuse. Every test connects from the one loopback prefix, and an `open` node
# gives one source prefix the share min(max, max(8, max / divisor)) (ADR 0021 section 2.3.1), so the
# node takes 128 mailboxes with divisor 2: a share of 64. The first message to a person takes an
# introduction ticket, of which a node gives one source prefix 20 at once and 100 an hour by default, fewer
# than the tests take in their two minutes, so the node gives 100 at once and 1000 an hour. `public` is 7075626c6963 in hexadecimal. Its operator key file is made by
# `pigeon-node operator-key create` in a private directory outside the data directory, and on its
# first start the node grinds the proof of work of its key (ADR 0034 section 2.4) before it listens,
# so the wait for its address is 180 s, as in e2e/flows/_m2_common/topology.sh.
# shellcheck disable=SC2016 # the script is the text of `sh -c`: its variables expand in the container
command='
just node-prebuild || exit
export PIGEON_NODE_BIN="$CARGO_TARGET_DIR/prebuilt/pigeon-node"
[ -d /tmp-tests ] || { echo "sdk_flow.sh: /tmp-tests (the tmpfs of ./dev) is missing" >&2; exit 1; }
export TMPDIR=/tmp-tests
ignored=
if [ -n "$3" ]; then
    # two tests at a time: the node keeps its default of 2 concurrent publishes per source prefix, and every test
    # connects from the one loopback prefix; two tests can hold 16 connections at once, the default incoming cap per
    # prefix, so the cap is raised to 32 (the IPv6 /48 cap must be at least as high)
    ignored="--run-ignored only --test-threads 2"
    data=$(mktemp -d); keys=$(mktemp -d); log=$(mktemp); PIGEON_CLIENT_NODE_FILE=$(mktemp); export PIGEON_CLIENT_NODE_FILE
    "$PIGEON_NODE_BIN" --data-dir "$keys/no-data-here" --operator-key-file "$keys/operator-key" operator-key create >"$log" 2>&1 \
        || { echo "sdk_flow.sh: operator-key create failed:" >&2; cat "$log" >&2; exit 1; }
    NO_COLOR=1 RUST_LOG=warn "$PIGEON_NODE_BIN" --listen /ip4/127.0.0.1/tcp/0 --data-dir "$data" \
        --operator-key-file "$keys/operator-key" \
        --mailbox-admission open --max-mailboxes 128 --mailbox-prefix-divisor 2 --allow-new-identities --max-identities 64 --served-network 7075626c6963 \
        --intro-prefix-burst 100 --intro-prefix-per-hour 1000 \
        --requests-per-second 200 --request-burst 200 --max-incoming-per-prefix 32 --max-incoming-per-ipv6-48 32 \
        >"$log" 2>&1 &
    node=$!
    # the node says where it listens once its proof of work is ready; the test reads the address from the file
    for _ in $(seq 180); do
        grep -m1 "^LISTEN .*127[.]0[.]0[.]1.*/tcp/" "$log" | cut -d" " -f2 >"$PIGEON_CLIENT_NODE_FILE"
        [ -s "$PIGEON_CLIENT_NODE_FILE" ] && break
        kill -0 "$node" 2>/dev/null || break
        sleep 1
    done
    [ -s "$PIGEON_CLIENT_NODE_FILE" ] || { echo "sdk_flow.sh: the node did not report a loopback address:" >&2; cat "$log" >&2; kill "$node" 2>/dev/null; exit 1; }
fi
code=0
cargo nextest run --no-fail-fast --locked --profile e2e-sdk -p "$1" -E "$2" $ignored || code=$?
[ -z "$3" ] || { kill "$node"; wait "$node" || true; }
exit $code'
ART=${E2E_ARTIFACTS:-e2e/artifacts}
mkdir -p "$ART" || { echo "sdk_flow.sh: cannot make $ART" >&2; exit 2; }
# nextest writes the report under the workspace, so it is on the host too; a stale one is removed first
JUNIT=target/nextest/e2e-sdk/junit.xml
rm -f "$JUNIT"
rc=0
./dev sh -c "$command" sdk_flow "$package" "$filter" "$client" || rc=$?
cp "$JUNIT" "$ART/$1.junit.xml" || echo "sdk_flow.sh: the run left no JUnit file" >&2
exit "$rc"
