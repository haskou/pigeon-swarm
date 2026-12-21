#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# The shared runner of the SDK step of the flows (F06, F07, F29, F30, F31 of e2e/flows.yaml): the
# test runs with real accounts, real profiles (SQLCipher, Argon2id at the test cost) and a real
# `pigeon-node` process on the loopback address. F29 to F31 have no CLI step and their test is
# crates/libp2p-client/tests/it/<test-prefix>.rs; F06 and F07 are test binaries of their own
# (crates/libp2p-client/tests/<test-binary>.rs) and their run.sh runs its cli.sh after this step.
#
# Usage: e2e/harness/sdk_flow.sh <test-prefix> [<test-binary>]   (the flow's own run.sh calls it, from anywhere)
# Without <test-binary> the test is the module <test-prefix> of the `it` binary; with it, every test
# of that binary.
# It runs inside the ./dev container, so it needs Docker and nothing else: the test spawns the
# real `pigeon-node`, so the run builds that node first (`just node-prebuild`, docs/dev.md
# "Prebuilt node and the two passes") and hands the test its path, the same two steps `just test`
# takes.
# The run uses the nextest profile `e2e-sdk` (.config/nextest.toml), whose JUnit output holds the
# result of every test (name, pass, fail or timeout). It is copied beside the other artifacts of the
# flow, in $E2E_ARTIFACTS (default e2e/artifacts, the run directory of harness/run.sh and of the host
# step) as <test-prefix>.junit.xml, so a red run (exit 100) names its failing test and says whether it
# was a TIMEOUT even when the runner log is long or gone.
# Exit code: that of the test run.
set -eu

[ $# -eq 1 ] || [ $# -eq 2 ] || { echo "usage: sdk_flow.sh <test-prefix> [<test-binary>]" >&2; exit 2; }
ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
cd "$ROOT"
# the prefix and the binary are the flow folder's own names, so they can only be plain identifiers
for name in "$@"; do
    case $name in *[!a-z0-9_]* | '') echo "sdk_flow.sh: bad name: $name" >&2; exit 2 ;; esac
done
if [ $# -eq 2 ]; then filter="binary($2)"; else filter="binary(it) & test(/^$1::/)"; fi
# shellcheck disable=SC2016 # the script is the text of `sh -c`: its variables expand in the container
command='just node-prebuild && PIGEON_NODE_BIN="$CARGO_TARGET_DIR/prebuilt/pigeon-node" cargo nextest run --no-fail-fast --locked --profile e2e-sdk -p pigeon-libp2p-client -E "'$filter'"'
ART=${E2E_ARTIFACTS:-e2e/artifacts}
mkdir -p "$ART" || { echo "sdk_flow.sh: cannot make $ART" >&2; exit 2; }
# nextest writes the report under the workspace, so it is on the host too; a stale one is removed first
JUNIT=target/nextest/e2e-sdk/junit.xml
rm -f "$JUNIT"
rc=0
./dev sh -c "$command" || rc=$?
cp "$JUNIT" "$ART/$1.junit.xml" || echo "sdk_flow.sh: the run left no JUnit file" >&2
exit "$rc"
