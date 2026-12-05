#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# The shared runner of the SDK-level flows (F29, F30, F31 of e2e/flows.yaml): no CLI step, the
# test is crates/libp2p-client/tests/it/<test-prefix>.rs, with real accounts, real profiles
# (SQLCipher, Argon2id at the test cost) and a real `pigeon-node` process on the loopback address.
#
# Usage: e2e/harness/sdk_flow.sh <test-prefix>   (the flow's own run.sh calls it, from anywhere)
# It runs inside the ./dev container, so it needs Docker and nothing else: the test spawns the
# real `pigeon-node`, so the run builds that node first (`just node-prebuild`, docs/dev.md
# "Prebuilt node and the two passes") and hands the test its path, the same two steps `just test`
# takes.
# Exit code: that of the test run.
set -eu

[ $# -eq 1 ] || { echo "usage: sdk_flow.sh <test-prefix>" >&2; exit 2; }
ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
cd "$ROOT"
# the prefix is the flow folder's own name, so it can only be a plain identifier
case $1 in *[!a-z0-9_]* | '') echo "sdk_flow.sh: bad test prefix: $1" >&2; exit 2 ;; esac
# shellcheck disable=SC2016 # the script is the text of `sh -c`: its variables expand in the container
command='just node-prebuild && PIGEON_NODE_BIN="$CARGO_TARGET_DIR/prebuilt/pigeon-node" cargo nextest run --no-fail-fast --locked -p pigeon-libp2p-client -E "binary(it) & test(/^'$1'::/)"'
exec ./dev sh -c "$command"
