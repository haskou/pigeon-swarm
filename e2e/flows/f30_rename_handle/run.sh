#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F30 (e2e/flows.yaml): rename the handle. The old name is withdrawn, the new one published
# and a verified contact stays verified; a second rename inside 24 hours, a full name key and a
# reserved name are refused.
# SDK level, no CLI step: the test is crates/libp2p-client/tests/it/f30_rename_handle.rs, with real
# accounts, real profiles (SQLCipher, Argon2id at the test cost) and a real `pigeon-node` process
# on the loopback address; every call is the owned `Handle`'s.
#
# Usage, from anywhere: e2e/flows/f30_rename_handle/run.sh
# It runs inside the ./dev container, so it needs Docker and nothing else: the test spawns the
# real `pigeon-node`, so the run builds that node first (`just node-prebuild`, docs/dev.md
# "Prebuilt node and the two passes") and hands the test its path, the same two steps `just test`
# takes.
# Exit code: that of the test run.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# shellcheck disable=SC2016 # the script is the text of `sh -c`: its variables expand in the container
command='just node-prebuild && PIGEON_NODE_BIN="$CARGO_TARGET_DIR/prebuilt/pigeon-node" cargo nextest run --no-fail-fast --locked -p pigeon-libp2p-client -E "binary(it) & test(/^f30_rename_handle::/)"'
exec ./dev sh -c "$command"
