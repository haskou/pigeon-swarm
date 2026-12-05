#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F31 (e2e/flows.yaml): publish the handle in the three states (not published, full handle
# only, findable by name) and read what a lookup and a search find; a full name key refuses a
# third account.
# SDK level, no CLI step: the test is crates/libp2p-client/tests/it/f31_publish_handle_states.rs, with
# real accounts, real profiles (SQLCipher, Argon2id at the test cost) and a real `pigeon-node`
# process on the loopback address; every call is the owned `Handle`'s.
#
# Usage, from anywhere: e2e/flows/f31_publish_handle_states/run.sh
# It runs inside the ./dev container, so it needs Docker and nothing else: the test spawns the
# real `pigeon-node`, so the run builds that node first (`just node-prebuild`, docs/dev.md
# "Prebuilt node and the two passes") and hands the test its path, the same two steps `just test`
# takes.
# Exit code: that of the test run.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# shellcheck disable=SC2016 # the script is the text of `sh -c`: its variables expand in the container
command='just node-prebuild && PIGEON_NODE_BIN="$CARGO_TARGET_DIR/prebuilt/pigeon-node" cargo nextest run --no-fail-fast --locked -p pigeon-libp2p-client -E "binary(it) & test(/^f31_publish_handle_states::/)"'
exec ./dev sh -c "$command"
