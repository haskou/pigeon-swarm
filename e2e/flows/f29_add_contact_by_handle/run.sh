#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F29 (e2e/flows.yaml): add a contact by full handle. The handle is found by its full
# suffix, the contact is added from the entry, the safety number is equal on both sides and a
# wrong number does not verify; a handle that is not published, mistyped or withdrawn finds
# nothing.
# SDK level, no CLI step: the test is crates/libp2p-client/tests/it/f29_add_contact_by_handle.rs, with
# real accounts, real profiles (SQLCipher, Argon2id at the test cost) and a real `pigeon-node`
# process on the loopback address; every call is the owned `Handle`'s.
#
# Usage, from anywhere: e2e/flows/f29_add_contact_by_handle/run.sh
# It runs inside the ./dev container, so it needs Docker and nothing else: the test spawns the
# real `pigeon-node`, so the run builds that node first (`just node-prebuild`, docs/dev.md
# "Prebuilt node and the two passes") and hands the test its path, the same two steps `just test`
# takes.
# Exit code: that of the test run.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# shellcheck disable=SC2016 # the script is the text of `sh -c`: its variables expand in the container
command='just node-prebuild && PIGEON_NODE_BIN="$CARGO_TARGET_DIR/prebuilt/pigeon-node" cargo nextest run --no-fail-fast --locked -p pigeon-libp2p-client -E "binary(it) & test(/^f29_add_contact_by_handle::/)"'
exec ./dev sh -c "$command"
