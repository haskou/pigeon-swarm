#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F07 (e2e/flows.yaml, PS-809): an account revokes one of its own
# devices, the contacts stop accepting the revoked key, the remaining devices
# rotate their mailbox write keys, and the write key the revoked device holds
# is `DENIED` (spec sections 4.5.7 and 7.3), against real `pigeon-node` binaries
# on the loopback address. Real seeds, records, signatures, profiles (SQLCipher)
# and libsignal sessions, with the shortcuts the test lists at its head: (a)
# the account's records are copied between nodes until they replicate
# (the replication flows F22 and F28 are pending), (b) the clock of the profile
# environment is a manual clock moved past the deadline the product drew (ADR
# 0021 section 2.6.1), (c) the KDF cost of the test profiles is the test cost.
# The revocation is the product's `Profile::publish_device_revocation` and the
# rotation is the product's `run_due_rotations`; no write key is handed between
# devices.
# The test is crates/libp2p-client/tests/f07_revoke_device.rs (the flow is
# crates/libp2p-client/tests/f07_revoke_device/); in order it checks:
#
#   - the rotation runs only when the clock passes the deadline the product
#     drew (1 h to 48 h), probed one second either side;
#   - the control Put with the old write key is accepted before the rotation
#     and a Put signed with it is DENIED once a node holds version + 1;
#   - the contact holds the rotated grant (version + 1, the new key) and its
#     next Put is accepted;
#   - the contact refuses a message labelled with the revoked key and holds
#     one contact-device notice for it;
#   - the revoked device raises ThisDeviceRemoved, sends nothing and rotates
#     nothing; its intro queue is purged and its intro read and prekey batch
#     are refused from the commit of the revoking list, while its own mailbox
#     is still served;
#   - with three devices each remaining sibling holds the rotated grant of the
#     other and the revoked device none;
#   - every identity of the flow is a v2 identity, on envelope v2;
#   - the canary scan finds no byte of the old or the new private write key, a
#     mailbox key, the seed or the derived keys in the profile directories, the
#     node disks, the logs and the captured traffic, in eight spellings, and
#     finds every planted copy.
#
# Usage, from anywhere: e2e/flows/f07_revoke_device/run.sh
# It runs inside the ./dev container, so it needs Docker and nothing else: the
# test spawns the real `pigeon-node`, so the run builds that node first
# (`just node-prebuild`, docs/dev.md "Prebuilt node and the two passes") and
# hands the test its path, the same two steps `just test` takes.
# After the test it runs the CLI step of the flow, `f07_revoke_device/cli.sh`:
# the same flow through the real `pigeon-cli` against `pigeon-node` containers,
# which needs Docker on the host (and python3), so run this script from the host,
# not inside ./dev. The two run one after the other, whatever the first one did.
# Exit code: 0 the test and the CLI step passed, otherwise the exit code of the
# test run, or that of the CLI step when the test passed.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
sdk_rc=0
# shellcheck disable=SC2016 # the script is the text of `sh -c`: its variables expand in the container
sdk_command='just node-prebuild && PIGEON_NODE_BIN="$CARGO_TARGET_DIR/prebuilt/pigeon-node" cargo nextest run --no-fail-fast --locked -p pigeon-libp2p-client -E "binary(f07_revoke_device)"'
./dev sh -c "$sdk_command" || sdk_rc=$?
# The CLI step runs after the SDK test, whatever the test did, so one run shows both.
cli_rc=0
e2e/flows/f07_revoke_device/cli.sh || cli_rc=$?
echo "e2e: F07: SDK test exit $sdk_rc, CLI step exit $cli_rc" >&2
if [ "$sdk_rc" -ne 0 ]; then exit "$sdk_rc"; fi
exit "$cli_rc"
