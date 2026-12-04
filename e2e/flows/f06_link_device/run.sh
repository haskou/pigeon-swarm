#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F06 (e2e/flows.yaml): link a second device to an account by QR
# code with confirmation of the safety number, on the public network, with two
# real devices, against three real `pigeon-node` binaries on the loopback
# address. Real seeds, records, signatures, profiles (SQLCipher, Argon2id at its
# production cost) and libsignal sessions, with the one shortcut the test lists
# at its head: (a) the account's records are copied between nodes until they
# replicate (the replication flows F22 and F28 are pending). No write key is
# handed between devices and no message is composed from the core primitives:
# every message goes through the product's `Messenger`.
# The test is crates/libp2p-client/tests/f06_link_device.rs; in order it checks:
#
#   - the invitation of the new device on a node and its text code (the QR);
#   - the existing device reads the code as scanned, confirms the safety number
#     (the new device shows the same one) and provisions the seed, the records and the write grant of its mailbox;
#   - the new device confirms the safety number and sends its one reply;
#   - the existing device, through the profile inbox (rule A1: the linking
#     handler first), lists the new key in DeviceList v2 and stores the grants;
#   - the new device sees the listing, activates a profile with the real
#     in-memory drafter and publishes its bundle and one-time prekeys;
#   - a contact sends the account's card a first message through the intro
#     queues of both devices (no grant exists), the new device accepts the
#     contact and its grant reaches the contact, the contact's second message
#     goes by Put to the new device, which granted its mailbox, and by the intro
#     queue to the existing device, and the new device stores the grant that
#     message carries and answers by Put into the mailbox the contact granted
#     (it sends with the records it kept at activation); the new device also
#     stores the sender as a contact;
#   - the new device restarts: every handle on the profile is dropped and the
#     real pigeon-cli `receive` runs as another process with the password
#     alone (no seed on its standard input); the card it writes names the same
#     account and mailbox, and a message from the contact arrives through the
#     product's `Messenger::send` and the intro queue of the device.
#
# The web run of F06 stays with F24.
#
# Usage, from anywhere: e2e/flows/f06_link_device/run.sh
# It runs inside the ./dev container, so it needs Docker and nothing else: the
# test spawns the real `pigeon-node`, so the run builds that node first
# (`just node-prebuild`, docs/dev.md "Prebuilt node and the two passes") and
# hands the test its path, the same two steps `just test` takes.
# After the test it runs the CLI step of the flow, `f06_link_device/cli.sh`:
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
sdk_command='just node-prebuild && PIGEON_NODE_BIN="$CARGO_TARGET_DIR/prebuilt/pigeon-node" cargo nextest run --no-fail-fast --locked -p pigeon-libp2p-client -E "binary(f06_link_device)"'
./dev sh -c "$sdk_command" || sdk_rc=$?
# The CLI step runs after the SDK test, whatever the test did, so one run shows both.
cli_rc=0
e2e/flows/f06_link_device/cli.sh || cli_rc=$?
echo "e2e: F06: SDK test exit $sdk_rc, CLI step exit $cli_rc" >&2
if [ "$sdk_rc" -ne 0 ]; then exit "$sdk_rc"; fi
exit "$cli_rc"
