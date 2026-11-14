#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F06 (docs/flows.yaml, PS-698): link a second device to an account by QR
# code with confirmation of the safety number, on the public network, with two
# real devices, against three real `pigeon-node` binaries on the loopback
# address. Real seeds, records, signatures, profiles (SQLCipher, Argon2id at its
# production cost) and libsignal sessions, with three shortcuts the test lists
# at its head: (a) the account's records are copied between nodes until they
# replicate (PS-032); (b) a mailbox write key is handed between devices until
# a contact puts with the grant it received (PS-503, with PS-438); (c) the
# first message to a device is composed from the core primitives until the SDK
# has a call for it (PS-438).
# The test is crates/sdk/tests/f06_link_device.rs; in order it checks:
#
#   - the invitation of the new device on a node and its text code (the QR);
#   - the existing device reads the code as scanned, confirms the safety number
#     (the new device shows the same one) and provisions the seed, the records and the write grant of its mailbox;
#   - the new device confirms the safety number and sends its one reply;
#   - the existing device, through the profile inbox (rule A1: the linking
#     handler first), lists the new key in DeviceList v2 and stores the grants;
#   - the new device sees the listing, activates a profile with the real
#     in-memory drafter and publishes its bundle and one-time prekeys;
#   - a contact and the new device exchange a first message each, sealed from
#     the bundle the other side fetched from a node and opened through the
#     profile inbox (the new device from its stored account);
#   - the new device restarts: every handle on the profile is dropped and the
#     real pigeon-cli `receive` runs as another process with the password
#     alone (no seed on its standard input); the card it writes names the same
#     account and mailbox, and a message from the contact arrives.
#
# The web run of F06 stays with F24 (PS-056).
#
# Usage, from anywhere: e2e/flows/f06_link_device/run.sh
# It runs inside the ./dev container, so it needs Docker and nothing else.
# Exit code: 0 the flow passed, otherwise the exit code of the test run.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
exec ./dev cargo nextest run --no-fail-fast --locked -p pigeon-sdk -E 'binary(f06_link_device)'
