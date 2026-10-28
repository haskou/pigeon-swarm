#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F08, identity part (docs/flows.yaml, PS-026): a new device recovers an
# existing account from its seed, against the real `pigeon-node` binary on the
# loopback address, with real seeds, records, signatures and profiles. The cases
# are the tests of crates/sdk/tests/recovery.rs:
#
#   - the second device is listed in DeviceList v2 under id 2 and publishes its
#     bundle and one-time prekeys, and both devices resolve as peers;
#   - a seed with a typo finds no IdentityDoc: the command is refused and no
#     profile file is created;
#   - STALE: a list published meanwhile is joined and the new list is signed
#     above the node's floor;
#   - a device that takes the chosen id meanwhile ends the recovery;
#   - the id of a revoked device is taken again and its key stays revoked;
#   - a path that holds a profile is refused before anything is published;
#   - a node that holds the IdentityDoc and no DeviceList is refused
#     (DeviceListMissing): no profile is made and nothing is published;
#   - failures before the node stores the list remove the profile (the path is
#     free for a retry); failures after it keep the profile (a retry on the path
#     is refused with AlreadyExists).
#
# The account state and the history (the other half of F08) are PS-684.
#
# Usage, from anywhere: e2e/flows/f08_recover_identity/run.sh
# It runs inside the ./dev container, so it needs Docker and nothing else.
# Exit code: 0 all cases passed, otherwise the exit code of the test run.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
exec ./dev cargo nextest run --no-fail-fast --locked -p pigeon-sdk --test recovery
