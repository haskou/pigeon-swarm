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
#   - a recovery that never sent a DeviceList request removes its profile (the
#     path is free for a retry); one that ended after a request may have left
#     the device keeps the profile with the unconfirmed mark, which refuses the
#     identity until the listing is settled (a retry on the path is refused with
#     AlreadyExists);
#   - the kept profile is settled by the gated finish (a served list confirms
#     it, a missing one is listed again above the kept version, a key another
#     device took is revoked), by the gated give-up (the profile is removed only
#     after a served list shows the key revoked) or by the resume, which cannot
#     undo a give-up whose revoking list never reached the node; a profile that
#     no recovery made is never removed by them; a wrong password signs nothing
#     (tests/recovery/finish.rs).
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
