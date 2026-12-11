#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F08b: A new device recovers the account state and the history markers from the seed.
# Owning change: recovery of the account state and history markers of a new device.
# This is the red test: it ends at a named assertion today.
#
#   E2E_M2_PREFIX=pigeon-m2-f08b E2E_IMAGE=pigeon-node:m2-e2e \
#   E2E_CLI_IMAGE=pigeon-cli:m2-e2e \
#   E2E_ARTIFACTS=<a folder outside the tree> \
#     bash e2e/flows/_f08b_recover_account_state/red.sh
#
# Exit 1 with `RED F08b <id>: <message>` as the last line of standard error at the
# first failing point (m2_red); exit 2 is a setup problem, never red.
#
# ADR rule per assertion: A1 and A2 rest on the recovery of ADR 0001 section 2.5.2 and the
# list-first recovery order (a new device is in the node's list before it asks for any
# object). A3 is the secrecy of history on a node (ADR 0035). A4 and A5 rest on the
# history synchronisation ADR, filed as
# docs/adr/0035-history-synchronisation.md: section 2.7.2 item 6, "every request that is not
# authorised is answered DENIED, the same whether or not the account, the device or any
# object is known", for a device key that is not the active holder of its id (A4); and
# section 2.7.4 item 4, "a node that holds no list fails closed and never authorises on a
# list a device offers; the older-list attack is answered by this rule" (A5). Both rules
# are rules, not residuals, so A5 is written.
#
# Commands it assumes (the owning change may change them, never an assertion function, a
# dry case or a token below):
#   pigeon-cli publish-state --profile <P> --node <ADDR> --network <HEX>   (the password
#         line, then one marker plaintext per line, on standard input)
#   pigeon-cli restore-state --profile <P> --node <ADDR> --network <HEX>
#   pigeon-cli request-history --profile <P> --node <ADDR> --network <HEX>
#         [--offer-held-list]   (the second form offers the DeviceList the device holds)
#   revoke-device and recover: existing commands. The recovered device is device 2.
# Surface each assertion reads (the field names are a note for the owning change):
#   A1 publish-state stdout: `published account-state=yes markers=<n>`, then one
#      `marker=<64 hex>` per marker.
#   A2 restore-state stdout: `restored account-state=yes markers=<n>`, then one
#      `marker=<64 hex>` per marker; its stderr, in order: `device-listed`,
#      `restore-requested`.
#   A3 the logs (docker logs) and the status file of every node.
#   A4 request-history stdout: `error=DENIED`, or `history objects=<n>` then one
#      `object=<64 hex>` per object.
#   A5 request-history stdout `error=DENIED`; the status file of pub3,
#      `device_lists_held=<n>` (decimal, no leading zero), 0 before the request.
# All tokens are whole lines. The dry-red cases of A4 and A5 include a timeout, a generic
# error, silence and a crash.
#
# Test configuration: 3 markers (the plaintext is the marker prefix of the run, a dash and
# the number), one random profile password. pub1 holds alice's list; pub2 serves the
# recovery; pub3 held no DeviceList of alice.
#
# First red point on today's tree: SURFACE-publish-state (the CLI has no such command),
# found before any container starts; then SURFACE-restore-state and
# SURFACE-request-history. Not yet run, so the owning change may rewrite them: the topology
# start, the account, A1 to A5 and the canary scan.
#
# Canaries: the test password, every form of the seed of alice and the marker plaintexts,
# in every log, on every node disk and in the capture, after a planted-copy control for
# each.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; the topology hands them this run's prefix.
E2E_F01_PREFIX="${E2E_M2_PREFIX:-pigeon-m2-f08b}"
export E2E_F01_PREFIX
# shellcheck source=../_m2_common/helpers.sh
. e2e/flows/_m2_common/helpers.sh
m2_load
# shellcheck source=flow.sh
. e2e/flows/_f08b_recover_account_state/flow.sh
m2_red_main F08b f08b e2e/flows/_f08b_recover_account_state
