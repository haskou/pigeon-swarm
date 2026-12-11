#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F22a: When a holder disappears, the swarm repairs the object after the grace.
# Owning change: repair of a swarm after the grace.
# This is the red test: it ends at a named assertion today.
#
#   E2E_M2_PREFIX=pigeon-m2-f22a E2E_IMAGE=pigeon-node:m2-e2e \
#   E2E_CLI_IMAGE=pigeon-cli:m2-e2e \
#   E2E_ARTIFACTS=<a folder outside the tree> \
#     bash e2e/flows/_f22a_swarm_repair/red.sh
#
# Exit 1 with `RED F22a <id>: <message>` as the last line of standard error at the
# first failing point (m2_red); exit 2 is a setup problem, never red.
#
# ADR rule per assertion: the swarm placement, capacity and loss ADR, filed as
# docs/adr/0033-swarm-placement-capacity-and-loss.md (docs/adr/0028 is another ADR).
# A1 and A3: rule (f), section 2.7: "repair runs in k mode: swarm members re-replicate an
# object that has fewer than k live copies onto the next nodes of the responsible set
# after the grace of the holder's absence"; A2: "a reboot or an outage shorter than the
# grace triggers nothing"; A4: rule (e), section 2.6: a read returns a live copy, and
# only a read that finds none returns the typed ObjectUnavailable.
#
# Commands and node options it assumes (the owning change may change them, never an
# assertion function, a dry case or a token below):
#   pigeon-cli put-object --profile <P> --node <ADDR> --network <HEX> --bytes <n>
#   pigeon-cli get-object --profile <P> --node <ADDR> --network <HEX> --object <ID>
#   pigeon-cli copies --profile <P> --node <ADDR> --network <HEX> --object <ID>
#   pigeon-node --replication-threshold <T>, --replication-k <k>, --repair-grace-seconds
#         <s> (PIGEON_REPLICATION_THRESHOLD, PIGEON_REPLICATION_K,
#         PIGEON_REPAIR_GRACE_SECONDS)
# Surface each assertion reads (the field names are a note for the owning change):
#   A1, A2, A3 `pigeon-cli copies` prints `object=<64 hex> copies=<n>` and one
#      `holder=<addr>` line per live holder; A2 and A3 also read the status file of each
#      remaining node, `repair_copies_made=<n>` (cumulative copies made by a repair).
#   A4 `pigeon-cli get-object` prints `got object=<64 hex> bytes=<n>`, or
#      `error=ObjectUnavailable`.
# All tokens are whole lines, numbers are decimal with no leading zero.
#
# Test configuration (values of the test, not of the spec): T = 2 and k = 3, so the four
# nodes of the swarm (pub1, pub2, pub3, both) are above 1.25 T and in k mode; repair
# grace 40 s; the read inside the grace is 10 s after the stop; at most 90 s wait for the
# copies. pub1 is the node the client reads through and is never stopped; the stopped
# holder is the first of pub2, pub3 and both that holds a copy.
#
# First red point on today's tree: SURFACE-put-object (the CLI has no such command), found
# before any container starts; then SURFACE-get-object, SURFACE-copies,
# SURFACE-replication-threshold, SURFACE-replication-k and SURFACE-repair-grace-seconds.
# Not yet run, so the owning change may rewrite them: the topology start, the restart of the
# four nodes with the test options, the write, the stop, A1 to A4 and the canary scan.
#
# Canaries: the test password, every form of the seed of alice and the message of the
# run, in every log, on every node disk and in the capture, after a planted-copy control
# for each.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; the topology hands them this run's prefix.
E2E_F01_PREFIX="${E2E_M2_PREFIX:-pigeon-m2-f22a}"
export E2E_F01_PREFIX
# shellcheck source=../_m2_common/helpers.sh
. e2e/flows/_m2_common/helpers.sh
m2_load
# shellcheck source=flow.sh
. e2e/flows/_f22a_swarm_repair/flow.sh
m2_red_main F22a f22a e2e/flows/_f22a_swarm_repair
