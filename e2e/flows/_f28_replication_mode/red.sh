#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F28: A swarm switches between full and k replication with hysteresis and loses
# nothing on the way.
# Owning change: the replication modes (full and k) with hysteresis.
# This is the red test: it ends at a named assertion today.
#
#   E2E_M2_PREFIX=pigeon-m2-f28 E2E_IMAGE=pigeon-node:m2-e2e \
#   E2E_CLI_IMAGE=pigeon-cli:m2-e2e \
#   E2E_ARTIFACTS=<a folder outside the tree> \
#     bash e2e/flows/_f28_replication_mode/red.sh
#
# Exit 1 with `RED F28 <id>: <message>` as the last line of standard error at the
# first failing point (m2_red); exit 2 is a setup problem, never red.
#
# ADR rule per assertion: the design of the two modes (the hysteresis of
# 1.25 T and 0.75 T, nothing deleted before k copies) and the swarm placement, capacity
# and loss ADR, filed as docs/adr/0033-swarm-placement-capacity-and-loss.md
# (docs/adr/0028 is another ADR), rule (f) section 2.7 "Smoothing of N". A1: at N at most
# T the mode is full and every node holds every object; A2: past 1.25 T the nodes switch
# to k mode (no dwell toward k) and keep k confirmed copies; A3: no delete before k
# copies are confirmed; A4: the switch to full only after the smoothed N stayed under
# 0.75 T for the dwell; A5: nothing is lost across both switches.
#
# Commands and node options it assumes (the owning change may change them, never an
# assertion function, a dry case or a token below):
#   pigeon-cli put-object --profile <P> --node <ADDR> --network <HEX> --bytes <n>
#         --print-digest
#   pigeon-cli get-object --profile <P> --node <ADDR> --network <HEX> --object <ID>
#         --print-digest
#   pigeon-cli copies --profile <P> --node <ADDR> --network <HEX> --object <ID>
#   pigeon-node --replication-threshold <T>, --replication-k <k>, --mode-dwell-seconds
#         <s>, --repair-grace-seconds <s> (PIGEON_REPLICATION_THRESHOLD,
#         PIGEON_REPLICATION_K, PIGEON_MODE_DWELL_SECONDS, PIGEON_REPAIR_GRACE_SECONDS)
# Surface each assertion reads (the field names are a note for the owning change):
#   A1, A2, A4 status file `mode=full|k` and `objects_held=<n>` of each node.
#   A2 `pigeon-cli copies` prints `object=<64 hex> copies=<n>` (confirmed copies).
#   A3 status file lines `deleted object=<64 hex> confirmed=<n>`, one per delete, with
#      the copies confirmed when the node deleted.
#   A5 put-object and get-object with --print-digest print `object=<64 hex>
#      sha256=<64 hex>`.
# All tokens are whole lines, numbers are decimal with no leading zero.
#
# Test configuration (values of the test, not of the spec): T = 3 and k = 2, so N = 4 is
# above 1.25 T and N = 2 is below 0.75 T; dwell 30 s; repair grace 20 s; 4 objects of
# 4096 bytes; at most 120 s wait per step. Order: pub1, pub2, pub3 serve, `both` is
# stopped (N = 3); `both` starts (N = 4); `both` stops, then pub3 stops (N = 2). pub1 and
# pub2 are never stopped.
#
# First red point on today's tree: SURFACE-put-object (the CLI has no such command), found
# before any container starts; then SURFACE-get-object, SURFACE-copies and the four node
# options. Not yet run, so the owning change may rewrite them: the topology start, the
# restart of the four nodes with the test options, the writes, the growth and shrinking,
# A1 to A5 and the canary scan.
#
# Canaries: the test password, every form of the seed of alice and the message of the
# run, in every log, on every node disk and in the capture, after a planted-copy control
# for each.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; the topology hands them this run's prefix.
E2E_F01_PREFIX="${E2E_M2_PREFIX:-pigeon-m2-f28}"
export E2E_F01_PREFIX
# shellcheck source=../_m2_common/helpers.sh
. e2e/flows/_m2_common/helpers.sh
m2_load
# shellcheck source=flow.sh
. e2e/flows/_f28_replication_mode/flow.sh
m2_red_main F28 f28 e2e/flows/_f28_replication_mode
