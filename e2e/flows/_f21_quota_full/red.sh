#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F21: A full node answers QUOTA_EXCEEDED and the client uses another node.
# Owning change: the quota of a node (QUOTA_EXCEEDED, no eviction, warnings).
# This is the red test: it ends at a named assertion today.
#
#   E2E_M2_PREFIX=pigeon-m2-f21 E2E_IMAGE=pigeon-node:m2-e2e \
#   E2E_CLI_IMAGE=pigeon-cli:m2-e2e \
#   E2E_ARTIFACTS=<a folder outside the tree> \
#     bash e2e/flows/_f21_quota_full/red.sh
#
# Exit 1 with `RED F21 <id>: <message>` as the last line of standard error at the
# first failing point (m2_red); exit 2 is a setup problem, never red.
#
# ADR rule per assertion: all four rest on rule (d) of
# docs/adr/0033-swarm-placement-capacity-and-loss.md section 2.5 (at quota), the swarm
# placement, capacity and loss ADR (docs/adr/0028 is another ADR). A1: "at
# quota the node answers QUOTA_EXCEEDED (ADR 0014 error 7) to a write", the code coming
# only after the proof (ADR 0021 section 2.0; how-it-works 6.3), so a write with an
# invalid proof gets the proof refusal; A2: "with the hint 'try other nodes'"; A3: "it
# never evicts ... keeps serving reads"; A4: "warnings at three fractions of quota ... in
# the node status file".
#
# Commands and node options it assumes (the owning change may change them, never an
# assertion function, a dry case or a token below):
#   pigeon-cli put-object --profile <P> --node <ADDR> [--node <ADDR2>] --network <HEX>
#         --bytes <n> [--invalid-proof]    (the message of the run is the first line of
#         the object; with two --node options the client tries them in order)
#   pigeon-cli get-object --profile <P> --node <ADDR> --network <HEX> --object <ID>
#   pigeon-node --quota-bytes <n> (PIGEON_QUOTA_BYTES), --quota-warnings <a,b,c>
#         (PIGEON_QUOTA_WARNINGS, percent)
# Surface each assertion reads (the field names are a note for the owning change):
#   A1 standard output of put-object: `error=QUOTA_EXCEEDED` for a valid write and
#      `error=INVALID` for an invalid proof, each as the only line; node-status.txt
#      `quota_free_bytes=<n>` (the room a write may use), smaller than the object.
#   A2 standard output of put-object with two nodes: `refused node=<addr>
#      error=QUOTA_EXCEEDED` then `put object=<64 hex> bytes=<n> node=<addr>`.
#   A3 get-object prints `got object=<64 hex> bytes=<n>`; node-status.txt
#      `quota_used_bytes=<n>` before and after.
#   A4 node-status.txt `quota_used_bytes=<n>` and `quota_warning_level=<0..3>`, the
#      number of warning fractions the fill has reached (a fraction counts at the
#      fill equal to it).
# All tokens are whole lines, `<name>=<n>` in decimal with no leading zero.
#
# Test configuration (values of the test, not of the spec): quota 8 MiB (8388608),
# objects of 1 MiB (1048576), warning fractions 25, 50 and 75 percent, at most 12 writes
# to find the full point. The assertions hold the rule, never a production number.
#
# First red point on today's tree: SURFACE-put-object (the CLI has no such command),
# found before any container starts; then SURFACE-get-object, SURFACE-quota-bytes,
# SURFACE-quota-warnings. Not yet run, so the owning change may rewrite them: the topology
# start, pub1 started again with the quota, the fill loop, A1 to A4 and the canary scan.
#
# Canaries: the test password, every form of the seed of alice and the message of the
# run, in every log, on every node disk and in the capture, after a planted-copy control
# for each.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; the topology hands them this run's prefix.
E2E_F01_PREFIX="${E2E_M2_PREFIX:-pigeon-m2-f21}"
export E2E_F01_PREFIX
# shellcheck source=../_m2_common/helpers.sh
. e2e/flows/_m2_common/helpers.sh
m2_load
# shellcheck source=flow.sh
. e2e/flows/_f21_quota_full/flow.sh
m2_red_main F21 f21 e2e/flows/_f21_quota_full
