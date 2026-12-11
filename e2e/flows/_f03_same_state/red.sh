#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F03: Enter another node of the same network and see the same state.
# Owning change: replication of identity records between the nodes of a network.
# This is the red test: it ends at a named assertion today.
#
#   E2E_M2_PREFIX=pigeon-m2-f03 E2E_IMAGE=pigeon-node:m2-e2e \
#   E2E_CLI_IMAGE=pigeon-cli:m2-e2e \
#   E2E_ARTIFACTS=<a folder outside the tree> \
#     bash e2e/flows/_f03_same_state/red.sh
#
# Exit 1 with `RED F03 <id>: <message>` as the last line of standard error at the
# first failing point (m2_red); exit 2 is a setup problem, never red.
#
# Commands and node options it assumes (the owning change may change the commands,
# never an assertion function or a dry case):
#   pigeon-cli fetch-records --profile <P> --node <ADDR> --network <HEX>   prints the
#         records the node serves for the account of the profile, three whole lines
#         `IdentityDoc <hex>`, `DeviceList <hex>`, `Profile <hex>`, the canonical bytes
#         as lower-case hex of even length (no command shows them today, so it is a
#         surface check)
#   pigeon-cli create-identity, receive (--card-out, --expect-stdin), send (--to):
#         existing commands; `receive --expect-stdin` prints `payload matches`
#   pub1 and pub2: nodes of the network "public" that take new identities (the options
#         of the F09 nodes); the client of alice uses pub1 only until A2 reads pub2.
#
# Test configuration: one random profile password; one random message of 24 characters;
# alice and bob live on one profile volume; the card of alice is on a share volume.
#
# First red point on today's tree: SURFACE-fetch-records (the CLI has no such command),
# found before any container starts. Not yet run, so the owning change may rewrite them:
# the topology start, the accounts and the message (A1), A2, A3 and the canary scan.
#
# Canaries: the test password, every form of the seeds of alice and bob, and the message
# plaintext, in every log, on every node disk and in the capture, after a planted-copy
# control for each.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; the topology hands them this run's prefix.
E2E_F01_PREFIX="${E2E_M2_PREFIX:-pigeon-m2-f03}"
export E2E_F01_PREFIX
# shellcheck source=../_m2_common/helpers.sh
. e2e/flows/_m2_common/helpers.sh
m2_load
# shellcheck source=flow.sh
. e2e/flows/_f03_same_state/flow.sh
m2_red_main F03 f03 e2e/flows/_f03_same_state
