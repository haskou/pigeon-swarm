#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F19: Propagation between networks by the client.
# Owning change: propagation of identity records and the seal between networks by the client.
# This is the red test: it ends at a named assertion today.
#
#   E2E_M2_PREFIX=pigeon-m2-f19 E2E_IMAGE=pigeon-node:m2-e2e \
#   E2E_CLI_IMAGE=pigeon-cli:m2-e2e \
#   E2E_ARTIFACTS=<a folder outside the tree> \
#     bash e2e/flows/_f19_client_propagation/red.sh
#
# Exit 1 with `RED F19 <id>: <message>` as the last line of standard error at the
# first failing point (m2_red); exit 2 is a setup problem, never red.
#
# Networks and nodes on the M2 topology: network X is "public" (7075626c6963), served
# by pub1, pub2 and both; network Y is "other" (6f74686572), served by pub3, which the
# flow starts again with PIGEON_PRIVATE_NETWORKS=<Y> and the options of the F09 nodes. No
# node is configured to bridge X and Y: no PIGEON_BRIDGE... variable is set (deny by
# default). alice is an identity in X and Y; bob is the reader, a second
# account that fetches alice's records without being a device of hers.
#
# Commands it assumes (the owning change may change the commands, never an assertion
# function, a dry case or a token below):
#   pigeon-cli fetch-records --profile <P> [--account <ID>] --node <ADDR> --network <HEX>
#   pigeon-cli join-network --profile <P> --node <ADDR> --network <HEX>
#   pigeon-cli seal-account --profile <P> --node <ADDR> --network <HEX>   (the CLI seal
#         command; ADR 0022 section 2.7)
#   pigeon-cli resend --profile <P> --node <ADDR> --network <HEX>   (the "connect and do
#         nothing else" action of A2 and A5: a device that connects runs the compare and
#         publish of the SDK connect step)
#   create-identity and recover: existing commands (the second device of alice is the
#         recovery of her seed on a second profile).
# Tokens (whole lines): `fetch-records` prints IdentityDoc <hex>, DeviceList <hex> (or
# `DeviceList empty` for a sealed account), DeviceList-version <n>, Seal <hex> (or
# `Seal none`) and Seal-verified yes|no; any command that talks to a node of a network
# prints `connected network=<hex id>` on standard error; the seal command prints
# `sealed account=<64 hex>` on standard output. A line is matched whole, once; hex is
# lower-case of even length; the version is decimal without a leading zero.
#
# Test configuration: one random profile password; the second device is the recovery of
# alice's seed on alice2.db; the Y node is read by bob through a share volume of cards.
#
# First red point on today's tree: SURFACE-fetch-records (the CLI has no such command),
# found before any container starts. Then SURFACE-join-network and SURFACE-seal-account.
# Not yet run, so the owning change may rewrite them: the topology start and pub3 as the
# node of Y, the accounts, A1 to A6 and the canary scan. Spec 4.7 item 4 (the UI shows
# the propagation status) is a later UI change and is not part of F19.
#
# Canaries: the test password and every form of the seeds of alice and bob, in every
# log, on every node disk and in the capture, after a planted-copy control for each.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; the topology hands them this run's prefix.
E2E_F01_PREFIX="${E2E_M2_PREFIX:-pigeon-m2-f19}"
export E2E_F01_PREFIX
# shellcheck source=../_m2_common/helpers.sh
. e2e/flows/_m2_common/helpers.sh
m2_load
# shellcheck source=flow.sh
. e2e/flows/_f19_client_propagation/flow.sh
m2_red_main F19 f19 e2e/flows/_f19_client_propagation
