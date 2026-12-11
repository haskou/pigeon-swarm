#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F20: Propagation by bridge node; with the bridge disabled, nothing propagates.
# Owning change: the bridge node, one pair of networks, and the seal propagation by bridge.
# This is the red test: it ends at a named assertion today.
#
#   E2E_M2_PREFIX=pigeon-m2-f20 E2E_IMAGE=pigeon-node:m2-e2e \
#   E2E_CLI_IMAGE=pigeon-cli:m2-e2e \
#   E2E_ARTIFACTS=<a folder outside the tree> \
#     bash e2e/flows/_f20_bridge_propagation/red.sh
#
# Exit 1 with `RED F20 <id>: <message>` as the last line of standard error at the
# first failing point (m2_red); exit 2 is a setup problem, never red.
#
# Networks and nodes on the M2 topology: network X is "public" (7075626c6963), served
# by pub1 and pub2; network Y is "other" (6f74686572), served by pub3, which the flow
# starts again with PIGEON_SERVED_NETWORKS=<Y> (the options of the F09 nodes). The
# bridge is `both`, started again with PIGEON_SERVED_NETWORKS=<X>,<Y>: in phase 1 with
# PIGEON_BRIDGE_PAIR=<X>,<Y> (the node option --bridge-pair: one pair of
# networks, deny by default), in phase 2 with no PIGEON_BRIDGE variable. pub3 is the
# node of Y other than the bridge.
#
# How the client is kept from every node of Y: after the setup, in which ann, sue and
# dee each join Y once through pub3, every command of a client that publishes or seals
# names a node of X only, and its standard error must hold no line
# `connected network=<Y>`. bob only reads: it fetches the records of an account with
# --account and never is a device of it.
#
# Accounts: ann (X and Y: A1 and A4), xo (only in X: A2), sue (X and Y, sealed in
# phase 1: A5), dee (X and Y, sealed in phase 2: A6), bob (the reader). A3 control: bob
# writes a message to ann's card, so X stores an encrypted object.
#
# Commands it assumes (the owning change may change the commands, never an assertion
# function, a dry case or a token below):
#   pigeon-cli fetch-records --profile <P> [--account <ID>] --node <ADDR> --network <HEX>
#   pigeon-cli join-network --profile <P> --node <ADDR> --network <HEX>
#   pigeon-cli seal-account --profile <P> --node <ADDR> --network <HEX>   (the CLI seal
#         command)
#   pigeon-node --bridge-pair <X>,<Y> (PIGEON_BRIDGE_PAIR)
#   create-identity, recover, receive and send: existing commands.
# Tokens (whole lines): fetch-records prints IdentityDoc <hex>, DeviceList <hex> (or
# `DeviceList empty` for a sealed account), DeviceList-version <n>, Seal <hex> (or
# `Seal none`), Seal-verified yes|no, or the single line `not-found` for an account the
# node holds nothing of; a command that talks to a node of a network prints
# `connected network=<hex id>` on standard error; the seal command prints
# `sealed account=<64 hex>` on standard output; /data/node-status.txt of a node holds
# `encrypted_objects=<n>` (decimal, no leading zero), the count of mailbox blobs,
# history objects and other encrypted objects the node stores.
#
# Test configuration: propagation wait 90 s (F20_PROPAGATE_SECONDS), quiet wait of a
# negative assertion 30 s (F20_QUIET_SECONDS); one random profile password. The order of
# the assertions is A1, A2, A3, A5 (phase 1), then A4 and A6 (phase 2).
#
# First red point on today's tree: SURFACE-fetch-records (the CLI has no such command),
# found before any container starts; then SURFACE-join-network, SURFACE-seal-account and
# SURFACE-bridge-pair. Not yet run, so the owning change may rewrite them: the topology
# start and the restarts of pub3 and the bridge, the accounts, the joins, A1 to A6 and
# the canary scan.
#
# Canaries: the test password and every form of the seeds of ann (and of the other
# accounts), in every log, on every node disk and in the capture, after a planted-copy
# control for each.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; the topology hands them this run's prefix.
E2E_F01_PREFIX="${E2E_M2_PREFIX:-pigeon-m2-f20}"
export E2E_F01_PREFIX
# shellcheck source=../_m2_common/helpers.sh
. e2e/flows/_m2_common/helpers.sh
m2_load
# shellcheck source=flow.sh
. e2e/flows/_f20_bridge_propagation/flow.sh
m2_red_main F20 f20 e2e/flows/_f20_bridge_propagation
