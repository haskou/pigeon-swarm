#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F02: A node refuses to create the identity; it is created on another node
# and then enters the first one.
# Owning change: the owner switch for new identities and the identity limit of a node.
# This is the red test: it ends at a named assertion today.
#
#   E2E_M2_PREFIX=pigeon-m2-f02 E2E_IMAGE=pigeon-node:m2-e2e \
#   E2E_CLI_IMAGE=pigeon-cli:m2-e2e \
#   E2E_ARTIFACTS=<a folder outside the tree> \
#     bash e2e/flows/_f02_refused_then_enter/red.sh
#
# Exit 1 with `RED F02 <id>: <message>` as the last line of standard error at the
# first failing point (m2_red); exit 2 is a setup problem, never red.
#
# Commands and node options it assumes: all exist today, so the run reaches a real
# assertion (the owning change may change the commands, never an assertion function or
# a dry case).
#   pigeon-node with no `--allow-new-identities` (priv1 of the M2 topology: the owner
#         switch is off, the default of the node); it refuses every first IdentityDoc
#         with REGISTRATION_CLOSED (crates/node/src/directory/answer.rs)
#   pigeon-node --allow-new-identities --max-identities 4 --served-network <public>
#         (pub1; the options of the F09 nodes)
#   pigeon-cli create-identity --profile <P> --node <ADDR> --network 7075626c6963
#   pigeon-cli recover --profile <P> --node <ADDR> --one-time-prekeys 5   (the client
#         enters a node of the network with the seed of its identity: it finds the
#         IdentityDoc and the DeviceList there)
# The texts matched are the CLI's own: standard output `account-id <64 hex>` and
# `device-id <n>`; standard error `Account found on the node: <64 hex>`; the typed
# refusal is named `RegistrationClosed` in the error (the Debug name of
# REGISTRATION_CLOSED, as F01 reads `NetworkNotListed`). Each is matched as a whole
# word or a whole line.
#
# Which node is which: priv1 (closed, takes the first attempt and the later entry) and
# pub1 (open, takes the identity). The rule that a replicated identity is not counted
# against max_identities is proven by the per-rule node tests of the owner switch, not by this flow.
#
# Test configuration: one random profile password; the profile files are refused.db,
# alice.db and entered.db on one profile volume.
#
# First red point on today's tree: RED F02 A3 (the client cannot enter priv1: it holds
# no record of the identity, the recovery there finds no account). A1 and A2 hold on
# today's tree. Not yet run, so the owning change may rewrite them: nothing before A3 is
# unrun; the canary scan is.
#
# Canaries: the test password and every form of the two seeds shown (the refused
# attempt and the identity), in every log, on every node disk and in the capture, after
# a planted-copy control for each.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; the topology hands them this run's prefix.
E2E_F01_PREFIX="${E2E_M2_PREFIX:-pigeon-m2-f02}"
export E2E_F01_PREFIX
# shellcheck source=../_m2_common/helpers.sh
. e2e/flows/_m2_common/helpers.sh
m2_load
# shellcheck source=flow.sh
. e2e/flows/_f02_refused_then_enter/flow.sh
m2_red_main F02 f02 e2e/flows/_f02_refused_then_enter
