#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F27: The nodes of a private network find each other through the derived
# rendezvous point; a node without the secret cannot enumerate them.
# Owning change: the rendezvous of a private network.
# This is the red test: it ends at a named assertion today.
#
#   E2E_M2_PREFIX=pigeon-m2-f27 E2E_IMAGE=pigeon-node:m2-e2e \
#   E2E_CLI_IMAGE=pigeon-cli:m2-e2e \
#   E2E_ARTIFACTS=<a folder outside the tree> \
#     bash e2e/flows/_f27_private_rendezvous/red.sh
#
# Exit 1 with `RED F27 <id>: <message>` as the last line of standard error at the
# first failing point (m2_red); exit 2 is a setup problem, never red.
#
# Commands and node options it assumes (the owning change may change the commands,
# never an assertion function, a dry case or an output token below):
#   pigeon-node --network-key-file <FILE>   (env PIGEON_NETWORK_KEY_FILE) the node
#                                           serves the private network of that key
#                                           and publishes and reads its rendezvous
#                                           records on the stand-in
#   pigeon-node --no-rendezvous-publish     (env PIGEON_NO_RENDEZVOUS_PUBLISH=true)
#                                           the node reads but publishes nothing
#   The three private nodes get only PIGEON_PEERS=<the stand-in>, never each
#   other's addresses; the outsider is a public node on the same stand-in.
#
# Output tokens no binary prints today (frozen with the assertion functions): the
# node status file /data/node-status.txt gets two whole lines, each once:
#   rendezvous_peers=<id>,<id>,...   PeerIds found through the rendezvous point of
#                                    the node's own private network (nothing after
#                                    `=` when none was found)
#   public_providers=<id>,<id>,...   PeerIds found as providers of the public
#                                    network on the same stand-in
# An id is 38 to 64 letters and digits, a list has no empty item. A1 (both other
# private ids in rendezvous_peers), A2 (the outsider: public_providers is not empty,
# which is the positive control; no private id in either list, the status or the
# logs, and no private address in the logs) and A3 (rendezvous_peers present and
# free of the others) match whole names, whole values and whole ids, never a loose
# substring. A2 counts only when its control holds in the same call.
#
# Test configuration: each private node may take up to 120 s to list the others
# (F27_WAIT_SECS); the outsider and the publication-off nodes are read after 60 s
# (F27_OFF_SECS); the private network key is 64 random hex characters.
#
# First red point on today's tree: SURFACE-network-key-file (the node cannot serve a
# private network), found before any container starts. Then
# SURFACE-no-rendezvous-publish. Not yet run, so the owning change may rewrite them:
# the topology start, the three members (A1), the outsider (A2), the three nodes with
# the publication off (A3) and the canary scan.
#
# Canaries: the test password and test seed (the flow creates no identity; they are
# random values of its own), and the private network secret: in every log, in the
# capture and on the outsider's disk, not on the members' disks, which hold it.
# Every set has its planted-copy control before the scan.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; the topology hands them this run's prefix.
E2E_F01_PREFIX="${E2E_M2_PREFIX:-pigeon-m2-f27}"
export E2E_F01_PREFIX
# shellcheck source=../_m2_common/helpers.sh
. e2e/flows/_m2_common/helpers.sh
m2_load
# shellcheck source=flow.sh
. e2e/flows/_f27_private_rendezvous/flow.sh
m2_red_main F27 f27 e2e/flows/_f27_private_rendezvous
