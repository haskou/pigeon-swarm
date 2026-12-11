#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F18: A client sees only the node ∩ identity intersection, with a notice of
# the unavailable networks.
# Owning change: the networks a node offers to a client (the intersection with its own).
# This is the red test: it ends at a named assertion today.
#
#   E2E_M2_PREFIX=pigeon-m2-f18 E2E_IMAGE=pigeon-node:m2-e2e \
#   E2E_CLI_IMAGE=pigeon-cli:m2-e2e \
#   E2E_ARTIFACTS=<a folder outside the tree> \
#     bash e2e/flows/_f18_network_intersection/red.sh
#
# Exit 1 with `RED F18 <id>: <message>` as the last line of standard error at the
# first failing point (m2_red); exit 2 is a setup problem, never red.
#
# Commands and node options it assumes (the owning change may change the commands,
# never an assertion function, a dry case or an output token below):
#   pigeon-cli list-networks --profile <P> --node <ADDR>   prints the networks of
#         the identity at that node (the token below)
#   pigeon-cli join-network --profile <P> --node <ADDR> --network <HEX>
#         the identity enters a second network through a node of it
#   pigeon-node --network-key-file <FILE>  (env PIGEON_NETWORK_KEY_FILE) the key of
#         the private network; --private-listen <ADDR> (env PIGEON_PRIVATE_LISTEN)
#         its own listen address, port 4002; PIGEON_PRIVATE_PEERS the first
#         private peer. The public network is "public" (7075626c6963), the private
#         one is 70726976617465. Topology: pub1..pub3 serve the public network,
#         `both` both, priv1 and priv2 the private one (they are started again
#         with the key by the flow); alice is in both networks, bob in the public
#         one only.
#
# Output tokens no binary prints today (frozen with the assertion functions): one
# whole line per network on standard output of `list-networks`, starting at the
# first column:
#   network=<lower-case hex id> status=available
#   network=<lower-case hex id> status=not-available-from-this-node reach=<multiaddr>
# `reach=` is how to reach the network (client data: the invitation addresses and
# peer cache of that network, never taken from the node) and starts with `/`. A1
# (both lines available), A2 (the public line available; the private one
# not-available-from-this-node with a reach value) and A3 (the public line
# available; the private id in no line, as a whole id) match whole lines, whole
# names and whole values; other lines are ignored, a malformed `network=` line or
# a network listed twice makes the list unusable. A4 reads `tcpdump -nn` lines of
# the capture of the run: no TCP packet between pub1, pub2 or pub3 and port 4002
# of priv1, priv2 or `both` (a pub to `both`:4002 packet is a leak), and, as its
# control, at least one between `both` and priv1 on port 4002, so an empty capture
# cannot pass.
#
# Test configuration: the private listen port is 4002; the private network key is 64
# random hex characters; alice and bob use one random profile password.
#
# First red point on today's tree: SURFACE-list-networks (the CLI has no such
# command), found before any container starts. Then SURFACE-join-network,
# SURFACE-network-key-file and SURFACE-private-listen. Not yet run, so the owning
# change may rewrite them: the topology start, the private nodes started again with
# the key, the two accounts and the join, A1, A2, A3, the capture check A4 and the
# canary scan.
#
# Canaries: the test password, every form of the seed of alice and of bob, and the
# private network secret: in every log, in the capture and on the disk of the
# public-only nodes (pub1, pub2, pub3, the outsiders), not on the disks of both,
# priv1 and priv2, which hold it. Every set has its planted-copy control before the
# scan.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; the topology hands them this run's prefix.
E2E_F01_PREFIX="${E2E_M2_PREFIX:-pigeon-m2-f18}"
export E2E_F01_PREFIX
# shellcheck source=../_m2_common/helpers.sh
. e2e/flows/_m2_common/helpers.sh
m2_load
# shellcheck source=flow.sh
. e2e/flows/_f18_network_intersection/flow.sh
m2_red_main F18 f18 e2e/flows/_f18_network_intersection
