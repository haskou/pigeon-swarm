#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F18: A client sees only the node ∩ identity intersection, with a notice of
# the unavailable networks.
# It needs Docker and the images of this tree.
#
#   E2E_F18_PREFIX=pigeon-f18 E2E_IMAGE=pigeon-node:e2e \
#   E2E_CLI_IMAGE=pigeon-cli:e2e \
#   E2E_ARTIFACTS=<a folder outside the tree> \
#     e2e/flows/f18_network_intersection/run.sh
#
# Exit code: 0 every assertion and check held, 1 a check failed (the last line of
# standard error is `RED F18 <id>: <message>` at the first failing assertion),
# 2 a setup problem.
#
# Commands and node options it uses:
#   pigeon-cli list-networks --profile <P> --node <ADDR>   prints the networks of
#         the identity at that node (the token below)
#   pigeon-cli join-network --profile <P> --node <ADDR> --network <HEX>
#         --member-file <FILE>   the identity enters a second network: its new
#         identity document is published at its node, and the file is for the owner
#         of a node of that network
#   pigeon-node network-member add --network <HEX> <FILE>   the owner of `both` lets
#         alice in with that file, beside the running node
#   pigeon-node --private-network <HEX>  (env PIGEON_PRIVATE_NETWORKS);
#         --private-listen <HEX>=<ADDR> (env PIGEON_PRIVATE_LISTEN), port 4002;
#         --private-peer <HEX>=<ADDR> (env PIGEON_PRIVATE_PEERS), the addresses of
#         priv1 and priv2 for `both`. The public network is "public" (7075626c6963),
#         the private one is 70726976617465. Topology: pub1..pub3 serve the public
#         network, `both`, priv1 and priv2 the private one too; alice is in both
#         networks, bob in the public one only.
#
# The key of the private network lies sealed in the data directory of its three nodes
# before they start, under a fixed operator key: both are the public test values of
# crates/crypto/tests/vectors/pnet_key_file.txt. Every other node draws its operator key.
#
# Output tokens (the assertion functions read them): one whole line per network on
# standard output of `list-networks`, starting at the first column:
#   network=<lower-case hex id> status=available
#   network=<lower-case hex id> status=not-available-from-this-node reach=<multiaddr>
# `reach=` is how to reach the network (client data: the invitation addresses and
# the nodes that the person named for that network, never taken from the node) and
# starts with `/`. A1 (both lines available), A2 (the public line available; the
# private one not-available-from-this-node with a reach value) and A3 (the public line
# available; the private id in no line, as a whole id) match whole lines, whole
# names and whole values; other lines are ignored, a malformed `network=` line or
# a network listed twice makes the list unusable. A4 reads `tcpdump -nn` lines of
# the capture of the run: no TCP packet between pub1, pub2 or pub3 and port 4002
# of priv1, priv2 or `both` (a pub to `both`:4002 packet is a leak), and, as its
# control, at least one between `both` and priv1 on port 4002, so an empty capture
# cannot pass.
#
# Test configuration: the private listen port is 4002; alice and bob use one random
# profile password; `both` may take 10 lists of alice to see the change of its owner,
# which it looks for once a second.
#
# Canaries: the test password, every form of the seed of alice and of bob, and the key
# of the private network (raw, hexadecimal and base64), which no container is given in
# the clear: in every log, in the capture and on the disk of the public-only nodes
# (pub1, pub2, pub3, the outsiders). Every set has its planted-copy control before the
# scan.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; this flow hands them its own prefix.
E2E_F01_PREFIX="${E2E_F18_PREFIX:-pigeon-f18}"
export E2E_F01_PREFIX
# shellcheck source=../_m2_common/helpers.sh
. e2e/flows/_m2_common/helpers.sh
m2_load
# shellcheck source=flow.sh
. e2e/flows/f18_network_intersection/flow.sh
m2_red_main F18 f18 e2e/flows/f18_network_intersection
