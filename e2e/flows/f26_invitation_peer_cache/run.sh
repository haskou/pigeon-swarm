#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F26: A new node joins with only the addresses of an invitation (no public
# DHT, no mDNS); after a restart, it reconnects with only its peer cache.
# It needs Docker and the images of this tree; the Kademlia stand-in `dht` of the
# M2 topology runs, and no node is given its address.
#
#   E2E_F26_PREFIX=pigeon-f26 E2E_IMAGE=pigeon-node:e2e \
#   E2E_CLI_IMAGE=pigeon-cli:e2e \
#   E2E_ARTIFACTS=<a folder outside the tree> \
#     e2e/flows/f26_invitation_peer_cache/run.sh
#
# Exit code: 0 every assertion and check held, 1 a check failed (the last line of
# standard error is `RED F26 <id>: <message>` at the first failing assertion),
# 2 a setup problem.
#
# Commands and node options it uses:
#   pigeon-node invitation create --token --address <address> --out <file>
#                                            made by a one-off container of the node
#                                            image on the stopped pub1 (the node takes
#                                            the lock of its data directory)
#   pigeon-node --invitation-file <FILE>     (env PIGEON_INVITATION_FILE) the node
#                                            takes its first addresses from that file
#   The new and the fresh node get no PIGEON_PEERS, so no stand-in address; mDNS is
#   off (the nodes run on an internal Docker network and the node has no mDNS). The
#   network is an internal Docker network, so the addresses of its nodes are
#   private: the new node runs with --allow-internal-addresses.
#
# The node status file /data/node-status.txt has one line `authenticated_peers=<n>`,
# <n> being the number of peers whose handshake authenticated the PeerId, whose node
# proof verified and whose Identify signed record verified (decimal, no leading
# zero). A1, A2 (at least 1) and A3 (exactly 0) match the whole line, name and
# value, once; a loose substring, a second line, a missing field or a changed
# spelling does not pass. A4 reads the PeerId after `/p2p/` of the `LISTEN` line
# the node prints at start. A5 reads the capture: no packet at all between the
# stand-in and a node that was never given its address.
#
# Test configuration: the new node waits up to 60 s for a peer (F26_WAIT_SECS);
# the fresh control node is read after 20 s (F26_SETTLE_SECS); the inviter is pub1
# of the M2 topology; the stand-in `dht` is the bootstrap that is stopped for A2.
#
# Canaries: the flow creates no identity; its test password and test seed are
# random values of its own, looked for in every log, on every node disk and in the
# capture, after a planted-copy control (the scan proves the harness only).
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; this flow hands them its own prefix.
E2E_F01_PREFIX="${E2E_F26_PREFIX:-pigeon-f26}"
export E2E_F01_PREFIX
# shellcheck source=../_m2_common/helpers.sh
. e2e/flows/_m2_common/helpers.sh
m2_load
# shellcheck source=flow.sh
. e2e/flows/f26_invitation_peer_cache/flow.sh
m2_red_main F26 f26 e2e/flows/f26_invitation_peer_cache
