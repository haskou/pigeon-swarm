#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F26: A new node joins with only the addresses of an invitation (no public
# DHT, no mDNS); after a restart, it reconnects with only its peer cache.
# Owning change: the peer cache and invitations of a node.
# This is the red test: it ends at a named assertion today.
#
#   E2E_M2_PREFIX=pigeon-m2-f26 E2E_IMAGE=pigeon-node:m2-e2e \
#   E2E_CLI_IMAGE=pigeon-cli:m2-e2e \
#   E2E_ARTIFACTS=<a folder outside the tree> \
#     bash e2e/flows/_f26_invitation_peer_cache/red.sh
#
# Exit 1 with `RED F26 <id>: <message>` as the last line of standard error at the
# first failing point (m2_red); exit 2 is a setup problem, never red.
#
# Commands and node options it assumes (the owning change may change the commands,
# never an assertion function, a dry case or an output token below):
#   pigeon-node invite --data-dir /data      prints one invitation on standard
#                                            output (the addresses of the node)
#   pigeon-node --invitation-file <FILE>     (env PIGEON_INVITATION_FILE) the node
#                                            takes its first addresses from that file
#   The new and the fresh node get no PIGEON_PEERS, so no stand-in address; mDNS is
#   off (the nodes run on an internal Docker network and the node has no mDNS).
#
# Output tokens no binary prints today (frozen with the assertion functions): the
# node status file /data/node-status.txt gets one line `authenticated_peers=<n>`,
# <n> being the number of peers whose handshake authenticated the PeerId and whose
# Identify record verified (decimal, no leading zero). A1, A2 (at least 1) and A3
# (exactly 0) match the whole line, name and value, once; a loose substring, a
# second line, a missing field or a changed spelling does not pass. A4 reads the
# PeerId after `/p2p/` of the `LISTEN` line the node prints at start.
#
# Test configuration: the new node waits up to 60 s for a peer (F26_WAIT_SECS);
# the fresh control node is read after 20 s (F26_SETTLE_SECS); the inviter is pub1
# of the M2 topology; the stand-in `dht` is the bootstrap that is stopped for A2.
#
# First red point on today's tree: SURFACE-invite (the node has no `invite`
# subcommand), found before any container starts. Then SURFACE-invitation-file.
# Not yet run, so the owning change may rewrite them: the topology start, the
# invitation made by pub1 and given on its own volume, A1, the stop of the stand-in
# and the restart on the same volume without invitation (A2, A4), the fresh control
# node (A3) and the canary scan.
#
# Canaries: the flow creates no identity; its test password and test seed are
# random values of its own, looked for in every log, on every node disk and in the
# capture, after a planted-copy control (the scan proves the harness only).
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; the topology hands them this run's prefix.
E2E_F01_PREFIX="${E2E_M2_PREFIX:-pigeon-m2-f26}"
export E2E_F01_PREFIX
# shellcheck source=../_m2_common/helpers.sh
. e2e/flows/_m2_common/helpers.sh
m2_load
# shellcheck source=flow.sh
. e2e/flows/_f26_invitation_peer_cache/flow.sh
m2_red_main F26 f26 e2e/flows/_f26_invitation_peer_cache
