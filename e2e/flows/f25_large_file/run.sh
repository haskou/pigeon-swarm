#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F25: A large file (>=100 MB) is uploaded, replicated and downloaded from
# another node over the data plane; the relay counters confirm it did not go
# through the relay. It needs Docker and the images of this tree.
#
#   E2E_F25_PREFIX=pigeon-f25 E2E_IMAGE=pigeon-node:e2e \
#   E2E_CLI_IMAGE=pigeon-cli:e2e \
#   E2E_ARTIFACTS=<a folder outside the tree> \
#     e2e/flows/f25_large_file/run.sh
#
# Exit code: 0 every assertion and check held, 1 a check failed (the last line of
# standard error is `RED F25 <id>: <message>` at the first failing assertion),
# 2 a setup problem.
#
# Commands and node options it uses. The owner of a node runs the commands beside the
# running node, in its container:
#   pigeon-node object import <FILE>            the file holds ciphertext
#   pigeon-node object pull --peer <ADDR> <ROOT>   <ADDR> may be a /p2p-circuit address
#   pigeon-node --data-plane-store-cap <BYTES>  (env PIGEON_DATA_PLANE_STORE_CAP; twice the
#                                               file size here)
#   pigeon-node --relay-server, --member-forwarding <BOOL>   (env PIGEON_RELAY_SERVER,
#                                               PIGEON_MEMBER_FORWARDING)
#   pigeon-node --allow-internal-addresses      (env PIGEON_ALLOW_INTERNAL_ADDRESSES) for the
#                                               relays and for the nodes that dial them: every
#                                               address of a Docker network is an internal one
#
# Output tokens. The node status file /data/node-status.txt has whole lines `<name>=<n>`
# (decimal, no leading zero, at most 18 digits, cumulative since the node started), each once:
#   relay_bytes=<n>        bytes through a relayed connection on this node, either
#                          direction, as relay or as endpoint (A4, A5, A6, A7)
#   forwarded_bytes=<n>    bytes this node forwarded between two members (A6)
#   forwarding_refused=<n> data-plane requests refused because forwarding is off (A7)
# and the commands print whole lines:
#   uploaded object=<64 hex> bytes=<n>     (A1, `object import`)
#   pulled object=<64 hex> bytes=<n>       (A2, A3 and A6, `object pull`)
#   error=ObjectUnavailable                (A7, an `object pull` that ends without the object)
# Each function matches the whole name and the whole value, once. A4 to A7 compare the status
# before and after the window of the step. One block is 262144 bytes here; the relay bytes of
# A6 and A7 are those of the one round of hole punching before the forwarder is asked.
#
# Test configuration: the file is 104857600 bytes (100 MiB) of AES-128-CTR keystream (key
# 000102030405060708090a0b0c0d0e0f, zero nonce, over zero bytes), so its SHA-256 is a fixed
# value. The flow encrypts it with AES-256-CTR and a random key on the host; the nodes get only
# that ciphertext, and each copy of a node is decrypted on the host again. One transfer through a
# forwarder ends after 64 MiB, so the file needs two.
# Topology of A6 and A7: two extra Docker networks, `<prefix>-neta` and `<prefix>-netb`; a is on
# neta, b and c on netb, r on both with the relay and the forwarding; b (A6) and c (A7) pull the
# object that a stores.
#
# Canaries: the random key, and 32 bytes of the plain file at offset 33554432 (raw bytes and
# every text form of them; the scan runs in the C locale): in every log, on every node disk and in
# the capture, after a planted-copy control for each. The capture sidecar covers the flat network
# only, not the two networks of A6 and A7.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; this flow hands them its own prefix.
E2E_F01_PREFIX="${E2E_F25_PREFIX:-pigeon-f25}"
export E2E_F01_PREFIX
# shellcheck source=../_m2_common/helpers.sh
. e2e/flows/_m2_common/helpers.sh
m2_load
# shellcheck source=flow.sh
. e2e/flows/f25_large_file/flow.sh
m2_red_main F25 f25 e2e/flows/f25_large_file
