#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F25: A large file (>=100 MB) is uploaded, replicated and downloaded from
# another node over the data plane; the relay counters confirm it did not go
# through the relay.
# Owning changes: the data plane, the relay counters and member-node forwarding.
# This is the red test: it ends at a named assertion today.
#
#   E2E_M2_PREFIX=pigeon-m2-f25 E2E_IMAGE=pigeon-node:m2-e2e \
#   E2E_CLI_IMAGE=pigeon-cli:m2-e2e \
#   E2E_ARTIFACTS=<a folder outside the tree> \
#     bash e2e/flows/_f25_large_file/red.sh
#
# Exit 1 with `RED F25 <id>: <message>` as the last line of standard error at the
# first failing point (m2_red); exit 2 is a setup problem, never red.
#
# Commands and node options it assumes (the owning changes may change the commands,
# never an assertion function, a dry case or an output token below):
#   pigeon-cli upload   --profile <P> --node <ADDR> --file <PATH>
#   pigeon-cli download --profile <P> --node <ADDR> --object <ID> --out <PATH>
#   pigeon-node pull    --data-dir <DIR> --peer <ADDR> --object <ID>   (the operator's
#         explicit pull on the node host; <ADDR> may be a /p2p-circuit address)
#   pigeon-node signal  --data-dir <DIR> --via <RELAY ADDR> --to <ADDR>   (one relayed
#         signalling exchange, the control of A5)
#   pigeon-node --data-plane-store-cap <BYTES>   (env PIGEON_DATA_PLANE_STORE_CAP; the
#         flow sets twice the file size)
#   pigeon-node --relay-server, --member-forwarding <BOOL>   (env PIGEON_RELAY_SERVER,
#         PIGEON_MEMBER_FORWARDING; r runs both, A7 turns forwarding off)
#
# Output tokens no binary prints today (frozen with the assertion functions). The node
# status file /data/node-status.txt gets whole lines `<name>=<n>` (decimal, no leading
# zero, at most 18 digits, cumulative since the node started), each once:
#   relay_bytes=<n>        bytes through a relayed connection on this node, either
#                          direction, as relay or as endpoint (A4, A5, A6, A7)
#   forwarded_bytes=<n>    bytes this node forwarded between two members (A6)
#   forwarding_refused=<n> data-plane requests refused because forwarding is off, the
#                          data-plane refusal of a relay that carries no data (A7)
# and the commands print whole lines:
#   uploaded object=<64 hex> bytes=<n>     (A1, `upload`)
#   pulled object=<64 hex> bytes=<n>       (A2, `pull`)
#   error=ObjectUnavailable                (A7, a `pull` that ends without the object)
# Each function matches the whole name and the whole value, once; a name that only
# ends like a token, a longer value, a second line or another spelling does not pass.
# A4 to A7 compare the status before and after the window of the step. One block is
# 262144 bytes (256 KiB, the default block size of the data plane); the dry-red
# cases of A6 and A7 include a relay growth of exactly one block and of 90 percent of
# the file.
#
# Test configuration: the file is 104857600 bytes (100 MiB) of AES-128-CTR keystream
# (key 000102030405060708090a0b0c0d0e0f, zero nonce, over zero bytes), so its SHA-256
# is a fixed value; the canary sample is the 32 bytes at byte offset 33554432 (the
# first bytes are a94f0e87758513e6, no newline and no NUL byte; the flow checks it);
# the node store cap is twice the file; the small topology waits 15 s for its links.
# Topology of A6 and A7: two extra Docker networks, `<prefix>-neta` and `<prefix>-netb`;
# a is on neta, b and c on netb, r on both with the relay and the forwarding; b (A6)
# and c (A7) pull the object a stores.
#
# First red point on today's tree: SURFACE-upload (the CLI has no `upload`), found
# before any container starts. Then SURFACE-download, SURFACE-pull, SURFACE-signal,
# SURFACE-data-plane-store-cap, SURFACE-relay-server and SURFACE-member-forwarding.
# Then, in the run, SURFACE-relay_bytes (the status has no relay counter until the
# relay counters exist).
# Not yet run, so the owning changes may rewrite them: the topology start, alice, the
# generated file and its sample, A1, A2, A3, A4, A5, the small topology (A6, A7) and
# the canary scan.
#
# Canaries: the test password, every form of the seed of alice, and the 32-byte sample
# of the generated file at offset 33554432 (raw bytes and every text form of them; the
# scan runs in the C locale): in every log, on every node disk and in the capture,
# after a planted-copy control for each.
# The capture sidecar covers the flat M2 network only, not the two networks of A6/A7.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; the topology hands them this run's prefix.
E2E_F01_PREFIX="${E2E_M2_PREFIX:-pigeon-m2-f25}"
export E2E_F01_PREFIX
# shellcheck source=../_m2_common/helpers.sh
. e2e/flows/_m2_common/helpers.sh
m2_load
# shellcheck source=flow.sh
. e2e/flows/_f25_large_file/flow.sh
m2_red_main F25 f25 e2e/flows/_f25_large_file
