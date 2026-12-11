#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F22b: Every holder of an object is lost: clients detect it and recover what they hold.
# Owning change: the recovery of what a client holds after every holder of an object is lost.
# This is the red test: it ends at a named assertion today.
#
#   E2E_M2_PREFIX=pigeon-m2-f22b E2E_IMAGE=pigeon-node:m2-e2e \
#   E2E_CLI_IMAGE=pigeon-cli:m2-e2e \
#   E2E_ARTIFACTS=<a folder outside the tree> \
#     bash e2e/flows/_f22b_mass_loss/red.sh
#
# Exit 1 with `RED F22b <id>: <message>` as the last line of standard error at the
# first failing point (m2_red); exit 2 is a setup problem, never red.
#
# ADR rule per assertion: the swarm placement, capacity and loss ADR, filed as
# docs/adr/0033-swarm-placement-capacity-and-loss.md (docs/adr/0028 is another ADR).
# ML1 and ML3: rule (e), section 2.6: "a read that finds no live copy returns the typed
# error ObjectUnavailable (never a string, never lost): it carries the object key and the
# number of holders asked and nothing else"; a node never declares an object lost, only
# unavailable. ML2a: the durable outbox of docs/adr/0021-mailbox-write-permission.md
# section 2.6.2: a text whose copy a node took and that was lost is sealed again once (the
# same message id, a new blob), shown once by the receiver, and the sender ends
# Acknowledged. ML2b: rule (e), the row "History object": a device that holds the data
# re-encrypts it under a new object id; the old object id stays unavailable.
#
# Commands and node options it assumes (the owning change may change them, never an
# assertion function, a dry case or a token below):
#   pigeon-cli put-object --profile <P> --node <ADDR> --network <HEX> --bytes <n>
#   pigeon-cli get-object --profile <P> --node <ADDR> --network <HEX> --object <ID>
#   pigeon-cli copies --profile <P> --node <ADDR> --network <HEX> --object <ID>
#   pigeon-cli republish --profile <P> --node <ADDR> --network <HEX> --object <ID>
#   pigeon-cli outbox-state --profile <P> --node <ADDR> --network <HEX>
#   pigeon-cli resend --reseal-wait-seconds <s>   (resend exists; the option is new: it sets
#         the validated wait-before-a-re-seal field of the outbox settings and cannot go
#         below its floor of 1 hour)
#   pigeon-cli create-identity, receive (--card-out, --expect-stdin), send (--to):
#         existing commands; receive also prints one `received message=<id>` line per
#         message it shows
#   pigeon-node --replication-threshold <T>, --replication-k <k>, --repair-grace-seconds
#         <s> (PIGEON_REPLICATION_THRESHOLD, PIGEON_REPLICATION_K,
#         PIGEON_REPAIR_GRACE_SECONDS)
#   host commands: docker, timeout, date, awk, sed, grep, sort
# Surface each assertion reads (the field names are a note for the owning change; all
# tokens are whole lines, numbers are decimal with no leading zero):
#   ML1 `pigeon-cli get-object` prints `got object=<64 hex> bytes=<n>`, or the one line
#      `error=ObjectUnavailable object=<64 hex> holders_asked=<n>`; `pigeon-cli copies`
#      prints `object=<64 hex> copies=<n>` and one `holder=<addr>` line per live holder
#   ML3 the same read through each live node, one answer line per node
#   ML2b `pigeon-cli republish` prints `republished old=<64 hex> new=<64 hex>`
#   ML2a `pigeon-cli outbox-state` prints one line per message,
#      `message=<32 hex> state=<name> object=<64 hex>`, with the state
#      AwaitingAcknowledgement while a node's copy awaits the acknowledgement and
#      Acknowledged after it; the outbox holds no blob or digest of such a copy, so the
#      object key is one the client derives (from the session or device address, not
#      stored in the record); `pigeon-cli copies` on that key prints, after the object
#      line, one `blob_sha256=<64 hex>` line: the SHA-256 of the blob a node stores for
#      it, read from the node, before the stop and again after the re-seal
#
# Test configuration (values of the test, not of the spec): T = 2 and k = 2, so the four
# nodes of the swarm (pub1, pub2, pub3, both) are above 1.25 T and in k mode with two
# holders per object; repair grace 7200 s (longer than the run, so no repair copy is made
# between the two stops); read deadline 15 s, and a read that has not ended after 60 s is
# killed; wait before the re-seal 3600 s, the floor of its validated range (the flow waits
# that long; the owning change may use the manual clock of the profile instead); at most
# 90 s wait for the copies. The reader of an
# event is the first of the four nodes that does not hold the object of the event; the
# stopped nodes are the holders of that object and no other node.
#
# First red point on today's tree: SURFACE-put-object (the CLI has no such command),
# found before any container starts; then SURFACE-get-object, SURFACE-copies,
# SURFACE-outbox-state, SURFACE-republish, SURFACE-replication-threshold,
# SURFACE-replication-k and SURFACE-repair-grace-seconds. Not yet run, so the owning
# change may rewrite them: the topology start, the restart of the four nodes with the test
# options, the write, the two stops, ML1, ML3, ML2b, ML2a and the canary scan.
#
# Canaries: the test password, every form of the seeds of alice and bob and the message of
# the run, in every log, on every node disk and in the capture, after a planted-copy
# control for each.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; the topology hands them this run's prefix.
E2E_F01_PREFIX="${E2E_M2_PREFIX:-pigeon-m2-f22b}"
export E2E_F01_PREFIX
# shellcheck source=../_m2_common/helpers.sh
. e2e/flows/_m2_common/helpers.sh
m2_load
# shellcheck source=flow.sh
. e2e/flows/_f22b_mass_loss/flow.sh
m2_red_main F22b f22b e2e/flows/_f22b_mass_loss
