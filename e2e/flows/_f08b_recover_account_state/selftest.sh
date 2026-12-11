#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free dry cases of the assertion functions of flow F08b (assertions.sh):
# <FLOW>-A<x>-dry-green runs a function on an input that must pass,
# <FLOW>-A<x>-dry-red on one that must be refused; further -dry-red-<why> cases
# are the near misses (a loose substring, a missing field, an empty capture). It
# runs in every e2e host step through e2e/flows/_m2_common/selftest.sh (DR1).
#
#   e2e/flows/_f08b_recover_account_state/selftest.sh     must exit 0
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=assertions.sh
. "$HERE/assertions.sh"

# shellcheck source=../_m2_common/helpers.sh
. "$HERE/../_m2_common/helpers.sh"

M1=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
M2=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
M3=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
PUB="published account-state=yes markers=2
marker=$M1
marker=$M2"
RESTORED="restored account-state=yes markers=2
marker=$M2
marker=$M1"
ERR="device-listed
restore-requested"

# A1: a device publishes its account state and a known set of history markers.
m2_dry F08b-A1-dry-green 0 f08b_a1_ok "$PUB" 2
m2_dry F08b-A1-dry-red 1 f08b_a1_ok "published account-state=no markers=2
marker=$M1
marker=$M2" 2
m2_dry F08b-A1-dry-red-marker-count 1 f08b_a1_ok "$PUB" 3
m2_dry F08b-A1-dry-red-marker-missing 1 f08b_a1_ok "published account-state=yes markers=2
marker=$M1" 2
m2_dry F08b-A1-dry-red-marker-twice 1 f08b_a1_ok "published account-state=yes markers=2
marker=$M1
marker=$M1" 2
m2_dry F08b-A1-dry-red-short-marker 1 f08b_a1_ok "published account-state=yes markers=2
marker=abcd
marker=$M2" 2
m2_dry F08b-A1-dry-red-no-summary 1 f08b_a1_ok "marker=$M1
marker=$M2" 2
m2_dry F08b-A1-dry-red-empty 1 f08b_a1_ok "" 2
m2_dry F08b-A1-dry-red-no-count 1 f08b_a1_ok "$PUB" ""

# A2: a new device recovers, its list is in first, then the restore returns the state and every marker.
m2_dry F08b-A2-dry-green 0 f08b_a2_ok "$PUB" "$RESTORED" "$ERR" 2 0
m2_dry F08b-A2-dry-red 1 f08b_a2_ok "$PUB" "restored account-state=yes markers=1
marker=$M1" "$ERR" 2 0
m2_dry F08b-A2-dry-red-list-after-request 1 f08b_a2_ok "$PUB" "$RESTORED" "restore-requested
device-listed" 2 0
m2_dry F08b-A2-dry-red-list-missing 1 f08b_a2_ok "$PUB" "$RESTORED" "restore-requested" 2 0
m2_dry F08b-A2-dry-red-other-marker 1 f08b_a2_ok "$PUB" "restored account-state=yes markers=2
marker=$M1
marker=$M3" "$ERR" 2 0
m2_dry F08b-A2-dry-red-state-missing 1 f08b_a2_ok "$PUB" "restored account-state=no markers=2
marker=$M1
marker=$M2" "$ERR" 2 0
m2_dry F08b-A2-dry-red-recover-failed 1 f08b_a2_ok "$PUB" "$RESTORED" "$ERR" 2 1
m2_dry F08b-A2-dry-red-empty-restore 1 f08b_a2_ok "$PUB" "" "$ERR" 2 0
m2_dry F08b-A2-dry-red-extra-marker 1 f08b_a2_ok "$PUB" "restored account-state=yes markers=2
marker=$M1
marker=$M2
marker=$M3" "$ERR" 2 0
m2_dry F08b-A2-dry-red-line-twice 1 f08b_a2_ok "$PUB" "$RESTORED" "device-listed
device-listed
restore-requested" 2 0

# A3: canary: no marker plaintext and no seed where a node can see.
SECRETS="MARKER-PLAINTEXT-ONE-0123
abcd-pefgh-ghijk-lmnop-qrstu"
LOGS="node started
listening on /ip4/172.18.0.2/tcp/4002
stored 2 objects"
m2_dry F08b-A3-dry-green 0 f08b_a3_ok "$LOGS" "$SECRETS"
m2_dry F08b-A3-dry-red 1 f08b_a3_ok "$LOGS
note MARKER-PLAINTEXT-ONE-0123 stored" "$SECRETS"
m2_dry F08b-A3-dry-red-seed-in-log 1 f08b_a3_ok "$LOGS
seed abcd-pefgh-ghijk-lmnop-qrstu" "$SECRETS"
m2_dry F08b-A3-dry-red-empty-capture 1 f08b_a3_ok "" "$SECRETS"
m2_dry F08b-A3-dry-red-no-secrets 1 f08b_a3_ok "$LOGS" ""
m2_dry F08b-A3-dry-red-secret-too-short 1 f08b_a3_ok "$LOGS" "abc"
m2_dry F08b-A3-dry-red-secret-inside-a-word 1 f08b_a3_ok "xxMARKER-PLAINTEXT-ONE-0123xx" "$SECRETS"

# A4: a revoked device is refused with the one answer DENIED; the active device gets the objects.
ACTIVE="history objects=2
object=$M1
object=$M2"
m2_dry F08b-A4-dry-green 0 f08b_a4_ok "error=DENIED" "$ACTIVE" 2
m2_dry F08b-A4-dry-red 1 f08b_a4_ok "$ACTIVE" "$ACTIVE" 2
m2_dry F08b-A4-dry-red-timeout 1 f08b_a4_ok "error=Timeout" "$ACTIVE" 2
m2_dry F08b-A4-dry-red-generic-error 1 f08b_a4_ok "error=INTERNAL" "$ACTIVE" 2
m2_dry F08b-A4-dry-red-silence 1 f08b_a4_ok "" "$ACTIVE" 2
m2_dry F08b-A4-dry-red-denied-and-more 1 f08b_a4_ok "error=DENIED
error=INTERNAL" "$ACTIVE" 2
m2_dry F08b-A4-dry-red-control-denied 1 f08b_a4_ok "error=DENIED" "error=DENIED" 2
m2_dry F08b-A4-dry-red-control-missing-object 1 f08b_a4_ok "error=DENIED" "history objects=2
object=$M1" 2
m2_dry F08b-A4-dry-red-lowercase 1 f08b_a4_ok "error=denied" "$ACTIVE" 2
m2_dry F08b-A4-dry-red-no-count 1 f08b_a4_ok "error=DENIED" "$ACTIVE" ""
m2_dry F08b-A4-dry-red-crash 1 f08b_a4_ok "thread 'main' panicked" "$ACTIVE" 2

# A5: the older-list attack: a node that held no list refuses with the same answer.
m2_dry F08b-A5-dry-green 0 f08b_a5_ok "error=DENIED" "device_lists_held=0"
m2_dry F08b-A5-dry-red 1 f08b_a5_ok "$ACTIVE" "device_lists_held=0"
m2_dry F08b-A5-dry-red-timeout 1 f08b_a5_ok "error=Timeout" "device_lists_held=0"
m2_dry F08b-A5-dry-red-generic-error 1 f08b_a5_ok "error=INTERNAL" "device_lists_held=0"
m2_dry F08b-A5-dry-red-node-held-a-list 1 f08b_a5_ok "error=DENIED" "device_lists_held=1"
m2_dry F08b-A5-dry-red-no-status 1 f08b_a5_ok "error=DENIED" ""
m2_dry F08b-A5-dry-red-silence 1 f08b_a5_ok "" "device_lists_held=0"
m2_dry F08b-A5-dry-red-counter-twice 1 f08b_a5_ok "error=DENIED" "device_lists_held=0
device_lists_held=0"
m2_dry F08b-A5-dry-red-counter-leading-zero 1 f08b_a5_ok "error=DENIED" "device_lists_held=00"
m2_dry F08b-A5-dry-red-denied-and-more 1 f08b_a5_ok "error=DENIED
$ACTIVE" "device_lists_held=0"

m2_dry_end
