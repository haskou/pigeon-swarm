#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free dry cases of the assertion functions of flow F21 (assertions.sh):
# <FLOW>-A<x>-dry-green runs a function on an input that must pass,
# <FLOW>-A<x>-dry-red on one that must be refused; further -dry-red-<why> cases
# are the near misses (a loose substring, a missing field, an empty capture). It
# runs in every e2e host step through e2e/flows/_m2_common/selftest.sh (DR1).
#
#   e2e/flows/_f21_quota_full/selftest.sh     must exit 0
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=assertions.sh
. "$HERE/assertions.sh"

# shellcheck source=../_m2_common/helpers.sh
. "$HERE/../_m2_common/helpers.sh"

SIZE=1048576
ID1=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
ID2=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
FULL=/ip4/172.18.0.2/tcp/4002/p2p/12D3KooWFull
OTHER=/ip4/172.18.0.3/tcp/4002/p2p/12D3KooWOther
ST_FULL="quota_bytes=8388608
quota_used_bytes=7340032
quota_free_bytes=0
quota_warning_level=3"
ST_ROOM="quota_bytes=8388608
quota_used_bytes=1048576
quota_free_bytes=6291456
quota_warning_level=0"
QE="error=QUOTA_EXCEEDED"
INV="error=INVALID"

# A1: the full node answers a valid write QUOTA_EXCEEDED, an invalid-proof write the proof refusal.
m2_dry F21-A1-dry-green 0 f21_a1_ok "$QE" "$INV" "$ST_FULL" "$SIZE"
m2_dry F21-A1-dry-red 1 f21_a1_ok "$INV" "$INV" "$ST_FULL" "$SIZE"
m2_dry F21-A1-dry-red-bad-proof-gets-quota 1 f21_a1_ok "$QE" "$QE" "$ST_FULL" "$SIZE"
m2_dry F21-A1-dry-red-generic-error 1 f21_a1_ok "error=INTERNAL" "$INV" "$ST_FULL" "$SIZE"
m2_dry F21-A1-dry-red-silence 1 f21_a1_ok "" "$INV" "$ST_FULL" "$SIZE"
m2_dry F21-A1-dry-red-timeout 1 f21_a1_ok "timeout" "$INV" "$ST_FULL" "$SIZE"
m2_dry F21-A1-dry-red-node-not-full 1 f21_a1_ok "$QE" "$INV" "$ST_ROOM" "$SIZE"
m2_dry F21-A1-dry-red-two-lines 1 f21_a1_ok "$QE
$QE" "$INV" "$ST_FULL" "$SIZE"
m2_dry F21-A1-dry-red-suffix 1 f21_a1_ok "error=QUOTA_EXCEEDED_SOON" "$INV" "$ST_FULL" "$SIZE"
m2_dry F21-A1-dry-red-no-status 1 f21_a1_ok "$QE" "$INV" "" "$SIZE"
m2_dry F21-A1-dry-red-no-size 1 f21_a1_ok "$QE" "$INV" "$ST_FULL" ""
m2_dry F21-A1-dry-red-invalid-silent 1 f21_a1_ok "$QE" "" "$ST_FULL" "$SIZE"

# A2: the client retries on another node and succeeds.
RETRY="refused node=$FULL error=QUOTA_EXCEEDED
put object=$ID1 bytes=$SIZE node=$OTHER"
m2_dry F21-A2-dry-green 0 f21_a2_ok "$RETRY" "$FULL" "$OTHER" "$SIZE"
m2_dry F21-A2-dry-red 1 f21_a2_ok "refused node=$FULL error=QUOTA_EXCEEDED" "$FULL" "$OTHER" "$SIZE"
m2_dry F21-A2-dry-red-stored-on-the-full-node 1 f21_a2_ok "refused node=$FULL error=QUOTA_EXCEEDED
put object=$ID1 bytes=$SIZE node=$FULL" "$FULL" "$FULL" "$SIZE"
m2_dry F21-A2-dry-red-no-refusal 1 f21_a2_ok "put object=$ID1 bytes=$SIZE node=$OTHER" "$FULL" "$OTHER" "$SIZE"
m2_dry F21-A2-dry-red-wrong-size 1 f21_a2_ok "refused node=$FULL error=QUOTA_EXCEEDED
put object=$ID1 bytes=1 node=$OTHER" "$FULL" "$OTHER" "$SIZE"
m2_dry F21-A2-dry-red-refusal-by-other 1 f21_a2_ok "refused node=$OTHER error=QUOTA_EXCEEDED
put object=$ID1 bytes=$SIZE node=$OTHER" "$FULL" "$OTHER" "$SIZE"
m2_dry F21-A2-dry-red-short-id 1 f21_a2_ok "refused node=$FULL error=QUOTA_EXCEEDED
put object=abcd bytes=$SIZE node=$OTHER" "$FULL" "$OTHER" "$SIZE"
m2_dry F21-A2-dry-red-generic-refusal 1 f21_a2_ok "refused node=$FULL error=INTERNAL
put object=$ID1 bytes=$SIZE node=$OTHER" "$FULL" "$OTHER" "$SIZE"
m2_dry F21-A2-dry-red-empty 1 f21_a2_ok "" "$FULL" "$OTHER" "$SIZE"
m2_dry F21-A2-dry-red-empty-address 1 f21_a2_ok "$RETRY" "" "$OTHER" "$SIZE"

# A3: the full node still serves reads and nothing was evicted.
IDS="$ID1
$ID2"
READS="got object=$ID1 bytes=$SIZE
got object=$ID2 bytes=$SIZE"
ST_B="quota_used_bytes=7340032"
ST_A="quota_used_bytes=7340032"
m2_dry F21-A3-dry-green 0 f21_a3_ok "$IDS" "$SIZE" "$READS" "$ST_B" "$ST_A"
m2_dry F21-A3-dry-red 1 f21_a3_ok "$IDS" "$SIZE" "got object=$ID1 bytes=$SIZE" "$ST_B" "$ST_A"
m2_dry F21-A3-dry-red-evicted-bytes 1 f21_a3_ok "$IDS" "$SIZE" "$READS" "$ST_B" "quota_used_bytes=6291456"
m2_dry F21-A3-dry-red-short-read 1 f21_a3_ok "$IDS" "$SIZE" "got object=$ID1 bytes=$SIZE
got object=$ID2 bytes=1" "$ST_B" "$ST_A"
m2_dry F21-A3-dry-red-extra-read 1 f21_a3_ok "$ID1" "$SIZE" "$READS" "$ST_B" "$ST_A"
m2_dry F21-A3-dry-red-no-ids 1 f21_a3_ok "" "$SIZE" "$READS" "$ST_B" "$ST_A"
m2_dry F21-A3-dry-red-no-status 1 f21_a3_ok "$IDS" "$SIZE" "$READS" "" "$ST_A"
m2_dry F21-A3-dry-red-bad-id 1 f21_a3_ok "abc" "$SIZE" "got object=abc bytes=$SIZE" "$ST_B" "$ST_A"
m2_dry F21-A3-dry-red-read-error 1 f21_a3_ok "$IDS" "$SIZE" "error=NOT_FOUND" "$ST_B" "$ST_A"
m2_dry F21-A3-dry-green-more-used 0 f21_a3_ok "$IDS" "$SIZE" "$READS" "$ST_B" "quota_used_bytes=7340033"

# A4: the warnings show at the fractions of the test configuration.
OBS="fill=0 level=0
fill=12 level=0
fill=25 level=1
fill=37 level=1
fill=50 level=2
fill=62 level=2
fill=75 level=3
fill=87 level=3"
m2_dry F21-A4-dry-green 0 f21_a4_ok "25 50 75" "$OBS"
m2_dry F21-A4-dry-red 1 f21_a4_ok "25 50 75" "fill=0 level=0
fill=25 level=0
fill=50 level=2
fill=75 level=3"
m2_dry F21-A4-dry-red-level-too-early 1 f21_a4_ok "25 50 75" "$OBS
fill=12 level=1"
m2_dry F21-A4-dry-red-level-never-reached 1 f21_a4_ok "25 50 75" "fill=0 level=0
fill=25 level=1
fill=50 level=2"
m2_dry F21-A4-dry-red-no-observations 1 f21_a4_ok "25 50 75" ""
m2_dry F21-A4-dry-red-malformed 1 f21_a4_ok "25 50 75" "$OBS
fill=90 level=3 extra"
m2_dry F21-A4-dry-red-fractions-unordered 1 f21_a4_ok "50 25 75" "$OBS"
m2_dry F21-A4-dry-red-no-fractions 1 f21_a4_ok "" "$OBS"
m2_dry F21-A4-dry-red-level-above-3 1 f21_a4_ok "25 50 75" "$OBS
fill=99 level=4"
m2_dry F21-A4-dry-red-empty-level 1 f21_a4_ok "25 50 75" "$OBS
fill=99 level="

m2_dry_end
