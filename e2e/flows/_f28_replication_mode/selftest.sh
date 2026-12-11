#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free dry cases of the assertion functions of flow F28 (assertions.sh):
# <FLOW>-A<x>-dry-green runs a function on an input that must pass,
# <FLOW>-A<x>-dry-red on one that must be refused; further -dry-red-<why> cases
# are the near misses (a loose substring, a missing field, an empty capture). It
# runs in every e2e host step through e2e/flows/_m2_common/selftest.sh (DR1).
#
#   e2e/flows/_f28_replication_mode/selftest.sh     must exit 0
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=assertions.sh
. "$HERE/assertions.sh"

# shellcheck source=../_m2_common/helpers.sh
. "$HERE/../_m2_common/helpers.sh"

ID1=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
ID2=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
SH1=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
SH2=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb

# A1: with N at most T every node holds every object (T = 3, N = 3, two objects).
FULL3="node=pub1 mode=full objects_held=2
node=pub2 mode=full objects_held=2
node=pub3 mode=full objects_held=2"
m2_dry F28-A1-dry-green 0 f28_a1_ok "$FULL3" 2 3 3
m2_dry F28-A1-dry-red 1 f28_a1_ok "node=pub1 mode=full objects_held=2
node=pub2 mode=full objects_held=1
node=pub3 mode=full objects_held=2" 2 3 3
m2_dry F28-A1-dry-red-k-mode 1 f28_a1_ok "node=pub1 mode=k objects_held=2
node=pub2 mode=full objects_held=2
node=pub3 mode=full objects_held=2" 2 3 3
m2_dry F28-A1-dry-red-node-missing 1 f28_a1_ok "node=pub1 mode=full objects_held=2
node=pub2 mode=full objects_held=2" 2 3 3
m2_dry F28-A1-dry-red-above-t 1 f28_a1_ok "$FULL3
node=both mode=full objects_held=2" 2 4 3
m2_dry F28-A1-dry-red-empty 1 f28_a1_ok "" 2 3 3
m2_dry F28-A1-dry-red-node-twice 1 f28_a1_ok "$FULL3
node=pub3 mode=full objects_held=2" 2 3 3
m2_dry F28-A1-dry-red-no-objects-written 1 f28_a1_ok "$FULL3" "" 3 3
m2_dry F28-A1-dry-red-mode-suffix 1 f28_a1_ok "node=pub1 mode=full-ish objects_held=2
node=pub2 mode=full objects_held=2
node=pub3 mode=full objects_held=2" 2 3 3

# A2: after growth past 1.25 T the nodes report k mode and each object has k confirmed copies (T = 3, N = 4, k = 2).
K4="node=pub1 mode=k objects_held=1
node=pub2 mode=k objects_held=2
node=pub3 mode=k objects_held=1
node=both mode=k objects_held=2"
COP="object=$ID1 copies=2
object=$ID2 copies=3"
m2_dry F28-A2-dry-green 0 f28_a2_ok "$K4" "$COP" 2 2 4 3
m2_dry F28-A2-dry-red 1 f28_a2_ok "$K4" "object=$ID1 copies=1
object=$ID2 copies=3" 2 2 4 3
m2_dry F28-A2-dry-red-still-full 1 f28_a2_ok "node=pub1 mode=full objects_held=2
node=pub2 mode=k objects_held=2
node=pub3 mode=k objects_held=1
node=both mode=k objects_held=2" "$COP" 2 2 4 3
m2_dry F28-A2-dry-red-not-grown-enough 1 f28_a2_ok "node=pub1 mode=k objects_held=1
node=pub2 mode=k objects_held=2
node=pub3 mode=k objects_held=1" "$COP" 2 2 3 3
m2_dry F28-A2-dry-red-object-missing 1 f28_a2_ok "$K4" "object=$ID1 copies=2" 2 2 4 3
m2_dry F28-A2-dry-red-object-twice 1 f28_a2_ok "$K4" "$COP
object=$ID2 copies=3" 2 2 4 3
m2_dry F28-A2-dry-red-empty-copies 1 f28_a2_ok "$K4" "" 2 2 4 3
m2_dry F28-A2-dry-red-empty-nodes 1 f28_a2_ok "" "$COP" 2 2 4 3
m2_dry F28-A2-dry-red-node-count-mismatch 1 f28_a2_ok "$K4" "$COP" 2 2 5 3
m2_dry F28-A2-dry-red-no-k 1 f28_a2_ok "$K4" "$COP" "" 2 4 3

# A3: nothing was deleted before its k copies were confirmed.
m2_dry F28-A3-dry-green 0 f28_a3_ok "deleted object=$ID1 confirmed=2
deleted object=$ID2 confirmed=3" 2
m2_dry F28-A3-dry-red 1 f28_a3_ok "deleted object=$ID1 confirmed=2
deleted object=$ID2 confirmed=1" 2
m2_dry F28-A3-dry-red-no-delete-at-all 1 f28_a3_ok "" 2
m2_dry F28-A3-dry-red-zero-confirmed 1 f28_a3_ok "deleted object=$ID1 confirmed=0" 2
m2_dry F28-A3-dry-red-malformed 1 f28_a3_ok "deleted object=$ID1 confirmed=2
removed $ID2" 2
m2_dry F28-A3-dry-red-no-k 1 f28_a3_ok "deleted object=$ID1 confirmed=2" ""
m2_dry F28-A3-dry-red-short-id 1 f28_a3_ok "deleted object=abcd confirmed=2" 2
m2_dry F28-A3-dry-red-extra-field 1 f28_a3_ok "deleted object=$ID1 confirmed=2 late" 2

# A4: after shrinking below 0.75 T the mode is full and every remaining node holds everything (T = 3, N = 2).
FULL2="node=pub1 mode=full objects_held=2
node=pub2 mode=full objects_held=2"
m2_dry F28-A4-dry-green 0 f28_a4_ok "$FULL2" 2 2 3
m2_dry F28-A4-dry-red 1 f28_a4_ok "node=pub1 mode=full objects_held=2
node=pub2 mode=k objects_held=2" 2 2 3
m2_dry F28-A4-dry-red-not-everything 1 f28_a4_ok "node=pub1 mode=full objects_held=2
node=pub2 mode=full objects_held=1" 2 2 3
m2_dry F28-A4-dry-red-not-shrunk-enough 1 f28_a4_ok "$FULL3" 2 3 3
m2_dry F28-A4-dry-red-node-count-mismatch 1 f28_a4_ok "$FULL2" 2 3 3
m2_dry F28-A4-dry-red-empty 1 f28_a4_ok "" 2 2 3
m2_dry F28-A4-dry-red-no-objects-written 1 f28_a4_ok "$FULL2" "" 2 3
m2_dry F28-A4-dry-red-node-twice 1 f28_a4_ok "$FULL2
node=pub2 mode=full objects_held=2" 2 2 3

# A5: every object written at the start reads back byte-identical.
W="object=$ID1 sha256=$SH1
object=$ID2 sha256=$SH2"
m2_dry F28-A5-dry-green 0 f28_a5_ok "$W" "object=$ID2 sha256=$SH2
object=$ID1 sha256=$SH1"
m2_dry F28-A5-dry-red 1 f28_a5_ok "$W" "object=$ID1 sha256=$SH2
object=$ID2 sha256=$SH2"
m2_dry F28-A5-dry-red-object-missing 1 f28_a5_ok "$W" "object=$ID1 sha256=$SH1"
m2_dry F28-A5-dry-red-extra-object 1 f28_a5_ok "object=$ID1 sha256=$SH1" "$W"
m2_dry F28-A5-dry-red-nothing-written 1 f28_a5_ok "" ""
m2_dry F28-A5-dry-red-nothing-read 1 f28_a5_ok "$W" ""
m2_dry F28-A5-dry-red-object-twice 1 f28_a5_ok "$W" "$W
object=$ID1 sha256=$SH1"
m2_dry F28-A5-dry-red-short-digest 1 f28_a5_ok "$W" "object=$ID1 sha256=ab
object=$ID2 sha256=$SH2"
m2_dry F28-A5-dry-red-error-line 1 f28_a5_ok "$W" "$W
error=ObjectUnavailable"

m2_dry_end
