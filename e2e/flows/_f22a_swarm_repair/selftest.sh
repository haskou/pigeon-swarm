#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free dry cases of the assertion functions of flow F22a (assertions.sh):
# <FLOW>-A<x>-dry-green runs a function on an input that must pass,
# <FLOW>-A<x>-dry-red on one that must be refused; further -dry-red-<why> cases
# are the near misses (a loose substring, a missing field, an empty capture). It
# runs in every e2e host step through e2e/flows/_m2_common/selftest.sh (DR1).
#
#   e2e/flows/_f22a_swarm_repair/selftest.sh     must exit 0
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=assertions.sh
. "$HERE/assertions.sh"

# shellcheck source=../_m2_common/helpers.sh
. "$HERE/../_m2_common/helpers.sh"

ID=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
OTHER=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
A=/ip4/172.18.0.2/tcp/4002/p2p/12D3KooWAaa
B=/ip4/172.18.0.3/tcp/4002/p2p/12D3KooWBbb
C=/ip4/172.18.0.4/tcp/4002/p2p/12D3KooWCcc
D=/ip4/172.18.0.5/tcp/4002/p2p/12D3KooWDdd
K3="object=$ID copies=3
holder=$A
holder=$B
holder=$C"
K2="object=$ID copies=2
holder=$B
holder=$C"
K3_BACK="object=$ID copies=3
holder=$B
holder=$C
holder=$D"
R0="node=pub2 repair_copies_made=0
node=pub3 repair_copies_made=0
node=both repair_copies_made=0"
R1="node=pub2 repair_copies_made=0
node=pub3 repair_copies_made=1
node=both repair_copies_made=0"
SIZE=4096

# A1: in k mode an object has k holders.
m2_dry F22a-A1-dry-green 0 f22a_a1_ok "$K3" 3 "$ID"
m2_dry F22a-A1-dry-red 1 f22a_a1_ok "$K2" 3 "$ID"
m2_dry F22a-A1-dry-red-count-without-holders 1 f22a_a1_ok "object=$ID copies=3" 3 "$ID"
m2_dry F22a-A1-dry-red-repeated-holder 1 f22a_a1_ok "object=$ID copies=3
holder=$A
holder=$A
holder=$B" 3 "$ID"
m2_dry F22a-A1-dry-red-more-copies 1 f22a_a1_ok "$K3
holder=$D" 3 "$ID"
m2_dry F22a-A1-dry-red-other-object 1 f22a_a1_ok "$K3" 3 "$OTHER"
m2_dry F22a-A1-dry-red-empty 1 f22a_a1_ok "" 3 "$ID"
m2_dry F22a-A1-dry-red-no-k 1 f22a_a1_ok "$K3" "" "$ID"
m2_dry F22a-A1-dry-red-two-count-lines 1 f22a_a1_ok "$K3
object=$ID copies=3" 3 "$ID"
m2_dry F22a-A1-dry-red-leading-zero 1 f22a_a1_ok "object=$ID copies=03
holder=$A
holder=$B
holder=$C" 3 "$ID"

# A2: before the grace ends nothing is re-replicated.
m2_dry F22a-A2-dry-green 0 f22a_a2_ok "$K2" 3 "$ID" "$R0" "$R0"
m2_dry F22a-A2-dry-red 1 f22a_a2_ok "$K2" 3 "$ID" "$R0" "$R1"
m2_dry F22a-A2-dry-red-already-repaired 1 f22a_a2_ok "$K3_BACK" 3 "$ID" "$R0" "$R0"
m2_dry F22a-A2-dry-red-holder-not-gone 1 f22a_a2_ok "$K3" 3 "$ID" "$R0" "$R0"
m2_dry F22a-A2-dry-red-no-counters 1 f22a_a2_ok "$K2" 3 "$ID" "" ""
m2_dry F22a-A2-dry-red-counter-malformed 1 f22a_a2_ok "$K2" 3 "$ID" "$R0" "node=pub2 repair_copies_made=x"
m2_dry F22a-A2-dry-red-counter-node-twice 1 f22a_a2_ok "$K2" 3 "$ID" "$R0" "$R0
node=pub2 repair_copies_made=0"
m2_dry F22a-A2-dry-red-empty-copies 1 f22a_a2_ok "" 3 "$ID" "$R0" "$R0"
m2_dry F22a-A2-dry-red-counter-went-down 1 f22a_a2_ok "$K2" 3 "$ID" "$R1" "$R0"

# A3: after the grace the object has k live copies again on the remaining nodes.
m2_dry F22a-A3-dry-green 0 f22a_a3_ok "$K3_BACK" 3 "$ID" "$A" "$R0" "$R1"
m2_dry F22a-A3-dry-red 1 f22a_a3_ok "$K2" 3 "$ID" "$A" "$R0" "$R1"
m2_dry F22a-A3-dry-red-copy-on-stopped-node 1 f22a_a3_ok "$K3" 3 "$ID" "$A" "$R0" "$R1"
m2_dry F22a-A3-dry-red-no-repair-made 1 f22a_a3_ok "$K3_BACK" 3 "$ID" "$A" "$R0" "$R0"
m2_dry F22a-A3-dry-red-count-only 1 f22a_a3_ok "object=$ID copies=3" 3 "$ID" "$A" "$R0" "$R1"
m2_dry F22a-A3-dry-red-no-stopped-address 1 f22a_a3_ok "$K3_BACK" 3 "$ID" "" "$R0" "$R1"
m2_dry F22a-A3-dry-red-empty 1 f22a_a3_ok "" 3 "$ID" "$A" "$R0" "$R1"
m2_dry F22a-A3-dry-red-no-counters 1 f22a_a3_ok "$K3_BACK" 3 "$ID" "$A" "" ""
m2_dry F22a-A3-dry-red-address-prefix 0 f22a_a3_ok "$K3_BACK" 3 "$ID" "$A:1" "$R0" "$R1"

# A4: the object stays readable throughout.
GOT="got object=$ID bytes=$SIZE"
m2_dry F22a-A4-dry-green 0 f22a_a4_ok "$GOT
$GOT
$GOT" "$ID" "$SIZE" 3
m2_dry F22a-A4-dry-red 1 f22a_a4_ok "$GOT
error=ObjectUnavailable
$GOT" "$ID" "$SIZE" 3
m2_dry F22a-A4-dry-red-missing-read 1 f22a_a4_ok "$GOT
$GOT" "$ID" "$SIZE" 3
m2_dry F22a-A4-dry-red-timeout 1 f22a_a4_ok "$GOT
$GOT
timeout" "$ID" "$SIZE" 3
m2_dry F22a-A4-dry-red-wrong-size 1 f22a_a4_ok "$GOT
$GOT
got object=$ID bytes=1" "$ID" "$SIZE" 3
m2_dry F22a-A4-dry-red-other-object 1 f22a_a4_ok "$GOT
$GOT
got object=$OTHER bytes=$SIZE" "$ID" "$SIZE" 3
m2_dry F22a-A4-dry-red-empty 1 f22a_a4_ok "" "$ID" "$SIZE" 3
m2_dry F22a-A4-dry-red-no-read-count 1 f22a_a4_ok "$GOT" "$ID" "$SIZE" ""
m2_dry F22a-A4-dry-red-extra-line 1 f22a_a4_ok "$GOT
$GOT
$GOT
error=Timeout" "$ID" "$SIZE" 3

m2_dry_end
