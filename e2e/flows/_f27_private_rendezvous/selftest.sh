#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free dry cases of the assertion functions of flow F27 (assertions.sh):
# <FLOW>-A<x>-dry-green runs a function on an input that must pass,
# <FLOW>-A<x>-dry-red on one that must be refused; further -dry-red-<why> cases
# are the near misses (a loose substring, a missing field, a vacuous input). It
# runs in every e2e host step through e2e/flows/_m2_common/selftest.sh (DR1).
#
#   e2e/flows/_f27_private_rendezvous/selftest.sh     must exit 0
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=assertions.sh
. "$HERE/assertions.sh"

# shellcheck source=../_m2_common/helpers.sh
. "$HERE/../_m2_common/helpers.sh"

P1=12D3KooWAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
P2=12D3KooWBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB
P3=12D3KooWCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC
PUB1=12D3KooWPublicProviderOnePublicProviderOnePublicProvX
PUB2=12D3KooWPublicProviderTwoPublicProviderTwoPublicProvX

# status <rendezvous list> <providers list>: a status text with both fields.
status() { printf 'pigeon-node-status v1\nrendezvous_peers=%s\npublic_providers=%s\nstore_writable=true\n' "$1" "$2"; }
LOGS_CLEAN="node started
dial /ip4/172.18.0.9/tcp/4001 failed
peer $PUB1 connected"

# A1: a private node found both other private nodes through the rendezvous point.
m2_dry F27-A1-dry-green 0 f27_a1_ok "$(status "$P2,$P3" "")" "$P2" "$P3"
m2_dry F27-A1-dry-green-order 0 f27_a1_ok "$(status "$P3,$P2" "$PUB1")" "$P2" "$P3"
m2_dry F27-A1-dry-red 1 f27_a1_ok "$(status "$P2" "")" "$P2" "$P3"
m2_dry F27-A1-dry-red-empty-list 1 f27_a1_ok "$(status "" "")" "$P2" "$P3"
m2_dry F27-A1-dry-red-absent 1 f27_a1_ok "pigeon-node-status v1" "$P2" "$P3"
m2_dry F27-A1-dry-red-provider-list-only 1 f27_a1_ok "$(status "" "$P2,$P3")" "$P2" "$P3"
m2_dry F27-A1-dry-red-name-prefix 1 f27_a1_ok "xrendezvous_peers=$P2,$P3" "$P2" "$P3"
m2_dry F27-A1-dry-red-twice 1 f27_a1_ok "rendezvous_peers=$P2,$P3
rendezvous_peers=$P2,$P3" "$P2" "$P3"
m2_dry F27-A1-dry-red-id-prefix 1 f27_a1_ok "$(status "${P2}x,${P3}" "")" "$P2" "$P3"
m2_dry F27-A1-dry-red-empty-item 1 f27_a1_ok "$(status "$P2,,$P3" "")" "$P2" "$P3"
m2_dry F27-A1-dry-red-empty-expected 1 f27_a1_ok "$(status "$P2,$P3" "")" "" "$P3"

# A2: the outsider on the same stand-in lists none of them, and its control lists the public providers.
IPS="172.18.0.4 172.18.0.5 172.18.0.6"
m2_dry F27-A2-dry-green 0 f27_a2_ok "$(status "" "$PUB1,$PUB2")" "$LOGS_CLEAN" "$P1 $P2 $P3" "$IPS"
m2_dry F27-A2-dry-green-field-absent 0 f27_a2_ok "pigeon-node-status v1
public_providers=$PUB1" "$LOGS_CLEAN" "$P1 $P2 $P3" "$IPS"
m2_dry F27-A2-dry-red 1 f27_a2_ok "$(status "$P2" "$PUB1")" "$LOGS_CLEAN" "$P1 $P2 $P3" "$IPS"
m2_dry F27-A2-dry-red-no-control 1 f27_a2_ok "$(status "" "")" "$LOGS_CLEAN" "$P1 $P2 $P3" "$IPS"
m2_dry F27-A2-dry-red-no-control-field 1 f27_a2_ok "$(printf 'rendezvous_peers=\n')" "$LOGS_CLEAN" "$P1 $P2 $P3" "$IPS"
m2_dry F27-A2-dry-red-provider-is-private 1 f27_a2_ok "$(status "" "$PUB1,$P3")" "$LOGS_CLEAN" "$P1 $P2 $P3" "$IPS"
m2_dry F27-A2-dry-red-id-in-logs 1 f27_a2_ok "$(status "" "$PUB1")" "$LOGS_CLEAN
connected to $P2" "$P1 $P2 $P3" "$IPS"
m2_dry F27-A2-dry-red-address-in-logs 1 f27_a2_ok "$(status "" "$PUB1")" "$LOGS_CLEAN
dial /ip4/172.18.0.5/tcp/4001" "$P1 $P2 $P3" "$IPS"
m2_dry F27-A2-dry-red-address-at-line-end 1 f27_a2_ok "$(status "" "$PUB1")" "peer at 172.18.0.6" "$P1 $P2 $P3" "$IPS"
m2_dry F27-A2-dry-green-other-address 0 f27_a2_ok "$(status "" "$PUB1")" "dial /ip4/172.18.0.55/tcp/4001 and 1172.18.0.5.7" "$P1 $P2 $P3" "$IPS"
m2_dry F27-A2-dry-red-no-ids 1 f27_a2_ok "$(status "" "$PUB1")" "$LOGS_CLEAN" "" "$IPS"
m2_dry F27-A2-dry-red-no-addresses 1 f27_a2_ok "$(status "" "$PUB1")" "$LOGS_CLEAN" "$P1 $P2 $P3" ""
m2_dry F27-A2-dry-red-own-list-twice 1 f27_a2_ok "rendezvous_peers=
rendezvous_peers=
public_providers=$PUB1" "$LOGS_CLEAN" "$P1 $P2 $P3" "$IPS"

# A3: control, with the publication off the private nodes do not find each other.
m2_dry F27-A3-dry-green 0 f27_a3_ok "$(status "" "")" "$P2 $P3"
m2_dry F27-A3-dry-red 1 f27_a3_ok "$(status "$P3" "")" "$P2 $P3"
m2_dry F27-A3-dry-red-absent 1 f27_a3_ok "pigeon-node-status v1" "$P2 $P3"
m2_dry F27-A3-dry-red-no-ids 1 f27_a3_ok "$(status "" "")" ""
m2_dry F27-A3-dry-red-name-prefix 1 f27_a3_ok "xrendezvous_peers=" "$P2 $P3"
m2_dry F27-A3-dry-red-found-in-second 1 f27_a3_ok "$(status "$PUB1,$P2" "")" "$P2 $P3"

m2_dry_end
