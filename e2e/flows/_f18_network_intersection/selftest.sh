#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free dry cases of the assertion functions of flow F18 (assertions.sh):
# <FLOW>-A<x>-dry-green runs a function on an input that must pass,
# <FLOW>-A<x>-dry-red on one that must be refused; further -dry-red-<why> cases
# are the near misses (a loose substring, a missing field, an empty capture). It
# runs in every e2e host step through e2e/flows/_m2_common/selftest.sh (DR1).
#
#   e2e/flows/_f18_network_intersection/selftest.sh     must exit 0
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=assertions.sh
. "$HERE/assertions.sh"

# shellcheck source=../_m2_common/helpers.sh
. "$HERE/../_m2_common/helpers.sh"

PUB=7075626c6963
PRIV=70726976617465
REACH=/ip4/172.18.0.6/tcp/4002/p2p/12D3KooWRQxaatpbJCtLStGiTBE7BgjpE8uuxDtvhs1Henz57UHA
LIST_BOTH="network=$PUB status=available
network=$PRIV status=available"
LIST_PUBLIC_ONLY_NODE="network=$PUB status=available
network=$PRIV status=not-available-from-this-node reach=$REACH"
LIST_OUTSIDER="network=$PUB status=available"

# A1: through the node in both networks, an identity in both sees both as available.
m2_dry F18-A1-dry-green 0 f18_a1_ok "$LIST_BOTH" "$PUB" "$PRIV"
m2_dry F18-A1-dry-green-noise 0 f18_a1_ok "listing networks of the account
$LIST_BOTH
done" "$PUB" "$PRIV"
m2_dry F18-A1-dry-red 1 f18_a1_ok "$LIST_PUBLIC_ONLY_NODE" "$PUB" "$PRIV"
m2_dry F18-A1-dry-red-private-missing 1 f18_a1_ok "$LIST_OUTSIDER" "$PUB" "$PRIV"
m2_dry F18-A1-dry-red-empty 1 f18_a1_ok "" "$PUB" "$PRIV"
m2_dry F18-A1-dry-red-id-prefix 1 f18_a1_ok "network=${PUB}00 status=available
network=${PRIV}00 status=available" "$PUB" "$PRIV"
m2_dry F18-A1-dry-red-status-suffix 1 f18_a1_ok "network=$PUB status=available
network=$PRIV status=available-soon" "$PUB" "$PRIV"
m2_dry F18-A1-dry-red-duplicate 1 f18_a1_ok "$LIST_BOTH
network=$PRIV status=not-available-from-this-node reach=$REACH" "$PUB" "$PRIV"
m2_dry F18-A1-dry-red-not-at-line-start 1 f18_a1_ok " network=$PUB status=available
 network=$PRIV status=available" "$PUB" "$PRIV"
m2_dry F18-A1-dry-red-empty-id 1 f18_a1_ok "$LIST_BOTH" "" "$PRIV"

# A2: through a public-only node the private network is reported as not available from this node, with how to reach it.
m2_dry F18-A2-dry-green 0 f18_a2_ok "$LIST_PUBLIC_ONLY_NODE" "$PUB" "$PRIV"
m2_dry F18-A2-dry-red 1 f18_a2_ok "$LIST_BOTH" "$PUB" "$PRIV"
m2_dry F18-A2-dry-red-no-reach 1 f18_a2_ok "network=$PUB status=available
network=$PRIV status=not-available-from-this-node" "$PUB" "$PRIV"
m2_dry F18-A2-dry-red-empty-reach 1 f18_a2_ok "network=$PUB status=available
network=$PRIV status=not-available-from-this-node reach=" "$PUB" "$PRIV"
m2_dry F18-A2-dry-red-reach-not-an-address 1 f18_a2_ok "network=$PUB status=available
network=$PRIV status=not-available-from-this-node reach=node7" "$PUB" "$PRIV"
m2_dry F18-A2-dry-red-private-not-listed 1 f18_a2_ok "$LIST_OUTSIDER" "$PUB" "$PRIV"
m2_dry F18-A2-dry-red-public-missing 1 f18_a2_ok "network=$PRIV status=not-available-from-this-node reach=$REACH" "$PUB" "$PRIV"
m2_dry F18-A2-dry-red-other-wording 1 f18_a2_ok "network=$PUB status=available
network=$PRIV status=unavailable reach=$REACH" "$PUB" "$PRIV"
m2_dry F18-A2-dry-red-reach-with-space 1 f18_a2_ok "network=$PUB status=available
network=$PRIV status=not-available-from-this-node reach=$REACH extra" "$PUB" "$PRIV"

# A3: an identity that is not in the private network sees no private network at the node in both.
m2_dry F18-A3-dry-green 0 f18_a3_ok "$LIST_OUTSIDER" "$PUB" "$PRIV"
m2_dry F18-A3-dry-red 1 f18_a3_ok "$LIST_PUBLIC_ONLY_NODE" "$PUB" "$PRIV"
m2_dry F18-A3-dry-red-listed-available 1 f18_a3_ok "$LIST_BOTH" "$PUB" "$PRIV"
m2_dry F18-A3-dry-red-id-in-a-note 1 f18_a3_ok "$LIST_OUTSIDER
note: network $PRIV is hidden" "$PUB" "$PRIV"
m2_dry F18-A3-dry-green-longer-id 0 f18_a3_ok "$LIST_OUTSIDER
network=${PRIV}ff status=available" "$PUB" "$PRIV"
m2_dry F18-A3-dry-red-empty 1 f18_a3_ok "" "$PUB" "$PRIV"
m2_dry F18-A3-dry-red-public-missing 1 f18_a3_ok "no networks" "$PUB" "$PRIV"
m2_dry F18-A3-dry-red-empty-private-id 1 f18_a3_ok "$LIST_OUTSIDER" "$PUB" ""

# A4: private-network data passes only through nodes of that network.
PUBS="172.18.0.2 172.18.0.3 172.18.0.4"
PRIVS="172.18.0.6 172.18.0.7"
BOTH=172.18.0.5
PRIV1=172.18.0.6
PORT=4002
pkt() { printf '08:33:23.461490 ?     P   IP %s > %s: Flags [S], seq 4109043330, win 64240, length 0\n' "$1" "$2"; }
CONTROL_ONLY="$(pkt 172.18.0.5.43644 172.18.0.6.4002)
$(pkt 172.18.0.6.4002 172.18.0.5.43644)
$(pkt 172.18.0.2.40000 172.18.0.5.4001)"
m2_dry F18-A4-dry-green 0 f18_a4_ok "$CONTROL_ONLY" "$PUBS" "$PRIVS" "$BOTH" "$PRIV1" "$PORT"
m2_dry F18-A4-dry-green-public-port 0 f18_a4_ok "$CONTROL_ONLY
$(pkt 172.18.0.2.40001 172.18.0.6.4001)" "$PUBS" "$PRIVS" "$BOTH" "$PRIV1" "$PORT"
m2_dry F18-A4-dry-red 1 f18_a4_ok "$CONTROL_ONLY
$(pkt 172.18.0.3.40002 172.18.0.7.4002)" "$PUBS" "$PRIVS" "$BOTH" "$PRIV1" "$PORT"
m2_dry F18-A4-dry-red-reverse-direction 1 f18_a4_ok "$CONTROL_ONLY
$(pkt 172.18.0.6.4002 172.18.0.4.51000)" "$PUBS" "$PRIVS" "$BOTH" "$PRIV1" "$PORT"
m2_dry F18-A4-dry-red-empty-capture 1 f18_a4_ok "" "$PUBS" "$PRIVS" "$BOTH" "$PRIV1" "$PORT"
m2_dry F18-A4-dry-red-no-control-packets 1 f18_a4_ok "$(pkt 172.18.0.2.40000 172.18.0.5.4001)" "$PUBS" "$PRIVS" "$BOTH" "$PRIV1" "$PORT"
m2_dry F18-A4-dry-red-control-on-public-port 1 f18_a4_ok "$(pkt 172.18.0.5.43644 172.18.0.6.4001)" "$PUBS" "$PRIVS" "$BOTH" "$PRIV1" "$PORT"
m2_dry F18-A4-dry-red-no-addresses 1 f18_a4_ok "$CONTROL_ONLY" "" "$PRIVS" "$BOTH" "$PRIV1" "$PORT"
m2_dry F18-A4-dry-red-no-port 1 f18_a4_ok "$CONTROL_ONLY" "$PUBS" "$PRIVS" "$BOTH" "$PRIV1" ""
m2_dry F18-A4-dry-green-address-prefix 0 f18_a4_ok "$CONTROL_ONLY
$(pkt 172.18.0.22.40002 172.18.0.7.4002)" "$PUBS" "$PRIVS" "$BOTH" "$PRIV1" "$PORT"
m2_dry F18-A4-dry-red-public-to-priv1 1 f18_a4_ok "$CONTROL_ONLY
$(pkt 172.18.0.4.40009 172.18.0.6.4002)" "$PUBS" "$PRIVS" "$BOTH" "$PRIV1" "$PORT"
PRIVS_BOTH="172.18.0.5 172.18.0.6 172.18.0.7"
m2_dry F18-A4-dry-red-public-to-both 1 f18_a4_ok "$CONTROL_ONLY
$(pkt 172.18.0.4.40010 172.18.0.5.4002)" "$PUBS" "$PRIVS_BOTH" "$BOTH" "$PRIV1" "$PORT"
m2_dry F18-A4-dry-green-both-to-priv1-with-both-private 0 f18_a4_ok "$CONTROL_ONLY" "$PUBS" "$PRIVS_BOTH" "$BOTH" "$PRIV1" "$PORT"

m2_dry_end
