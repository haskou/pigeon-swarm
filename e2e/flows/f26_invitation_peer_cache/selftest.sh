#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free dry cases of the assertion functions of flow F26 (assertions.sh):
# <FLOW>-A<x>-dry-green runs a function on an input that must pass,
# <FLOW>-A<x>-dry-red on one that must be refused; further -dry-red-<why> cases
# are the near misses (a loose substring, a wrong value, a missing field). It
# runs in every e2e host step through e2e/flows/_m2_common/selftest.sh (DR1).
#
#   e2e/flows/f26_invitation_peer_cache/selftest.sh     must exit 0
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=assertions.sh
. "$HERE/assertions.sh"

# shellcheck source=../_m2_common/helpers.sh
. "$HERE/../_m2_common/helpers.sh"

PEER=12D3KooWRQxaatpbJCtLStGiTBE7BgjpE8uuxDtvhs1Henz57UHA
OTHER=12D3KooWPigeonSwarmOtherPeerIdxxxxxxxxxxxxxxxxxxxxxxx
ADDR_A=/ip4/172.18.0.3/tcp/4001/p2p/$PEER
ADDR_B=/ip4/172.18.0.9/tcp/4001/p2p/$PEER
ADDR_C=/ip4/172.18.0.3/tcp/4001/p2p/$OTHER

STATUS_HEAD="pigeon-node-status v1
updated_unix_secs=1790000000
listen_addresses=1"
st() { printf '%s\nauthenticated_peers=%s\nstore_writable=true\n' "$STATUS_HEAD" "$1"; }

# A1: the node started with only an invitation has at least one authenticated peer.
m2_dry F26-A1-dry-green 0 f26_a1_ok "$(st 1)"
m2_dry F26-A1-dry-green-many 0 f26_a1_ok "$(st 137)"
m2_dry F26-A1-dry-red 1 f26_a1_ok "$(st 0)"
m2_dry F26-A1-dry-red-absent 1 f26_a1_ok "$STATUS_HEAD"
m2_dry F26-A1-dry-red-empty 1 f26_a1_ok ""
m2_dry F26-A1-dry-red-name-prefix 1 f26_a1_ok "xauthenticated_peers=2"
m2_dry F26-A1-dry-red-value-suffix 1 f26_a1_ok "authenticated_peers=2x"
m2_dry F26-A1-dry-red-spaces 1 f26_a1_ok "authenticated_peers = 2"
m2_dry F26-A1-dry-red-leading-zero 1 f26_a1_ok "authenticated_peers=02"
m2_dry F26-A1-dry-red-negative 1 f26_a1_ok "authenticated_peers=-1"
m2_dry F26-A1-dry-red-twice 1 f26_a1_ok "authenticated_peers=2
authenticated_peers=2"
m2_dry F26-A1-dry-red-other-field 1 f26_a1_ok "connected_peers=2"
m2_dry F26-A1-dry-red-indented 1 f26_a1_ok " authenticated_peers=2"

# A2: after the restart without invitation and bootstrap the peers come back from the cache.
m2_dry F26-A2-dry-green 0 f26_a2_ok "$(st 2)"
m2_dry F26-A2-dry-red 1 f26_a2_ok "$(st 0)"
m2_dry F26-A2-dry-red-absent 1 f26_a2_ok "$STATUS_HEAD"
m2_dry F26-A2-dry-red-substring 1 f26_a2_ok "last_authenticated_peers=2"
m2_dry F26-A2-dry-red-value-prefix 1 f26_a2_ok "authenticated_peers=2.5"

# A3: the control stays at exactly zero, and an absent field is no zero.
m2_dry F26-A3-dry-green 0 f26_a3_ok "$(st 0)"
m2_dry F26-A3-dry-red 1 f26_a3_ok "$(st 1)"
m2_dry F26-A3-dry-red-absent 1 f26_a3_ok "$STATUS_HEAD"
m2_dry F26-A3-dry-red-empty 1 f26_a3_ok ""
m2_dry F26-A3-dry-red-substring 1 f26_a3_ok "xauthenticated_peers=0"
m2_dry F26-A3-dry-red-value-suffix 1 f26_a3_ok "authenticated_peers=0 peers"
m2_dry F26-A3-dry-red-two-values 1 f26_a3_ok "authenticated_peers=0
authenticated_peers=1"

# A4: one PeerId before and after the restart.
m2_dry F26-A4-dry-green 0 f26_a4_ok "$ADDR_A" "$ADDR_B"
m2_dry F26-A4-dry-red 1 f26_a4_ok "$ADDR_A" "$ADDR_C"
m2_dry F26-A4-dry-red-empty-before 1 f26_a4_ok "" "$ADDR_A"
m2_dry F26-A4-dry-red-empty-after 1 f26_a4_ok "$ADDR_A" ""
m2_dry F26-A4-dry-red-both-empty 1 f26_a4_ok "" ""
m2_dry F26-A4-dry-red-no-p2p 1 f26_a4_ok "/ip4/172.18.0.3/tcp/4001" "/ip4/172.18.0.3/tcp/4001"
m2_dry F26-A4-dry-red-short-id 1 f26_a4_ok "/ip4/1.2.3.4/tcp/4001/p2p/abc" "/ip4/1.2.3.4/tcp/4001/p2p/abc"
m2_dry F26-A4-dry-red-suffix 1 f26_a4_ok "$ADDR_A" "$ADDR_A/p2p-circuit"

# A5: no packet at all between the stand-in and a node that was never given its address.
SYN="12:00:01.000001 IP 172.18.0.7.41234 > 172.18.0.2.4001: Flags [S], seq 1, win 64240, length 0"
UDP="12:00:01.000002 IP 172.18.0.7.41234 > 172.18.0.2.4001: UDP, length 1200"
m2_dry F26-A5-dry-green 0 f26_a5_ok ""
m2_dry F26-A5-dry-green-blank 0 f26_a5_ok "
  "
m2_dry F26-A5-dry-red 1 f26_a5_ok "$SYN"
m2_dry F26-A5-dry-red-udp 1 f26_a5_ok "$UDP"
m2_dry F26-A5-dry-red-reply 1 f26_a5_ok "12:00:01.000003 IP 172.18.0.2.4001 > 172.18.0.7.41234: Flags [S.], seq 7, ack 2, win 65160, length 0"
m2_dry F26-A5-dry-red-after-blank 1 f26_a5_ok "

$SYN"

m2_dry F26-A5-inputs-dry-green 0 f26_a5_inputs_ok 172.18.0.2 172.18.0.3 172.18.0.5 "172.18.0.200 172.18.0.200"
m2_dry F26-A5-inputs-dry-red-no-stand-in 1 f26_a5_inputs_ok "" 172.18.0.3 172.18.0.5 "172.18.0.200 172.18.0.200"
m2_dry F26-A5-inputs-dry-red-no-pub1 1 f26_a5_inputs_ok 172.18.0.2 "" 172.18.0.5 "172.18.0.200 172.18.0.200"
m2_dry F26-A5-inputs-dry-red-no-fresh 1 f26_a5_inputs_ok 172.18.0.2 172.18.0.3 "" "172.18.0.200 172.18.0.200"
m2_dry F26-A5-inputs-dry-red-one-new-ip 1 f26_a5_inputs_ok 172.18.0.2 172.18.0.3 172.18.0.5 " 172.18.0.200"
m2_dry F26-A5-inputs-dry-red-no-new-ip 1 f26_a5_inputs_ok 172.18.0.2 172.18.0.3 172.18.0.5 ""

m2_dry_end
