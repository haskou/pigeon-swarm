#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free dry cases of the assertion functions of flow F20 (assertions.sh):
# <FLOW>-A<x>-dry-green runs a function on an input that must pass,
# <FLOW>-A<x>-dry-red on one that must be refused; further -dry-red-<why> cases
# are the near misses (a loose substring, a missing field, an empty capture). It
# runs in every e2e host step through e2e/flows/_m2_common/selftest.sh (DR1).
#
#   e2e/flows/_f20_bridge_propagation/selftest.sh     must exit 0
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=assertions.sh
. "$HERE/assertions.sh"

# shellcheck source=../_m2_common/helpers.sh
. "$HERE/../_m2_common/helpers.sh"

X=7075626c6963
Y=6f74686572
ACC=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
ENV_ON="PATH=/usr/bin
PIGEON_BRIDGE_PAIR=$X,$Y
PIGEON_PEERS=/ip4/172.18.0.2/tcp/4001"
ENV_OFF="PATH=/usr/bin
PIGEON_PEERS=/ip4/172.18.0.2/tcp/4001"
rec() { printf 'IdentityDoc 0a0b0c\nDeviceList %s\nDeviceList-version %s\nSeal none\nSeal-verified no\n' "$2" "$1"; }
V2=$(rec 2 aa11)
V3=$(rec 3 bb22)
V4=$(rec 4 cc33)
SEALED="IdentityDoc 0a0b0c
DeviceList empty
Seal 5e5e5e
Seal-verified yes"
UNSEALED="IdentityDoc 0a0b0c
DeviceList aa11
DeviceList-version 2
Seal none
Seal-verified no"
CONNX="connected network=$X"
CONNY="connected network=$Y"
SEAL_OUT="sealed account=$ACC"
ST_X="encrypted_objects=3
authenticated_peers=2"
ST_Y0="encrypted_objects=0"

# A1: pair enabled, a newer public record published in X appears in Y with no client connection to Y.
m2_dry F20-A1-dry-green 0 f20_a1_ok "$V2" "$V3" "$V3" "$CONNX" "$Y" "$ENV_ON" "$X"
m2_dry F20-A1-dry-red 1 f20_a1_ok "$V2" "$V2" "$V3" "$CONNX" "$Y" "$ENV_ON" "$X"
m2_dry F20-A1-dry-red-client-connected-y 1 f20_a1_ok "$V2" "$V3" "$V3" "$CONNX
$CONNY" "$Y" "$ENV_ON" "$X"
m2_dry F20-A1-dry-red-pair-not-enabled 1 f20_a1_ok "$V2" "$V3" "$V3" "$CONNX" "$Y" "$ENV_OFF" "$X"
m2_dry F20-A1-dry-red-wrong-pair 1 f20_a1_ok "$V2" "$V3" "$V3" "$CONNX" "$Y" "PIGEON_BRIDGE_PAIR=$X,aa" "$X"
m2_dry F20-A1-dry-red-no-control-newer 1 f20_a1_ok "$V3" "$V3" "$V3" "$CONNX" "$Y" "$ENV_ON" "$X"
m2_dry F20-A1-dry-red-same-version-other-bytes 1 f20_a1_ok "$V2" "$(rec 3 dd44)" "$V3" "$CONNX" "$Y" "$ENV_ON" "$X"
m2_dry F20-A1-dry-red-y-ahead-of-x 1 f20_a1_ok "$V2" "$V4" "$V3" "$CONNX" "$Y" "$ENV_ON" "$X"
m2_dry F20-A1-dry-red-empty-y 1 f20_a1_ok "$V2" "" "$V3" "$CONNX" "$Y" "$ENV_ON" "$X"
m2_dry F20-A1-dry-red-empty-env 1 f20_a1_ok "$V2" "$V3" "$V3" "$CONNX" "$Y" "" "$X"
m2_dry F20-A1-dry-red-empty-y-id 1 f20_a1_ok "$V2" "$V3" "$V3" "$CONNX" "" "$ENV_ON" "$X"
m2_dry F20-A1-dry-red-two-versions 1 f20_a1_ok "$V2" "$V3
DeviceList-version 3" "$V3" "$CONNX" "$Y" "$ENV_ON" "$X"
m2_dry F20-A1-dry-red-leading-zero 1 f20_a1_ok "$V2" "$(rec 03 bb22)" "$V3" "$CONNX" "$Y" "$ENV_ON" "$X"
m2_dry F20-A1-dry-green-connected-y-prefix 0 f20_a1_ok "$V2" "$V3" "$V3" "connected network=${Y}00" "$Y" "$ENV_ON" "$X"

# A2: a record of an identity that is only in X is not copied to Y.
m2_dry F20-A2-dry-green 0 f20_a2_ok "$V2" "not-found"
m2_dry F20-A2-dry-red 1 f20_a2_ok "$V2" "$V2"
m2_dry F20-A2-dry-red-empty-answer 1 f20_a2_ok "$V2" ""
m2_dry F20-A2-dry-red-not-in-x 1 f20_a2_ok "not-found" "not-found"
m2_dry F20-A2-dry-red-other-wording 1 f20_a2_ok "$V2" "not found"
m2_dry F20-A2-dry-red-not-found-and-more 1 f20_a2_ok "$V2" "not-found
IdentityDoc 0a0b0c"
m2_dry F20-A2-dry-red-error-answer 1 f20_a2_ok "$V2" "error=Timeout"

# A3: no mailbox blob, history object or other encrypted object is copied.
m2_dry F20-A3-dry-green 0 f20_a3_ok "$ST_Y0" "$ST_X"
m2_dry F20-A3-dry-red 1 f20_a3_ok "encrypted_objects=1" "$ST_X"
m2_dry F20-A3-dry-red-x-holds-none 1 f20_a3_ok "$ST_Y0" "encrypted_objects=0"
m2_dry F20-A3-dry-red-no-token-y 1 f20_a3_ok "authenticated_peers=2" "$ST_X"
m2_dry F20-A3-dry-red-empty-y 1 f20_a3_ok "" "$ST_X"
m2_dry F20-A3-dry-red-token-twice 1 f20_a3_ok "encrypted_objects=0
encrypted_objects=0" "$ST_X"
m2_dry F20-A3-dry-red-leading-zero 1 f20_a3_ok "encrypted_objects=00" "$ST_X"
m2_dry F20-A3-dry-red-name-suffix 1 f20_a3_ok "old_encrypted_objects=0" "$ST_X"

# A4: with no config enabling the pair, a still newer record stays in X only.
m2_dry F20-A4-dry-green 0 f20_a4_ok "$V3" "$V3" "$V4" "$CONNX" "$Y" "$ENV_OFF"
m2_dry F20-A4-dry-red 1 f20_a4_ok "$V3" "$V4" "$V4" "$CONNX" "$Y" "$ENV_OFF"
m2_dry F20-A4-dry-red-pair-enabled 1 f20_a4_ok "$V3" "$V3" "$V4" "$CONNX" "$Y" "$ENV_ON"
m2_dry F20-A4-dry-red-client-connected-y 1 f20_a4_ok "$V3" "$V3" "$V4" "$CONNY" "$Y" "$ENV_OFF"
m2_dry F20-A4-dry-red-x-not-newer 1 f20_a4_ok "$V3" "$V3" "$V3" "$CONNX" "$Y" "$ENV_OFF"
m2_dry F20-A4-dry-red-y-changed-bytes 1 f20_a4_ok "$V3" "$(rec 3 ee55)" "$V4" "$CONNX" "$Y" "$ENV_OFF"
m2_dry F20-A4-dry-red-empty-y-after 1 f20_a4_ok "$V3" "" "$V4" "$CONNX" "$Y" "$ENV_OFF"
m2_dry F20-A4-dry-red-empty-env 1 f20_a4_ok "$V3" "$V3" "$V4" "$CONNX" "$Y" ""
m2_dry F20-A4-dry-red-other-bridge-variable 1 f20_a4_ok "$V3" "$V3" "$V4" "$CONNX" "$Y" "PIGEON_BRIDGE_ALLOW=1"

# A5: pair enabled, a sealed account has its seal at a node of Y other than the bridge, client never at Y.
m2_dry F20-A5-dry-green 0 f20_a5_ok 0 "$SEAL_OUT" "$CONNX" "$Y" "$ACC" "$SEALED" "$ENV_ON" "$X"
m2_dry F20-A5-dry-red 1 f20_a5_ok 0 "$SEAL_OUT" "$CONNX" "$Y" "$ACC" "$UNSEALED" "$ENV_ON" "$X"
m2_dry F20-A5-dry-red-seal-failed 1 f20_a5_ok 1 "$SEAL_OUT" "$CONNX" "$Y" "$ACC" "$SEALED" "$ENV_ON" "$X"
m2_dry F20-A5-dry-red-other-account-sealed 1 f20_a5_ok 0 "sealed account=ff$ACC" "$CONNX" "$Y" "$ACC" "$SEALED" "$ENV_ON" "$X"
m2_dry F20-A5-dry-red-client-connected-y 1 f20_a5_ok 0 "$SEAL_OUT" "$CONNY" "$Y" "$ACC" "$SEALED" "$ENV_ON" "$X"
m2_dry F20-A5-dry-red-pair-off 1 f20_a5_ok 0 "$SEAL_OUT" "$CONNX" "$Y" "$ACC" "$SEALED" "$ENV_OFF" "$X"
m2_dry F20-A5-dry-red-seal-not-verified 1 f20_a5_ok 0 "$SEAL_OUT" "$CONNX" "$Y" "$ACC" "IdentityDoc 0a0b0c
DeviceList empty
Seal 5e5e5e
Seal-verified no" "$ENV_ON" "$X"
m2_dry F20-A5-dry-red-device-list-kept 1 f20_a5_ok 0 "$SEAL_OUT" "$CONNX" "$Y" "$ACC" "IdentityDoc 0a0b0c
DeviceList aa11
Seal 5e5e5e
Seal-verified yes" "$ENV_ON" "$X"
m2_dry F20-A5-dry-red-no-identity-doc 1 f20_a5_ok 0 "$SEAL_OUT" "$CONNX" "$Y" "$ACC" "DeviceList empty
Seal 5e5e5e
Seal-verified yes" "$ENV_ON" "$X"
m2_dry F20-A5-dry-red-empty-records 1 f20_a5_ok 0 "$SEAL_OUT" "$CONNX" "$Y" "$ACC" "" "$ENV_ON" "$X"
m2_dry F20-A5-dry-red-not-found 1 f20_a5_ok 0 "$SEAL_OUT" "$CONNX" "$Y" "$ACC" "not-found" "$ENV_ON" "$X"
m2_dry F20-A5-dry-red-empty-account 1 f20_a5_ok 0 "$SEAL_OUT" "$CONNX" "$Y" "" "$SEALED" "$ENV_ON" "$X"

# A6: no pair, the second sealed account has no seal at a node of Y other than the bridge.
m2_dry F20-A6-dry-green 0 f20_a6_ok 0 "$SEAL_OUT" "$CONNX" "$Y" "$ACC" "$UNSEALED" "$ENV_OFF"
m2_dry F20-A6-dry-red 1 f20_a6_ok 0 "$SEAL_OUT" "$CONNX" "$Y" "$ACC" "$SEALED" "$ENV_OFF"
m2_dry F20-A6-dry-red-pair-enabled 1 f20_a6_ok 0 "$SEAL_OUT" "$CONNX" "$Y" "$ACC" "$UNSEALED" "$ENV_ON"
m2_dry F20-A6-dry-red-seal-failed 1 f20_a6_ok 2 "$SEAL_OUT" "$CONNX" "$Y" "$ACC" "$UNSEALED" "$ENV_OFF"
m2_dry F20-A6-dry-red-client-connected-y 1 f20_a6_ok 0 "$SEAL_OUT" "$CONNY" "$Y" "$ACC" "$UNSEALED" "$ENV_OFF"
m2_dry F20-A6-dry-red-empty-answer 1 f20_a6_ok 0 "$SEAL_OUT" "$CONNX" "$Y" "$ACC" "" "$ENV_OFF"
m2_dry F20-A6-dry-red-not-found-is-not-silence 1 f20_a6_ok 0 "$SEAL_OUT" "$CONNX" "$Y" "$ACC" "not-found" "$ENV_OFF"
m2_dry F20-A6-dry-red-seal-line-twice 1 f20_a6_ok 0 "$SEAL_OUT" "$CONNX" "$Y" "$ACC" "$UNSEALED
Seal none" "$ENV_OFF"
m2_dry F20-A6-dry-red-no-seal-line 1 f20_a6_ok 0 "$SEAL_OUT" "$CONNX" "$Y" "$ACC" "IdentityDoc 0a0b0c
DeviceList aa11" "$ENV_OFF"
m2_dry F20-A6-dry-red-empty-env 1 f20_a6_ok 0 "$SEAL_OUT" "$CONNX" "$Y" "$ACC" "$UNSEALED" ""

m2_dry_end
