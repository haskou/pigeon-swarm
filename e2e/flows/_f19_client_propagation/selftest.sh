#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free dry cases of the assertion functions of flow F19 (assertions.sh):
# <FLOW>-A<x>-dry-green runs a function on an input that must pass,
# <FLOW>-A<x>-dry-red on one that must be refused; further -dry-red-<why> cases
# are the near misses (an equal version, a bridge configured, a seal that does
# not verify, a loose line). It runs in every e2e host step through
# e2e/flows/_m2_common/selftest.sh (DR1).
#
#   e2e/flows/_f19_client_propagation/selftest.sh     must exit 0
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=assertions.sh
. "$HERE/assertions.sh"

# shellcheck source=../_m2_common/helpers.sh
. "$HERE/../_m2_common/helpers.sh"

Y=6f74686572
ID=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
ENV_OFF="PIGEON_LISTEN=/ip4/0.0.0.0/tcp/4001
PIGEON_PRIVATE_NETWORKS=6f74686572"
ENV_ON="PIGEON_LISTEN=/ip4/0.0.0.0/tcp/4001
PIGEON_BRIDGE_PAIR=7075626c6963:6f74686572"
# records <version> <devicelist hex>: a fetch-records output.
records() { printf 'IdentityDoc 0a0b0c0d\nDeviceList %s\nDeviceList-version %s\nSeal none\nSeal-verified no\n' "$2" "$1"; }
SEALED="IdentityDoc 0a0b0c0d
DeviceList empty
DeviceList-version 3
Seal 5a5b5c5d
Seal-verified yes"

# A1: control, the node of Y holds an older version and no config enables the bridge.
m2_dry F19-A1-dry-green 0 f19_a1_ok "$(records 1 1a1b)" "$(records 2 1a1c)" "$ENV_OFF"
m2_dry F19-A1-dry-red 1 f19_a1_ok "$(records 2 1a1c)" "$(records 2 1a1c)" "$ENV_OFF"
m2_dry F19-A1-dry-red-y-newer 1 f19_a1_ok "$(records 3 1a1d)" "$(records 2 1a1c)" "$ENV_OFF"
m2_dry F19-A1-dry-red-bridge-configured 1 f19_a1_ok "$(records 1 1a1b)" "$(records 2 1a1c)" "$ENV_ON"
m2_dry F19-A1-dry-red-no-environment 1 f19_a1_ok "$(records 1 1a1b)" "$(records 2 1a1c)" ""
m2_dry F19-A1-dry-red-no-version-y 1 f19_a1_ok "IdentityDoc 0a0b" "$(records 2 1a1c)" "$ENV_OFF"
m2_dry F19-A1-dry-red-no-version-x 1 f19_a1_ok "$(records 1 1a1b)" "IdentityDoc 0a0b" "$ENV_OFF"
m2_dry F19-A1-dry-red-leading-zero 1 f19_a1_ok "$(records 01 1a1b)" "$(records 2 1a1c)" "$ENV_OFF"
m2_dry F19-A1-dry-red-version-twice 1 f19_a1_ok "$(records 1 1a1b)
DeviceList-version 1" "$(records 2 1a1c)" "$ENV_OFF"

# A2: the device connects to a node of Y with no other action.
m2_dry F19-A2-dry-green 0 f19_a2_ok 0 "connected network=$Y" "$Y"
m2_dry F19-A2-dry-red 1 f19_a2_ok 1 "connected network=$Y" "$Y"
m2_dry F19-A2-dry-red-other-network 1 f19_a2_ok 0 "connected network=7075626c6963" "$Y"
m2_dry F19-A2-dry-red-no-line 1 f19_a2_ok 0 "" "$Y"
m2_dry F19-A2-dry-red-network-prefix 1 f19_a2_ok 0 "connected network=${Y}00" "$Y"
m2_dry F19-A2-dry-red-line-prefix 1 f19_a2_ok 0 "not connected network=$Y" "$Y"
m2_dry F19-A2-dry-red-no-exit-code 1 f19_a2_ok "" "connected network=$Y" "$Y"
m2_dry F19-A2-dry-red-no-network 1 f19_a2_ok 0 "connected network=$Y" ""

# A3: the node of Y then holds the newer version.
m2_dry F19-A3-dry-green 0 f19_a3_ok "$(records 2 1a1c)" "$(records 2 1a1c)"
m2_dry F19-A3-dry-red 1 f19_a3_ok "$(records 1 1a1b)" "$(records 2 1a1c)"
m2_dry F19-A3-dry-red-same-version-other-bytes 1 f19_a3_ok "$(records 2 1a1b)" "$(records 2 1a1c)"
m2_dry F19-A3-dry-red-y-sealed-empty 1 f19_a3_ok "$SEALED" "$(records 2 1a1c)"
m2_dry F19-A3-dry-red-no-version 1 f19_a3_ok "IdentityDoc 0a" "IdentityDoc 0a"
m2_dry F19-A3-dry-red-odd-hex 1 f19_a3_ok "$(records 2 1a1)" "$(records 2 1a1)"

# A4: seal control, the account is sealed through a node of X while the node of Y is stopped.
m2_dry F19-A4-dry-green 0 f19_a4_ok 0 "sealed account=$ID" "$ID"
m2_dry F19-A4-dry-red 1 f19_a4_ok 1 "sealed account=$ID" "$ID"
m2_dry F19-A4-dry-red-no-line 1 f19_a4_ok 0 "" "$ID"
m2_dry F19-A4-dry-red-other-account 1 f19_a4_ok 0 "sealed account=$(printf '%s' "$ID" | tr '0-9' '9876543210')" "$ID"
m2_dry F19-A4-dry-red-id-suffix 1 f19_a4_ok 0 "sealed account=${ID}0" "$ID"
m2_dry F19-A4-dry-red-no-account 1 f19_a4_ok 0 "sealed account=$ID" ""

# A5: the node of Y is up again, the sealing device connects, the bridge is still off.
m2_dry F19-A5-dry-green 0 f19_a5_ok 0 "connected network=$Y" "$Y" "$ENV_OFF"
m2_dry F19-A5-dry-red 1 f19_a5_ok 0 "" "$Y" "$ENV_OFF"
m2_dry F19-A5-dry-red-bridge-configured 1 f19_a5_ok 0 "connected network=$Y" "$Y" "$ENV_ON"
m2_dry F19-A5-dry-red-failed 1 f19_a5_ok 1 "connected network=$Y" "$Y" "$ENV_OFF"
m2_dry F19-A5-dry-red-no-environment 1 f19_a5_ok 0 "connected network=$Y" "$Y" ""

# A6: the node of Y answers with the frozen IdentityDoc, the seal and an empty DeviceList.
m2_dry F19-A6-dry-green 0 f19_a6_ok "$SEALED"
m2_dry F19-A6-dry-red 1 f19_a6_ok "$(records 2 1a1c)"
m2_dry F19-A6-dry-red-seal-not-verified 1 f19_a6_ok "IdentityDoc 0a0b0c0d
DeviceList empty
DeviceList-version 3
Seal 5a5b5c5d
Seal-verified no"
m2_dry F19-A6-dry-red-no-seal 1 f19_a6_ok "IdentityDoc 0a0b0c0d
DeviceList empty
Seal none
Seal-verified yes"
m2_dry F19-A6-dry-red-devicelist-not-empty 1 f19_a6_ok "IdentityDoc 0a0b0c0d
DeviceList 1a1b
Seal 5a5b5c5d
Seal-verified yes"
m2_dry F19-A6-dry-red-no-identitydoc 1 f19_a6_ok "DeviceList empty
Seal 5a5b5c5d
Seal-verified yes"
m2_dry F19-A6-dry-red-empty-identitydoc 1 f19_a6_ok "IdentityDoc
DeviceList empty
Seal 5a5b5c5d
Seal-verified yes"
m2_dry F19-A6-dry-red-no-verdict 1 f19_a6_ok "IdentityDoc 0a0b0c0d
DeviceList empty
Seal 5a5b5c5d"
m2_dry F19-A6-dry-red-verdict-twice 1 f19_a6_ok "$SEALED
Seal-verified no"
m2_dry F19-A6-dry-red-timeout 1 f19_a6_ok "error: timed out"
m2_dry F19-A6-dry-red-empty 1 f19_a6_ok ""

m2_dry_end
