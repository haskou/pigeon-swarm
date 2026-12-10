#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free dry cases of the assertion functions of flow F03 (assertions.sh):
# <FLOW>-A<x>-dry-green runs a function on an input that must pass,
# <FLOW>-A<x>-dry-red on one that must be refused; further -dry-red-<why> cases
# are the near misses (a record that differs by one byte, a missing record, a
# loose match). It runs in every e2e host step through
# e2e/flows/_m2_common/selftest.sh (DR1).
#
#   e2e/flows/_f03_same_state/selftest.sh     must exit 0
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=assertions.sh
. "$HERE/assertions.sh"

# shellcheck source=../_m2_common/helpers.sh
. "$HERE/../_m2_common/helpers.sh"
# shellcheck source=../f01_create_identity/parse.sh
. "$HERE/../f01_create_identity/parse.sh"

ID=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
OTHER=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
RECORDS="IdentityDoc 0a0b0c0d
DeviceList 1a1b1c1d1e
Profile 2a2b"
SAME_REORDERED="Profile 2a2b
IdentityDoc 0a0b0c0d
DeviceList 1a1b1c1d1e"
PROFILE_DIFFERS="IdentityDoc 0a0b0c0d
DeviceList 1a1b1c1d1e
Profile 2a2c"

# A1: an identity is created through one node and a message is put in its mailbox.
m2_dry F03-A1-dry-green 0 f03_a1_ok 0 "account-id $ID" 0
m2_dry F03-A1-dry-red 1 f03_a1_ok 0 "account-id $ID" 1
m2_dry F03-A1-dry-red-create-failed 1 f03_a1_ok 1 "account-id $ID" 0
m2_dry F03-A1-dry-red-no-id 1 f03_a1_ok 0 "seed shown" 0
m2_dry F03-A1-dry-red-short-id 1 f03_a1_ok 0 "account-id ${ID%?}" 0
m2_dry F03-A1-dry-red-two-ids 1 f03_a1_ok 0 "account-id $ID
account-id $OTHER" 0
m2_dry F03-A1-dry-red-no-exit-codes 1 f03_a1_ok "" "account-id $ID" ""

# A2: the IdentityDoc, the DeviceList and the Profile are byte-identical through a second node.
m2_dry F03-A2-dry-green 0 f03_a2_ok "$RECORDS" "$RECORDS"
m2_dry F03-A2-dry-green-other-order 0 f03_a2_ok "$RECORDS" "$SAME_REORDERED"
m2_dry F03-A2-dry-red 1 f03_a2_ok "$RECORDS" "$PROFILE_DIFFERS"
m2_dry F03-A2-dry-red-one-record-missing 1 f03_a2_ok "$RECORDS" "IdentityDoc 0a0b0c0d
DeviceList 1a1b1c1d1e"
m2_dry F03-A2-dry-red-both-missing-one 1 f03_a2_ok "IdentityDoc 0a0b0c0d
DeviceList 1a1b1c1d1e" "IdentityDoc 0a0b0c0d
DeviceList 1a1b1c1d1e"
m2_dry F03-A2-dry-red-empty 1 f03_a2_ok "" ""
m2_dry F03-A2-dry-red-empty-record 1 f03_a2_ok "IdentityDoc
DeviceList 1a1b1c1d1e
Profile 2a2b" "IdentityDoc
DeviceList 1a1b1c1d1e
Profile 2a2b"
m2_dry F03-A2-dry-red-odd-length-hex 1 f03_a2_ok "IdentityDoc 0a0b0c0
DeviceList 1a1b1c1d1e
Profile 2a2b" "IdentityDoc 0a0b0c0
DeviceList 1a1b1c1d1e
Profile 2a2b"
m2_dry F03-A2-dry-red-upper-case-hex 1 f03_a2_ok "IdentityDoc 0A0B0C0D
DeviceList 1a1b1c1d1e
Profile 2a2b" "IdentityDoc 0A0B0C0D
DeviceList 1a1b1c1d1e
Profile 2a2b"
m2_dry F03-A2-dry-red-record-twice 1 f03_a2_ok "$RECORDS
Profile 2a2b" "$RECORDS
Profile 2a2b"
m2_dry F03-A2-dry-red-name-prefix 1 f03_a2_ok "OldIdentityDoc 0a0b0c0d
DeviceList 1a1b1c1d1e
Profile 2a2b" "OldIdentityDoc 0a0b0c0d
DeviceList 1a1b1c1d1e
Profile 2a2b"
m2_dry F03-A2-dry-red-second-node-none 1 f03_a2_ok "$RECORDS" ""

# A3: receive through the second node returns the same mailbox contents.
m2_dry F03-A3-dry-green 0 f03_a3_ok 0 "payload matches"
m2_dry F03-A3-dry-green-noise 0 f03_a3_ok 0 "registering inbox
payload matches"
m2_dry F03-A3-dry-red 1 f03_a3_ok 1 ""
m2_dry F03-A3-dry-red-exit-ok-no-match 1 f03_a3_ok 0 "payload differs"
m2_dry F03-A3-dry-red-exit-fail-with-match 1 f03_a3_ok 1 "payload matches"
m2_dry F03-A3-dry-red-loose-match 1 f03_a3_ok 0 "payload matches not"
m2_dry F03-A3-dry-red-silence 1 f03_a3_ok 0 ""
m2_dry F03-A3-dry-red-no-exit-code 1 f03_a3_ok "" "payload matches"

m2_dry_end
