#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free dry cases of the assertion functions of flow F02 (assertions.sh):
# <FLOW>-A<x>-dry-green runs a function on an input that must pass,
# <FLOW>-A<x>-dry-red on one that must be refused; further -dry-red-<why> cases
# are the near misses (a silent failure, a generic error, another typed refusal,
# a loose substring). It runs in every e2e host step through
# e2e/flows/_m2_common/selftest.sh (DR1).
#
#   e2e/flows/_f02_refused_then_enter/selftest.sh     must exit 0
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
OUT="account-id $ID"
RECOVER_OUT="account-id $ID
device-id 2"
FOUND="recovering
Account found on the node: $ID
device listed and published"

# A1: the closed node refuses the first IdentityDoc with the typed refusal.
m2_dry F02-A1-dry-green 0 f02_a1_ok 1 "identity not created: the node refused: RegistrationClosed"
m2_dry F02-A1-dry-green-punctuation 0 f02_a1_ok 1 "error: Rejected(RegistrationClosed)"
m2_dry F02-A1-dry-red 1 f02_a1_ok 1 "error: the node refused: NetworkNotListed"
m2_dry F02-A1-dry-red-silence 1 f02_a1_ok 1 ""
m2_dry F02-A1-dry-red-exit-zero 1 f02_a1_ok 0 "RegistrationClosed"
m2_dry F02-A1-dry-red-generic 1 f02_a1_ok 1 "error: the request failed"
m2_dry F02-A1-dry-red-timeout 1 f02_a1_ok 1 "error: timed out waiting for the node"
m2_dry F02-A1-dry-red-longer-word 1 f02_a1_ok 1 "RegistrationClosedAlready"
m2_dry F02-A1-dry-red-prefixed-word 1 f02_a1_ok 1 "NotRegistrationClosed"
m2_dry F02-A1-dry-red-lower-case 1 f02_a1_ok 1 "registration closed"
m2_dry F02-A1-dry-red-no-exit-code 1 f02_a1_ok "" "RegistrationClosed"
m2_dry F02-A1-dry-red-exit-not-a-number 1 f02_a1_ok x "RegistrationClosed"

# A2: the identity is created on another node of the same network.
m2_dry F02-A2-dry-green 0 f02_a2_ok 0 "$OUT"
m2_dry F02-A2-dry-green-with-seed-grid 0 f02_a2_ok 0 "01  abcd  e
$OUT
done"
m2_dry F02-A2-dry-red 1 f02_a2_ok 1 "$OUT"
m2_dry F02-A2-dry-red-no-id 1 f02_a2_ok 0 "seed shown"
m2_dry F02-A2-dry-red-short-id 1 f02_a2_ok 0 "account-id ${ID%?}"
m2_dry F02-A2-dry-red-upper-id 1 f02_a2_ok 0 "account-id $(printf '%s' "$ID" | tr 'a-f' 'A-F')"
m2_dry F02-A2-dry-red-two-ids 1 f02_a2_ok 0 "$OUT
account-id $OTHER"
m2_dry F02-A2-dry-red-name-prefix 1 f02_a2_ok 0 "old-account-id $ID"
m2_dry F02-A2-dry-red-no-exit-code 1 f02_a2_ok "" "$OUT"

# A3: the client enters the first node and it serves the identity.
m2_dry F02-A3-dry-green 0 f02_a3_ok 0 "$RECOVER_OUT" "$FOUND" "$ID"
m2_dry F02-A3-dry-red 1 f02_a3_ok 1 "" "node holds no identity for the seed" "$ID"
m2_dry F02-A3-dry-red-other-account 1 f02_a3_ok 0 "account-id $OTHER" "Account found on the node: $OTHER" "$ID"
m2_dry F02-A3-dry-red-not-found-line 1 f02_a3_ok 0 "$RECOVER_OUT" "device listed and published" "$ID"
m2_dry F02-A3-dry-red-found-other-id 1 f02_a3_ok 0 "$RECOVER_OUT" "Account found on the node: $OTHER" "$ID"
m2_dry F02-A3-dry-red-found-line-suffix 1 f02_a3_ok 0 "$RECOVER_OUT" "Account found on the node: ${ID}0" "$ID"
m2_dry F02-A3-dry-red-no-account-line 1 f02_a3_ok 0 "device-id 2" "$FOUND" "$ID"
m2_dry F02-A3-dry-red-no-expected-id 1 f02_a3_ok 0 "$RECOVER_OUT" "$FOUND" ""

m2_dry_end
