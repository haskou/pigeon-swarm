#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free dry cases of the assertion functions of flow F25 (assertions.sh):
# <FLOW>-A<x>-dry-green runs a function on an input that must pass,
# <FLOW>-A<x>-dry-red on one that must be refused; further -dry-red-<why> cases
# are the near misses (a loose substring, a missing counter, one block exactly,
# 90 percent of the file). It runs in every e2e host step through
# e2e/flows/_m2_common/selftest.sh (DR1).
#
#   e2e/flows/_f25_large_file/selftest.sh     must exit 0
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=assertions.sh
. "$HERE/assertions.sh"

# shellcheck source=../_m2_common/helpers.sh
. "$HERE/../_m2_common/helpers.sh"

SIZE=104857600
NINETY_PERCENT=94371840
BLOCK=262144
SHA=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
SHA2=fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
OBJ=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
OBJ2=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb

# status <relay_bytes> <forwarded_bytes> <forwarding_refused>: a status text.
status() { printf 'pigeon-node-status v1\nrelay_bytes=%s\nforwarded_bytes=%s\nforwarding_refused=%s\nstore_writable=true\n' "$1" "$2" "$3"; }

# A1: a file of at least 100 MB, its SHA-256 recorded, uploaded to one node.
m2_dry F25-A1-dry-green 0 f25_a1_ok "$SIZE" "$SHA" "uploaded object=$OBJ bytes=$SIZE"
m2_dry F25-A1-dry-green-noise 0 f25_a1_ok "$SIZE" "$SHA" "connecting
uploaded object=$OBJ bytes=$SIZE
done"
m2_dry F25-A1-dry-red 1 f25_a1_ok "$SIZE" "$SHA" "uploaded object=$OBJ bytes=$((SIZE - 1))"
m2_dry F25-A1-dry-red-small-file 1 f25_a1_ok 1000000 "$SHA" "uploaded object=$OBJ bytes=1000000"
m2_dry F25-A1-dry-red-just-below-100mb 1 f25_a1_ok 99999999 "$SHA" "uploaded object=$OBJ bytes=99999999"
m2_dry F25-A1-dry-red-no-sha 1 f25_a1_ok "$SIZE" "" "uploaded object=$OBJ bytes=$SIZE"
m2_dry F25-A1-dry-red-short-sha 1 f25_a1_ok "$SIZE" "${SHA%?}" "uploaded object=$OBJ bytes=$SIZE"
m2_dry F25-A1-dry-red-upper-sha 1 f25_a1_ok "$SIZE" "$(printf '%s' "$SHA" | tr 'a-f' 'A-F')" "uploaded object=$OBJ bytes=$SIZE"
m2_dry F25-A1-dry-red-no-output 1 f25_a1_ok "$SIZE" "$SHA" ""
m2_dry F25-A1-dry-red-other-verb 1 f25_a1_ok "$SIZE" "$SHA" "pulled object=$OBJ bytes=$SIZE"
m2_dry F25-A1-dry-red-bytes-suffix 1 f25_a1_ok "$SIZE" "$SHA" "uploaded object=$OBJ bytes=${SIZE}0"
m2_dry F25-A1-dry-red-short-object 1 f25_a1_ok "$SIZE" "$SHA" "uploaded object=${OBJ%?} bytes=$SIZE"
m2_dry F25-A1-dry-red-two-lines 1 f25_a1_ok "$SIZE" "$SHA" "uploaded object=$OBJ bytes=$SIZE
uploaded object=$OBJ2 bytes=$SIZE"

# A2: replicated to a second node by the explicit pull.
m2_dry F25-A2-dry-green 0 f25_a2_ok "$OBJ" "$SIZE" "pulled object=$OBJ bytes=$SIZE"
m2_dry F25-A2-dry-red 1 f25_a2_ok "$OBJ" "$SIZE" "pulled object=$OBJ2 bytes=$SIZE"
m2_dry F25-A2-dry-red-short-pull 1 f25_a2_ok "$OBJ" "$SIZE" "pulled object=$OBJ bytes=$((SIZE - 262144))"
m2_dry F25-A2-dry-red-no-output 1 f25_a2_ok "$OBJ" "$SIZE" ""
m2_dry F25-A2-dry-red-error 1 f25_a2_ok "$OBJ" "$SIZE" "error=ObjectUnavailable"
m2_dry F25-A2-dry-red-bad-id 1 f25_a2_ok "short" "$SIZE" "pulled object=short bytes=$SIZE"

# A3: downloaded from the second node, SHA-256 equal.
m2_dry F25-A3-dry-green 0 f25_a3_ok "$SHA" "$SHA"
m2_dry F25-A3-dry-red 1 f25_a3_ok "$SHA" "$SHA2"
m2_dry F25-A3-dry-red-empty-both 1 f25_a3_ok "" ""
m2_dry F25-A3-dry-red-empty-download 1 f25_a3_ok "$SHA" ""
m2_dry F25-A3-dry-red-short 1 f25_a3_ok "${SHA%?}" "${SHA%?}"

# A4: on the direct path no node moved a relay byte.
m2_dry F25-A4-dry-green 0 f25_a4_ok "$(status 5000 0 0)" "$(status 5000 0 0)"
m2_dry F25-A4-dry-green-zero 0 f25_a4_ok "$(status 0 0 0)" "$(status 0 0 0)"
m2_dry F25-A4-dry-red 1 f25_a4_ok "$(status 5000 0 0)" "$(status 5001 0 0)"
m2_dry F25-A4-dry-red-one-block 1 f25_a4_ok "$(status 0 0 0)" "$(status "$BLOCK" 0 0)"
m2_dry F25-A4-dry-red-dead-counter 1 f25_a4_ok "pigeon-node-status v1" "pigeon-node-status v1"
m2_dry F25-A4-dry-red-counter-appears 1 f25_a4_ok "pigeon-node-status v1" "$(status 0 0 0)"
m2_dry F25-A4-dry-red-name-prefix 1 f25_a4_ok "xrelay_bytes=0" "xrelay_bytes=0"
m2_dry F25-A4-dry-red-counter-reset 1 f25_a4_ok "$(status 5000 0 0)" "$(status 10 0 0)"
m2_dry F25-A4-dry-red-twice 1 f25_a4_ok "relay_bytes=0
relay_bytes=0" "relay_bytes=0
relay_bytes=0"
m2_dry F25-A4-dry-red-value-suffix 1 f25_a4_ok "relay_bytes=0 bytes" "relay_bytes=0 bytes"
m2_dry F25-A4-dry-red-leading-zero 1 f25_a4_ok "relay_bytes=00" "relay_bytes=00"

# A5: control, a relayed signalling exchange moves the relay counter.
m2_dry F25-A5-dry-green 0 f25_a5_ok "$(status 0 0 0)" "$(status 3200 0 0)"
m2_dry F25-A5-dry-red 1 f25_a5_ok "$(status 3200 0 0)" "$(status 3200 0 0)"
m2_dry F25-A5-dry-red-dead-counter 1 f25_a5_ok "pigeon-node-status v1" "pigeon-node-status v1"
m2_dry F25-A5-dry-red-other-counter-moved 1 f25_a5_ok "$(status 0 0 0)" "$(status 0 9000 1)"
m2_dry F25-A5-dry-red-went-down 1 f25_a5_ok "$(status 9000 0 0)" "$(status 0 0 0)"

# A6: forwarded path: equal download, forwarded bytes at least the file, relay growth under one block.
m2_dry F25-A6-dry-green 0 f25_a6_ok "$SIZE" "$SHA" "$SHA" "$(status 100 0 0)" "$(status 4100 $((SIZE + 5000)) 0)"
m2_dry F25-A6-dry-green-exact-size 0 f25_a6_ok "$SIZE" "$SHA" "$SHA" "$(status 0 0 0)" "$(status 0 "$SIZE" 0)"
m2_dry F25-A6-dry-green-just-under-a-block 0 f25_a6_ok "$SIZE" "$SHA" "$SHA" "$(status 0 0 0)" "$(status $((BLOCK - 1)) "$SIZE" 0)"
m2_dry F25-A6-dry-red 1 f25_a6_ok "$SIZE" "$SHA" "$SHA2" "$(status 100 0 0)" "$(status 4100 "$SIZE" 0)"
m2_dry F25-A6-dry-red-relay-one-block 1 f25_a6_ok "$SIZE" "$SHA" "$SHA" "$(status 0 0 0)" "$(status "$BLOCK" "$SIZE" 0)"
m2_dry F25-A6-dry-red-relay-90-percent 1 f25_a6_ok "$SIZE" "$SHA" "$SHA" "$(status 0 0 0)" "$(status "$NINETY_PERCENT" "$SIZE" 0)"
m2_dry F25-A6-dry-red-forwarded-short 1 f25_a6_ok "$SIZE" "$SHA" "$SHA" "$(status 0 0 0)" "$(status 0 $((SIZE - 1)) 0)"
m2_dry F25-A6-dry-red-forwarded-zero 1 f25_a6_ok "$SIZE" "$SHA" "$SHA" "$(status 0 0 0)" "$(status 0 0 0)"
m2_dry F25-A6-dry-red-no-forward-counter 1 f25_a6_ok "$SIZE" "$SHA" "$SHA" "relay_bytes=0" "relay_bytes=0"
m2_dry F25-A6-dry-red-no-relay-counter 1 f25_a6_ok "$SIZE" "$SHA" "$SHA" "forwarded_bytes=0" "forwarded_bytes=$SIZE"
m2_dry F25-A6-dry-red-empty-sha 1 f25_a6_ok "$SIZE" "" "" "$(status 0 0 0)" "$(status 0 "$SIZE" 0)"
m2_dry F25-A6-dry-red-no-size 1 f25_a6_ok "" "$SHA" "$SHA" "$(status 0 0 0)" "$(status 0 "$SIZE" 0)"

# A7: forwarding off: ObjectUnavailable at b, the refusal at r, no relay fallback.
m2_dry F25-A7-dry-green 0 f25_a7_ok "error=ObjectUnavailable" "$(status 100 0 0)" "$(status 4100 0 1)"
m2_dry F25-A7-dry-green-noise 0 f25_a7_ok "dialing
error=ObjectUnavailable" "$(status 0 0 0)" "$(status 0 0 3)"
m2_dry F25-A7-dry-green-just-under-a-block 0 f25_a7_ok "error=ObjectUnavailable" "$(status 0 0 0)" "$(status $((BLOCK - 1)) 0 1)"
m2_dry F25-A7-dry-red 1 f25_a7_ok "pulled object=$OBJ bytes=$SIZE" "$(status 0 0 0)" "$(status 0 0 1)"
m2_dry F25-A7-dry-red-no-refusal 1 f25_a7_ok "error=ObjectUnavailable" "$(status 0 0 0)" "$(status 0 0 0)"
m2_dry F25-A7-dry-red-relay-one-block 1 f25_a7_ok "error=ObjectUnavailable" "$(status 0 0 0)" "$(status "$BLOCK" 0 1)"
m2_dry F25-A7-dry-red-relay-90-percent 1 f25_a7_ok "error=ObjectUnavailable" "$(status 0 0 0)" "$(status "$NINETY_PERCENT" 0 1)"
m2_dry F25-A7-dry-red-timeout 1 f25_a7_ok "error=timeout" "$(status 0 0 0)" "$(status 0 0 1)"
m2_dry F25-A7-dry-red-generic-error 1 f25_a7_ok "error=failed" "$(status 0 0 0)" "$(status 0 0 1)"
m2_dry F25-A7-dry-red-word-prefix 1 f25_a7_ok "error=ObjectUnavailable2" "$(status 0 0 0)" "$(status 0 0 1)"
m2_dry F25-A7-dry-red-no-output 1 f25_a7_ok "" "$(status 0 0 0)" "$(status 0 0 1)"
m2_dry F25-A7-dry-red-twice 1 f25_a7_ok "error=ObjectUnavailable
error=ObjectUnavailable" "$(status 0 0 0)" "$(status 0 0 1)"
m2_dry F25-A7-dry-red-no-refusal-counter 1 f25_a7_ok "error=ObjectUnavailable" "relay_bytes=0" "relay_bytes=0"

m2_dry_end
