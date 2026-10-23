#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the two vector scripts of this directory, with
# planted-bug controls (handbook: every script check ships one):
#   1. openssl_frozen.sh accepts openssl_frozen.txt and refuses a copy with one
#      changed hex digit;
#   2. cut_acvp.py refuses ACVP files whose SHA-256 is not the pinned one (the
#      hash path, before any parsing).
# Needs OpenSSL 3.5 or later and python3 on the host (the ./dev image has
# OpenSSL 3.0, which has no ML-DSA). Writes only into a temporary directory
# that it removes.
#   selftest.sh        prints "SELF-TEST PASS" and exits 0, or names the failing check
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() {
    echo "SELF-TEST FAIL: $1" >&2
    exit 1
}

bash "$here/openssl_frozen.sh" "$here/openssl_frozen.txt" > "$work/good.out" 2>&1 \
    || fail "openssl_frozen.sh refuses the committed file: $(cat "$work/good.out")"

# Planted bug: the first hex digit of the profile signature changed.
awk '/^sig\.pigeon\.profile\.v1 = / { v = substr($3, 1, 1); n = (v == "0") ? "1" : "0"; $3 = n substr($3, 2) } { print }' \
    "$here/openssl_frozen.txt" > "$work/planted.txt"
cmp -s "$here/openssl_frozen.txt" "$work/planted.txt" && fail "the planted change did not change the file"
if bash "$here/openssl_frozen.sh" "$work/planted.txt" > "$work/planted.out" 2>&1; then
    fail "openssl_frozen.sh accepted a changed signature"
fi

# Planted bug: ACVP files with the right names and the wrong content.
mkdir "$work/acvp" "$work/out"
for name in keyGen sigVer sigGen; do
    printf '{"testGroups": []}' > "$work/acvp/$name.json"
done
if python3 -I "$here/cut_acvp.py" "$work/acvp" "$work/out" > "$work/cut.out" 2>&1; then
    fail "cut_acvp.py accepted files with another SHA-256"
fi
grep -q 'SHA-256' "$work/cut.out" || fail "cut_acvp.py failed for another reason: $(cat "$work/cut.out")"
[ -z "$(ls -A "$work/out")" ] || fail "cut_acvp.py wrote output before refusing"

echo "SELF-TEST PASS"
