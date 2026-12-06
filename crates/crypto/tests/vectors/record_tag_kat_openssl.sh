#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Oracle of the record tags and the record-set sum of ADR 0002 section 2.12:
# OpenSSL (3.0 or later, `openssl kdf HKDF` and `openssl mac HMAC`) computes
# every key, tag and element of record_tag_kat.txt outside the `hkdf` and `hmac`
# crates, and Python integers add the elements mod 2^256 (little-endian).
#   record_tag_kat_openssl.sh                        print the rows (`key = value`)
#   record_tag_kat_openssl.sh <record_tag_kat.txt>   check the file, exit 1 on any mismatch
# Runs on the host or in any image with OpenSSL 3, xxd and python3.
#
# Inputs (test values, not keys of any profile): the database key = 80 81 .. 9f
# (as in hedge_kat_openssl.sh); record one = name "record.one", sequence 7,
# value the ASCII bytes "the first value"; record two = name "record.two",
# sequence 0x0102030405060708, value 00 01 .. (300 bytes, counting mod 256).
# The two length-prefix rows: name "ab" with value "c" and name "a" with value
# "bc", both with sequence 1, so name || value is the same three bytes.
set -euo pipefail

counting() { # <first byte> <count>: hex of first, first + 1, ...
    local first=$1 count=$2 index out=""
    for ((index = 0; index < count; index++)); do
        out+=$(printf '%02x' $(((first + index) % 256)))
    done
    printf '%s' "$out"
}
hex_of() { printf '%s' "$1" | od -An -tx1 -v | tr -d ' \n'; }
hkdf() { # <ikm hex> <info hex>: HKDF-SHA256 with no salt, 32 bytes
    openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt "hexkey:$1" -kdfopt "hexinfo:$2" HKDF \
        | tr -d ':\n' | tr 'A-F' 'a-f'
}
hmac() { # <key hex> <message hex>: HMAC-SHA256
    printf '%s' "$2" | xxd -r -p | openssl mac -digest SHA256 -macopt "hexkey:$1" HMAC \
        | tr -d ':\n' | tr 'A-F' 'a-f'
}
tag_input() { # <name> <sequence hex, 16 digits> <value hex>
    printf '%08x%s%s%s' "${#1}" "$(hex_of "$1")" "$2" "$3"
}
sum_le() { # <element hex>...: the sum mod 2^256, each a 256-bit little-endian integer
    python3 -I -c '
import sys
total = sum(int.from_bytes(bytes.fromhex(e), "little") for e in sys.argv[1:]) % 2**256
print(total.to_bytes(32, "little").hex())' "$@"
}
difference_le() { # <a hex> <b hex>: a - b mod 2^256, little-endian
    python3 -I -c '
import sys
a, b = (int.from_bytes(bytes.fromhex(e), "little") for e in sys.argv[1:3])
print(((a - b) % 2**256).to_bytes(32, "little").hex())' "$1" "$2"
}

DATABASE_KEY=$(counting 128 32)
TAG_KEY=$(hkdf "$DATABASE_KEY" "$(hex_of pigeon.store.record-tag.v1)")
SET_KEY=$(hkdf "$DATABASE_KEY" "$(hex_of pigeon.store.record-set.v1)")
TAG_ONE=$(hmac "$TAG_KEY" "$(tag_input record.one 0000000000000007 "$(hex_of 'the first value')")")
TAG_TWO=$(hmac "$TAG_KEY" "$(tag_input record.two 0102030405060708 "$(counting 0 300)")")
ELEMENT_ONE=$(hmac "$SET_KEY" "$TAG_ONE")
ELEMENT_TWO=$(hmac "$SET_KEY" "$TAG_TWO")

rows() {
    echo "record-tag-key = $TAG_KEY"
    echo "record-set-key = $SET_KEY"
    echo "record-tag-one = $TAG_ONE"
    echo "record-tag-two = $TAG_TWO"
    echo "record-element-one = $ELEMENT_ONE"
    echo "record-element-two = $ELEMENT_TWO"
    echo "record-set-sum-one-two = $(sum_le "$ELEMENT_ONE" "$ELEMENT_TWO")"
    echo "record-set-sum-minus-two = $(difference_le 00 "$ELEMENT_TWO")"
    echo "record-tag-ab-c = $(hmac "$TAG_KEY" "$(tag_input ab 0000000000000001 "$(hex_of c)")")"
    echo "record-tag-a-bc = $(hmac "$TAG_KEY" "$(tag_input a 0000000000000001 "$(hex_of bc)")")"
}

if [ $# -eq 0 ]; then
    rows
    exit 0
fi
expected=$(rows)
actual=$(grep -v '^#' "$1")
if [ "$expected" != "$actual" ]; then
    echo "MISMATCH" >&2
    diff <(echo "$expected") <(echo "$actual") >&2 || true
    exit 1
fi
echo "PASS: all $(echo "$expected" | wc -l | tr -d ' ') record tag rows match OpenSSL"
