#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Oracle of ADR 0013 rule 3.8.2 (card PS-235): OpenSSL (3.0 or later, `openssl
# kdf HKDF`) computes every hedged-derivation row of hedge_kat.txt, outside the
# `hkdf` crate.
#   hedge_kat_openssl.sh                   print the rows (`key = value`)
#   hedge_kat_openssl.sh <hedge_kat.txt>   check the file, exit 1 on any mismatch
# Runs on the host (macOS has OpenSSL 3.6) or in any image with OpenSSL 3.
#
# Inputs (test values, not keys of any profile): R = a0 a1 .. bf; the hedge key
# HK = 60 61 .. 7f; the root key = 20 21 .. 3f; the database key = 80 81 .. 9f;
# the seed = the 64 ASCII bytes below; the KDF header of the nonce AAD = alg 1,
# version 0x13, m = 262144, t = 3, p = 4, salt 00 01 .. 0f.
set -euo pipefail

counting() { # <first byte> <count>: hex of first, first + 1, ...
    local first=$1 count=$2 index out=""
    for ((index = 0; index < count; index++)); do
        out+=$(printf '%02x' $(((first + index) % 256)))
    done
    printf '%s' "$out"
}
hex_of() { printf '%s' "$1" | od -An -tx1 -v | tr -d ' \n'; }
hedged() { # <length> <salt R hex> <ikm S||X hex> <info hex>
    openssl kdf -keylen "$1" -kdfopt digest:SHA256 -kdfopt "hexsalt:$2" -kdfopt "hexkey:$3" \
        -kdfopt "hexinfo:$4" HKDF | tr -d ':\n' | tr 'A-F' 'a-f'
}
plain() { # <length> <ikm hex> <info hex>: HKDF with no salt (32 zero bytes)
    openssl kdf -keylen "$1" -kdfopt digest:SHA256 -kdfopt "hexkey:$2" -kdfopt "hexinfo:$3" HKDF \
        | tr -d ':\n' | tr 'A-F' 'a-f'
}

R=$(counting 160 32)
HK=$(counting 96 32)
ROOT_KEY=$(counting 32 32)
DATABASE_KEY=$(counting 128 32)
SEED=0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr
PREAMBLE=01032000
HEADER=0113000004000300000004000000$(counting 0 16)
WRAP_AAD=$HEADER$PREAMBLE
DATABASE_AAD=$(hex_of pigeon.store.sqlcipher.v1)01

rows() {
    echo "root-key = $(hedged 32 "$R" "$(hex_of "$SEED")" "$(hex_of pigeon.random.root-key.v1)00")"
    echo "hedge-key = $(plain 32 "$ROOT_KEY" "$(hex_of pigeon.random.hedge-key.v1)")"
    echo "wrap-salt = $(hedged 16 "$R" "$HK" "$(hex_of pigeon.random.wrap-salt.v1)00$PREAMBLE")"
    echo "wrap-nonce = $(hedged 12 "$R" "$HK$ROOT_KEY" "$(hex_of pigeon.random.wrap-nonce.v1)000022$WRAP_AAD")"
    echo "database-key = $(hedged 32 "$R" "$HK" "$(hex_of pigeon.random.database-key.v1)0001")"
    echo "database-key-nonce = $(hedged 12 "$R" "$HK$DATABASE_KEY" "$(hex_of pigeon.random.database-key-nonce.v1)00001a$DATABASE_AAD")"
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
echo "PASS: all $(echo "$expected" | wc -l | tr -d ' ') hedge rows match OpenSSL"
