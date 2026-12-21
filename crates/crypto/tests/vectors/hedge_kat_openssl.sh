#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Oracle of ADR 0013 rule 3.8.2: OpenSSL (3.0 or later, `openssl
# kdf HKDF`) computes every hedged-derivation row of hedge_kat.txt, outside the
# `hkdf` crate.
#   hedge_kat_openssl.sh                   print the rows (`key = value`)
#   hedge_kat_openssl.sh <hedge_kat.txt>   check the file, exit 1 on any mismatch
# Runs on the host (macOS has OpenSSL 3.6) or in any image with OpenSSL 3.
#
# Rows root-key (ADR 0013 row 3, S = the seed) and device-auth-key (row 9, S = HK) carry
# the process context start time || counter, never an empty context.
# Inputs (test values, not keys of any profile): R = a0 a1 .. bf; the hedge key
# HK = 60 61 .. 7f; the root key = 20 21 .. 3f; the database key = 80 81 .. 9f;
# the seed = the 64 ASCII bytes below; the KDF header of the nonce AAD = alg 1,
# version 0x13, m = 262144, t = 3, p = 4, salt 00 01 .. 0f. The two mailbox-key nonce rows
# take the scalar (X), the mailbox id and the public half of the AAD from
# mailbox_key_wrap.txt, which mailbox_key_wrap_oracle.mjs makes without this crate.
# The device-auth-key, device-auth-key-nonce and private-prekeys-nonce rows: the device auth
# key (ADR 0013 row 9, no X, the process context as context);
# the nonce of its wrap (row 23) with the device key = c0 c1 .. df as X and the AAD
# label || version 1 || registration id 4242 (u32 BE); the nonce of the sealed private
# prekeys (row 24) with X = u32 BE length || plaintext, the plaintext = 00 01 .. (4956
# bytes, counting mod 256: the length of a record with no one-time prekey), and the AAD
# label || version 1 || registration id 4242 (u32 BE) || device id 2.
# The seed-nonce row: the nonce of the sealed seed (row 29) with the seed above as X and the AAD
# label || version 1 || account id e0 e1 .. ff.
# The os-keychain-value row: the T1 `os-keychain` value (ADR 0013 row 20, ADR 0008 section 2.8 row 0x10)
# with S = HK and no X; its context is the process context of rows 3 and 9
# (start time || counter): info = domain || 0x00 || PROCESS_CONTEXT.
# The received-write-key-nonce row: the nonce of the sealed received write key (row 30, ADR 0001 [A30]) with the WK
# scalar of mailbox_key_wrap.txt as X and the AAD label || version 1 || mailbox id || WK public half.
# The node rows (ADR 0031 section 6.2, ADR 0013 rows 11 and 37 to 40), one chain under the operator key
# OPERATOR_KEY = 40 41 .. 5f and the network id NETWORK_ID = 10 11 .. 1f (16 bytes): operator-hedge-key (row 37,
# plain HKDF of the operator key); node-secret (row 39, S = OHK, no X, context = the process context ||
# u8 len(network id) || network id); node-file-nonce (row 38, S = OHK, X = that node secret, the AAD of its
# file: pigeon.node.sealed-key.v1 || version 1 || kind 0x02 || n || network id); node-hedge-key (row 11, plain HKDF
# of that node secret); node-identity-key (row 40, S = NHK, the context of row 39); node-identity-file-nonce
# (row 38 for the identity seed: X = that seed, the AAD with kind 0x01).
# The node-hedged rows (ADR 0013 rows 12 and 45, S = the NHK above, no X): challenge-nonce (row 12) and
# admission-token (row 45), each with the process context (start time || counter, no network id).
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
# The process context of rows 3, 9 and 20 (as rows 26 and 27): u64 BE start time
# 1792800000123 ms (0x000001a16b35087b) then u64 BE counter 5.
PROCESS_CONTEXT=000001a16b35087b0000000000000005
HK=$(counting 96 32)
ROOT_KEY=$(counting 32 32)
DATABASE_KEY=$(counting 128 32)
SEED=0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr
PREAMBLE=01032000
HEADER=0113000004000300000004000000$(counting 0 16)
WRAP_AAD=$HEADER$PREAMBLE
DATABASE_AAD=$(hex_of pigeon.store.sqlcipher.v1)01
DEVICE_KEY=$(counting 192 32)
REGISTRATION_ID=00001092
DEVICE_KEY_AAD=$(hex_of pigeon.store.device-auth-key.v1)01$REGISTRATION_ID
PREKEYS_PLAINTEXT=$(counting 0 4956)
PREKEYS_PLAINTEXT_LEN=0000135c
PREKEYS_AAD=$(hex_of pigeon.store.private-prekeys.v1)01${REGISTRATION_ID}02
ACCOUNT_ID=$(counting 224 32)
SEED_AAD=$(hex_of pigeon.store.seed.v1)01$ACCOUNT_ID

VECTORS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
vector() { # <row name>: the hex value of a row of mailbox_key_wrap.txt
    local value
    value=$(grep "^$1 = " "$VECTORS_DIR/mailbox_key_wrap.txt" | head -n 1)
    printf '%s' "${value#"$1 = "}"
}
MAILBOX_ID=$(vector mailbox-id)
MK_AAD=$(hex_of pigeon.store.mailbox-key.v1)01$MAILBOX_ID$(vector mk-public)
WK_AAD=$(hex_of pigeon.store.mailbox-write-key.v1)01$MAILBOX_ID$(vector wk-public)
RECEIVED_AAD=$(hex_of pigeon.store.received-write-key.v1)01$MAILBOX_ID$(vector wk-public)
OPERATOR_KEY=$(counting 64 32)
NETWORK_ID=$(counting 16 16)
NODE_CONTEXT=${PROCESS_CONTEXT}10$NETWORK_ID
NODE_SECRET_AAD=$(hex_of pigeon.node.sealed-key.v1)010210$NETWORK_ID
NODE_IDENTITY_AAD=$(hex_of pigeon.node.sealed-key.v1)010110$NETWORK_ID
OHK=$(plain 32 "$OPERATOR_KEY" "$(hex_of pigeon.random.operator-hedge-key.v1)")
NODE_SECRET=$(hedged 32 "$R" "$OHK" "$(hex_of pigeon.random.node-secret.v1)00$NODE_CONTEXT")
NHK=$(plain 32 "$NODE_SECRET" "$(hex_of pigeon.random.node-hedge-key.v1)")
NODE_IDENTITY_KEY=$(hedged 32 "$R" "$NHK" "$(hex_of pigeon.random.node-identity-key.v1)00$NODE_CONTEXT")

rows() {
    echo "root-key = $(hedged 32 "$R" "$(hex_of "$SEED")" "$(hex_of pigeon.random.root-key.v1)00$PROCESS_CONTEXT")"
    echo "hedge-key = $(plain 32 "$ROOT_KEY" "$(hex_of pigeon.random.hedge-key.v1)")"
    echo "wrap-salt = $(hedged 16 "$R" "$HK" "$(hex_of pigeon.random.wrap-salt.v1)00$PREAMBLE")"
    echo "wrap-nonce = $(hedged 12 "$R" "$HK$ROOT_KEY" "$(hex_of pigeon.random.wrap-nonce.v1)000022$WRAP_AAD")"
    echo "database-key = $(hedged 32 "$R" "$HK" "$(hex_of pigeon.random.database-key.v1)0001")"
    echo "database-key-nonce = $(hedged 12 "$R" "$HK$DATABASE_KEY" "$(hex_of pigeon.random.database-key-nonce.v1)00001a$DATABASE_AAD")"
    echo "mailbox-key-nonce = $(hedged 12 "$R" "$HK$(vector mk-scalar)" "$(hex_of pigeon.random.mailbox-key-nonce.v1)00005d$MK_AAD")"
    echo "mailbox-write-key-nonce = $(hedged 12 "$R" "$HK$(vector wk-scalar)" "$(hex_of pigeon.random.mailbox-write-key-nonce.v1)000063$WK_AAD")"
    echo "device-auth-key = $(hedged 32 "$R" "$HK" "$(hex_of pigeon.random.device-auth-key.v1)00$PROCESS_CONTEXT")"
    echo "device-auth-key-nonce = $(hedged 12 "$R" "$HK$DEVICE_KEY" "$(hex_of pigeon.random.device-auth-key-nonce.v1)000024$DEVICE_KEY_AAD")"
    echo "private-prekeys-nonce = $(hedged 12 "$R" "$HK$PREKEYS_PLAINTEXT_LEN$PREKEYS_PLAINTEXT" "$(hex_of pigeon.random.private-prekeys-nonce.v1)000025$PREKEYS_AAD")"
    echo "seed-nonce = $(hedged 12 "$R" "$HK$(hex_of "$SEED")" "$(hex_of pigeon.random.seed-nonce.v1)000035$SEED_AAD")"
    echo "received-write-key-nonce = $(hedged 12 "$R" "$HK$(vector wk-scalar)" "$(hex_of pigeon.random.received-write-key-nonce.v1)000064$RECEIVED_AAD")"
    echo "os-keychain-value = $(hedged 32 "$R" "$HK" "$(hex_of pigeon.random.os-keychain-value.v1)00$PROCESS_CONTEXT")"
    echo "operator-hedge-key = $OHK"
    echo "node-secret = $NODE_SECRET"
    echo "node-file-nonce = $(hedged 12 "$R" "$OHK$NODE_SECRET" "$(hex_of pigeon.random.node-file-nonce.v1)00002c$NODE_SECRET_AAD")"
    echo "node-hedge-key = $NHK"
    echo "node-identity-key = $NODE_IDENTITY_KEY"
    echo "node-identity-file-nonce = $(hedged 12 "$R" "$OHK$NODE_IDENTITY_KEY" "$(hex_of pigeon.random.node-file-nonce.v1)00002c$NODE_IDENTITY_AAD")"
    echo "challenge-nonce = $(hedged 32 "$R" "$NHK" "$(hex_of pigeon.random.challenge-nonce.v1)00$PROCESS_CONTEXT")"
    echo "admission-token = $(hedged 32 "$R" "$NHK" "$(hex_of pigeon.random.admission-token.v1)00$PROCESS_CONTEXT")"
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
