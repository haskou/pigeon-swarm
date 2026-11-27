#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# OpenSSL (3.5 or later) as the independent oracle of ADR 0012 section 2.8
# condition 8: the ML-DSA-87 key derived under `pigeon.identity-pq.v2` (spec
# section 3.13.2) from a test seed, one frozen hedged ML-DSA-87 signature per
# dual-signed record domain, made with a fixed signing randomness
# (`hextest-entropy`), the domain as the FIPS 204 context and `domain || fields`
# as the message, and the ξ and public key of each ADR 0001 section 2.4 vector
# seed (the inputs of the AccountId known-answer vectors of spec section 3.13.7).
#   openssl_frozen.sh                       print the rows (`key = value`)
#   openssl_frozen.sh <openssl_frozen.txt>  check the file, exit 1 on any mismatch
# Runs on the host (the ./dev image has OpenSSL 3.0, which has no ML-DSA).
# Writes only into a temporary directory that it removes. Test values only:
# the seeds are public.
set -euo pipefail
# A failed openssl call inside a command substitution stops the script too.
shopt -s inherit_errexit

readonly SEED=0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr
readonly LABEL=pigeon.identity-pq.v2
readonly FIELDS='frozen record fields v1'
readonly DOMAINS=(pigeon.identity-doc.v2 pigeon.device-list.v2 pigeon.profile.v2 pigeon.governance-op.v1)
# The ADR 0001 section 2.4 vector seeds 1 to 3, in order.
readonly VECTOR_SEEDS=(
    abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01
    zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98
    0000000000000000000000000000000000000000000000000000000000000000
)
# FIPS 204 table 2: an ML-DSA-87 public key is 2 592 bytes, the tail of its DER.
readonly PUBLIC_KEY_LEN=2592
RND=$(for ((i = 64; i < 96; i++)); do printf '%02x' "$i"; done)
readonly RND

hex_of() { printf '%s' "$1" | od -An -tx1 -v | tr -d ' \n'; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# ξ = HKDF-SHA-256(seed, LABEL, 32) of the seed $1.
xi_of() {
    openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt "hexkey:$(hex_of "$1")" \
        -kdfopt "info:$LABEL" HKDF | tr -d ':\n' | tr 'A-F' 'a-f'
}

# Writes the ML-DSA-87 key of ξ $1 to $2 and prints its encoded public key.
key_of() {
    openssl genpkey -algorithm ML-DSA-87 -pkeyopt "hexseed:$1" -out "$2"
    openssl pkey -in "$2" -pubout -outform DER | tail -c "$PUBLIC_KEY_LEN" | od -An -tx1 -v | tr -d ' \n'
}

rows() {
    local xi pk domain index
    xi=$(xi_of "$SEED")
    pk=$(key_of "$xi" "$work/key.pem")
    echo "xi = $xi"
    echo "pk = $pk"
    echo "rnd = $RND"
    echo "fields = $(hex_of "$FIELDS")"
    for domain in "${DOMAINS[@]}"; do
        printf '%s%s' "$domain" "$FIELDS" > "$work/message"
        openssl pkeyutl -sign -rawin -inkey "$work/key.pem" -in "$work/message" \
            -pkeyopt "context-string:$domain" -pkeyopt "hextest-entropy:$RND" -out "$work/sig.bin"
        echo "sig.$domain = $(od -An -tx1 -v "$work/sig.bin" | tr -d ' \n')"
    done
    for index in "${!VECTOR_SEEDS[@]}"; do
        xi=$(xi_of "${VECTOR_SEEDS[$index]}")
        echo "vector$((index + 1)).xi = $xi"
        echo "vector$((index + 1)).pk = $(key_of "$xi" "$work/vector.pem")"
    done
}

if [ $# -eq 0 ]; then
    rows
    exit 0
fi
expected=$(rows)
actual=$(cat "$1")
if [ "$expected" != "$actual" ]; then
    echo "MISMATCH" >&2
    exit 1
fi
echo "PASS: the frozen ML-DSA-87 rows match OpenSSL ($(openssl version))"
