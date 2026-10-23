#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# OpenSSL (3.5 or later) as the independent oracle of ADR 0012 section 2.8
# condition 8 (card PS-265): the `pigeon.identity-pq.v1` key from a test seed,
# and one frozen hedged ML-DSA-65 signature per dual-signed record domain, made
# with a fixed signing randomness (`hextest-entropy`), the domain as the FIPS
# 204 context and `domain || fields` as the message.
#   openssl_frozen.sh                       print the rows (`key = value`)
#   openssl_frozen.sh <openssl_frozen.txt>  check the file, exit 1 on any mismatch
# Runs on the host (macOS has OpenSSL 3.6). Writes only into a temporary
# directory that it removes. Test values only: the seed is public.
set -euo pipefail

readonly SEED=0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr
readonly LABEL=pigeon.identity-pq.v1
readonly FIELDS='frozen record fields v1'
readonly DOMAINS=(pigeon.identity-doc.v1 pigeon.device-list.v1 pigeon.profile.v1 pigeon.governance-op.v1)
RND=$(for ((i = 64; i < 96; i++)); do printf '%02x' "$i"; done)
readonly RND

hex_of() { printf '%s' "$1" | od -An -tx1 -v | tr -d ' \n'; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

rows() {
    local xi pk domain
    xi=$(openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt "hexkey:$(hex_of "$SEED")" \
        -kdfopt "info:$LABEL" HKDF | tr -d ':\n' | tr 'A-F' 'a-f')
    openssl genpkey -algorithm ML-DSA-65 -pkeyopt "hexseed:$xi" -out "$work/key.pem"
    pk=$(openssl pkey -in "$work/key.pem" -pubout -outform DER | tail -c 1952 | od -An -tx1 -v | tr -d ' \n')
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
echo "PASS: the frozen ML-DSA-65 rows match OpenSSL ($(openssl version))"
