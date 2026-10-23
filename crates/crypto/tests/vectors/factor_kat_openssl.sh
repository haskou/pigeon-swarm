#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Oracle 3 of ADR 0008 section 2.11: OpenSSL (3.0 or later, `openssl kdf HKDF`)
# re-derives every HMAC, SHA-256 and HKDF row of factor_kat.txt. It does not
# cover hash_to_curve or ECDH (OpenSSL has no RFC 9380 API); oracles 1 and 2 do.
#   factor_kat_openssl.sh <factor_kat.txt>   check the file, exit 1 on any mismatch
#   factor_kat_openssl.sh --self-test <dir>  planted-bug controls: a flipped digit
#                                            and a missing key must both fail; the
#                                            planted files go into <dir> only
# Runs on the host (macOS has OpenSSL 3.6) or in any image with OpenSSL 3.
set -euo pipefail

# ADR 0002 section 2.9 vector A pw_keys (256 MiB and 1 MiB) and its 1 MiB
# `pigeon.unlock.v1` wrap key over factor bytes 20..3f: the last one is an
# already-accepted vector, so it proves the HKDF call shape used here.
readonly PW_KEY_A_256MIB=446539bd5c5b1ecce56f2120d87c64925395b4bb2016d9369e17e67a0a2cd8db
readonly PW_KEY_A_1MIB=00a25649dddfe222ccc5e274c6e01824376754449f71182d45084a020f3b5e19
readonly ADR0002_A_1MIB_WRAP_KEY=04476a4003f0608ccc2f9bbb129bbcb346590c9bc02a2c8568f1d7b0e75f48ea
readonly COMMON_RAW=202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
readonly KINDS=(macos-se windows-tpm windows-tpm-rsa linux-tpm os-keychain)

hkdf32() { # <ikm hex> <info ascii>: HKDF-SHA256, no salt, 32 bytes, lowercase hex
    openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt "hexkey:$1" -kdfopt "info:$2" HKDF \
        | tr -d ':\n' | tr 'A-F' 'a-f'
}
hex_of() { printf '%s' "$1" | od -An -tx1 -v | tr -d ' \n'; }
sha256_hex() { printf '%s' "$1" | openssl dgst -sha256 -r | cut -d' ' -f1; }
hmac_hex() { # <key hex> <message ascii>
    printf '%s' "$2" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$1" -r | cut -d' ' -f1
}
value_of() { # <file> <key>: the value of exactly one `key = value` line
    local count
    count=$(grep -c -- "^$2 = " "$1" || true)
    if [ "$count" != 1 ]; then
        echo "key $2: expected 1 line, found $count" >&2
        return 1
    fi
    grep -- "^$2 = " "$1" | cut -d' ' -f3
}

check_file() {
    local file=$1 failures=0 checked=0
    expect() { # <name> <computed> <recorded>
        checked=$((checked + 1))
        if [ "$2" != "$3" ]; then
            echo "MISMATCH $1: computed $2, file has $3" >&2
            failures=$((failures + 1))
        fi
    }
    expect adr0002.A_1MiB.unlock_v1 "$(hkdf32 "$PW_KEY_A_1MIB$COMMON_RAW" pigeon.unlock.v1)" "$ADR0002_A_1MIB_WRAP_KEY"
    local kind raw
    for kind in macos-se windows-tpm windows-tpm-rsa os-keychain; do
        raw=$(value_of "$file" "$kind.raw")
        expect "$kind.factor" "$(hkdf32 "$raw" "pigeon.factor.$kind.v1")" "$(value_of "$file" "$kind.factor")"
    done
    expect linux-tpm.input "$(hex_of pigeon.factor.linux-tpm.input.v1)" "$(value_of "$file" linux-tpm.input)"
    raw=$(hmac_hex "$(value_of "$file" linux-tpm.hmac_key)" pigeon.factor.linux-tpm.input.v1)
    expect linux-tpm.raw "$raw" "$(value_of "$file" linux-tpm.raw)"
    expect linux-tpm.factor "$(hkdf32 "$raw" pigeon.factor.linux-tpm.v1)" "$(value_of "$file" linux-tpm.factor)"
    expect windows-tpm-rsa.input "$(hex_of pigeon.factor.windows-tpm-rsa.input.v1)" "$(value_of "$file" windows-tpm-rsa.input)"
    expect windows-tpm-rsa.digest "$(sha256_hex pigeon.factor.windows-tpm-rsa.input.v1)" "$(value_of "$file" windows-tpm-rsa.digest)"
    for kind in "${KINDS[@]}"; do
        expect "common.$kind.factor" "$(hkdf32 "$COMMON_RAW" "pigeon.factor.$kind.v1")" "$(value_of "$file" "common.$kind.factor")"
    done
    expect pwonly.A_256MiB "$(hkdf32 "$PW_KEY_A_256MIB" pigeon.unlock.pwonly.v1)" "$(value_of "$file" pwonly.A_256MiB.wrap_key)"
    expect pwonly.A_1MiB "$(hkdf32 "$PW_KEY_A_1MIB" pigeon.unlock.pwonly.v1)" "$(value_of "$file" pwonly.A_1MiB.wrap_key)"
    expect chain.A_1MiB.macos-se "$(hkdf32 "$PW_KEY_A_1MIB$(value_of "$file" macos-se.factor)" pigeon.unlock.v1)" \
        "$(value_of "$file" chain.A_1MiB.macos-se.unlock_v1.wrap_key)"
    if [ "$failures" -ne 0 ]; then
        echo "FAIL: $failures of $checked rows differ" >&2
        return 1
    fi
    echo "ALL $checked OPENSSL ROWS MATCH ($(openssl version))"
}

self_test() { # <output dir>: the only place it writes
    local here tmp
    here=$(cd "$(dirname "$0")" && pwd)
    mkdir -p "$1"
    tmp=$(cd "$1" && pwd)/openssl-self-test
    mkdir -p "$tmp"
    check_file "$here/factor_kat.txt" > /dev/null
    # Control 1: one flipped hex digit in a factor must be caught.
    sed 's/^\(macos-se\.factor = \)3/\14/' "$here/factor_kat.txt" > "$tmp/flipped.txt"
    if check_file "$tmp/flipped.txt" > /dev/null 2> "$tmp/flipped.err"; then
        echo "SELF-TEST FAIL: a flipped digit passed" >&2
        return 1
    fi
    grep -q 'MISMATCH macos-se.factor' "$tmp/flipped.err" || { echo "SELF-TEST FAIL: wrong report" >&2; return 1; }
    # Control 2: a missing key must be caught, not skipped.
    grep -v '^pwonly\.A_1MiB\.' "$here/factor_kat.txt" > "$tmp/missing.txt"
    if check_file "$tmp/missing.txt" > /dev/null 2> "$tmp/missing.err"; then
        echo "SELF-TEST FAIL: a missing key passed" >&2
        return 1
    fi
    echo "SELF-TEST PASS (clean file passes, flipped digit and missing key fail)"
}

case "${1:-}" in
    --self-test)
        if [ $# -ne 2 ]; then
            echo "usage: $0 --self-test <output dir>" >&2
            exit 2
        fi
        self_test "$2"
        ;;
    '') echo "usage: $0 <factor_kat.txt> | --self-test <output dir>" >&2; exit 2 ;;
    *) check_file "$1" ;;
esac
