#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Reproduces the keystore factor vectors of ADR 0008 section 2.11 with three
# independent oracles and compares them with factor_kat.txt. From anywhere:
#   crates/crypto/tests/vectors/reproduce.sh <output dir>
# Writes only into <output dir> (rust.out, noble.out, openssl.out, the
# planted files of the OpenSSL self-test in openssl-self-test/, hybrid-rust.out,
# hybrid-noble.out). Knob:
# FACTOR_KAT_PREFIX (default pigeon-factor-kat) names the containers it starts.
# Needs Docker, OpenSSL 3 on the host and network (crates.io, npm registry).
# Oracle 1 runs in the dev image through ./dev (its own /tmp target dir, never a
# shared target volume); oracle 2 runs in node:24-slim pinned by digest, as the
# image's non-root `node` user, read-only root, repository mounted read-only.
# The vectors of the hybrid kind (factor_hybrid_kat.txt) have two oracles, run the
# same way: RustCrypto and noble, each checked first against the NIST ACVP cases
# of ML-KEM-1024 in crates/keys/tests/vectors/ml_kem_1024.
# It also checks the username record vectors (handle_entry.txt) with their
# oracle, handle_entry_oracle.py (host Python 3.14, whose unicodedata is
# Unicode 16.0.0, the version of handle_fold.txt; host OpenSSL 3.5 or later; no
# network), and the frozen object manifests (object_manifest_v1.txt) with
# object_manifest_oracle.py (host Python 3, no library, no network).
# Expected: seven PASS lines and exit 0. Cold time: see ADR 0008 section 8.
set -euo pipefail

if [ $# -ne 1 ]; then
    echo "usage: $0 <output dir>" >&2
    exit 2
fi
mkdir -p "$1"
out=$(cd "$1" && pwd)
vectors=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$vectors/../../../.." && pwd)
prefix=${FACTOR_KAT_PREFIX:-pigeon-factor-kat}
# node:24-slim, multi-arch index digest resolved 2026-10-23 with
# `docker buildx imagetools inspect node:24-slim` (the tag moves, the digest does not).
node_image=node:24-slim@sha256:55fb5f5a527ea2c5c4a95f963e48ef90aa38c7b346054fdc8ee9957a2b55d205

vector_lines() { grep -v '^#' "$1"; }

(cd "$repo" && ./dev sh crates/crypto/tests/vectors/factor_kat_rust.sh) > "$out/rust.out"
docker run --rm --name "$prefix-noble-oracle" --user node --read-only \
    --tmpfs /tmp:exec,uid=1000,gid=1000 -e npm_config_cache=/tmp/.npm \
    -v "$vectors":/vectors:ro "$node_image" sh -c '
        set -e
        cd /tmp
        npm install --no-audit --no-fund --ignore-scripts --silent @noble/curves@2.4.0 @noble/hashes@2.4.0
        npm ls --all | sed "s/^/# /"
        cp /vectors/factor_kat_noble.mjs .
        node factor_kat_noble.mjs /vectors/rfc9380_j11_p256_ro.tsv' > "$out/noble.out"
(cd "$repo" && ./dev sh crates/crypto/tests/vectors/factor_hybrid_kat_rust.sh) > "$out/hybrid-rust.out"
docker run --rm --name "$prefix-hybrid-noble-oracle" --user node --read-only \
    --tmpfs /tmp:exec,uid=1000,gid=1000 -e npm_config_cache=/tmp/.npm \
    -v "$vectors":/vectors:ro -v "$repo/crates/keys/tests/vectors/ml_kem_1024":/acvp:ro "$node_image" sh -c '
        set -e
        cd /tmp
        npm install --no-audit --no-fund --ignore-scripts --silent @noble/post-quantum@0.8.1 @noble/curves@2.5.2 @noble/hashes@2.5.1
        npm ls --all | sed "s/^/# /"
        cp /vectors/factor_hybrid_kat_noble.mjs .
        node factor_hybrid_kat_noble.mjs /vectors/rfc9380_j11_p256_ro.tsv /acvp' > "$out/hybrid-noble.out"
"$vectors/factor_kat_openssl.sh" "$vectors/factor_kat.txt" > "$out/openssl.out"
"$vectors/factor_kat_openssl.sh" --self-test "$out" >> "$out/openssl.out"

status=0
for run in rust:factor_kat noble:factor_kat hybrid-rust:factor_hybrid_kat hybrid-noble:factor_hybrid_kat; do
    oracle=${run%%:*}
    file=${run#*:}.txt
    if diff <(vector_lines "$vectors/$file") <(vector_lines "$out/$oracle.out") > "$out/$oracle.diff"; then
        echo "PASS $oracle: $(vector_lines "$out/$oracle.out" | wc -l | tr -d ' ') rows equal to $file, $(grep -h '^# rfc9380' "$out/$oracle.out")"
    else
        echo "FAIL $oracle: see $out/$oracle.diff" >&2
        status=1
    fi
done
echo "PASS openssl: $(head -1 "$out/openssl.out")"
python3 -I "$vectors/handle_entry_oracle.py" "$vectors/handle_entry.txt" || status=1
python3 -I "$vectors/object_manifest_oracle.py" "$vectors/object_manifest_v1.txt" || status=1
exit "$status"
