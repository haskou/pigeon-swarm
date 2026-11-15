#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Known-answer oracle of `pq_key_hash`, `AccountId` and the linking temporary id (spec section 3.13.7).

Python standard library only (`hashlib`), outside the Rust code. Its inputs are never read from Rust:

- the identity public keys of vectors 1 to 3 are the normative values of spec sections 3.13.2 and 3.13.7
  (an X25519 base-point multiplication computed outside libsignal), spelled below;
- the ML-DSA-87 public key of each vector seed is the row `vector<n>.pk` of `ml_dsa_87/openssl_frozen.txt`,
  made by OpenSSL from the seed (`ml_dsa_87/openssl_frozen.sh`).

The constructions, all lengths in bytes:

    pq_key_hash   = SHA-256("pigeon.identity-pq-key-hash.v1" (30) || 0x87 || ML-DSA-87 public key (2 592))
    AccountId     = SHA-256("pigeon.account-id.v2" (20) || identity public key (33) || 0x87 || pq_key_hash (32))
    temporary id  = SHA-256("pigeon.account-id.v1" (20) || identity public key (33))

Usage:

    account_id_v2_oracle.py <openssl_frozen.txt>                     print the rows (`key = value`)
    account_id_v2_oracle.py <openssl_frozen.txt> <account_id_v2.txt>  check the file, exit 1 on any mismatch
"""
import hashlib
import sys
from pathlib import Path

PQ_KEY_HASH_PREFIX = b"pigeon.identity-pq-key-hash.v1"
ACCOUNT_ID_PREFIX = b"pigeon.account-id.v2"
TEMPORARY_ID_PREFIX = b"pigeon.account-id.v1"
# The key kind byte of an ML-DSA-87 public key (spec section 3.13.7).
K_MLDSA87 = bytes([0x87])
IDENTITY_PUBLIC_KEY_LEN = 33
ML_DSA_87_PUBLIC_KEY_LEN = 2592

# The ADR 0001 section 2.4 vector seeds and their identity public keys (spec sections 3.13.2 and 3.13.7).
VECTORS = (
    (
        "abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
        "051d685fceea58d3ca53d94d3fb89e45f49703123e21251e7a049c61f2d9547662",
    ),
    (
        "zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkjihgfedcba98",
        "05f893c850039683187dcd3b07693ab58a157a537857bacab5fc38b2beb4eb1f6d",
    ),
    (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0521aa8e78fd25cbbd805c087e1ed2dd5f8011df4ed263cca0ffbd9a601339aa0a",
    ),
)


def frozen_rows(path: Path) -> dict:
    rows = {}
    for line in path.read_text().splitlines():
        key, separator, value = line.partition(" = ")
        if not separator or key in rows:
            sys.exit(f"{path}: malformed or repeated row {key!r}")
        rows[key] = value
    return rows


def sha256(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def rows(frozen: dict) -> list:
    lines = []
    for index, (seed, identity_hex) in enumerate(VECTORS, start=1):
        identity = bytes.fromhex(identity_hex)
        pq_public_key = bytes.fromhex(frozen[f"vector{index}.pk"])
        assert len(identity) == IDENTITY_PUBLIC_KEY_LEN and identity[0] == 0x05
        assert len(pq_public_key) == ML_DSA_87_PUBLIC_KEY_LEN
        pq_input = PQ_KEY_HASH_PREFIX + K_MLDSA87 + pq_public_key
        assert len(pq_input) == 2623
        pq_key_hash = sha256(pq_input)
        account_input = ACCOUNT_ID_PREFIX + identity + K_MLDSA87 + pq_key_hash
        assert len(account_input) == 86
        lines += [
            f"vector{index}.seed = {seed}",
            f"vector{index}.identity_public_key = {identity_hex}",
            f"vector{index}.pq_key_hash = {pq_key_hash.hex()}",
            f"vector{index}.account_id = {sha256(account_input).hex()}",
            f"vector{index}.temporary_id = {sha256(TEMPORARY_ID_PREFIX, identity).hex()}",
        ]
    return lines


def main() -> None:
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    expected = rows(frozen_rows(Path(sys.argv[1])))
    if len(sys.argv) == 2:
        print("\n".join(expected))
        return
    if Path(sys.argv[2]).read_text().splitlines() != expected:
        sys.exit("MISMATCH")
    print("PASS: account_id_v2.txt matches the oracle")


if __name__ == "__main__":
    main()
