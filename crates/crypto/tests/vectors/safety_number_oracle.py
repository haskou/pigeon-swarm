#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2020 Signal Messenger, LLC (the ALICE and BOB test keys, the two stable
# SPDX-FileCopyrightText: identifiers and the expected display string of the self-check are copied from the
# SPDX-FileCopyrightText: tests of libsignal rust/protocol/src/fingerprint.rs at b2a5c30f)
# SPDX-License-Identifier: AGPL-3.0-only
"""Independent oracle for tests/vectors/safety_number_v1.txt (ADR 0001 section 2.11, spec 3.13.9).

Python standard library only (hashlib): no libsignal, no RustCrypto. It re-derives the safety
number of two accounts from the algorithm of libsignal's `Fingerprint` and from the `AccountId`
v2 rule of spec section 3.13.7, and it checks itself against libsignal first:

  1. Self-check. With the libsignal test keys ALICE and BOB, the stable identifiers
     "+14152222222" and "+14153333333" and 5200 iterations, it must print
     DISPLAYABLE_FINGERPRINT_V1 of libsignal's `fingerprint_test_v1` (rust/protocol/src/fingerprint.rs
     l.228-229). So the oracle matches libsignal, not our code. A mismatch exits with status 1.
  2. Vector check. Each side of a case is one of the three accounts of the ADR 0001 section 2.4
     vector seeds. Its classical key is `vector<n>.identity_public_key` of account_id_v2.txt
     (computed outside libsignal) and its ML-DSA-87 key is `vector<n>.pk` of
     ml_dsa_87/openssl_frozen.txt (made by OpenSSL). The identifier is the AccountId v2 of the two
     keys, SHA-256("pigeon.account-id.v2" || key (33) || 0x87 || pq_key_hash), with
     pq_key_hash = SHA-256("pigeon.identity-pq-key-hash.v1" || 0x87 || ML-DSA-87 key (2 592)),
     recomputed here and checked against `vector<n>.account_id` of account_id_v2.txt. The oracle
     compares each side's key and AccountId and the number, in both argument orders (the number
     is the same from both sides), with the file. A mismatch exits with status 1.

Usage:
  python3 -I safety_number_oracle.py safety_number_v1.txt     check the self-check and the file
  python3 -I safety_number_oracle.py --print                  self-check, then print the file
"""
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ACCOUNT_VECTORS = os.path.join(HERE, "account_id_v2.txt")
OPENSSL_FROZEN = os.path.join(HERE, "ml_dsa_87", "openssl_frozen.txt")

ITERATIONS = 5200
# Spec section 3.13.7: the two hash prefixes and the key kind byte of ML-DSA-87.
ACCOUNT_ID_PREFIX = b"pigeon.account-id.v2"
PQ_KEY_HASH_PREFIX = b"pigeon.identity-pq-key-hash.v1"
K_MLDSA87 = b"\x87"
MLDSA87_PUBLIC_KEY_LEN = 2592
# The three vector accounts taken in pairs, in this order.
PAIRS = (("1", "2"), ("2", "3"), ("1", "3"))
FIELDS = ["local_account_id", "local_key", "local_vector", "number",
          "remote_account_id", "remote_key", "remote_vector"]

# libsignal rust/protocol/src/fingerprint.rs at b2a5c30f, l.223-237 (test constants).
ALICE_IDENTITY = bytes.fromhex("0506863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868")
BOB_IDENTITY = bytes.fromhex("05f781b6fb32fed9ba1cf2de978d4d5da28dc34046ae814402b5c0dbd96fda907b")
DISPLAYABLE_FINGERPRINT_V1 = "300354477692869396892869876765458257569162576843440918079131"
ALICE_STABLE_ID = b"+14152222222"
BOB_STABLE_ID = b"+14153333333"

HEADER = """\
# SPDX-License-Identifier: AGPL-3.0-only
# Frozen vectors of the account safety number (ADR 0001 section 2.11, spec section 3.13.9). Read by
# `tests/it/safety_number_vectors.rs`. Every value was computed and is checked by
# `safety_number_oracle.py` (SHA-256 and SHA-512 from the Python standard library; no libsignal,
# no RustCrypto), and that oracle first reproduces libsignal's own known answer, so the expected
# numbers are not computed by the code under test.
# Run: python3 -I safety_number_oracle.py safety_number_v1.txt
# Cases: the three accounts of the ADR 0001 section 2.4 vector seeds taken in pairs. Each side is
# named by its vector number, its classical key and its AccountId v2 (spec section 3.13.7, over the
# classical key and the ML-DSA-87 key of `ml_dsa_87/openssl_frozen.txt`), the identifier the number
# is computed with. Regenerated under AccountId v2 and ML-DSA-87 with `--print`.
# Format, one per line: `<case>.local_vector=<1..3>`, `<case>.local_key=hex`,
# `<case>.local_account_id=hex`, the same three for `remote`, and `<case>.number=60 digits`."""


def read_rows(path):
    """`name = value` rows of a vector file (the format of account_id_v2.txt and openssl_frozen.txt)."""
    rows = {}
    for line in open(path, encoding="ascii"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, separator, value = line.partition(" = ")
        if not separator or name in rows:
            sys.exit("malformed or repeated row in " + path)
        rows[name] = value
    return rows


def pq_key_hash(pq_key):
    assert len(pq_key) == MLDSA87_PUBLIC_KEY_LEN
    return hashlib.sha256(PQ_KEY_HASH_PREFIX + K_MLDSA87 + pq_key).digest()


def account_id(key, pq_key):
    """Spec section 3.13.7: the 86-byte input over both identity keys."""
    assert len(key) == 33 and key[0] == 5
    return hashlib.sha256(ACCOUNT_ID_PREFIX + key + K_MLDSA87 + pq_key_hash(pq_key)).digest()


def vector_accounts():
    """vector number -> (classical key, AccountId v2), recomputed and checked against the KATs."""
    accounts_file, openssl_file = read_rows(ACCOUNT_VECTORS), read_rows(OPENSSL_FROZEN)
    accounts = {}
    for vector in ("1", "2", "3"):
        key = bytes.fromhex(accounts_file["vector%s.identity_public_key" % vector])
        identifier = account_id(key, bytes.fromhex(openssl_file["vector%s.pk" % vector]))
        if identifier.hex() != accounts_file["vector%s.account_id" % vector]:
            sys.exit("vector %s: the recomputed AccountId is not the one of account_id_v2.txt" % vector)
        accounts[vector] = (key, identifier)
    return accounts


def half(key, identifier, iterations):
    """libsignal Fingerprint::get_fingerprint (l.160-192), then get_encoded_string (l.42-64)."""
    assert 1 < iterations <= 1000000
    digest = hashlib.sha512(b"\x00\x00" + key + identifier + key).digest()
    for _ in range(1, iterations):
        digest = hashlib.sha512(digest + key).digest()
    return "".join(
        "%05d" % (int.from_bytes(digest[at:at + 5], "big") % 100000) for at in range(0, 30, 5)
    )


def number(local_key, local_id, remote_key, remote_id, iterations=ITERATIONS):
    """The two halves, the lexicographically smaller first (libsignal l.32-39)."""
    local = half(local_key, local_id, iterations)
    remote = half(remote_key, remote_id, iterations)
    return local + remote if local < remote else remote + local


def self_check(report):
    for first, second in (
        ((ALICE_IDENTITY, ALICE_STABLE_ID), (BOB_IDENTITY, BOB_STABLE_ID)),
        ((BOB_IDENTITY, BOB_STABLE_ID), (ALICE_IDENTITY, ALICE_STABLE_ID)),
    ):
        got = number(first[0], first[1], second[0], second[1])
        if got != DISPLAYABLE_FINGERPRINT_V1:
            sys.exit("self-check failed: the oracle does not reproduce libsignal's known answer")
    print("self-check ok: reproduces DISPLAYABLE_FINGERPRINT_V1 of libsignal b2a5c30f", file=report)


def print_file():
    accounts = vector_accounts()
    out = [HEADER]
    for local, remote in PAIRS:
        case = "adr_vectors_%s_%s" % (local, remote)
        (local_key, local_id), (remote_key, remote_id) = accounts[local], accounts[remote]
        out += [
            "%s.local_vector=%s" % (case, local),
            "%s.local_key=%s" % (case, local_key.hex()),
            "%s.local_account_id=%s" % (case, local_id.hex()),
            "%s.remote_vector=%s" % (case, remote),
            "%s.remote_key=%s" % (case, remote_key.hex()),
            "%s.remote_account_id=%s" % (case, remote_id.hex()),
            "%s.number=%s" % (case, number(local_key, local_id, remote_key, remote_id)),
        ]
    print("\n".join(out))


def read_cases(path):
    cases = {}
    for line in open(path, encoding="ascii"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, value = line.split("=", 1)
        case, field = name.split(".", 1)
        if field in cases.setdefault(case, {}):
            sys.exit("repeated field %s in %s" % (field, case))
        cases[case][field] = value
    return cases


def check_file(path):
    accounts = vector_accounts()
    cases = read_cases(path)
    if len(cases) != len(PAIRS):
        sys.exit("expected %d cases in %s" % (len(PAIRS), path))
    for case, fields in cases.items():
        if sorted(fields) != FIELDS:
            sys.exit("case %s does not have the fields of the format" % case)
        sides = []
        for side in ("local", "remote"):
            key, identifier = accounts[fields[side + "_vector"]]
            if fields[side + "_key"] != key.hex() or fields[side + "_account_id"] != identifier.hex():
                sys.exit("case %s: the %s key or AccountId does not match the oracle" % (case, side))
            sides.append((key, identifier))
        (local_key, local_id), (remote_key, remote_id) = sides
        for first, second in (((local_key, local_id), (remote_key, remote_id)),
                              ((remote_key, remote_id), (local_key, local_id))):
            if number(first[0], first[1], second[0], second[1]) != fields["number"]:
                sys.exit("case %s does not match the oracle" % case)
        if not (len(fields["number"]) == 60 and fields["number"].isdigit() and fields["number"].isascii()):
            sys.exit("case %s: the number is not 60 ASCII digits" % case)
    print("%d cases ok in %s" % (len(cases), path))


if __name__ == "__main__":
    if len(sys.argv) == 2 and sys.argv[1] == "--print":
        self_check(sys.stderr)
        print_file()
    elif len(sys.argv) == 2:
        self_check(sys.stdout)
        check_file(sys.argv[1])
    else:
        sys.exit(__doc__)
