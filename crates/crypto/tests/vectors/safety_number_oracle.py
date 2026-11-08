#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2020 Signal Messenger, LLC (the ALICE and BOB test keys, the two stable
# SPDX-FileCopyrightText: identifiers and the expected display string of the self-check are copied from the
# SPDX-FileCopyrightText: tests of libsignal rust/protocol/src/fingerprint.rs at b2a5c30f)
# SPDX-License-Identifier: AGPL-3.0-only
"""Independent oracle for tests/vectors/safety_number_v1.txt (ADR 0001 section 2.11, PS-970).

Python standard library only (hashlib): no libsignal, no RustCrypto. It re-derives the safety
number of two identity keys from the algorithm of libsignal's `Fingerprint` and from the
`AccountId` rule of ADR 0001 section 2.9, and it checks itself against libsignal first:

  1. Self-check. With the libsignal test keys ALICE and BOB, the stable identifiers
     "+14152222222" and "+14153333333" and 5200 iterations, it must print
     DISPLAYABLE_FINGERPRINT_V1 of libsignal's `fingerprint_test_v1` (rust/protocol/src/fingerprint.rs
     l.228-229). So the oracle matches libsignal, not our code. A mismatch exits with status 1.
  2. Vector check. For every case of the vector file it computes the number from the two keys
     (identifier = SHA-256("pigeon.account-id.v1" || key), ADR 0001 section 2.9) and compares it
     with the stored `<case>.number`, in both argument orders (the number is the same from both
     sides). A mismatch exits with status 1.

Usage:
  python3 -I safety_number_oracle.py safety_number_v1.txt     check the self-check and the file
  python3 -I safety_number_oracle.py --print LOCAL_HEX REMOTE_HEX   print the number of two keys
"""
import hashlib
import sys

ITERATIONS = 5200
ACCOUNT_ID_PREFIX = b"pigeon.account-id.v1"

# libsignal rust/protocol/src/fingerprint.rs at b2a5c30f, l.223-237 (test constants).
ALICE_IDENTITY = bytes.fromhex("0506863bc66d02b40d27b8d49ca7c09e9239236f9d7d25d6fcca5ce13c7064d868")
BOB_IDENTITY = bytes.fromhex("05f781b6fb32fed9ba1cf2de978d4d5da28dc34046ae814402b5c0dbd96fda907b")
DISPLAYABLE_FINGERPRINT_V1 = "300354477692869396892869876765458257569162576843440918079131"
ALICE_STABLE_ID = b"+14152222222"
BOB_STABLE_ID = b"+14153333333"


def account_id(key):
    """ADR 0001 section 2.9: SHA-256 of the 20-byte prefix and the 33-byte canonical key."""
    assert len(key) == 33 and key[0] == 5
    return hashlib.sha256(ACCOUNT_ID_PREFIX + key).digest()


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


def safety_number(local_key, remote_key):
    """The safety number of two account keys: the identifiers are the AccountIds."""
    return number(local_key, account_id(local_key), remote_key, account_id(remote_key))


def self_check():
    for first, second in (
        ((ALICE_IDENTITY, ALICE_STABLE_ID), (BOB_IDENTITY, BOB_STABLE_ID)),
        ((BOB_IDENTITY, BOB_STABLE_ID), (ALICE_IDENTITY, ALICE_STABLE_ID)),
    ):
        got = number(first[0], first[1], second[0], second[1])
        if got != DISPLAYABLE_FINGERPRINT_V1:
            sys.exit("self-check failed: the oracle does not reproduce libsignal's known answer")
    print("self-check ok: reproduces DISPLAYABLE_FINGERPRINT_V1 of libsignal b2a5c30f")


def read_cases(path):
    cases = {}
    for line in open(path):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        name, value = line.split("=", 1)
        case, field = name.split(".", 1)
        cases.setdefault(case, {})[field] = value
    return cases


def check_file(path):
    cases = read_cases(path)
    if not cases:
        sys.exit("no case in " + path)
    for case, fields in cases.items():
        assert sorted(fields) == ["local_key", "number", "remote_key"], case
        local = bytes.fromhex(fields["local_key"])
        remote = bytes.fromhex(fields["remote_key"])
        for first, second in ((local, remote), (remote, local)):
            if safety_number(first, second) != fields["number"]:
                sys.exit("case %s does not match the oracle" % case)
        assert len(fields["number"]) == 60 and fields["number"].isdigit() and fields["number"].isascii()
    print("%d cases ok in %s" % (len(cases), path))


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--print":
        print(safety_number(bytes.fromhex(sys.argv[2]), bytes.fromhex(sys.argv[3])))
    elif len(sys.argv) == 2:
        self_check()
        check_file(sys.argv[1])
    else:
        sys.exit(__doc__)
