# SPDX-License-Identifier: AGPL-3.0-only
"""Independent oracle of the keys derived from a Pigeon recovery seed (PS-171).

The e2e canary scan must look for the keys that the accounts of a flow really
derive, and the expected bytes must never come from the code under test
(ADR 0001 section 2.4: the known-answer vectors were computed outside libsignal
and outside the `hkdf` crate). This file is that second implementation, in the
Python standard library only (`hmac`, `hashlib`): HKDF-SHA-256 (RFC 5869) with
no salt (the all-zero salt of the RFC), the seed as the ASCII input keying
material and a 32-byte output under one `info` label (ADR 0001 section 2.3).

The seed arrives on standard input only, one line of 64 characters of
`[0-9a-z]` (the canonical seed, ADR 0001 section 2.1). It is never an argument
or an environment variable, and no message holds a character of it. Run as
`python3 -I derive_oracle.py` (isolated mode: no user site, no current directory
on the import path).

Standard output, four lines of 64 lower-case hexadecimal digits, in this order:
  1. the identity HKDF output (label `pigeon.identity.v1`);
  2. the identity private key as libsignal serializes it: that output with the
     X25519 clamping (byte 0 &= 248, byte 31 &= 127, byte 31 |= 64);
  3. the history root key (label `pigeon.history.v1`);
  4. the ML-DSA-87 identity key seed xi (label `pigeon.identity-pq.v2`).

Exit 0 on success, 2 (nothing on standard output) for an input that is not
exactly one canonical seed line.
"""

import hashlib
import hmac
import re
import sys

SEED_LEN = 64
KEY_LEN = 32
IDENTITY_LABEL = b"pigeon.identity.v1"
HISTORY_LABEL = b"pigeon.history.v1"
IDENTITY_PQ_LABEL = b"pigeon.identity-pq.v2"
CANONICAL = re.compile(rb"[0-9a-z]{64}")


def hkdf_sha256(ikm: bytes, info: bytes) -> bytes:
    """HKDF-SHA-256 with no salt, one output block (32 bytes <= HashLen)."""
    prk = hmac.new(b"\x00" * hashlib.sha256().digest_size, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()[:KEY_LEN]


def clamp(okm: bytes) -> bytes:
    """The clamped scalar that the private key serializes to."""
    out = bytearray(okm)
    out[0] &= 248
    out[31] &= 127
    out[31] |= 64
    return bytes(out)


def derive(seed: bytes) -> list:
    """The four values of the module header, as bytes."""
    okm = hkdf_sha256(seed, IDENTITY_LABEL)
    return [
        okm,
        clamp(okm),
        hkdf_sha256(seed, HISTORY_LABEL),
        hkdf_sha256(seed, IDENTITY_PQ_LABEL),
    ]


def main() -> int:
    # One line and nothing else: read one byte more than the line can hold.
    raw = sys.stdin.buffer.read(SEED_LEN + 3)
    line = raw[:-1] if raw.endswith(b"\n") else raw
    if not CANONICAL.fullmatch(line):
        sys.stderr.write("derive_oracle: standard input is not one canonical seed line\n")
        return 2
    for value in derive(line):
        sys.stdout.write(value.hex() + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
