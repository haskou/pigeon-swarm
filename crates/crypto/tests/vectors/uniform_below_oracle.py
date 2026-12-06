#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Known-answer oracle of the bounded uniform draw (ADR 0013 section 3.3 rows 32 to 34 and 36; spec section 4.5.7).

Python standard library only (`hmac`, `hashlib`): HKDF-SHA-256 (RFC 5869) is written out below, outside the `hkdf`
crate and outside every Rust line of `pigeon-crypto`. No input is read from Rust.

The construction, all lengths in bytes (ADR 0013 section 3.2):

    HK   = HKDF-Expand(HKDF-Extract(salt = none (32 zero bytes), IKM = root key (32)), "pigeon.random.hedge-key.v1", 32)
    OKM  = HKDF-Expand(HKDF-Extract(salt = R (32), IKM = HK), domain || 0x00 || u64 BE start ms || u64 BE counter, 8)
    x    = OKM read as a u64, big-endian
    one try accepts x when x < 2**64 - (2**64 mod n), and then the draw is x mod n;
    a rejected try draws a fresh R and the next counter of the same domain.

The mathematical form of the acceptance test is used on purpose: the Rust code writes it as
`x <= u64::MAX - n.wrapping_neg() % n`, and the two must agree.

Inputs (test values, not keys of any profile): root key = 20 21 .. 3f; R = 40 41 .. 5f; start time 1700000000000 ms;
counter 0 of each domain. The reject rows take the rotation-delay domain, n = 2**63 + 1 (rejection chance about 1/2)
and the same R for both tries (a constant generator): R is the smallest 32-byte big-endian integer i >= 1 for which
try 0 (counter 0) is rejected and try 1 (counter 1) is accepted.

Usage:

    uniform_below_oracle.py                      print the rows (`key = value`)
    uniform_below_oracle.py <uniform_below.txt>  check the file, exit 1 on any mismatch
"""
import hashlib
import hmac
import sys
from pathlib import Path

HASH_LEN = 32
OUTPUT_LEN = 8
HEDGE_KEY_DOMAIN = b"pigeon.random.hedge-key.v1"
START_MILLIS = 1_700_000_000_000
# (row name, domain, bound) of each use of the draw, in the order of `UniformUse::ALL`.
USES = (
    ("rotation-delay", b"pigeon.random.rotation-delay.v1", 169_201),
    ("recheck-interval", b"pigeon.random.recheck-interval.v1", 1_801),
    ("recheck-node", b"pigeon.random.recheck-node.v1", 7),
    # The jitter of a wait of 16 minutes at 50 percent: 8 minutes in milliseconds, and one more value.
    ("outbox-retry-jitter", b"pigeon.random.outbox-retry-jitter.v1", 480_001),
)
REJECT_DOMAIN = b"pigeon.random.rotation-delay.v1"
REJECT_BOUND = 2**63 + 1


def counting(first, count):
    return bytes((first + index) % 256 for index in range(count))


def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    output = b""
    block = b""
    counter = 1
    while len(output) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        output += block
        counter += 1
    return output[:length]


def hedge_key(root_key):
    return hkdf_expand(hkdf_extract(bytes(HASH_LEN), root_key), HEDGE_KEY_DOMAIN, HASH_LEN)


def one_try(r, hk, domain, counter):
    info = domain + b"\x00" + START_MILLIS.to_bytes(8, "big") + counter.to_bytes(8, "big")
    okm = hkdf_expand(hkdf_extract(r, hk), info, OUTPUT_LEN)
    return okm, int.from_bytes(okm, "big")


def accepted(x, bound):
    return x < 2**64 - (2**64 % bound)


def rows():
    hk = hedge_key(counting(0x20, 32))
    out = [("hedge-key", hk.hex())]
    r = counting(0x40, 32)
    for name, domain, bound in USES:
        okm, x = one_try(r, hk, domain, 0)
        if not accepted(x, bound):
            raise SystemExit(f"{name}: try 0 is rejected; the vector needs another R")
        out += [
            (f"{name}.bound", str(bound)),
            (f"{name}.okm", okm.hex()),
            (f"{name}.x", str(x)),
            (f"{name}.result", str(x % bound)),
        ]
    index = 1
    while True:
        r = index.to_bytes(32, "big")
        okm0, x0 = one_try(r, hk, REJECT_DOMAIN, 0)
        okm1, x1 = one_try(r, hk, REJECT_DOMAIN, 1)
        if not accepted(x0, REJECT_BOUND) and accepted(x1, REJECT_BOUND):
            break
        index += 1
    out += [
        ("reject.bound", str(REJECT_BOUND)),
        ("reject.r", r.hex()),
        ("reject.try0.okm", okm0.hex()),
        ("reject.try0.x", str(x0)),
        ("reject.try1.okm", okm1.hex()),
        ("reject.try1.x", str(x1)),
        ("reject.result", str(x1 % REJECT_BOUND)),
    ]
    return out


def main(arguments):
    computed = rows()
    if not arguments:
        for key, value in computed:
            print(f"{key} = {value}")
        return 0
    text = Path(arguments[0]).read_text(encoding="utf-8")
    stored = {}
    for line in text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        key, _, value = line.partition(" = ")
        stored[key] = value
    expected = dict(computed)
    if stored != expected:
        for key in sorted(set(stored) | set(expected)):
            if stored.get(key) != expected.get(key):
                print(f"MISMATCH {key}: file {stored.get(key)} oracle {expected.get(key)}")
        return 1
    print(f"OK {len(expected)} rows")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
