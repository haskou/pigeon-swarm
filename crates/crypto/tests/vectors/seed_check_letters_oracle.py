#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Independent oracle for tests/vectors/seed_check_letters.txt (spec section 3.13.1, ADR 0001 section 2.2).

Python standard library only, and none of the Rust code: it implements the ISO/IEC 7064 MOD 37,36
hybrid system from the recurrence of the standard and checks itself against a published vector
first.

  1. Self-check. The IFPI GRid Standard v2.1 example `A1-2425G-ABC1234002-M` gives the check
     character `M` for `A12425GABC1234002` (the same vector is the doctest of python-stdnum
     `stdnum/iso7064/mod_37_36.py`; only the vector is used, no code is copied). A mismatch exits
     with status 1.
  2. Vector check. For every `<case>.seed` of the vector file it builds the checked text (per
     display group `g` of 4 characters: the 4 characters, then the check character of the 5-symbol
     string `alphabet[g]` + the 4 characters) and compares it with `<case>.checked`. A mismatch
     exits with status 1.

Usage:
  python3 -I seed_check_letters_oracle.py seed_check_letters.txt   run the self-check and the file
  python3 -I seed_check_letters_oracle.py --print SEED              print the checked text of a seed
"""
import sys

# The seed alphabet (spec section 3.13.1) and the ISO 7064 MOD 37,36 alphabet have the same value
# order: `0-9` are 0 to 9, the letters are 10 to 35. Lower case, as the seed is.
ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz"
MODULUS = 36
GROUP_COUNT = 16
GROUP_LEN = 4
GRID_DATA = "A12425GABC1234002"
GRID_CHECK = "m"


def check_character(text):
    """The ISO 7064 MOD 37,36 hybrid check character of `text` (case-insensitive)."""
    product = MODULUS
    for character in text.lower():
        total = (product + ALPHABET.index(character)) % MODULUS
        if total == 0:
            total = MODULUS
        product = (2 * total) % (MODULUS + 1)
    return ALPHABET[(MODULUS + 1 - product) % MODULUS]


def checked_text(seed):
    """The 80-character checked text of a 64-character canonical seed."""
    if len(seed) != GROUP_COUNT * GROUP_LEN or any(c not in ALPHABET for c in seed):
        raise ValueError("a seed is 64 characters of [0-9a-z]")
    out = []
    for group in range(GROUP_COUNT):
        data = seed[group * GROUP_LEN:(group + 1) * GROUP_LEN]
        out.append(data + check_character(ALPHABET[group] + data))
    return "".join(out)


def read_cases(path):
    """Maps every case of the vector file to its fields (`<case>.<field>=<value>` lines)."""
    cases = {}
    with open(path, encoding="ascii") as vector_file:
        for line in vector_file:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            key, value = line.split("=", 1)
            case, field = key.split(".", 1)
            cases.setdefault(case, {})[field] = value
    return cases


def main(argv):
    got = check_character(GRID_DATA)
    if got != GRID_CHECK:
        print(f"FAIL self-check: GRid example gives {got!r}, the standard says {GRID_CHECK!r}")
        return 1
    if len(argv) == 3 and argv[1] == "--print":
        print(checked_text(argv[2]))
        return 0
    if len(argv) != 2:
        print(__doc__)
        return 2
    cases = read_cases(argv[1])
    failures = 0
    for name, fields in sorted(cases.items()):
        if name == "grid":
            ok = check_character(fields["data"]) == fields["check"]
        else:
            ok = checked_text(fields["seed"]) == fields["checked"]
        if not ok:
            print(f"FAIL {name}")
            failures += 1
    if failures or not cases:
        return 1
    print(f"PASS self-check and {len(cases)} cases")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
