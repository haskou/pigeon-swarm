#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Cut the ML-KEM-1024 cases of the NIST ACVP files into the vector files here.

ADR 0012 section 4 card PQ-15 and ADR 0001 section 2.8 [A6] (card PS-274): a
frozen known-answer test of libsignal's `mlkem1024` key type, so a pin bump that
changes the KEM output fails a test. Usage:

    cut_acvp.py <directory with keyGen.json and encapDecap.json> <output directory>

The two files are `gen-val/json-files/ML-KEM-{keyGen,encapDecap}-FIPS203/internalProjection.json`
of https://github.com/usnistgov/ACVP-Server at commit 975de31eb83d87039ec88934fdc47d8c312b892d; their
SHA-256 is checked first and any other content stops the script before anything is written. Only the
groups with `parameterSet` ML-KEM-1024 are read. One line per case, fields separated by one space, hex
in lower case:

    acvp_keygen.txt    tcId d z ek dk           (25 cases, keyGen, tgId 3)
    acvp_encap.txt     tcId ek m c k            (25 cases, encapsulation, tgId 3)
    acvp_decap.txt     tcId valid dk c k        (10 cases, decapsulation, tgId 6; valid is 1 for a
                                                 valid ciphertext and 0 for a modified one, whose k is
                                                 the implicit-rejection secret)
    acvp_ek_check.txt  tcId passed ek           (10 cases, encapsulationKeyCheck, tgId 12)
    acvp_dk_check.txt  tcId passed ek dk        (10 cases, decapsulationKeyCheck, tgId 11)
"""
import hashlib
import json
import sys
from pathlib import Path

SHA256 = {
    "keyGen.json": "d7a62a2c3476957f56dd8d24f9004ea6776ccfe995ffe71a65bb9506dc9c7b1b",
    "encapDecap.json": "a556952ce869bb89c3a3196a701dad89647c193a34c86eafb61a9d710d5b810f",
}

PARAMETER_SET = "ML-KEM-1024"

DECAPSULATION_REASONS = {"valid decapsulation": 1, "modified ciphertext": 0}


def load(directory: Path, name: str) -> dict:
    data = (directory / name).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256[name]:
        sys.exit(f"{name}: SHA-256 {digest} is not the pinned {SHA256[name]}")
    return json.loads(data)


def group(document: dict, function=None) -> list:
    groups = [
        g
        for g in document["testGroups"]
        if g.get("parameterSet") == PARAMETER_SET and g.get("function") == function
    ]
    if len(groups) != 1:
        sys.exit(f"expected one {PARAMETER_SET} group for function {function}, found {len(groups)}")
    tests = groups[0]["tests"]
    if any(t.get("deferred") for t in tests):
        sys.exit(f"{PARAMETER_SET} {function}: a deferred case has no expected answer")
    return tests


def passed(test: dict) -> int:
    return 1 if test["testPassed"] else 0


def main() -> None:
    source, output = Path(sys.argv[1]), Path(sys.argv[2])
    keygen = group(load(source, "keyGen.json"))
    encap_decap = load(source, "encapDecap.json")
    encapsulation = group(encap_decap, "encapsulation")
    decapsulation = group(encap_decap, "decapsulation")
    ek_check = group(encap_decap, "encapsulationKeyCheck")
    dk_check = group(encap_decap, "decapsulationKeyCheck")
    rows = {
        "acvp_keygen.txt": [
            f"{t['tcId']} {t['d']} {t['z']} {t['ek']} {t['dk']}".lower() for t in keygen
        ],
        "acvp_encap.txt": [
            f"{t['tcId']} {t['ek']} {t['m']} {t['c']} {t['k']}".lower() for t in encapsulation
        ],
        "acvp_decap.txt": [
            f"{t['tcId']} {DECAPSULATION_REASONS[t['reason']]} {t['dk']} {t['c']} {t['k']}".lower()
            for t in decapsulation
        ],
        "acvp_ek_check.txt": [f"{t['tcId']} {passed(t)} {t['ek']}".lower() for t in ek_check],
        "acvp_dk_check.txt": [
            f"{t['tcId']} {passed(t)} {t['ek']} {t['dk']}".lower() for t in dk_check
        ],
    }
    for name, lines in rows.items():
        (output / name).write_text("\n".join(lines) + "\n")
        print(f"cut: {name} {len(lines)} cases")


if __name__ == "__main__":
    main()
