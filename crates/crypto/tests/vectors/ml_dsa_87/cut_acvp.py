#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Cut the ML-DSA-87 cases of the NIST ACVP files into the vector files here.

ADR 0012 section 2.8 condition 8; ML-DSA-87 is the parameter set of the identity key (spec section
3.13.2). Usage:

    cut_acvp.py <directory with keyGen.json, sigVer.json, sigGen.json> <output directory>

The three files are `gen-val/json-files/ML-DSA-{keyGen,sigVer,sigGen}-FIPS204/internalProjection.json`
of https://github.com/usnistgov/ACVP-Server at commit 975de31eb83d87039ec88934fdc47d8c312b892d; their
SHA-256 is checked first and any other content stops the script. One line per case, fields separated by
one space, hex in lower case, `-` for an empty field:

    acvp_keygen.txt         tcId seed pk                          (25 cases, group tgId 3)
    acvp_sigver.txt         tcId passed pk message context sig    (15 cases, external pure, tgId 5)
    acvp_siggen_hedged.txt  tcId pk message context rnd sig       (15 cases, hedged external pure, tgId 17)
"""
import hashlib
import json
import sys
from pathlib import Path

# The one parameter set this directory holds (FIPS 204, table 2).
PARAMETER_SET = "ML-DSA-87"

SHA256 = {
    "keyGen.json": "e67ee6540d40e11506c3c4e3b1f79fc1cefcd49820db99fc61f87cc8ba463baf",
    "sigVer.json": "47cdd6314c7f746d02421ffcba89d4dbc7bb875ac49e07a029fdfc26fba55437",
    "sigGen.json": "72dcaf5f69853ca267ccd16af9cb40949786aca0fcfbf05d1ebeba132b93af22",
}


def load(directory: Path, name: str) -> dict:
    data = (directory / name).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != SHA256[name]:
        sys.exit(f"{name}: SHA-256 {digest} is not the pinned {SHA256[name]}")
    return json.loads(data)


def group(document: dict, **wanted) -> list:
    groups = [
        g
        for g in document["testGroups"]
        if g.get("parameterSet") == PARAMETER_SET and all(g.get(k) == v for k, v in wanted.items())
    ]
    if len(groups) != 1:
        sys.exit(f"expected one {PARAMETER_SET} group for {wanted}, found {len(groups)}")
    return groups[0]["tests"]


def field(value: str) -> str:
    return value.lower() if value else "-"


def main() -> None:
    source, output = Path(sys.argv[1]), Path(sys.argv[2])
    keygen = group(load(source, "keyGen.json"))
    sigver = group(load(source, "sigVer.json"), signatureInterface="external", preHash="pure")
    siggen = group(
        load(source, "sigGen.json"), signatureInterface="external", preHash="pure", deterministic=False
    )
    rows = {
        "acvp_keygen.txt": [f"{t['tcId']} {field(t['seed'])} {field(t['pk'])}" for t in keygen],
        "acvp_sigver.txt": [
            f"{t['tcId']} {1 if t['testPassed'] else 0} {field(t['pk'])} {field(t['message'])} "
            f"{field(t['context'])} {field(t['signature'])}"
            for t in sigver
        ],
        "acvp_siggen_hedged.txt": [
            f"{t['tcId']} {field(t['pk'])} {field(t['message'])} {field(t['context'])} "
            f"{field(t['rnd'])} {field(t['signature'])}"
            for t in siggen
        ],
    }
    for name, lines in rows.items():
        (output / name).write_text("\n".join(lines) + "\n")
        print(f"cut: {name} {len(lines)} cases")


if __name__ == "__main__":
    main()
