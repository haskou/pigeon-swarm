# SPDX-License-Identifier: AGPL-3.0-only
"""Carry the mutant verdicts of an earlier green group run, or re-kill with its recorded killers (card PS-1399).

`just group-run` calls this file for each generated scope of a full run (`docs/dev.md`, "Carry and narrow"). It decides
nothing about a kill by itself: the kill rule is `tools/dev/mutants-evidence.py`, imported here and never copied. This file
answers one question per scope, in one line, and the recipe acts on the answer:

    carry <card> <id>: FULL <reason>                        the full scope runs (the default for every doubt)
    carry <card> <id>: SKIP base <run> kills <k> rerun <m>  nothing changed that a killer can see: the verified kills of
                                                            the base run are carried, copied with their tar
    carry <card> <id>: NARROW base <run> union <n> modules <list>
                                                            only test code changed: the scope runs on the final tree with
                                                            the recorded killers (and the changed test modules) as its filter
    carry <card> <id>: NEED-UNITS <why>                     the answer needs the cargo units of the scope: call again with --units

The invariants are those of the security-lead holder note on PS-1399 (I1 to I8, probe P1). Each refusal below names the
rule it applies; every refusal is FULL, never an error, so a doubt costs time and never a false kill:

- I1 the hashed set is the whole tree manifest, and a changed path counts as harmless only when it lies in a member folder
  outside the cargo closure, or is a document, and no package of the scope holds a test that reads documents or
  other members at run time (`--always-on-packages`); every build shape, `Cargo.lock`, the nextest configuration, the
  justfile, `tools/`, `e2e/` and every unknown path is FULL.
- I2 the base is a finished green run with a record, a manifest, a tar and a ledger that agree with each other.
- I3 the mutant list is compared by the sha256 of its exact bytes, with the card base and the diff sha256, never by count.
- I4 only a kill that the evidence module reads in the logs of the base tar is carried; a base with a missed, timeout or
  unverified row is FULL (a subset rerun needs `--re` or `--file`, which are forbidden).
- I5 `accept-narrow`: the narrow run is accepted only when every row is a fresh verified kill or the same unviable row.
- I6 test code is a file absent from the dep-info of every non-test unit of this run's cargo JSON (never a glob of /target).
- I7 a hand row and an acceptance row never carry.

The code sits in `tools/dev/mutants_carry/`, one module per responsibility: `manifest` (the tree manifest), `base` (the base run),
`closure` (the cargo closure and the changed paths), `product` (the dep-info of the non-test units), `scope_tar` (the tar and its
verified kills), `decision` (the decision and the narrow check). This file holds the command line only.

Usage (python3 -I, standard library only):
    mutants-carry.py manifest <root> <out file>            writes the tree manifest, prints its sha256
    mutants-carry.py record ...                            writes the record of a finished scope
    mutants-carry.py decide ...                            prints the decision line
    mutants-carry.py accept-narrow ...                     prints `accept` or `reject <reason>`; exit 0 or 1
    mutants-carry.py extract <tar> <folder>                checks and unpacks a scope tar
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tarfile

# `python3 -I` leaves the script folder off the module path: the folder of this file is added by hand, so that the package next to it
# (its own tree, hashed with the rest of tools/dev) is the one imported.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
# No bytecode cache: the run reads the tree it hashes (`/w`) and must leave nothing in it.
sys.dont_write_bytecode = True

from mutants_carry.common import FIELD_KEYS, RECORD_FORMAT, Full, sha256_file  # noqa: E402
from mutants_carry.base import load_fields  # noqa: E402
from mutants_carry.decision import accept_narrow, decide  # noqa: E402
from mutants_carry.manifest import write_manifest  # noqa: E402
from mutants_carry.scope_tar import extract_tar  # noqa: E402

SHA256 = re.compile(r"^[0-9a-f]{64}$")


def command_record(args):
    """Write the record of a finished scope: its fields, the run name, the manifest sha256 and the sha256 of the tar the run holds."""
    fields = load_fields(args.fields)
    record = dict(fields, format=RECORD_FORMAT, run=args.run, kind=args.mode, manifest_sha256=args.manifest_sha256, tar_sha256=sha256_file(args.tar))
    if not SHA256.match(record["manifest_sha256"]) or record["kind"] not in ("full", "narrow", "skip"):
        raise ValueError("the manifest sha256 or the kind is malformed")
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(record, handle, sort_keys=True)
        handle.write("\n")
    return 0


def command_fields(args):
    """Write the fields file of a scope: the values the decision compares between two runs."""
    values = {key: getattr(args, key) for key in FIELD_KEYS if key not in ("list_sha256", "diff_sha256")}
    values["list_sha256"] = sha256_file(args.list)
    values["diff_sha256"] = sha256_file(args.diff)
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(values, handle, sort_keys=True)
        handle.write("\n")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(prog="mutants-carry.py")
    commands = parser.add_subparsers(dest="command", required=True)
    manifest = commands.add_parser("manifest")
    manifest.add_argument("root")
    manifest.add_argument("out")
    extract = commands.add_parser("extract")
    extract.add_argument("tar")
    extract.add_argument("folder")
    extract.add_argument("--card", required=True)
    fields = commands.add_parser("fields")
    for key in FIELD_KEYS:
        if key not in ("list_sha256", "diff_sha256"):
            fields.add_argument("--" + key.replace("_", "-"), dest=key, required=True)
    fields.add_argument("--list", required=True)
    fields.add_argument("--diff", required=True)
    fields.add_argument("--out", required=True)
    record = commands.add_parser("record")
    for name in ("fields", "run", "mode", "manifest-sha256", "tar", "out"):
        record.add_argument("--" + name, dest=name.replace("-", "_"), required=True)
    for name in ("decide", "accept-narrow"):
        sub = commands.add_parser(name)
        for flag in ("card", "id", "base-run", "work"):
            sub.add_argument("--" + flag, dest=flag.replace("-", "_"), required=True)
        if name == "decide":
            for flag in ("kind", "fields", "final-manifest", "root", "tree-normal", "tree-all", "pkgs", "testpkgs", "member-dirs", "always-on-packages", "scope-filter", "filter-out"):
                sub.add_argument("--" + flag, dest=flag.replace("-", "_"), required=True)
            sub.add_argument("--units", default="")
            sub.add_argument("--cargo-home", default="/usr/local/cargo")
            sub.add_argument("--target-dir", default="/target")
        else:
            sub.add_argument("--out", required=True)
            sub.add_argument("--list", required=True)
    return parser


def main(argv):
    args = build_parser().parse_args(argv[1:])
    try:
        if args.command == "manifest":
            print(write_manifest(args.root, args.out))
        elif args.command == "extract":
            extract_tar(args.tar, args.folder, args.card)
        elif args.command == "fields":
            return command_fields(args)
        elif args.command == "record":
            return command_record(args)
        elif args.command == "decide":
            try:
                kind, detail = decide(args)
            except Full as reason:
                kind, detail = "FULL", str(reason)
            print("carry %s %s: %s %s" % (args.card, args.id, kind, detail))
        else:
            try:
                reason = accept_narrow(args)
            except Full as full:
                reason = str(full)
            print("accept" if reason is None else "reject " + reason)
            return 0 if reason is None else 1
    except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.SubprocessError) as error:
        print("mutants-carry: %s failed: %r" % (args.command, error), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
