#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Fails when a public document names an internal card id (`PS-` followed by digits).

Card ids belong to the studio board, which is not in the public repository (PS-204): a reader of
README.md, CONTRIBUTING.md, SECURITY.md or a top-level `docs/*.md` file cannot look them up, so they
are noise in titles and prose. Everything in these files is scanned, code spans and code blocks included.

Scope: README.md, CONTRIBUTING.md, SECURITY.md and the Markdown files directly inside docs/ (not
recursive). `docs/adr/` and `docs/architecture/` are out of scope on purpose: their decision and
amendment logs cite the cards that made each decision. An explicit scope (files or directories,
non-recursive for directories) replaces the default.

A missing scope entry, an empty scope, an unreadable file or a file that is not UTF-8 is a usage error
(exit 2), so the check cannot pass on nothing.

Python 3.9+, standard library only. Exit codes: 0 = pass, 1 = card id found, 2 = usage or read error.
Run: `./dev python3 -B tools/flows/check_card_ids.py`.
"""

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SCOPE = ("README.md", "CONTRIBUTING.md", "SECURITY.md", "docs")
# `PS-` and digits, with no letter or digit before it (so `UPS-1` and `ps-1` are different words) and no
# digit after it; the board has no lowercase ids.
CARD_ID = re.compile(r"(?<![A-Za-z0-9])PS-\d+")


class ScanError(Exception):
    pass


def card_ids(text):
    """Return (line number, card id) for every card id in the text."""
    return [(number, match.group(0))
            for number, line in enumerate(text.splitlines(), 1)
            for match in CARD_ID.finditer(line)]


def scope_files(root, scope):
    """Markdown files named by the scope; a directory contributes only its direct `.md` children."""
    files = []
    for entry in scope:
        path = root / entry
        if path.is_file():
            files.append(path)
        elif path.is_dir():
            try:
                files.extend(sorted(child for child in path.iterdir() if child.is_file() and child.suffix == ".md"))
            except OSError as exc:
                raise ScanError("cannot read %s: %s" % (entry, exc.strerror))
        else:
            raise ScanError("scope entry not found: %s" % entry)
    return files


def check(root, scope):
    """Return (problems, files scanned). Raises ScanError on unreadable input."""
    files = scope_files(root, scope)
    problems = []
    for path in files:
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ScanError("cannot read %s: %s" % (rel, exc))
        problems.extend("%s:%d: %s" % (rel, number, card) for number, card in card_ids(text))
    return problems, len(files)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, default=ROOT, help="repository root (default: %(default)s)")
    ap.add_argument("scope", nargs="*", default=list(DEFAULT_SCOPE),
                    help="files or directories relative to the root (default: %s)" % " ".join(DEFAULT_SCOPE))
    args = ap.parse_args(argv)
    root = args.root.resolve()
    try:
        problems, count = check(root, args.scope)
    except ScanError as exc:
        print("card-ids: %s" % exc, file=sys.stderr)
        return 2
    if count == 0:
        print("card-ids: no Markdown files in scope, refusing to pass on nothing", file=sys.stderr)
        return 2
    for problem in problems:
        print("FAIL card id in a public document: " + problem)
    print("card-ids: %d files: %s" % (count, "FAIL (%d)" % len(problems) if problems else "PASS"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
