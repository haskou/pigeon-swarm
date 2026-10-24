#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Fails when a public document names an internal card id (`PS-` followed by digits).

Card ids belong to the studio board, which is not in the public repository (PS-204): a reader of
README.md, CONTRIBUTING.md, SECURITY.md or any Markdown file (`.md`, `.markdown`, any case) under `docs/` cannot look them up, so
they are noise in titles and prose. Everything in these files is scanned, code spans and code blocks
included. Link destinations are not prose and are skipped: a heading anchor such as `#212-ps-189-note`
is forced by the heading it points at (the anchors are lowercase, so they would not match anyway; an
uppercase one is skipped on purpose), while the visible link text is still scanned.

Scope (PS-326): README.md, CONTRIBUTING.md, SECURITY.md and every Markdown file (`.md`, `.markdown`, any case) under `docs/`, in
nested folders too (`docs/guide/`, `docs/security/`, any folder added later). The exclusion list
EXCLUDED_DIRECTORIES is explicit: `docs/adr/` and `docs/architecture/` are out of scope on purpose,
their decision and amendment logs cite the cards that made each decision as provenance. An explicit
scope (files or directories, recursive for directories) replaces the default; the exclusions still
apply, so naming only an excluded folder is an empty scope and a usage error.

A symlinked folder inside the scope is refused too (it would not be followed). A missing scope entry, an empty scope, an unreadable file or a file that is not UTF-8 is a usage error
(exit 2), so the check cannot pass on nothing.

Python 3.9+, standard library only. Exit codes: 0 = pass, 1 = card id found, 2 = usage or read error.
Run: `./dev python3 -B tools/flows/check_card_ids.py`.
"""

import argparse
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SCOPE = ("README.md", "CONTRIBUTING.md", "SECURITY.md", "docs")
# Folders under the scope that keep card ids as decision provenance (producer decision, PS-326). Relative
# to the root, with forward slashes; a folder is excluded together with everything below it.
EXCLUDED_DIRECTORIES = ("docs/adr", "docs/architecture")
# `PS-` and digits, with no letter or digit before it (so `UPS-1` and `ps-1` are different words) and no
# digit after it; the board has no lowercase ids.
CARD_ID = re.compile(r"(?<![A-Za-z0-9])PS-\d+")
# The destination of an inline link `](dest` or of a reference definition `[label]: dest`; not prose.
# A footnote definition `[^label]: text` is prose and is not a link definition.
LINK_DESTINATION = re.compile(r"(\]\(\s*)<?[^)\s>]*>?|^(\s{0,3}\[(?!\^)[^\]]+\]:\s*)\S+")
# Markdown file extensions, compared in lower case (`upper.MD` is Markdown too).
MARKDOWN_EXTENSIONS = (".md", ".markdown")


class ScanError(Exception):
    pass


def card_ids(text):
    """Return (line number, card id) for every card id in the text."""
    return [(number, match.group(0))
            for number, line in enumerate(text.splitlines(), 1)
            for match in CARD_ID.finditer(LINK_DESTINATION.sub(r"\1\2", line))]


def is_excluded(rel):
    return any(rel == excluded or rel.startswith(excluded + "/") for excluded in EXCLUDED_DIRECTORIES)


def scope_files(root, scope):
    """Markdown files named by the scope; a directory contributes its `.md` files at every depth.

    Folders in EXCLUDED_DIRECTORIES are pruned. Unreadable folders and missing entries raise ScanError."""
    def fail(error):
        raise ScanError("cannot read %s: %s" % (error.filename, error.strerror))

    files = []
    for entry in scope:
        path = root / entry
        if path.is_file():
            files.append(path)
        elif path.is_dir():
            for current, dirs, names in os.walk(path, onerror=fail):
                here = Path(current).relative_to(root).as_posix()
                dirs[:] = sorted(name for name in dirs if not is_excluded(here + "/" + name))
                for name in dirs:  # os.walk lists a symlinked folder but never enters it: it would go unscanned
                    if (Path(current) / name).is_symlink():
                        raise ScanError("symlinked folder is not scanned: %s/%s" % (here, name))
                if not is_excluded(here):
                    files.extend(Path(current) / name for name in sorted(names)
                                 if name.lower().endswith(MARKDOWN_EXTENSIONS))
        else:
            raise ScanError("scope entry not found: %s" % entry)
    return list(dict.fromkeys(files))  # overlapping scope entries must not report a file twice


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
