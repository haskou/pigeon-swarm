#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: git grep or ripgrep find the paths but keep no allow-list that fails when stale and refuse no missing or empty scope.
"""Fails when the maintainer material names a documentation folder that no longer exists.

The folders docs/specs, docs/spikes, docs/retros, docs/gates and docs/superpowers moved to docs/architecture
and internal/. The maintainer definition (.studio/), the task backlog (planning/tasks.yaml) and the files
exported from .studio (CLAUDE.md, AGENTS.md, .claude/agents/) kept pointing at the old paths, so their
instructions named paths that do not exist. This check flags every occurrence of an old path in those files.

Backlog cards that must quote an old path (the cards that fix the stale paths) are listed in
ALLOWED_CARDS with the reason. A card there that no longer names an old path, or no longer exists, is itself
a failure, so the allow-list cannot go stale. Every scanned entry must exist and be readable, and at least
one file must be scanned, so a renamed folder cannot make the check vacuous.

tools/studio is the app-studio kit and is not scanned.

The maintainer material is not in git, so a clean clone has none of the default scope. When the default
scope is used and NONE of its entries exists, the check prints a SKIP line and passes. When some exist, every
entry is required as before (a half-present set is broken, exit 2); an explicit scope is never relaxed.

Python 3.9+, standard library only. Exit codes: 0 = pass, 1 = old path found, 2 = cannot run (missing or
unreadable entry, non-UTF-8 file, nothing scanned).
Run: `./dev python3 -B tools/flows/check_studio_paths.py`.
"""

import argparse
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SCOPE = (".studio", "planning/tasks.yaml", "CLAUDE.md", "AGENTS.md", ".claude/agents")
BACKLOG = "planning/tasks.yaml"

OLD_FOLDERS = ("specs", "spikes", "retros", "gates", "superpowers")
# A leading `./`, `../` or `/` (or any absolute prefix) still names the old folder, so it is flagged. Not
# matched: a preceding word character, `-` or `.` (`old-docs/specs`), the new location `internal/docs/...`,
# and a longer folder name (`docs/specs-archive`).
OLD_PATH = re.compile(r"(?<![\w\-.])(?<!internal/)docs/(?:%s)(?![\w\-])" % "|".join(OLD_FOLDERS))
CARD_START = re.compile(r"^- \{id:\s*([A-Za-z]+-\d+)")

# Backlog card id -> why it may name an old path.
ALLOWED_CARDS = {
    "PS-133": "fixes stale docs/spikes and docs/specs paths in code comments; names them as the thing to fix",
    "PS-137": "defines this check; its criterion names the old folders",
}


class ScanError(Exception):
    pass


def scope_files(root, scope):
    """Every file under the scope entries; missing or unreadable entries raise ScanError."""
    def fail(error):
        raise ScanError("cannot read %s: %s" % (error.filename, error.strerror))

    files = []
    for entry in scope:
        path = root / entry
        if path.is_file():
            files.append(path)
        elif path.is_dir():
            found = []
            for current, dirs, names in os.walk(path, onerror=fail):
                dirs.sort()
                found.extend(Path(current) / name for name in sorted(names))
            if not found:
                raise ScanError("scope directory is empty: %s" % entry)
            files.extend(found)
        else:
            raise ScanError("scope entry not found: %s" % entry)
    return files


def findings(text, backlog=False):
    """Return (line number, card id or None, matched path) for every old path in the text."""
    found = []
    card = None
    for number, line in enumerate(text.splitlines(), 1):
        start = CARD_START.match(line)
        if start:
            card = start.group(1)
        elif line[:1] not in ("", " ", "\t"):
            # A column-0 line that is not a card start (comment, other item format) ends the card's scope.
            if backlog and line.startswith("- "):
                raise ScanError("%s:%d: backlog item is not in the '- {id: PS-nnn' card format" % (BACKLOG, number))
            card = None
        for match in OLD_PATH.finditer(line):
            found.append((number, card, match.group(0)))
    return found


def check(root, scope):
    """Return (problems, files scanned). Raises ScanError on unreadable input."""
    problems = []
    files = scope_files(root, scope)
    cards_with_hits = set()
    backlog_seen = False
    for path in files:
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ScanError("cannot read %s: %s" % (rel, exc))
        is_backlog = rel == BACKLOG
        backlog_seen = backlog_seen or is_backlog
        for number, card, old in findings(text, is_backlog):
            if is_backlog and card in ALLOWED_CARDS:
                cards_with_hits.add(card)
                continue
            problems.append("%s:%d: names %s (moved; see docs/architecture/ and internal/)" % (rel, number, old))
    if backlog_seen:
        for card in sorted(set(ALLOWED_CARDS) - cards_with_hits):
            problems.append("%s: card %s is in ALLOWED_CARDS but names no old path; remove it from the list" % (BACKLOG, card))
    return problems, len(files)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, default=ROOT, help="repository root (default: %(default)s)")
    ap.add_argument("scope", nargs="*", default=list(DEFAULT_SCOPE),
                    help="files or directories relative to the root (default: %s)" % " ".join(DEFAULT_SCOPE))
    args = ap.parse_args(argv)
    root = args.root.resolve()
    if args.scope == list(DEFAULT_SCOPE) and not any((root / entry).exists() for entry in DEFAULT_SCOPE):
        print("studio-paths: no maintainer material in this tree (not in git): SKIP")
        return 0
    try:
        problems, count = check(root, args.scope)
    except ScanError as exc:
        print("studio-paths: %s" % exc, file=sys.stderr)
        return 2
    if count == 0:
        print("studio-paths: no files in scope, refusing to pass on nothing", file=sys.stderr)
        return 2
    for problem in problems:
        print("FAIL old-path: " + problem)
    print("studio-paths: %d files: %s" % (count, "FAIL (%d)" % len(problems) if problems else "PASS"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
