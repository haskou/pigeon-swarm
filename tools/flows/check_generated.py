#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Why not a standard tool: `.gitignore` hides generated folders but never fails when one sits in the tree; no standard tool reports that.
"""Fails when generated output (target/, node_modules/, test-results/) sits in the repository tree.

A spike or test run that
writes `target/` or `node_modules/` into the tree would be linted, copied into images and reviewed as
source. Build output belongs in named Docker volumes or in an output directory outside the repository
(docs/dev.md).

Rules:
- Any directory (or symlink) named like an entry of GENERATED_NAMES, at any depth, is a violation if it
  holds at least one entry, unless its path is under IGNORED_PREFIXES.
- An empty directory with such a name is allowed and reported as a note: `docker run -v vol:/w/x/target`
  leaves an empty mount point behind on the host, which is not output.
- A symlink with such a name is always a violation (it points at output from inside the tree).

Python 3.9+, standard library only. Exit codes: 0 = pass, 1 = generated output found, 2 = usage error or unreadable directory.
Run: `./dev python3 -B tools/flows/check_generated.py` (tests: `python3 -m unittest discover -s tools/flows`).
"""

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# Directory names that only build or test tools create.
GENERATED_NAMES = ("target", "node_modules", "test-results")

# Paths (relative to the root, `/`-separated) that are not product tree, so output there is not ours to
# police. They mirror every exclusion of tools/guards/reuse-lint.sh (`excluded_top`, `tools/` +
# `excluded_tools`, `excluded_paths`) except the generated names themselves (a top-level `target/` is
# exactly what this check must catch); test_check_generated.py fails when the two lists drift apart.
REUSE_LINT_EXCLUSIONS = (
    ".studio", ".claude", "planning", "kw", "kw.cmd", "studio", "studio.cmd", "AGENTS.md", "CLAUDE.md",
    "internal", "spikes", ".kw-review", ".kw-work", ".DS_Store", ".git",
    "tools/kanban", "tools/studio",
    "e2e/artifacts", "e2e/.cache",
)
# Ignored here but linted by reuse: guard fixtures are source trees that contain a directory named
# node_modules on purpose, to prove the architecture guard ignores it
# (tools/guards/fixtures/adversarial/*node-modules*, macro-mod-token*).
EXTRA_IGNORED = ("tools/guards/fixtures",)
IGNORED_PREFIXES = REUSE_LINT_EXCLUSIONS + EXTRA_IGNORED


class ScanError(Exception):
    """A directory of the tree could not be read, so the scan would be incomplete."""


def is_ignored(rel):
    """True when the `/`-separated relative path is an ignored prefix or below one."""
    return any(rel == prefix or rel.startswith(prefix + "/") for prefix in IGNORED_PREFIXES)


def _has_entries(path):
    try:
        return any(path.iterdir())
    except OSError as exc:
        raise ScanError("cannot read %s: %s" % (path, exc.strerror))


def scan(root):
    """Return (violations, notes): lists of `/`-separated paths relative to root, sorted."""
    violations = []
    notes = []

    def fail(error):
        raise ScanError("cannot read %s: %s" % (error.filename, error.strerror))

    for current, dirs, files in os.walk(root, onerror=fail, followlinks=False):
        base = Path(current)
        rel_base = base.relative_to(root).as_posix()
        rel_base = "" if rel_base == "." else rel_base + "/"
        keep = []
        for name in sorted(dirs):
            rel = rel_base + name
            if is_ignored(rel):
                continue
            path = base / name
            if name in GENERATED_NAMES:
                if path.is_symlink():
                    violations.append(rel + " (symlink)")
                elif _has_entries(path):
                    violations.append(rel)
                else:
                    notes.append(rel)
                continue  # never descend into output
            if not path.is_symlink():
                keep.append(name)
        dirs[:] = keep
        for name in files:  # a symlink to a directory is listed under files when it dangles
            if name in GENERATED_NAMES and (base / name).is_symlink() and not is_ignored(rel_base + name):
                violations.append(rel_base + name + " (symlink)")
    return sorted(violations), sorted(notes)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, default=ROOT, help="repository root (default: %(default)s)")
    args = ap.parse_args(argv)
    root = args.root
    if not root.is_dir():
        print("generated: root is not a directory: %s" % root, file=sys.stderr)
        return 2
    if not any(root.iterdir()):
        print("generated: root is empty, refusing to pass on nothing: %s" % root, file=sys.stderr)
        return 2
    try:
        violations, notes = scan(root.resolve())
    except ScanError as exc:
        print("generated: %s (a directory the check cannot read could hide output)" % exc, file=sys.stderr)
        return 2
    for rel in notes:
        print("note: empty %s (mount point, allowed)" % rel)
    for rel in violations:
        print("FAIL generated output in the tree: %s" % rel)
    if violations:
        print("generated: FAIL (%d): move build output to a Docker volume or an output dir outside the repo"
              % len(violations))
        return 1
    print("generated: PASS (no %s with content outside ignored paths)" % ", ".join(GENERATED_NAMES))
    return 0


if __name__ == "__main__":
    sys.exit(main())
