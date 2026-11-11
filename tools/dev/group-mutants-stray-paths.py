# SPDX-License-Identifier: AGPL-3.0-only
"""The stray-path check of the in-place group mutant runner (tools/dev/group-mutants-mutant.sh).

    python3 -I group-mutants-stray-paths.py <snapshot before> <snapshot after> <patch paths>

Prints every path whose snapshot line differs between the two snapshots (written by the tree hash)
and that is not one of the patch's own paths (newline separated in the third argument).
"""
import sys
def load(p):
    return dict((l.split("\t")[0], l) for l in open(p, "rb").read().decode("utf-8", "replace").split("\n") if l)
before, after = load(sys.argv[1]), load(sys.argv[2])
allowed = set(sys.argv[3].split("\n"))
for path in sorted(set(before) | set(after)):
    if before.get(path) != after.get(path) and path not in allowed:
        print(path)
# end of group-mutants-stray-paths.py
