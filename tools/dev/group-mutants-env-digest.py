# SPDX-License-Identifier: AGPL-3.0-only
"""The environment digest of the resume facts of the in-place group mutant runner
(tools/dev/group-mutants-resume.sh, docs/dev.md, "Group-run mutants in place").

    python3 -I group-mutants-env-digest.py

Prints the sha256 of the sorted, NUL-terminated `NAME=VALUE` pairs of the variables whose name
starts with one of the prefixes below, and nothing else: values are never printed or written. The
prefixes are the variables that ./dev and the files it sources read (the container environment is
closed by the forward list of ./dev), plus the runner's own GM_ settings. Each prefix is on its own
line so the self-test can drop one at a time.
"""
import hashlib, os, re, sys
PREFIXES = (
    "DEV_",
    "KEYLINT_",
    "CARGO",
    "RUST",
    "SCCACHE_",
    "NEXTEST_",
    "PIGEON_",
    "CI_",
    "TRYBUILD",
    "PROPTEST",
    "GM_",
)
PATTERN = re.compile(b"^(" + b"|".join(re.escape(p.encode()) for p in PREFIXES) + b")")
digest = hashlib.sha256()
for name in sorted(os.environb):
    if PATTERN.match(name):
        digest.update(name + b"=" + os.environb[name] + b"\0")
sys.stdout.write(digest.hexdigest() + "\n")
# end of group-mutants-env-digest.py
