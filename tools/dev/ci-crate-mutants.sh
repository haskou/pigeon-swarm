#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free mutation control of the card tier (card PS-624, review finding F1).
#
# Why: ci-crate.sh decides what a card's reviewer sees as green. A later edit that
# drops a `|| return 1`, an `--all-targets` or a dependency edge must turn
# `ci-crate-selftest.sh` red, or the card tier would report false evidence until the
# release tier. This script proves it: for each mutant it copies ci-crate.sh,
# ci-stages.sh and the self-test into a scratch directory, applies ONE exact
# text replacement to the copy of ci-crate.sh and runs the copied self-test. A
# non-zero exit kills the mutant. The repository files are never modified.
#
# Run:  bash tools/dev/ci-crate-mutants.sh   (just ci-crate-mutants)
# Exit: 0 every mutant killed, 1 at least one survived, 2 a mutation no longer
#       applies (the script changed: update the table below, never skip it).
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

python3 -I - "$here" "$work" <<'PY'
import os
import shutil
import subprocess
import sys

here, work = sys.argv[1:3]
SELF_TEST_SECONDS = 600

# (id, what the plant breaks, old text, new text). `old` must occur exactly once.
CLIPPY_FIRST = '"${CC_P_ARGS[@]}" -- -D warnings \\\n        || return 1\n'
MUTANTS = [
    ("M1", "first clippy status masked (drop || return 1)",
     CLIPPY_FIRST, '"${CC_P_ARGS[@]}" -- -D warnings\n'),
    ("M2", "cc_main: closure error no longer exits 2",
     'closure_text=$(cc_closure "$metadata" "$@") || exit 2',
     'closure_text=$(cc_closure "$metadata" "$@") || true'),
    ("M3", "wasm clippy status masked",
     '--locked --no-deps -- -D warnings || return 1',
     '--locked --no-deps -- -D warnings || true'),
    ("M4", "nextest status masked",
     'cc_exec cargo nextest run --locked --workspace --no-tests=pass -E "$expr"',
     'cc_exec cargo nextest run --locked --workspace --no-tests=pass -E "$expr" || true'),
    ("M5", "fmt without --check (rewrites the shared tree)",
     'cargo fmt "${CC_P_ARGS[@]}" --check', 'cargo fmt "${CC_P_ARGS[@]}"'),
    ("M6", "clippy without --all-targets",
     'cargo clippy --locked --all-targets', 'cargo clippy --locked'),
    ("M7", "product gate forgets pigeon-cli",
     'cc_has_any pigeon-crypto pigeon-platform pigeon-node pigeon-cli',
     'cc_has_any pigeon-crypto pigeon-platform pigeon-node'),
    ("M8", "cc_main returns 0 after a red stage",
     'ci_run_stages "${CC_STAGES[@]}" || return 1',
     'ci_run_stages "${CC_STAGES[@]}" || return 0'),
    ("M9", "build-dependency edges dropped",
     '            reverse[dep_id].append(node_id)\n',
     '            kinds = [kind.get("kind") for kind in dep.get("dep_kinds") or []]\n'
     '            if kinds and all(kind == "build" for kind in kinds):\n'
     '                continue\n'
     '            reverse[dep_id].append(node_id)\n'),
    ("M10", "target-specific edges dropped",
     '            reverse[dep_id].append(node_id)\n',
     '            if any(kind.get("target") for kind in dep.get("dep_kinds") or []):\n'
     '                continue\n'
     '            reverse[dep_id].append(node_id)\n'),
    ("M11", "dev-dependency edges dropped",
     '            reverse[dep_id].append(node_id)\n',
     '            kinds = [kind.get("kind") for kind in dep.get("dep_kinds") or []]\n'
     '            if kinds and all(kind == "dev" for kind in kinds):\n'
     '                continue\n'
     '            reverse[dep_id].append(node_id)\n'),
    ("M12", "wasm stage skips silently without node",
     'DEV_WASM=1 ./dev just ci-crate <packages>" >&2\n        return 1',
     'DEV_WASM=1 ./dev just ci-crate <packages>" >&2\n        return 0'),
    ("M13", "one rdeps() term per closure member",
     'for pkg in "${CC_GIVEN[@]}"; do', 'for pkg in "${CC_CLOSURE[@]}"; do'),
    ("M14", "no visited set in the graph walk",
     'if dependent not in seen:', 'if True:'),
    ("M15", "tools/guards name no longer refused",
     'pigeon-guards | guards)', 'pigeon-guardsx | guardsx)'),
    ("M16", "override warning never printed",
     '    cc_warn_overrides\n    printf', '    printf'),
    ("M17", "cargo metadata without --all-features",
     'cargo metadata --format-version 1 --locked --all-features',
     'cargo metadata --format-version 1 --locked'),
    ("M18", "nextest group check dropped",
     '    cc_exec python3 -I tools/dev/nextest-groups-check.py || return 1\n', ''),
    ("M19", "doc without RUSTDOCFLAGS=-Dwarnings",
     'cc_exec env RUSTDOCFLAGS=-Dwarnings cargo doc', 'cc_exec cargo doc'),
    ("M20", "reuse stage runs guards",
     'cc_exec "${CI_CRATE_JUST:-just}" reuse', 'cc_exec "${CI_CRATE_JUST:-just}" guards'),
    ("M21", "wasm stage always selected",
     'cc_has_any pigeon-crypto pigeon-platform; then\n        CC_STAGES+=(wasm)',
     'true; then\n        CC_STAGES+=(wasm)'),
    ("M22", "nextest without --no-tests=pass",
     ' --no-tests=pass', ''),
    ("M23", "closure walk follows only direct dependents",
     '            queue.append(dependent)', '            pass'),
]

survivors = []
stale = []
for ident, label, old, new in MUTANTS:
    target = os.path.join(work, ident)
    os.makedirs(target)
    for name in ("ci-crate.sh", "ci-crate-selftest.sh", "ci-stages.sh"):
        shutil.copy(os.path.join(here, name), os.path.join(target, name))
    path = os.path.join(target, "ci-crate.sh")
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    # Mutations M9-M11 share one anchor; the anchor must exist exactly once.
    if text.count(old) != 1:
        stale.append("%s: %d matches of the planted text" % (ident, text.count(old)))
        print("%-4s STALE    %s" % (ident, label))
        continue
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text.replace(old, new))
    try:
        run = subprocess.run(
            ["bash", os.path.join(target, "ci-crate-selftest.sh")],
            capture_output=True, text=True, timeout=SELF_TEST_SECONDS, check=False)
        code, output = run.returncode, run.stdout + run.stderr
    except subprocess.TimeoutExpired:
        code, output = 124, "timeout"
    if code == 0:
        survivors.append(ident)
        print("%-4s SURVIVED %s" % (ident, label))
        continue
    first = next((line for line in output.splitlines() if "FAIL" in line), "exit %d" % code)
    print("%-4s killed   %s  [%s]" % (ident, label, first.strip()[:100]))

print()
print("mutants: %d, killed: %d, survived: %d, stale: %d" % (
    len(MUTANTS), len(MUTANTS) - len(survivors) - len(stale), len(survivors), len(stale)))
if stale:
    sys.stderr.write("stale mutations (update tools/dev/ci-crate-mutants.sh): %s\n" % "; ".join(stale))
    sys.exit(2)
sys.exit(1 if survivors else 0)
PY
