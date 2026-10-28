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
repo_root = os.path.normpath(os.path.join(here, "..", ".."))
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
    ("M24", "workspace-scan terms never added to the nextest expression (PS-670)",
     '    for term in "${CC_SCAN_TERMS[@]}"; do\n        expr+=" | $term"\n    done\n', ''),
    ("M25", "proto signing_domains scan entry dropped (PS-670)",
     "cc_scan '(package(pigeon-proto) & test(signing_domains::))' crates/proto/src/lib.rs 'mod signing_domains;' 'crates/proto/src/signing_domains*'\n", ''),
    ("M26", "crypto trusted_revocations scan entry dropped (PS-670)",
     "cc_scan '(package(pigeon-crypto) & binary(trusted_revocations))' crates/crypto/tests/trusted_revocations.rs '' 'crates/crypto/tests/trusted_revocations.rs'\n", ''),
    ("M27", "sdk node_wire scan entry dropped (SL-PS670R1 F1)",
     "cc_scan '(package(pigeon-sdk) & binary(node_wire))' crates/sdk/tests/node_wire.rs '' 'crates/sdk/tests/support/node_process.rs'\n", ''),
    ("M28", "cli guide_tests scan entry dropped (SL-PS670R1 F4)",
     "cc_scan '(package(pigeon-cli) & test(guide_tests::))' crates/cli/src/main.rs 'mod guide_tests;' 'crates/cli/src/guide_tests.rs'\n", ''),
    ("M29", "node guide_tests scan entry dropped (SL-PS670R1 F4)",
     "cc_scan '(package(pigeon-node) & test(guide_tests::))' crates/node/src/lib.rs 'mod guide_tests;' 'crates/node/src/guide_tests.rs'\n", ''),
    ("M30", "anchor check never called (SL-PS670R1 F2)",
     '    cc_check_scan_anchors || return 1\n', ''),
    ("M31", "anchor needle never checked (SL-PS670R1 F2)",
     'elif [[ -n $needle ]] &&', 'elif false &&'),
    ("M32", "anchor file existence never checked (SL-PS670R1 F2)",
     'if [[ ! -f $anchor ]]; then', 'if false; then'),
    ("M33", "plan mode ignores a red stage (SL-PS670R1 F2)",
     '"cc_stage_${stage}" || return 1', '"cc_stage_${stage}" || true'),
    ("M34", "covers glob of node_wire points at a file without a marker (SL-PS670R1 F3)",
     "crates/sdk/tests/node_wire.rs '' 'crates/sdk/tests/support/node_process.rs'", "crates/sdk/tests/node_wire.rs '' 'crates/sdk/tests/support/nothing.rs'"),
    ("M35", "proto needle loses its `;` again (SL-PS670R1 R2 F2)",
     "crates/proto/src/lib.rs 'mod signing_domains;'", "crates/proto/src/lib.rs 'mod signing_domains'"),
    ("M36", "cli guide_tests entry anchors only the file again (SL-PS670R1 R2 F2)",
     "crates/cli/src/main.rs 'mod guide_tests;'", "crates/cli/src/guide_tests.rs ''"),
    ("M37", "node guide_tests entry anchors only the file again (SL-PS670R1 R2 F2)",
     "crates/node/src/lib.rs 'mod guide_tests;'", "crates/node/src/guide_tests.rs ''"),
]

# Mutations of the self-test itself (SL-PS670R1 R2): the completeness guard and
# its fixtures live there, so a marker removed from its regex or a needle check
# dropped must turn the self-test red. Same rule: `old` occurs exactly once.
SELFTEST_MUTANTS = [
    ("S1", "guard marker `\"/?..` dropped (concat!/Path::new/read_to_string shapes)",
     'r""""/?\\.\\.|', 'r"""'),
    ("S3", "guard marker `ancestors()` dropped",
     '|ancestors\\(\\)|', '|'),
    ("S4", "guard marker `parent() .. parent()` dropped",
     '    r"""|parent\\(\\)[^;{}]*?(?:\\.parent\\(\\)|Path::parent)"""\n', ''),
    ("S5", "guard marker `var(\"CARGO\")` dropped",
     '|var\\("CARGO"\\)|', '|'),
    ("S6a", "allowlist marker CARGO_MANIFEST_DIR dropped (SL-PS670R1 R3)",
     'r"""|CARGO_MANIFEST_DIR|ParentDir', 'r"""|ParentDir'),
    ("S6b", "allowlist marker ParentDir dropped (SL-PS670R1 R3)",
     '|ParentDir|current_dir', '|current_dir'),
    ("S6c", "allowlist marker current_dir() dropped (SL-PS670R1 R3)",
     '|current_dir\\(\\)|current_exe', '|current_exe'),
    ("S6d", "allowlist marker current_exe() dropped (SL-PS670R1 R3)",
     '|current_exe\\(\\)|file!', '|file!'),
    ("S6e", "allowlist marker file!() dropped (SL-PS670R1 R3)",
     '|file!\\(\\)"""', '"""'),
    ("S6", "module-entry control never runs the anchor check",
     '    if cc_check_scan_anchors 2>"$work/anchor.err"; then\n        fail "scan anchors: a module declaration',
     '    if false; then\n        fail "scan anchors: a module declaration'),
]

survivors = []
stale = []
for ident, label, old, new, name in [m + ("ci-crate.sh",) for m in MUTANTS] + [m + ("ci-crate-selftest.sh",) for m in SELFTEST_MUTANTS]:
    target = os.path.join(work, ident)
    os.makedirs(target)
    for copied in ("ci-crate.sh", "ci-crate-selftest.sh", "ci-stages.sh"):
        shutil.copy(os.path.join(here, copied), os.path.join(target, copied))
    path = os.path.join(target, name)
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
            cwd=repo_root, env=dict(os.environ, CI_CRATE_SELFTEST_ROOT=repo_root),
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
total = len(MUTANTS) + len(SELFTEST_MUTANTS)
print("mutants: %d, killed: %d, survived: %d, stale: %d" % (
    total, total - len(survivors) - len(stale), len(survivors), len(stale)))
if stale:
    sys.stderr.write("stale mutations (update tools/dev/ci-crate-mutants.sh): %s\n" % "; ".join(stale))
    sys.exit(2)
sys.exit(1 if survivors else 0)
PY
