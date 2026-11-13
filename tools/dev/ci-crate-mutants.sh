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
# Layout of each copy (SL-PS953 finding 2): <scratch>/<id>/tools/dev/ holds the copied scripts and
# <scratch>/<id>/justfile the justfile, because the self-test reads `$here/../../justfile` when `just`
# is installed (inside ./dev). Without that layout the copy failed for a reason unrelated to the plant
# and every mutant was reported killed. Row M0 runs first (the no-op control, old text = new text): it
# must report SURVIVED; a red baseline means the runner is broken and exits 2, so a mutant can only be
# killed by its own plant.
#
# Run:  bash tools/dev/ci-crate-mutants.sh   (just ci-crate-mutants; `./dev just ci-crate-mutants` runs
#       it with `just` installed, the mode in which the layout matters); the producer runs it, it
#       starts the whole self-test once per mutant.
# Exit: 0 every mutant killed, 1 at least one survived, 2 a mutation no longer
#       applies (the script changed: update the table below, never skip it) or the baseline
#       (the unmodified copies) is red.
# Negative control: CI_CRATE_MUTANTS_PLANT=no-justfile leaves the justfile out of the layout; the run
#       must stop at the baseline with exit 2.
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
     'wasm image: run DEV_WASM=1 ./dev just ci-crate <packages>" >&2\n        return 1',
     'wasm image: run DEV_WASM=1 ./dev just ci-crate <packages>" >&2\n        return 0'),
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
    # Review mode (PS-953, SL-HOLD-PS953). The holder's mutants M1 to M9 are numbered M38 to M46 here,
    # because the ids M1 to M37 are taken; its tenth, the audit clean of tools/guards/keylint, was a patch
    # for a helper that no longer exists. Cases 1 to 17 of the self-test kill them.
    ("M38", "review plan: the clean stage dropped (holder M1; case 1)",
     '        cc_review_clean "$CC_REVIEW_TARGET" "${CC_REVIEW_NAMES[@]}" || return 1\n', ''),
    ("M39", "review run: clean over the closure, not every package (holder M2; case 2)",
     'if ! cc_review_clean "$CC_REVIEW_TARGET" "${CC_REVIEW_NAMES[@]}"; then',
     'if ! cc_review_clean "$CC_REVIEW_TARGET" "${CC_CLOSURE[@]}"; then'),
    ("M40", "review clean: cargo clean status masked (holder M3; case 7)",
     'cc_exec cargo clean --locked -p "$name" || return 1',
     'cc_exec cargo clean --locked -p "$name"'),
    ("M41", "review sweep: narrowed to target/debug (holder M4; case 5)",
     '    if os.path.basename(directory) != ".fingerprint":\n        continue\n',
     '    if directory != os.path.join(target, "debug", ".fingerprint"):\n        continue\n'),
    ("M42", "review clean: post-check dropped (holder M5; case 6)",
     '    cc_exec cc_check_fingerprints "$target" "$@"\n', '    true\n'),
    ("M43", "review nextest: --no-fail-fast dropped (holder M6; case 1)",
     '--locked --workspace --no-fail-fast --no-tests=fail', '--locked --workspace --no-tests=fail'),
    ("M44", "review nextest filter: package() instead of rdeps() (holder M7; case 1)",
     '        kind=rdeps\n', '        kind=package\n'),
    ("M45", "owner nextest filter: rdeps() instead of package() (holder M8; case 14)",
     'local expr="" kind=package pkg term', 'local expr="" kind=rdeps pkg term'),
    ("M46", "review nextest status masked (holder M9; case 8)",
     '--no-fail-fast --no-tests=fail -E "$expr"', '--no-fail-fast --no-tests=fail -E "$expr" || true'),
    ("M47", "node request_limiter tests scan entry dropped (PS-974)",
     "cc_scan '(package(pigeon-node) & test(request_limiter::tests::the_stated_prefix_count_is_the_first_that_evicts_at_the_default_limits))' crates/node/src/request_limiter.rs 'mod tests;' 'crates/node/src/request_limiter/tests.rs'\n", ''),
    ("M48", "clean-only: the clean dropped (cases 50, 51)",
     '    cc_review_clean "$target" "${CC_REVIEW_NAMES[@]}" || return 1\n', ''),
    ("M49", "clean-only: sweep narrowed to <target>/debug (case 50)",
     '    cc_review_clean "$target" "${CC_REVIEW_NAMES[@]}" || return 1', '    cc_review_clean "$target/debug" "${CC_REVIEW_NAMES[@]}" || return 1'),
    ("M50", "clean-only: the given names cleaned instead of every package (cases 50, 51)",
     '    cc_review_clean "$target" "${CC_REVIEW_NAMES[@]}" || return 1', '    cc_review_clean "$target" ${prebuilt[@]+"${prebuilt[@]}"} || return 1'),
    ("M51", "clean-only: clean failure ignored (case 53)",
     '    cc_review_clean "$target" "${CC_REVIEW_NAMES[@]}" || return 1', '    cc_review_clean "$target" "${CC_REVIEW_NAMES[@]}" || true'),
    ("M52", "clean-only: the prebuilt removal dropped (case 51)",
     '        cc_remove_prebuilt "$target" || return 1\n', '        :\n'),
    ("M53", "clean-only: the prebuilt absence check dropped (case 53)",
     '    if [[ -e $target/prebuilt || -L $target/prebuilt ]]; then', '    if false; then'),
    ("M54", "clean-only: the first --prebuilt name dropped (case 52)",
     '        shift\n        prebuilt=("$@")', '        shift 2\n        prebuilt=("$@")'),
    ("M55", "clean-only: target binding dropped (case 52)",
     '    if [[ $CC_REVIEW_TARGET != "$target" ]]; then', '    if false; then'),
    ("M56", "clean-only: package membership dropped (case 52)",
     '        if [[ $known -eq 0 ]]; then', '        if false; then'),
    ("M57", "clean-only: unsafe metadata exits 1, not 3 (case 52)",
     'safe to sweep on: nothing was removed" >&2\n        return 3\n', 'safe to sweep on: nothing was removed" >&2\n        return 1\n'),
    ("M58", "clean-only: refusal status not returned (case 52)",
     '    if [[ $status -ne 0 ]]; then\n        return "$status"\n    fi\n', ''),
    ("M59", "clean-only: override warning dropped (case 50)",
     '    cc_warn_overrides\n    cc_clean_only_inputs', '    cc_clean_only_inputs'),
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

PLANT = os.environ.get("CI_CRATE_MUTANTS_PLANT", "")


def make_layout(ident):
    """Copy the scripts to <work>/<id>/tools/dev and the justfile to <work>/<id>/justfile."""
    target = os.path.join(work, ident)
    scripts = os.path.join(target, "tools", "dev")
    os.makedirs(scripts)
    for copied in ("ci-crate.sh", "ci-crate-selftest.sh", "ci-stages.sh"):
        shutil.copy(os.path.join(here, copied), os.path.join(scripts, copied))
    if PLANT != "no-justfile":
        shutil.copy(os.path.join(repo_root, "justfile"), os.path.join(target, "justfile"))
    return scripts


def run_selftest(scripts):
    """Run the copied self-test against the real repository; returns (exit code, output)."""
    try:
        run = subprocess.run(
            ["bash", os.path.join(scripts, "ci-crate-selftest.sh")],
            cwd=repo_root, env=dict(os.environ, CI_CRATE_SELFTEST_ROOT=repo_root),
            capture_output=True, text=True, timeout=SELF_TEST_SECONDS, check=False)
        return run.returncode, run.stdout + run.stderr
    except subprocess.TimeoutExpired:
        return 124, "timeout"


# Row M0, the no-op control, goes first through the same path as every mutant: old text = new text, so
# the copied self-test must PASS and the row must report SURVIVED. Killed (or stale) means the runner
# cannot judge any mutant (a broken layout, a red copy): exit 2 before the rest runs.
NO_OP = ("M0", "no-op control: old text = new text, must survive", CLIPPY_FIRST, CLIPPY_FIRST, "ci-crate.sh")
ROWS = [NO_OP] + [m + ("ci-crate.sh",) for m in MUTANTS] + [m + ("ci-crate-selftest.sh",) for m in SELFTEST_MUTANTS]

survivors = []
stale = []
for ident, label, old, new, name in ROWS:
    scripts = make_layout(ident)
    path = os.path.join(scripts, name)
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    # Mutations M9-M11 share one anchor; the anchor must exist exactly once.
    if text.count(old) != 1:
        stale.append("%s: %d matches of the planted text" % (ident, text.count(old)))
        print("%-4s STALE    %s" % (ident, label))
        if ident == "M0":
            sys.stderr.write("M0 anchor is stale (update tools/dev/ci-crate-mutants.sh)\n")
            sys.exit(2)
        continue
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text.replace(old, new))
    code, output = run_selftest(scripts)
    if code == 0:
        print("%-4s SURVIVED %s" % (ident, label))
        if ident != "M0":
            survivors.append(ident)
        continue
    first = next((line for line in output.splitlines() if "FAIL" in line), "exit %d" % code)
    if ident == "M0":
        sys.stderr.write("M0 baseline RED (exit %d): the unmodified copies of the self-test fail, so no mutant can "
                         "be judged (%d FAIL lines; first: %s)\n" % (
                             code, sum("FAIL" in line for line in output.splitlines()), first.strip()[:160]))
        sys.exit(2)
    print("%-4s killed   %s  [%s]" % (ident, label, first.strip()[:100]))

print()
total = len(ROWS) - 1
print("mutants: %d, killed: %d, survived: %d, stale: %d" % (
    total, total - len(survivors) - len(stale), len(survivors), len(stale)))
if stale:
    sys.stderr.write("stale mutations (update tools/dev/ci-crate-mutants.sh): %s\n" % "; ".join(stale))
    sys.exit(2)
sys.exit(1 if survivors else 0)
PY
