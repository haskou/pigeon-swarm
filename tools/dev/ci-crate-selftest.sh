#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/dev/ci-crate.sh (card tier).
# Run: bash tools/dev/ci-crate-selftest.sh   (exit 0 = all checks hold)
#
# No cargo, docker or network is needed: the closure reads a hand-made
# `cargo metadata` fixture and plan mode never executes a stage. The closure
# assertions are shared by the real cc_closure and six planted-bug closures
# (direct dependents only; ignores dev, build or target-specific dependencies;
# leaks non-workspace packages; forgets the given package). The control section requires the
# assertions to REJECT every bug, so a vacuous assertion cannot pass.
set -euo pipefail

# Card-tier runs (cc_main) start this self-test first (PS-790). The runs this file
# starts itself must not start it again: the variable makes cc_run_selftest skip.
export CI_CRATE_SELFTEST_RUNNING=1

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/dev/ci-crate.sh
source "$here/ci-crate.sh"
# The scan anchors and the completeness guard read repository files, relative
# to the root like the script itself. The mutation script runs a copy of this
# file from a scratch directory and names the real root in the environment.
cd "${CI_CRATE_SELFTEST_ROOT:-$here/../..}"
# The checks that name the clippy configuration directory variable live in one small
# file whose digest the guard pins (PS-789); nothing else in tools/ may spell it.
# (Not followed by shellcheck: its stage helpers source ci-crate.sh in subshells, which
# would make shellcheck report the scan arrays of this file as lost changes.)
# shellcheck source=/dev/null
source tools/dev/clippy-conf-dir-selftest.sh

# ---------------------------------------------------------------------------
# Live mode: `bash tools/dev/ci-crate-selftest.sh --live`, through ./dev
# (`./dev just ci-crate-live-selftest`). Needs cargo, clippy, rustfmt and nextest.
#
# 1. A scratch workspace (three crates, no external dependencies, a target
#    directory of its own: nothing of the shared tree or its volume is touched)
#    gets one planted bug at a time in a DEPENDENT of the crate under test: a
#    failing test, a clippy warning, an unformatted file, a broken doc link. The
#    stage that owns the bug must go red, and go green again once it is undone.
# 2. nextest's rdeps() set must be INSIDE the crate set of cc_closure (closure ⊇
#    rdeps; the metadata is read with --all-features): in the scratch workspace,
#    which has an optional dependent that only --all-features finds, and for
#    pigeon-crypto, pigeon-sdk and pigeon-node of this repository (equal today).
#    The comparison itself is shown to reject a closure that lost a member and the
#    scratch closure built without --all-features.
# ---------------------------------------------------------------------------

live_failures=0
live_fail() { echo "LIVE FAIL: $*" >&2; live_failures=$((live_failures + 1)); }

# live_stage <label> <want: pass|fail> <function>... runs the stage functions in
# the scratch workspace (in a subshell, `if` as in the real runner) and compares.
live_stage() {
    local label=$1 want=$2 got=pass
    shift 2
    if ! (
        cd "$live_ws"
        export CARGO_TARGET_DIR=$live_scratch/target
        for stage in "$@"; do "$stage" || exit 1; done
    ) >"$live_scratch/stage.log" 2>&1; then
        got=fail
    fi
    if [[ $got != "$want" ]]; then
        live_fail "$label: stage $*: got $got, want $want"
        sed 's/^/    | /' "$live_scratch/stage.log" >&2
    else
        echo "ok: $label ($want)"
    fi
}

# live_set <package>... sets CC_GIVEN and CC_CLOSURE from the real cargo metadata
# of the scratch workspace.
live_set() {
    local line
    (cd "$live_ws" && cargo metadata --format-version 1 --locked --all-features) >"$live_scratch/metadata.json"
    CC_GIVEN=("$@")
    CC_CLOSURE=()
    while IFS= read -r line; do
        CC_CLOSURE+=("$line")
    done < <(cc_closure "$live_scratch/metadata.json" "$@")
    CC_PLAN=0
}

live_write_workspace() {
    mkdir -p "$live_ws/a/src" "$live_ws/b/src" "$live_ws/c/src" "$live_ws/d/src"
    local root_dir
    root_dir=$(cd "$here/../.." && pwd -P)
    local config
    for config in rust-toolchain.toml rustfmt.toml; do
        if [[ -f $root_dir/$config ]]; then
            cp "$root_dir/$config" "$live_ws/$config"
        fi
    done
    printf '[workspace]\nresolver = "3"\nmembers = ["a", "b", "c", "d"]\n' >"$live_ws/Cargo.toml"
    local name dep
    for name in a b c; do
        dep=""
        [[ $name == b ]] && dep='pigeon-live-a = { path = "../a" }'
        [[ $name == c ]] && dep='pigeon-live-b = { path = "../b" }'
        printf '[package]\nname = "pigeon-live-%s"\nversion = "0.0.0"\nedition = "2024"\npublish = false\n\n[dependencies]\n%s\n' \
            "$name" "$dep" >"$live_ws/$name/Cargo.toml"
    done
    # d depends on a only through an optional dependency whose feature is off:
    # cargo metadata without --all-features does not list the edge, nextest's
    # rdeps() selects d anyway.
    printf '[package]\nname = "pigeon-live-d"\nversion = "0.0.0"\nedition = "2024"\npublish = false\n\n[dependencies]\npigeon-live-a = { path = "../a", optional = true }\n\n[features]\nwith-a = ["dep:pigeon-live-a"]\n' \
        >"$live_ws/d/Cargo.toml"
    live_write_good
    (cd "$live_ws" && cargo generate-lockfile --offline)
}

# Test of the crate under test alone, without its dependents.
live_nextest_a_alone() {
    cc_exec cargo nextest run --locked -p pigeon-live-a
}

# live_replace <file> <old> <new>: exact, single replacement (never sed -i).
live_replace() {
    python3 -I - "$@" <<'PY'
import sys

path, old, new = sys.argv[1:]
text = open(path, encoding="utf-8").read()
if text.count(old) != 1:
    sys.stderr.write("live_replace: %d matches of %r in %s\n" % (text.count(old), old, path))
    sys.exit(1)
open(path, "w", encoding="utf-8").write(text.replace(old, new))
PY
}

# The good sources: a is the crate under test, b and c depend on it. b's test
# fixes the value of a's function, so a change in a breaks a test that lives in
# a DEPENDENT while a's own tests stay green.
live_write_good() {
    cat >"$live_ws/a/src/lib.rs" <<'RS'
//! Crate under test.

/// The value the dependents rely on.
#[must_use]
pub fn answer() -> u32 {
    1
}

#[cfg(test)]
mod tests {
    #[test]
    fn answer_is_positive() {
        assert!(super::answer() > 0);
    }
}
RS
    cat >"$live_ws/b/src/lib.rs" <<'RS'
//! First dependent.

/// Twice the answer of `pigeon_live_a`.
#[must_use]
pub fn doubled() -> u32 {
    pigeon_live_a::answer() * 2
}

#[cfg(test)]
mod tests {
    #[test]
    fn doubled_is_two() {
        assert_eq!(super::doubled(), 2);
    }
}
RS
    cat >"$live_ws/c/src/lib.rs" <<'RS'
//! Second dependent, one step further away.

/// Four times the answer of `pigeon_live_a`.
#[must_use]
pub fn quadrupled() -> u32 {
    pigeon_live_b::doubled() * 2
}
RS
    cat >"$live_ws/d/src/lib.rs" <<'RS'
//! Optional dependent: uses `pigeon_live_a` only with the `with-a` feature.

#[cfg(test)]
mod tests {
    #[test]
    fn it_runs() {}
}
RS
}

# live_compare <closure-file> <filtered-nextest-json> <all-nextest-json>: every
# package with a matching test under rdeps() must be a closure member (closure ⊇
# rdeps). Exit 1 with the nextest-only packages otherwise. Closure members that
# nextest does not select are the safe direction: they are printed on stdout, not
# an error.
live_compare() {
    python3 -I - "$@" <<'PY'
import json
import sys

closure = set(open(sys.argv[1], encoding="utf-8").read().split())


def packages(path, matching_only):
    with open(path, encoding="utf-8") as handle:
        suites = json.load(handle)["rust-suites"]
    found = set()
    for suite in suites.values():
        for case in suite["testcases"].values():
            if not matching_only or case["filter-match"]["status"] == "matches":
                found.add(suite["package-name"])
    return found


selected = packages(sys.argv[2], True)
with_tests = packages(sys.argv[3], False)
if not selected or not with_tests:
    sys.stderr.write("parity: nextest listed no tests (selected=%d, all=%d)\n" % (len(selected), len(with_tests)))
    sys.exit(1)
if not selected <= closure:
    sys.stderr.write("parity: nextest only: %s\n" % sorted(selected - closure))
    sys.exit(1)
extra = sorted((closure & with_tests) - selected)
if extra:
    print("closure also has: %s" % " ".join(extra))
PY
}

# live_nextest_json <dir> <out> [expression]: nextest's test list of a workspace.
live_nextest_json() {
    local dir=$1 out=$2
    if [[ $# -gt 2 ]]; then
        (cd "$dir" && cargo nextest list --locked --workspace -E "$3" --message-format json) >"$out"
    else
        (cd "$dir" && cargo nextest list --locked --workspace --message-format json) >"$out"
    fi
}

# live_scan_case <repo root>: the workspace-scanning tests run whatever the crate
# set (PS-670, SL-PS652R1). A scratch workspace holds a copy of the sources, the
# real pigeon-proto as its member (and the ADRs its registry tests read) plus `pigeon-live-other`, a crate that does
# NOT depend on proto. Planting an unregistered `pigeon.` literal in it must turn
# cc_nextest red, while the old `rdeps(pigeon-live-other)` expression stays green
# (the false green this card removes). Nothing under the repository is written.
live_scan_case() {
    local root_dir=$1 scan_ws=$live_scratch/scan
    echo "== live: workspace-scanning tests run for a crate outside rdeps(proto) =="
    # All sources are copied (the registry tests expect to find the strings that
    # the other crates define) but only proto and the new crate are members.
    mkdir -p "$scan_ws/docs"
    cp -R "$root_dir/crates" "$root_dir/apps" "$scan_ws/"
    mkdir -p "$scan_ws/crates/other/src"
    cp -R "$root_dir/docs/adr" "$scan_ws/docs/adr"
    cp "$root_dir/Cargo.lock" "$root_dir/rust-toolchain.toml" "$scan_ws/"
    python3 -I - "$root_dir/Cargo.toml" "$scan_ws/Cargo.toml" <<'PY'
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read()
text, count = re.subn(r"members = \[[^\]]*\]", 'members = ["crates/proto", "crates/other"]', text, count=1)
if count != 1:
    sys.stderr.write("live scan case: no members list in the root Cargo.toml\n")
    sys.exit(1)
open(sys.argv[2], "w", encoding="utf-8").write(text)
PY
    printf '[package]\nname = "pigeon-live-other"\nversion.workspace = true\nedition.workspace = true\npublish.workspace = true\n' \
        >"$scan_ws/crates/other/Cargo.toml"
    printf '//! A crate that does not depend on pigeon-proto.\n' >"$scan_ws/crates/other/src/lib.rs"
    # Prunes the lockfile to the two members; needs no network.
    (cd "$scan_ws" && cargo metadata --offline --format-version 1 >/dev/null) \
        || { live_fail "scan case: cannot prepare the scratch workspace"; return; }

    # Only the terms whose package exists in the scratch workspace (see the
    # note in selftest_live); the crypto term is proven by
    # live_scan_terms_select_tests in the real repository.
    local index saved_terms=("${CC_SCAN_TERMS[@]}") saved_anchors=("${CC_SCAN_ANCHORS[@]}")
    local saved_needles=("${CC_SCAN_NEEDLES[@]}") saved_covers=("${CC_SCAN_COVERS[@]}")
    CC_SCAN_TERMS=() CC_SCAN_ANCHORS=() CC_SCAN_NEEDLES=() CC_SCAN_COVERS=()
    for ((index = 0; index < ${#saved_terms[@]}; index++)); do
        if [[ ${saved_terms[index]} == *'package(pigeon-proto)'* ]]; then
            cc_scan "${saved_terms[index]}" "${saved_anchors[index]}" "${saved_needles[index]}" "${saved_covers[index]}"
        fi
    done
    if [[ ${#CC_SCAN_TERMS[@]} -eq 0 ]]; then
        live_fail "scan case: no scan term names pigeon-proto"
        return
    fi
    local saved_ws=$live_ws
    live_ws=$scan_ws
    live_set pigeon-live-other
    if [[ ${CC_CLOSURE[*]} != pigeon-live-other ]]; then
        live_fail "scan case: closure of the crate outside rdeps(proto): '${CC_CLOSURE[*]}'"
    fi
    live_stage "scan case: clean scratch workspace" pass cc_nextest
    printf 'pub const PLANTED: &str = "pigeon.planted.unregistered.v1";\n' >>"$scan_ws/crates/other/src/lib.rs"
    live_stage "scan case: planted unregistered pigeon. literal outside rdeps(proto)" fail cc_nextest
    live_stage "scan case control: rdeps() alone does not see it (the old false green)" pass live_nextest_rdeps_only
    live_ws=$saved_ws
    CC_SCAN_TERMS=("${saved_terms[@]}") CC_SCAN_ANCHORS=("${saved_anchors[@]}")
    CC_SCAN_NEEDLES=("${saved_needles[@]}") CC_SCAN_COVERS=("${saved_covers[@]}")
}

# live_count_matches <nextest list json>: how many tests the filter selected.
live_count_matches() {
    python3 -I - "$1" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    suites = json.load(handle)["rust-suites"]
print(sum(
    1
    for suite in suites.values()
    for case in suite["testcases"].values()
    if case["filter-match"]["status"] == "matches"
))
PY
}

# Every scan term must select at least one test in THIS repository: a renamed
# test, module or binary would otherwise leave the term empty and the guard
# silent. Control: a term that matches nothing must be counted as zero.
live_scan_terms_select_tests() {
    local root_dir=$1 term count index=0
    echo "== live: every workspace-scan term selects tests in this repository =="
    for term in "${CC_SCAN_TERMS[@]}"; do
        index=$((index + 1))
        live_nextest_json "$root_dir" "$live_scratch/scan-term-$index.json" "$term"
        count=$(live_count_matches "$live_scratch/scan-term-$index.json")
        if [[ $count -gt 0 ]]; then
            echo "ok: scan term $term selects $count tests"
        else
            live_fail "scan term selects no test: $term"
        fi
    done
    live_nextest_json "$root_dir" "$live_scratch/scan-term-none.json" 'package(pigeon-proto) & test(no_such_test_ps670)'
    if [[ $(live_count_matches "$live_scratch/scan-term-none.json") -eq 0 ]]; then
        echo "ok: control counts an empty selection as zero"
    else
        live_fail "control: a term that matches nothing was counted"
    fi
}

# The expression of ci-crate before PS-670: rdeps() terms only, no scan terms.
live_nextest_rdeps_only() {
    cc_exec cargo nextest run --locked --workspace --no-tests=pass -E 'rdeps(pigeon-live-other)'
}

# ---------------------------------------------------------------------------
# Live review cases (PS-953, SL-HOLD-PS953 cases 18 to 24 and 29): a scratch workspace with a crate under
# test, a dependent with trybuild cases, an included file and a build script, on a REUSED target directory.
# An edit with an old mtime must stay green without the review recipe (the controls) and turn red, at the
# broken test by name, with it. The recipe here is the real one minus the self-test and the group check:
# cc_review_clean, then the dependents' tests, then clippy on the given crate.
# ---------------------------------------------------------------------------

# The dependents' tests of the review mode: rdeps(<given>) with --no-fail-fast and --no-tests=fail.
live_review_nextest() {
    CC_MODE=review cc_nextest
}

live_rv_write_workspace() {
    local root_dir=$1 trybuild_version
    trybuild_version=$(python3 -I - "$root_dir/Cargo.lock" <<'PY'
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read()
match = re.search(r'\[\[package\]\]\nname = "trybuild"\nversion = "([0-9.]+)"', text)
if not match:
    sys.exit("no trybuild in the lockfile")
print(match.group(1))
PY
) || { live_fail "review cases: no trybuild version in the lockfile"; return 1; }
    mkdir -p "$live_ws/a/src" "$live_ws/b/src" "$live_ws/b/tests/ui/fail" "$live_ws/b/tests/ui/pass" "$live_ws/b/data" "$live_ws/.config"
    cp "$root_dir/Cargo.lock" "$root_dir/rust-toolchain.toml" "$live_ws/"
    printf '[workspace]\nresolver = "3"\nmembers = ["a", "b"]\n' >"$live_ws/Cargo.toml"
    printf '[package]\nname = "pigeon-rv-a"\nversion = "0.0.0"\nedition = "2024"\npublish = false\n' >"$live_ws/a/Cargo.toml"
    printf '[package]\nname = "pigeon-rv-b"\nversion = "0.0.0"\nedition = "2024"\npublish = false\nbuild = "build.rs"\n\n[dependencies]\npigeon-rv-a = { path = "../a" }\n\n[dev-dependencies]\ntrybuild = "=%s"\n' \
        "$trybuild_version" >"$live_ws/b/Cargo.toml"
    # Two nested-cargo tests must not run at once: trybuild shares one project folder.
    printf '[test-groups]\nnested = { max-threads = 1 }\n\n[[profile.default.overrides]]\nfilter = "binary(ui)"\ntest-group = "nested"\n' >"$live_ws/.config/nextest.toml"
    cat >"$live_ws/b/build.rs" <<'RS'
//! Reads data/input.txt and hands its value to the crate.
fn main() {
    println!("cargo:rerun-if-changed=data/input.txt");
    let value = std::fs::read_to_string("data/input.txt").expect("input file");
    println!("cargo:rustc-env=RV_BUILD_VALUE={}", value.trim());
}
RS
    cat >"$live_ws/b/src/lib.rs" <<'RS'
//! Dependent of the live review cases.

/// The value the build script read.
pub const BUILD_VALUE: &str = env!("RV_BUILD_VALUE");

/// The text of an included file.
pub const INCLUDED: &str = include_str!("../data/one.txt");
RS
    cat >"$live_ws/b/tests/dependents.rs" <<'RS'
#[test]
fn value_is_one() {
    assert_eq!(pigeon_rv_a::one(), 1);
}

#[test]
fn doc_is_one() {
    assert_eq!(pigeon_rv_b::INCLUDED.trim(), "1");
}

#[test]
fn build_input_is_one() {
    assert_eq!(pigeon_rv_b::BUILD_VALUE, "1");
}
RS
    cat >"$live_ws/b/tests/ui.rs" <<'RS'
#[test]
fn secret_has_no_debug() {
    trybuild::TestCases::new().compile_fail("tests/ui/fail/*.rs");
}

#[test]
fn pass_case_compiles() {
    trybuild::TestCases::new().pass("tests/ui/pass/*.rs");
}
RS
    printf 'fn main() {\n    let secret = pigeon_rv_a::Secret;\n    println!("{:?}", secret);\n}\n' >"$live_ws/b/tests/ui/fail/secret_no_debug.rs"
    printf 'fn main() {\n    assert_eq!(pigeon_rv_a::one(), 1);\n}\n' >"$live_ws/b/tests/ui/pass/uses_one.rs"
    live_rv_write_good
    # Prunes the lockfile to the scratch members; needs no network.
    (cd "$live_ws" && cargo metadata --offline --format-version 1 >/dev/null) || { live_fail "review cases: cannot prepare the scratch workspace"; return 1; }
}

# The good sources of the members, with the mtime of now.
live_rv_write_good() {
    # shellcheck disable=SC2016 # the backticks are Rust doc text for printf, not a command substitution
    printf '//! Crate under test.\n\n/// The value the dependents rely on.\n#[must_use]\npub fn one() -> u32 {\n    1\n}\n\n/// A type without `Debug`.\npub struct Secret;\n' >"$live_ws/a/src/lib.rs"
    printf '1\n' >"$live_ws/b/data/one.txt"
    printf '1\n' >"$live_ws/b/data/input.txt"
    printf 'fn main() {\n    assert_eq!(pigeon_rv_a::one(), 1);\n}\n' >"$live_ws/b/tests/ui/pass/uses_one.rs"
}

# live_rv_old_edit <file> <old> <new>: the edit of a source whose mtime is set back to 2020 (rsync -a, touch -d,
# a restored copy), so cargo's freshness check sees nothing newer than its last build.
live_rv_old_edit() {
    live_replace "$1" "$2" "$3"
    python3 -I -c 'import os, sys; os.utime(sys.argv[1], (1577836800, 1577836800))' "$1"
}

# The expected stderr of the compile-fail case, written by trybuild itself.
live_rv_overwrite() {
    TRYBUILD=overwrite cargo nextest run --locked --workspace -E 'binary(ui)'
}

# Steps 2 and 3 of the recipe, then the dependents' tests, then clippy on the given crate.
live_review_recipe() {
    cargo metadata --format-version 1 --locked --all-features >"$live_scratch/rv-metadata.json" || return 1
    cc_read_review_inputs "$live_scratch/rv-metadata.json"
    cc_review_clean "$CC_REVIEW_TARGET" "${CC_REVIEW_NAMES[@]}" || return 1
    live_review_nextest || return 1
    cc_stage_review_clippy
}

# What the recipe did before the sweep: the main target only, by member clean (the hole of finding S1).
live_rv_member_clean_then_tests() {
    local name
    cargo metadata --format-version 1 --locked --all-features >"$live_scratch/rv-metadata.json" || return 1
    cc_read_review_inputs "$live_scratch/rv-metadata.json"
    cc_tag_target_root "$CC_REVIEW_TARGET" || return 1
    for name in "${CC_REVIEW_NAMES[@]}"; do
        cargo clean --locked -p "$name" || return 1
    done
    live_review_nextest
}

# live_rv_red_by_name <label> <test name>: the stage log of the last live_stage names the failed test.
live_rv_red_by_name() {
    if ! grep -E "^ +FAIL " "$live_scratch/stage.log" | grep -F "$2" >/dev/null; then
        live_fail "$1: the red run does not name $2 as a failed test"
    fi
}

live_review_cases() {
    local root_dir=$1 saved_ws=$live_ws
    echo "== live: the review recipe on a reused target directory (old-mtime edits) =="
    live_ws=$live_scratch/rv
    mkdir -p "$live_ws"
    if ! live_rv_write_workspace "$root_dir"; then
        live_ws=$saved_ws
        return
    fi
    live_set pigeon-rv-a
    live_stage "setup: expected stderr of the compile-fail case" pass live_rv_overwrite
    live_stage "case 24 review_recipe_is_green_on_a_good_tree_and_rebuilds_members: first run" pass live_review_recipe
    live_stage "case 24 second run, same tree" pass live_review_recipe
    grep -q 'Compiling pigeon-rv-a' "$live_scratch/stage.log" \
        || live_fail "case 24: the second review run did not rebuild pigeon-rv-a (the clean removed nothing)"
    grep -q 'Compiling pigeon-rv-b' "$live_scratch/stage.log" \
        || live_fail "case 24: the second review run did not rebuild pigeon-rv-b"

    # Cases 18 and 19: a dependent's test and a changed value in the crate under test.
    live_rv_old_edit "$live_ws/a/src/lib.rs" '    1
}' '    2
}'
    live_stage "case 18 old_mtime_edit_stays_green_without_the_review_recipe (control)" pass live_review_nextest
    live_stage "case 19 review_recipe_fails_at_the_broken_dependent_test_by_name" fail live_review_recipe
    live_rv_red_by_name "case 19" value_is_one
    live_rv_write_good
    live_stage "restored tree is green again" pass live_review_recipe

    # Cases 20 and 21: a compile-fail case lifted by an edit with an old mtime.
    live_rv_old_edit "$live_ws/a/src/lib.rs" 'pub struct Secret;' '#[derive(Debug)]
pub struct Secret;'
    live_stage "case 20 member_clean_alone_keeps_a_lifted_compile_fail_case_green (control)" pass live_rv_member_clean_then_tests
    live_stage "case 21 review_recipe_fails_a_compile_fail_case_lifted_by_an_old_mtime_edit" fail live_review_recipe
    live_rv_red_by_name "case 21" secret_has_no_debug
    live_rv_write_good
    live_stage "restored tree is green again" pass live_review_recipe

    # Case 22: a pass case edited with an old mtime.
    live_rv_old_edit "$live_ws/b/tests/ui/pass/uses_one.rs" 'assert_eq!(pigeon_rv_a::one(), 1);' 'let _wrong: u32 = "text";'
    live_stage "case 22 review_recipe_fails_a_pass_case_edited_with_an_old_mtime" fail live_review_recipe
    live_rv_red_by_name "case 22" pass_case_compiles
    live_rv_write_good
    live_stage "restored tree is green again" pass live_review_recipe

    # Case 23: an included file edited with an old mtime.
    live_rv_old_edit "$live_ws/b/data/one.txt" '1' '2'
    live_stage "case 23 review_recipe_fails_on_an_included_file_with_an_old_mtime" fail live_review_recipe
    live_rv_red_by_name "case 23" doc_is_one
    live_rv_write_good
    live_stage "restored tree is green again" pass live_review_recipe

    # Case 29: the input of a build script edited with an old mtime.
    live_rv_old_edit "$live_ws/b/data/input.txt" '1' '2'
    live_stage "case 29 review_recipe_reruns_a_build_script_whose_input_has_an_old_mtime" fail live_review_recipe
    live_rv_red_by_name "case 29" build_input_is_one
    live_rv_write_good
    live_stage "restored tree is green again" pass live_review_recipe
    live_ws=$saved_ws
}

selftest_live() {
    local tool
    for tool in cargo cargo-nextest cargo-clippy; do
        command -v "$tool" >/dev/null \
            || { echo "ci-crate live self-test: $tool not found: run ./dev just ci-crate-live-selftest" >&2; exit 2; }
    done
    live_scratch=$(mktemp -d)
    trap 'rm -rf "$live_scratch"' EXIT
    live_ws=$live_scratch/ws
    mkdir -p "$live_ws"
    live_write_workspace

    # The scratch workspace has no pigeon-proto or pigeon-crypto, and nextest
    # refuses a filter that names a package or binary that does not exist. The
    # scan terms are therefore off here and tested on their own further down.
    local real_scan_terms=("${CC_SCAN_TERMS[@]}") real_scan_anchors=("${CC_SCAN_ANCHORS[@]}")
    local real_scan_needles=("${CC_SCAN_NEEDLES[@]}") real_scan_covers=("${CC_SCAN_COVERS[@]}")
    CC_SCAN_TERMS=() CC_SCAN_ANCHORS=() CC_SCAN_NEEDLES=() CC_SCAN_COVERS=()

    echo "== live: scratch workspace, planted bugs in dependents =="
    # The stages run with a target directory of their own (live_stage), never the
    # shared volume; the parity part below uses the container's normal one.
    live_set pigeon-live-a
    [[ ${CC_CLOSURE[*]} == "pigeon-live-a pigeon-live-b pigeon-live-c pigeon-live-d" ]] \
        || live_fail "closure of the scratch crate: '${CC_CLOSURE[*]}'"
    live_stage "baseline" pass cc_stage_fmt cc_stage_clippy live_review_nextest cc_stage_doc

    # Planted failing dependent test: a changes, only b's test notices.
    live_replace "$live_ws/a/src/lib.rs" '    1
}' '    2
}'
    live_stage "a's own tests stay green (why dependents must run)" pass live_nextest_a_alone
    live_stage "planted failing dependent test (review mode)" fail live_review_nextest
    live_stage "owner mode runs the given package only: the failing dependent test stays unseen" pass cc_nextest
    live_write_good

    # Planted clippy warning, two steps away from the crate under test.
    cat >>"$live_ws/c/src/lib.rs" <<'RS'

/// Has a needless `return`, which clippy warns about.
#[must_use]
pub fn noisy() -> u32 {
    return 1;
}
RS
    live_stage "planted clippy warning in a dependent" fail cc_stage_clippy
    live_write_good

    clippy_conf_dir_live_checks

    # Planted formatting bug in a dependent.
    printf '\n\npub   fn   ugly ( )   ->u32{ 1 }\n' >>"$live_ws/b/src/lib.rs"
    live_stage "planted unformatted dependent" fail cc_stage_fmt
    live_write_good

    # Planted broken intra-doc link in a dependent.
    cat >>"$live_ws/c/src/lib.rs" <<'RS'

/// See [`does_not_exist`].
pub fn documented() {}
RS
    live_stage "planted broken doc link in a dependent" fail cc_stage_doc
    live_write_good
    live_stage "bugs undone" pass cc_stage_fmt cc_stage_clippy live_review_nextest cc_stage_doc

    echo "== live: nextest rdeps() is inside the closure (scratch workspace) =="
    # The scratch closure was read with --all-features: it must contain d, which
    # nextest selects through the optional edge. Without the flag it does not, and
    # the comparison must reject that closure (the control that the flag matters).
    printf '%s\n' "${CC_CLOSURE[@]}" >"$live_scratch/scratch-closure.txt"
    live_nextest_json "$live_ws" "$live_scratch/scratch-all.json"
    live_nextest_json "$live_ws" "$live_scratch/scratch-rdeps.json" 'rdeps(pigeon-live-a)'
    if live_compare "$live_scratch/scratch-closure.txt" "$live_scratch/scratch-rdeps.json" \
        "$live_scratch/scratch-all.json" 2>"$live_scratch/control.err" >/dev/null; then
        echo "ok: scratch parity (closure ⊇ rdeps, optional dependent included)"
    else
        live_fail "scratch parity: $(head -n 1 "$live_scratch/control.err")"
    fi
    (cd "$live_ws" && cargo metadata --format-version 1 --locked) >"$live_scratch/metadata-default.json"
    cc_closure "$live_scratch/metadata-default.json" pigeon-live-a >"$live_scratch/scratch-default-closure.txt"
    if live_compare "$live_scratch/scratch-default-closure.txt" "$live_scratch/scratch-rdeps.json" \
        "$live_scratch/scratch-all.json" 2>"$live_scratch/control.err" >/dev/null; then
        live_fail "control: parity accepted the closure read without --all-features"
    else
        echo "ok: control rejects a closure read without --all-features ($(head -n 1 "$live_scratch/control.err"))"
    fi

    echo "== live: nextest rdeps() is inside the closure (this repository) =="
    local root_dir
    root_dir=$(cd "$here/../.." && pwd -P)
    (cd "$root_dir" && cargo metadata --format-version 1 --locked --all-features) >"$live_scratch/repo-metadata.json"
    live_nextest_json "$root_dir" "$live_scratch/all.json"
    local package note
    for package in pigeon-crypto pigeon-sdk pigeon-node; do
        cc_closure "$live_scratch/repo-metadata.json" "$package" >"$live_scratch/closure.txt"
        live_nextest_json "$root_dir" "$live_scratch/rdeps.json" "rdeps($package)"
        if note=$(live_compare "$live_scratch/closure.txt" "$live_scratch/rdeps.json" "$live_scratch/all.json"); then
            echo "ok: parity $package ($(tr '\n' ' ' <"$live_scratch/closure.txt")${note:+; $note})"
        else
            live_fail "parity $package"
        fi
    done
    # Control: the comparison rejects a closure that lost a member.
    cc_closure "$live_scratch/repo-metadata.json" pigeon-crypto >"$live_scratch/closure.txt"
    live_nextest_json "$root_dir" "$live_scratch/rdeps.json" 'rdeps(pigeon-crypto)'
    grep -v '^pigeon-core$' "$live_scratch/closure.txt" >"$live_scratch/short.txt"
    if live_compare "$live_scratch/short.txt" "$live_scratch/rdeps.json" "$live_scratch/all.json" 2>"$live_scratch/control.err" >/dev/null; then
        live_fail "control: parity accepted a closure without pigeon-core"
    else
        echo "ok: control rejects a closure that lost a member ($(head -n 1 "$live_scratch/control.err"))"
    fi

    live_review_cases "$root_dir"

    CC_SCAN_TERMS=("${real_scan_terms[@]}") CC_SCAN_ANCHORS=("${real_scan_anchors[@]}")
    CC_SCAN_NEEDLES=("${real_scan_needles[@]}") CC_SCAN_COVERS=("${real_scan_covers[@]}")
    live_scan_terms_select_tests "$root_dir"
    live_scan_case "$root_dir"

    if [[ $live_failures -ne 0 ]]; then
        echo "ci-crate live self-test: $live_failures FAILED" >&2
        exit 1
    fi
    echo "ci-crate live self-test: all checks passed"
}

if [[ ${1:-} == --live ]]; then
    selftest_live
    exit 0
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fixture=$work/metadata.json

# The fixture is synthetic, shaped like this workspace but not a copy of it. Two
# edges matter most:
#   sdk -dev-> node   : a SYNTHETIC edge (in the real workspace the sdk cannot
#                       depend on node, ADR 0004): node's rdeps reach through a
#                       dev-dependency only
#   platform -dev-> crypto with crypto -> platform : a dev-dependency cycle
#   codegen -build-> proto : a build-dependency edge
#   winshim -(cfg(windows))-> proto : a target-specific edge (cargo metadata lists
#     it on every host; a closure that only follows the host's targets drops it)
# pigeon-proto depends on a non-workspace serde node, so a closure that forgets
# to filter the resolve graph leaks it. pigeon-image is a leaf with no
# dependents and no dependencies: it needs no product or wasm stage.
cat >"$fixture" <<'JSON'
{
  "target_directory": "/target",
  "packages": [
    {"name": "pigeon-platform", "id": "path+file:///w/crates/platform#pigeon-platform@0.0.0", "source": null},
    {"name": "pigeon-proto", "id": "path+file:///w/crates/proto#pigeon-proto@0.0.0", "source": null},
    {"name": "pigeon-crypto", "id": "path+file:///w/crates/crypto#pigeon-crypto@0.0.0", "source": null},
    {"name": "pigeon-net", "id": "path+file:///w/crates/net#pigeon-net@0.0.0", "source": null},
    {"name": "pigeon-core", "id": "path+file:///w/crates/core#pigeon-core@0.0.0", "source": null},
    {"name": "pigeon-sdk", "id": "path+file:///w/crates/sdk#pigeon-sdk@0.0.0", "source": null},
    {"name": "pigeon-node", "id": "path+file:///w/crates/node#pigeon-node@0.0.0", "source": null},
    {"name": "pigeon-cli", "id": "path+file:///w/crates/cli#pigeon-cli@0.0.0", "source": null},
    {"name": "pigeon-client", "id": "path+file:///w/crates/client#pigeon-client@0.0.0", "source": null},
    {"name": "pigeon-sdk-node", "id": "path+file:///w/crates/sdk-node#pigeon-sdk-node@0.0.0", "source": null},
    {"name": "pigeon-image", "id": "path+file:///w/crates/image#pigeon-image@0.0.0", "source": null},
    {"name": "pigeon-codegen", "id": "path+file:///w/crates/codegen#pigeon-codegen@0.0.0", "source": null},
    {"name": "pigeon-winshim", "id": "path+file:///w/crates/winshim#pigeon-winshim@0.0.0", "source": null},
    {"name": "serde", "id": "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.0", "source": "registry+https://github.com/rust-lang/crates.io-index"}
  ],
  "workspace_members": [
    "path+file:///w/crates/platform#pigeon-platform@0.0.0",
    "path+file:///w/crates/proto#pigeon-proto@0.0.0",
    "path+file:///w/crates/crypto#pigeon-crypto@0.0.0",
    "path+file:///w/crates/net#pigeon-net@0.0.0",
    "path+file:///w/crates/core#pigeon-core@0.0.0",
    "path+file:///w/crates/sdk#pigeon-sdk@0.0.0",
    "path+file:///w/crates/node#pigeon-node@0.0.0",
    "path+file:///w/crates/cli#pigeon-cli@0.0.0",
    "path+file:///w/crates/client#pigeon-client@0.0.0",
    "path+file:///w/crates/sdk-node#pigeon-sdk-node@0.0.0",
    "path+file:///w/crates/image#pigeon-image@0.0.0",
    "path+file:///w/crates/codegen#pigeon-codegen@0.0.0",
    "path+file:///w/crates/winshim#pigeon-winshim@0.0.0"
  ],
  "resolve": {
    "nodes": [
      {"id": "path+file:///w/crates/platform#pigeon-platform@0.0.0", "deps": [
        {"name": "pigeon-crypto", "pkg": "path+file:///w/crates/crypto#pigeon-crypto@0.0.0", "dep_kinds": [{"kind": "dev", "target": null}]}]},
      {"id": "path+file:///w/crates/proto#pigeon-proto@0.0.0", "deps": [
        {"name": "serde", "pkg": "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.0", "dep_kinds": [{"kind": null, "target": null}]}]},
      {"id": "path+file:///w/crates/crypto#pigeon-crypto@0.0.0", "deps": [
        {"name": "pigeon-platform", "pkg": "path+file:///w/crates/platform#pigeon-platform@0.0.0", "dep_kinds": [{"kind": null, "target": null}, {"kind": "dev", "target": null}]}]},
      {"id": "path+file:///w/crates/net#pigeon-net@0.0.0", "deps": [
        {"name": "pigeon-proto", "pkg": "path+file:///w/crates/proto#pigeon-proto@0.0.0", "dep_kinds": [{"kind": null, "target": null}]}]},
      {"id": "path+file:///w/crates/core#pigeon-core@0.0.0", "deps": [
        {"name": "pigeon-crypto", "pkg": "path+file:///w/crates/crypto#pigeon-crypto@0.0.0", "dep_kinds": [{"kind": null, "target": null}]}]},
      {"id": "path+file:///w/crates/sdk#pigeon-sdk@0.0.0", "deps": [
        {"name": "pigeon-core", "pkg": "path+file:///w/crates/core#pigeon-core@0.0.0", "dep_kinds": [{"kind": null, "target": null}]},
        {"name": "pigeon-net", "pkg": "path+file:///w/crates/net#pigeon-net@0.0.0", "dep_kinds": [{"kind": null, "target": null}]},
        {"name": "pigeon-node", "pkg": "path+file:///w/crates/node#pigeon-node@0.0.0", "dep_kinds": [{"kind": "dev", "target": null}]}]},
      {"id": "path+file:///w/crates/node#pigeon-node@0.0.0", "deps": [
        {"name": "pigeon-proto", "pkg": "path+file:///w/crates/proto#pigeon-proto@0.0.0", "dep_kinds": [{"kind": null, "target": null}]},
        {"name": "pigeon-crypto", "pkg": "path+file:///w/crates/crypto#pigeon-crypto@0.0.0", "dep_kinds": [{"kind": null, "target": null}]},
        {"name": "pigeon-net", "pkg": "path+file:///w/crates/net#pigeon-net@0.0.0", "dep_kinds": [{"kind": null, "target": null}]},
        {"name": "pigeon-platform", "pkg": "path+file:///w/crates/platform#pigeon-platform@0.0.0", "dep_kinds": [{"kind": null, "target": null}]}]},
      {"id": "path+file:///w/crates/cli#pigeon-cli@0.0.0", "deps": [
        {"name": "pigeon-sdk", "pkg": "path+file:///w/crates/sdk#pigeon-sdk@0.0.0", "dep_kinds": [{"kind": null, "target": null}]}]},
      {"id": "path+file:///w/crates/client#pigeon-client@0.0.0", "deps": [
        {"name": "pigeon-sdk", "pkg": "path+file:///w/crates/sdk#pigeon-sdk@0.0.0", "dep_kinds": [{"kind": null, "target": null}]}]},
      {"id": "path+file:///w/crates/sdk-node#pigeon-sdk-node@0.0.0", "deps": [
        {"name": "pigeon-sdk", "pkg": "path+file:///w/crates/sdk#pigeon-sdk@0.0.0", "dep_kinds": [{"kind": null, "target": null}]}]},
      {"id": "path+file:///w/crates/image#pigeon-image@0.0.0", "deps": []},
      {"id": "path+file:///w/crates/codegen#pigeon-codegen@0.0.0", "deps": [
        {"name": "pigeon-proto", "pkg": "path+file:///w/crates/proto#pigeon-proto@0.0.0", "dep_kinds": [{"kind": "build", "target": null}]}]},
      {"id": "path+file:///w/crates/winshim#pigeon-winshim@0.0.0", "deps": [
        {"name": "pigeon-proto", "pkg": "path+file:///w/crates/proto#pigeon-proto@0.0.0", "dep_kinds": [{"kind": null, "target": "cfg(windows)"}]}]},
      {"id": "registry+https://github.com/rust-lang/crates.io-index#serde@1.0.0", "deps": []}
    ]
  }
}
JSON

failures=0
fail() { echo "SELFTEST FAIL: $*" >&2; failures=$((failures + 1)); }

# closure_expect <function> <metadata> <label> <expected-space-separated> <pkg>...
# Captures stderr too: the assertions also check that errors are loud, and a
# silent exit-2 would otherwise look like an empty closure.
closure_expect() {
    local impl=$1 file=$2 label=$3 want=$4
    shift 4
    local code=0 out
    out=$("$impl" "$file" "$@" 2>&1) || code=$?
    out=${out//$'\n'/ }
    if [[ $code -ne 0 ]]; then
        echo "$label: exit $code, want 0 (output: $out)"
        return 1
    fi
    if [[ $out != "$want" ]]; then
        echo "$label: got '$out', want '$want'"
        return 1
    fi
    return 0
}

# closure_error <function> <metadata> <label> <want-exit> <pattern> <pkg>...
closure_error() {
    local impl=$1 file=$2 label=$3 want=$4 pattern=$5
    shift 5
    local code=0 out
    out=$("$impl" "$file" "$@" 2>&1) || code=$?
    if [[ $code -ne $want ]]; then
        echo "$label: exit $code, want $want (output: $out)"
        return 1
    fi
    if ! grep -qF -- "$pattern" <<<"$out"; then
        echo "$label: output lacks '$pattern': $out"
        return 1
    fi
    return 0
}

# closure_error_exact <function> <metadata> <label> <want-exit> <message> <pkg>...
closure_error_exact() {
    local impl=$1 file=$2 label=$3 want=$4 message=$5
    shift 5
    local code=0 out
    out=$("$impl" "$file" "$@" 2>&1) || code=$?
    if [[ $code -ne $want || $out != "$message" ]]; then
        echo "$label: exit $code, output '$out', want exit $want and '$message'"
        return 1
    fi
    return 0
}

printf '{ not json\n' >"$work/malformed.json"
# Valid JSON but no resolve graph: an implementation that treats the missing
# graph as an empty closure would pass silently, so this must be exit 2.
printf '{"packages": [], "workspace_members": ["path+file:///w/crates/cli#pigeon-cli@0.0.0"]}\n' \
    >"$work/no-resolve.json"

# Shared assertions for every closure implementation. Echoes one line per
# violated expectation and writes their count to $work/bad-count, the same
# shape as ci-stages-selftest.sh.
check_closure_impl() {
    local impl=$1 bad=0
    local proto="pigeon-cli pigeon-client pigeon-codegen pigeon-net pigeon-node pigeon-proto pigeon-sdk pigeon-sdk-node pigeon-winshim" \
        platform="pigeon-cli pigeon-client pigeon-core pigeon-crypto pigeon-node pigeon-platform pigeon-sdk pigeon-sdk-node" \
        crypto="pigeon-cli pigeon-client pigeon-core pigeon-crypto pigeon-node pigeon-platform pigeon-sdk pigeon-sdk-node" \
        node="pigeon-cli pigeon-client pigeon-node pigeon-sdk pigeon-sdk-node" \
        union="pigeon-cli pigeon-client pigeon-codegen pigeon-core pigeon-net pigeon-node pigeon-proto pigeon-sdk pigeon-sdk-node pigeon-winshim"

    closure_expect "$impl" "$fixture" "closure(proto)" "$proto" pigeon-proto \
        || bad=$((bad + 1))
    closure_expect "$impl" "$fixture" "closure(platform)" "$platform" pigeon-platform \
        || bad=$((bad + 1))
    closure_expect "$impl" "$fixture" "closure(crypto)" "$crypto" pigeon-crypto \
        || bad=$((bad + 1))
    # node is only a dev-dependency of sdk: this is the dev-edge check.
    closure_expect "$impl" "$fixture" "closure(node)" "$node" pigeon-node \
        || bad=$((bad + 1))
    closure_expect "$impl" "$fixture" "closure(cli)" "pigeon-cli" pigeon-cli \
        || bad=$((bad + 1))
    closure_expect "$impl" "$fixture" "closure(image)" "pigeon-image" pigeon-image \
        || bad=$((bad + 1))
    closure_expect "$impl" "$fixture" "closure(proto core)" "$union" \
        pigeon-proto pigeon-core || bad=$((bad + 1))
    # Duplicate names are fine and must not duplicate output.
    closure_expect "$impl" "$fixture" "closure(proto proto)" "$proto" \
        pigeon-proto pigeon-proto || bad=$((bad + 1))

    closure_error "$impl" "$fixture" "unknown package" 2 "not a workspace member" \
        pigeon-missing || bad=$((bad + 1))
    closure_error "$impl" "$fixture" "unknown lists members" 2 "workspace members" \
        pigeon-missing || bad=$((bad + 1))
    closure_error "$impl" "$fixture" "unknown lists proto" 2 "pigeon-proto" \
        pigeon-missing || bad=$((bad + 1))
    closure_error_exact "$impl" "$fixture" "pigeon-guards" 2 \
        "tools/guards is its own workspace: use just guards" pigeon-guards \
        || bad=$((bad + 1))
    closure_error_exact "$impl" "$fixture" "guards" 2 \
        "tools/guards is its own workspace: use just guards" guards \
        || bad=$((bad + 1))
    closure_error "$impl" "$fixture" "no args" 2 "no package given" \
        || bad=$((bad + 1))
    closure_error "$impl" "$work/malformed.json" "malformed json" 2 "ci-crate" \
        pigeon-proto || bad=$((bad + 1))
    closure_error "$impl" "$work/no-resolve.json" "no resolve" 2 "resolve" \
        pigeon-proto || bad=$((bad + 1))

    echo "$bad" >"$work/bad-count"
    return 0
}

assert_closure() {
    report=$(check_closure_impl "$1")
    violations=$(<"$work/bad-count")
}

# Deliberately-buggy closure implementations, same signature as cc_closure.
# They share this Python body (and its validation, so the error assertions stay
# green) and differ only in the planted bug selected by CC_MUTANT.
mutant_closure() {
    local metadata=${1:-}
    if [[ $# -gt 0 ]]; then
        shift
    fi
    if [[ -z $metadata || $# -eq 0 ]]; then
        echo "ci-crate: no package given" >&2
        exit 2
    fi
    local pkg
    for pkg in "$@"; do
        case $pkg in
            pigeon-guards | guards)
                echo "tools/guards is its own workspace: use just guards" >&2
                exit 2
                ;;
        esac
    done
    python3 -I - "$metadata" "$@" <<'MUTANT'
import json
import os
import sys

bug = os.environ.get("CC_MUTANT", "")
path, wanted = sys.argv[1], sys.argv[2:]

try:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
except (OSError, ValueError) as exc:
    sys.stderr.write("ci-crate: cannot read cargo metadata %s: %s\n" % (path, exc))
    sys.exit(2)

members = data.get("workspace_members")
resolve = data.get("resolve")
if not isinstance(members, list) or not members:
    sys.stderr.write("ci-crate: no workspace_members\n")
    sys.exit(2)
if not isinstance(resolve, dict) or not isinstance(resolve.get("nodes"), list):
    sys.stderr.write("ci-crate: no resolve graph\n")
    sys.exit(2)

names = {}
for package in data.get("packages") or []:
    if package.get("id") and package.get("name"):
        names[package["id"]] = package["name"]


def name_of(package_id):
    if package_id in names:
        return names[package_id]
    fragment = package_id.rsplit("#", 1)[-1]
    return fragment.split("@", 1)[0]


member_ids = set(members)
by_name = {name_of(member_id): member_id for member_id in member_ids}
unknown = [name for name in dict.fromkeys(wanted) if name not in by_name]
if unknown:
    sys.stderr.write("ci-crate: not a workspace member: %s\n" % " ".join(unknown))
    sys.stderr.write("ci-crate: workspace members: %s\n" % " ".join(sorted(by_name)))
    sys.exit(2)

reverse = {member_id: [] for member_id in member_ids}
for node in resolve["nodes"]:
    for dep in node.get("deps") or []:
        kinds = [kind.get("kind") for kind in dep.get("dep_kinds") or []]
        # Bug (b): a dev-dependency edge is dropped.
        if bug == "nodev" and kinds and all(kind == "dev" for kind in kinds):
            continue
        # Bug (e): a build-dependency edge is dropped.
        if bug == "nobuild" and kinds and all(kind == "build" for kind in kinds):
            continue
        # Bug (f): a target-specific edge is dropped.
        if bug == "notarget" and any(kind.get("target") for kind in dep.get("dep_kinds") or []):
            continue
        reverse.setdefault(dep.get("pkg"), []).append(node.get("id"))

seeds = [by_name[name] for name in dict.fromkeys(wanted)]
seen = set(seeds)
if bug == "direct":
    # Bug (a): only the immediate dependents, no transitivity.
    for seed in seeds:
        seen.update(reverse.get(seed, []))
else:
    queue = list(seeds)
    while queue:
        for dependent in reverse.get(queue.pop(), []):
            if dependent not in seen:
                seen.add(dependent)
                queue.append(dependent)

if bug == "noself":
    # Bug (d): the given package itself is missing from its closure.
    seen -= set(seeds)

if bug == "nonworkspace":
    # Bug (c): the output is not restricted to workspace members, so the
    # non-workspace serde node that pigeon-proto depends on leaks out.
    for node in resolve["nodes"]:
        if node.get("id") in seen:
            for dep in node.get("deps") or []:
                if dep.get("pkg") not in member_ids:
                    seen.add(dep.get("pkg"))

if bug != "nonworkspace":
    seen &= member_ids
sys.stdout.write("\n".join(sorted(name_of(member_id) for member_id in seen)) + "\n")
MUTANT
}

mutant_direct() { CC_MUTANT=direct mutant_closure "$@"; }
mutant_nodev() { CC_MUTANT=nodev mutant_closure "$@"; }
mutant_nonworkspace() { CC_MUTANT=nonworkspace mutant_closure "$@"; }
mutant_noself() { CC_MUTANT=noself mutant_closure "$@"; }
mutant_nobuild() { CC_MUTANT=nobuild mutant_closure "$@"; }
mutant_notarget() { CC_MUTANT=notarget mutant_closure "$@"; }

echo "== real closure =="
assert_closure cc_closure
if [[ $violations -ne 0 ]]; then
    fail "cc_closure violates:"$'\n'"$report"
else
    echo "ok"
fi

echo "== negative controls: planted bugs must be caught =="
for mutant in mutant_direct mutant_nodev mutant_nonworkspace mutant_noself mutant_nobuild mutant_notarget; do
    assert_closure "$mutant"
    if [[ $violations -gt 0 ]]; then
        echo "ok ($mutant rejected: $violations violations)"
    else
        fail "control: $mutant passed the assertions"
    fi
done

echo "== plan mode =="
export CI_CRATE_METADATA=$fixture
export CI_CRATE_JUST=echo

# plan_run <pkg>... -> sets plan_out and plan_code; stderr is captured so a
# usage error is visible in the failure message instead of vanishing.
plan_run() {
    plan_code=0
    plan_out=$(cc_main --plan "$@" 2>&1) || plan_code=$?
}

plan_run pigeon-cli
[[ $plan_code -eq 0 ]] || fail "plan pigeon-cli: exit $plan_code: $plan_out"
grep -qx 'crates: pigeon-cli' <<<"$plan_out" || fail "plan pigeon-cli: crates line"
grep -qx 'stages: fmt clippy members test doc guards reuse flows product secret-service' <<<"$plan_out" \
    || fail "plan pigeon-cli: stages line"
grep -qx -- '+ echo product' <<<"$plan_out" || fail "plan pigeon-cli: no product line"
# PS-994: the cli holds the create-identity daemon tests, so a cli-only card runs the stage too.
grep -qx -- '+ echo secret-service' <<<"$plan_out" || fail "plan pigeon-cli: no secret-service line"
grep -qF -- 'env RUSTDOCFLAGS=-Dwarnings cargo doc' <<<"$plan_out" \
    || fail "plan pigeon-cli: doc line lacks RUSTDOCFLAGS"
grep -qF -- '-E package(pigeon-cli)' <<<"$plan_out" || fail "plan pigeon-cli: nextest line"
if grep -q 'wasm' <<<"$plan_out"; then
    fail "plan pigeon-cli: wasm stage must be absent"
fi

plan_run pigeon-platform
[[ $plan_code -eq 0 ]] || fail "plan pigeon-platform: exit $plan_code: $plan_out"
grep -qx 'stages: fmt clippy members test doc guards reuse flows product wasm secret-service' <<<"$plan_out" \
    || fail "plan pigeon-platform: stages line"
grep -qF -- 'cargo clippy -p pigeon-platform --target wasm32-unknown-unknown' <<<"$plan_out" \
    || fail "plan pigeon-platform: wasm clippy line"
grep -qx -- '+ echo wasm' <<<"$plan_out" || fail "plan pigeon-platform: no wasm line"
grep -qx -- '+ echo secret-service' <<<"$plan_out" || fail "plan pigeon-platform: no secret-service line"
grep -qx -- '+ echo product' <<<"$plan_out" || fail "plan pigeon-platform: no product line"

# PS-959 (holder H14, G3): an sdk-only card runs the secret-service stage, which holds the T1 profile tests
# of the sdk, and no wasm stage. The product stage runs too, by the closure rule: cli depends on sdk.
plan_run pigeon-sdk
[[ $plan_code -eq 0 ]] || fail "plan pigeon-sdk: exit $plan_code: $plan_out"
grep -qx 'stages: fmt clippy members test doc guards reuse flows product secret-service' <<<"$plan_out" \
    || fail "plan pigeon-sdk: stages line"
grep -qx -- '+ echo product' <<<"$plan_out" || fail "plan pigeon-sdk: no product line"
grep -qx -- '+ echo secret-service' <<<"$plan_out" || fail "plan pigeon-sdk: no secret-service line"
if grep -qx -- '+ echo wasm' <<<"$plan_out"; then
    fail "plan pigeon-sdk: wasm stage must be absent"
fi

# proto is not a product crate itself, but node and cli depend on it; sdk depends on it too, so the
# secret-service stage (gated on sdk since PS-959) runs as well. Never wasm: neither crypto nor platform
# is in the closure.
plan_run pigeon-proto
[[ $plan_code -eq 0 ]] || fail "plan pigeon-proto: exit $plan_code: $plan_out"
grep -qx 'stages: fmt clippy members test doc guards reuse flows product secret-service' <<<"$plan_out" \
    || fail "plan pigeon-proto: product and secret-service must run, wasm must not"
if grep -q 'wasm' <<<"$plan_out"; then
    fail "plan pigeon-proto: wasm stage must be absent"
fi

# net is reached by node and cli through sdk, so product and secret-service run too.
plan_run pigeon-net
[[ $plan_code -eq 0 ]] || fail "plan pigeon-net: exit $plan_code: $plan_out"
grep -qx 'stages: fmt clippy members test doc guards reuse flows product secret-service' <<<"$plan_out" \
    || fail "plan pigeon-net: product and secret-service must run, wasm must not"
if grep -q 'wasm' <<<"$plan_out"; then
    fail "plan pigeon-net: wasm stage must be absent"
fi

# A leaf with no dependents and no dependencies needs neither conditional stage.
plan_run pigeon-image
[[ $plan_code -eq 0 ]] || fail "plan pigeon-image: exit $plan_code: $plan_out"
grep -qx 'stages: fmt clippy members test doc guards reuse flows' <<<"$plan_out" \
    || fail "plan pigeon-image: stages line"
if grep -Eq '^\+ echo (product|wasm|secret-service)$' <<<"$plan_out"; then
    fail "plan pigeon-image: product and wasm must be absent"
fi
# PS-782: the member check is not gated: even a leaf without dependents is checked alone.
grep -qx -- '+ bash tools/dev/product-member-check.sh pigeon-image' <<<"$plan_out" \
    || fail "plan pigeon-image: no member check line: $plan_out"

# One package() term per GIVEN package, not per closure member (the owner runs the given
# packages, not their dependents, PS-953): sdk is in the
# closure of both but must not get a term of its own.
plan_run pigeon-proto pigeon-net
[[ $plan_code -eq 0 ]] || fail "plan two packages: exit $plan_code: $plan_out"
grep -qx 'crates: pigeon-cli pigeon-client pigeon-codegen pigeon-net pigeon-node pigeon-proto pigeon-sdk pigeon-sdk-node pigeon-winshim' <<<"$plan_out" \
    || fail "plan two packages: crates line"
grep -qF -- '-E package(pigeon-proto) | package(pigeon-net) | (package(pigeon-proto) & test(signing_domains::)) | (package(pigeon-crypto) & binary(trusted_revocations)) | (package(pigeon-sdk) & binary(node_wire)) | (package(pigeon-sdk) & binary(f06_link_device)) | (package(pigeon-cli) & binary(notices)) | (package(pigeon-cli) & test(guide_tests::)) | (package(pigeon-node) & test(guide_tests::)) | (package(pigeon-node) & test(request_limiter::tests::the_stated_prefix_count_is_the_first_that_evicts_at_the_default_limits))' <<<"$plan_out" \
    || fail "plan two packages: nextest expression"
if grep -qE -- '(-E |[|] )package[(]pigeon-sdk[)]' <<<"$plan_out"; then
    fail "plan two packages: nextest gained a closure-member term"
fi

# Always-on scan terms (PS-670, SL-PS652R1, SL-PS670R1): the nextest expression
# always carries them, whatever the crate set. The crate sets below do NOT
# contain pigeon-proto (rdeps(pigeon-crypto) skips pigeon-proto: the false green),
# pigeon-node or pigeon-sdk in most cases, yet every term is in the expression,
# once each.
scan_all=(
    '(package(pigeon-proto) & test(signing_domains::))'
    '(package(pigeon-crypto) & binary(trusted_revocations))'
    '(package(pigeon-sdk) & binary(node_wire))'
    '(package(pigeon-sdk) & binary(f06_link_device))'
    '(package(pigeon-cli) & binary(notices))'
    '(package(pigeon-cli) & test(guide_tests::))'
    '(package(pigeon-node) & test(guide_tests::))'
    '(package(pigeon-node) & test(request_limiter::tests::the_stated_prefix_count_is_the_first_that_evicts_at_the_default_limits))'
)
[[ ${#CC_SCAN_TERMS[@]} -eq ${#scan_all[@]} ]] \
    || fail "scan terms: ${#CC_SCAN_TERMS[@]} entries in ci-crate.sh, ${#scan_all[@]} expected here"
for scan_given in pigeon-crypto pigeon-image pigeon-cli pigeon-net pigeon-sdk pigeon-platform; do
    plan_run "$scan_given"
    [[ $plan_code -eq 0 ]] || fail "scan terms $scan_given: exit $plan_code: $plan_out"
    scan_line=$(grep -F 'cargo nextest run' <<<"$plan_out" || true)
    for scan_term in "${scan_all[@]}"; do
        if [[ $(grep -oF -- "$scan_term" <<<"$scan_line" | wc -l | tr -d ' ') != 1 ]]; then
            fail "scan terms $scan_given: '$scan_term' not exactly once in: $scan_line"
        fi
    done
done
plan_run pigeon-crypto
if grep -qx 'crates: .*pigeon-proto.*' <<<"$plan_out"; then
    fail "scan terms: the crate set of pigeon-crypto gained pigeon-proto (the case no longer proves the point)"
fi
plan_run pigeon-image
if ! grep -qF -- "-E package(pigeon-image) | ${scan_all[0]} | ${scan_all[1]} | ${scan_all[2]} | ${scan_all[3]} | ${scan_all[4]}" <<<"$plan_out"; then
    fail "scan terms pigeon-image: expression is not package() then the scan terms: $plan_out"
fi

# Anchors (SL-PS670R1 F2): a missing anchor file or needle must stop the test
# stage loudly in plan mode and in a real run, and the intact anchors must not.
if ! cc_check_scan_anchors 2>"$work/anchor.err"; then
    fail "scan anchors: the real anchors are refused: $(cat "$work/anchor.err")"
fi
saved_anchor=${CC_SCAN_ANCHORS[2]}
CC_SCAN_ANCHORS[2]=crates/sdk/tests/ps670_no_such_test.rs
if cc_check_scan_anchors 2>"$work/anchor.err"; then
    fail "scan anchors: a missing anchor file passed"
elif ! grep -qF 'scan anchor missing: crates/sdk/tests/ps670_no_such_test.rs' "$work/anchor.err"; then
    fail "scan anchors: missing file refused without the message: $(cat "$work/anchor.err")"
fi
plan_run pigeon-image
if [[ $plan_code -eq 0 ]] || ! grep -qF 'scan anchor missing' <<<"$plan_out"; then
    fail "scan anchors: plan mode did not fail loudly on a missing anchor (exit $plan_code): $plan_out"
fi
if ( cc_exec() { :; }; CC_PLAN=0; CC_GIVEN=(pigeon-image); cc_stage_test ) >/dev/null 2>"$work/anchor.err"; then
    fail "scan anchors: a real test stage passed with a missing anchor"
elif ! grep -qF 'scan anchor missing' "$work/anchor.err"; then
    fail "scan anchors: real stage refused without the message: $(cat "$work/anchor.err")"
fi
CC_SCAN_ANCHORS[2]=$saved_anchor
saved_needle=${CC_SCAN_NEEDLES[0]}
CC_SCAN_NEEDLES[0]='mod ps670_no_such_module'
if cc_check_scan_anchors 2>"$work/anchor.err"; then
    fail "scan anchors: a missing needle passed"
elif ! grep -qF "no longer contains 'mod ps670_no_such_module'" "$work/anchor.err"; then
    fail "scan anchors: missing needle refused without the message: $(cat "$work/anchor.err")"
fi
CC_SCAN_NEEDLES[0]=$saved_needle
# The entries that name a module declaration must keep the needle that proves
# the module is still compiled (SL-PS670R1 R2 F2): the test file alone survives
# a deleted `mod guide_tests;` and the term would select nothing. Each such
# entry is checked against a scratch copy of its anchor without the needle line.
module_entries=0
for ((entry = 0; entry < ${#CC_SCAN_TERMS[@]}; entry++)); do
    case ${CC_SCAN_TERMS[entry]} in
    *'test(signing_domains::)'* | *'test(guide_tests::)'* | *'test(request_limiter::tests::'*) ;;
    *) continue ;;
    esac
    module_entries=$((module_entries + 1))
    if [[ ${CC_SCAN_NEEDLES[entry]} != mod\ *\; ]]; then
        fail "scan anchors: module entry ${CC_SCAN_TERMS[entry]} has needle '${CC_SCAN_NEEDLES[entry]}', want 'mod <name>;'"
    fi
    saved_anchor=${CC_SCAN_ANCHORS[entry]}
    grep -vF -- "${CC_SCAN_NEEDLES[entry]}" "$saved_anchor" >"$work/anchor-without-needle.rs" || true
    if grep -qF -- "${CC_SCAN_NEEDLES[entry]}" "$work/anchor-without-needle.rs"; then
        fail "scan anchors: control file still holds the needle of ${CC_SCAN_TERMS[entry]}"
    fi
    CC_SCAN_ANCHORS[entry]=$work/anchor-without-needle.rs
    if cc_check_scan_anchors 2>"$work/anchor.err"; then
        fail "scan anchors: a module declaration missing from its anchor passed (${CC_SCAN_TERMS[entry]})"
    elif ! grep -qF "no longer contains '${CC_SCAN_NEEDLES[entry]}'" "$work/anchor.err"; then
        fail "scan anchors: missing module declaration refused without the message: $(cat "$work/anchor.err")"
    fi
    CC_SCAN_ANCHORS[entry]=$saved_anchor
done
if [[ $module_entries -ne 4 ]]; then
    fail "scan anchors: expected 4 module entries (signing_domains, cli and node guide_tests, node request_limiter tests), found $module_entries"
fi

# ---------------------------------------------------------------------------
# Completeness guard of the always-on scan terms (SL-PS670R1 F3). Docker-free.
#
# Why: CC_SCAN_TERMS is a hand-kept list. A new test that walks the workspace,
# reads a file of another crate or runs another crate's binary would be left out
# silently, which is the false green this card removes. Every .rs file under
# crates/ and apps/ that carries a MARKER of such a test must therefore be
# either covered by a `cc_scan` entry (its `covers` glob) or named on the
# reviewed exclusion list below, with the reason it needs no always-on term.
# Both directions are checked: a marker file that is neither fails, and a
# `covers` glob or an exclusion that matches no marker file fails (a stale
# entry silently forbids nothing).
#
# Markers: the guard is a closed allowlist (SL-PS670R1 R3; the deny-list of walk
# shapes grew three rounds and was still escaped). A file is a marker file when
# it names where it lives or climbs out of its crate, whatever the shape of the
# walk: a `"..` or `"/..` literal (also inside `Path::new`, `concat!`, `join`),
# `CARGO_MANIFEST_DIR`, `ParentDir`, `ancestors()`, `current_dir()`,
# `current_exe()`, `file!()`, `parent()` followed by another `parent()` or
# `Path::parent` in one statement (a bare `parent()` is not a marker: it is
# everywhere), a CARGO_BIN_EXE_<name> of ANOTHER crate (a crate's own binary is
# the crate's own business), `cargo build -p` or a build argument list with
# `-p`, and a call of the cargo that runs the tests (`env!("CARGO")`,
# `var_os("CARGO")`, `var("CARGO")`, `Command::new("cargo")`). A marker file that
# only reads its own crate, or only names the text, gets a reasoned exclusion row.
# Every shape is planted below as a permanent fixture.
# ---------------------------------------------------------------------------
scan_exclusions=(
    'crates/crypto/src/dual_signature/tests.rs|include_str of the crate'\''s own tests/vectors files'
    'crates/crypto/src/identity_pq/tests.rs|include_str of the crate'\''s own tests/vectors files'
    'crates/crypto/src/kem_acvp_vectors.rs|include_str of the crate'\''s own tests/vectors files'
    'crates/crypto/src/kdf/vectors.rs|include_str of the crate'\''s own tests/vectors files'
    'crates/crypto/src/local_protection/wrap_versioning_tests.rs|include_str of the crate'\''s own tests/vectors files'
    'crates/crypto/src/local_protection/mailbox_key_wrap/tests.rs|include_str of the crate'\''s own tests/vectors files'
    'crates/crypto/src/history/vector_tests.rs|one fixed ADR vector file (docs/adr/vectors): an ADR edit names pigeon-crypto (docs/dev.md, card tier item 5)'
    'crates/crypto/src/mailbox_scalar/tests.rs|one fixed ADR vector file (docs/adr/vectors): an ADR edit names pigeon-crypto'
    'crates/crypto/src/session/binding/tests.rs|one fixed ADR vector file (docs/adr/vectors): an ADR edit names pigeon-crypto'
    'crates/crypto/src/session/floor/tests.rs|include_str of the crate'\''s own tests/fixtures files (ADR 0012 section 4 PQ-2 fixtures)'
    'crates/crypto/tests/it/factor_vectors.rs|include_str of the crate'\''s own tests/vectors files and one fixed ADR file (docs/adr/0008): an ADR edit names pigeon-crypto'
    'crates/crypto/tests/it/history_header.rs|one fixed ADR vector file: an ADR edit names pigeon-crypto'
    'crates/crypto/tests/it/intro_queue_key_vectors.rs|one fixed ADR vector file: an ADR edit names pigeon-crypto'
    'crates/crypto/tests/it/mailbox_proof_vectors.rs|one fixed ADR vector file: an ADR edit names pigeon-crypto'
    'crates/crypto/tests/it/mailbox_vectors.rs|one fixed ADR vector file: an ADR edit names pigeon-crypto'
    'crates/crypto/src/password.rs|reads Cargo.lock only; a Cargo.lock change is on the full tier'
    'crates/platform/src/key_log.rs|reads Cargo.lock and re-runs its own test binary via current_exe; a Cargo.lock change is on the full tier'
    'crates/crypto/tests/os_keychain_daemon.rs|runs the oracle script tools/dev/secret-service/control.py; the test that does is ignored outside the stage secret-service, a stage of pigeon-crypto'
    'crates/platform/src/keystore/secret_service/pure_tests.rs|current_exe() re-runs this test binary in a child that lowers RLIMIT_NPROC; it reads no repository file'
    'crates/platform/src/keystore/secret_service/daemon_tests/harness.rs|runs the oracle script tools/dev/secret-service/control.py and re-runs its own test binary via current_exe; ignored outside the stage secret-service, a stage of pigeon-platform'
    'crates/crypto/tests/clippy_disallowed.rs|runs cargo on the crate'\''s own manifest and on scratch crates, and reads Cargo.lock'
    'crates/sdk/tests/clippy_disallowed.rs|runs cargo on the crate'\''s own manifest and on scratch crates, and reads Cargo.lock'
    'crates/sdk/tests/key_protection_bans.rs|runs cargo clippy on the crate'\''s own manifest and reads the crate'\''s own clippy.toml via CARGO_MANIFEST_DIR; reads no other crate'
    'crates/sdk/tests/os_keychain_profile_daemon.rs|runs the oracle script tools/dev/secret-service/control.py and, for the link test, starts the prebuilt pigeon-node through tests/support/node_process.rs; every test is ignored outside the stage secret-service, a stage of pigeon-sdk'
    'crates/sdk/tests/argon2id_raise_on_open.rs|current_exe() re-runs its own test binary as one child per open (one raise attempt per process start, ADR 0002 section 2.5 step 1); it reads no repository file'
    'crates/cli/tests/create_identity_key_store.rs|runs the oracle script tools/dev/secret-service/control.py through CARGO_MANIFEST_DIR and the pigeon-cli binary of its own crate; every test is ignored outside the stage secret-service, which a card tier on pigeon-cli runs (PS-994)'
    'crates/cli/tests/recover_key_store.rs|runs the oracle script tools/dev/secret-service/control.py through CARGO_MANIFEST_DIR, the pigeon-cli binary of its own crate and the prebuilt pigeon-node through tests/notice_support/node_process.rs; every test is ignored outside the stage secret-service, which a card tier on pigeon-cli runs (PS-1006)'
    # Closed allowlist (SL-PS670R1 R3): a file that names CARGO_MANIFEST_DIR, a
    # `".."` literal, ParentDir, ancestors(), current_dir(), current_exe() or
    # file!() is a marker file. These read only their own crate, or only name
    # the text in a string or a comment. A new row needs that reason checked.
    'crates/cli/src/main.rs|#[path] to the crate'\''s own tests/notice_support and tests/kdf_slots modules (test-only); reads no other crate'
    'crates/cli/src/profile.rs|#[path] to the crate'\''s own tests/kdf_slots module; reads no other crate'
    'crates/crypto/src/history/tests.rs|include_str of the crate'\''s own history.rs'
    'crates/crypto/src/random.rs|current_exe of its own test binary and include_str of the crate'\''s own tests/vectors file'
    'crates/crypto/tests/it/history_padded.rs|include_str of the crate'\''s own Cargo.toml; reads no other file'
    'crates/crypto/tests/it/linking_witness_guard.rs|reads the crate'\''s own public_items.txt via CARGO_MANIFEST_DIR'
    'crates/crypto/tests/it/public_inventory.rs|#[path] to the crate'\''s own tests/inventory module; reads the crate'\''s own public_items.txt and src via CARGO_MANIFEST_DIR; the "../outside.rs" is test data'
    'crates/crypto/tests/it/source_rules.rs|#[path] to the crate'\''s own tests/source_scan module, include_str and include_bytes of the crate'\''s own tests/capability_files.txt and src files, walks the crate'\''s own src and tests/fixtures via CARGO_MANIFEST_DIR, and reads tools/guards/keylint/suppression-sites.txt outside the crate (data file, no code)'
    'crates/node/tests/integration/linking_a4.rs|include_str of the crate'\''s own tests/vectors file'
    'crates/node/tests/integration/main.rs|lists the crate'\''s own tests/integration directory via CARGO_MANIFEST_DIR'
    'crates/node/tests/integration/surface_guards/mod.rs|walks the crate'\''s own src via CARGO_MANIFEST_DIR'
    'crates/node/tests/integration/surface_guards/scanner.rs|names path = ".." in doc comments; scans text given to it'
    'crates/platform/src/key_files.rs|Path::new("..") as a path the key-file code must refuse; reads no repository file'
    'crates/proto/src/identity_records/fields.rs|writes the text ".." into an error message; reads no file'
    'crates/sdk/src/linking/source_tests.rs|include_str of the linking module'\''s own sources and walks the crate'\''s own src/linking via CARGO_MANIFEST_DIR; reads no other crate'
    'crates/sdk/src/profile/own_observation/tests/source.rs|walks the crate'\''s own src via CARGO_MANIFEST_DIR for the own-device notice call-order rules (PS-804); reads no other crate, and its sibling modules fetch_paths, send_paths and exemption only read through it'
    'crates/store/tests/it/key_files.rs|".." as a path the key-file code must refuse; works in a scratch directory'
    'crates/crypto/tests/it/keys_digest.rs|#[path] to the crate'\''s own tests/keys_inputs module; reads the crate'\''s own src/keys and tests/fixtures via CARGO_MANIFEST_DIR; scratch copies in a temp dir; reads no other crate'
    'crates/crypto/tests/it/main.rs|#[path] to the crate'\''s own tests/support module and include_str of the crate'\''s own tests/vectors and tests/fixtures files, the one place the merged test binary names them; reads no other crate'
    'crates/cli/tests/it/kdf_slots.rs|#[path] to the crate'\''s own tests/kdf_slots module, which src/profile.rs also includes; the one place the merged test binary names it; reads no other crate'
    'crates/cli/tests/it/main.rs|#[path] to the crate'\''s own tests/test_files module, the one place the merged test binary names it; reads no other crate'
    'crates/proto/tests/it/main.rs|include_str of the crate'\''s own tests/vectors files (kept byte-identical with the pigeon-crypto copies), the one place the merged test binary names them; reads no other crate'
    'crates/sdk/tests/it/main.rs|#[path] to the crate'\''s own tests/support module, which the separate test binaries share; the one place the merged test binary names it; reads no other crate'
    'crates/sdk/src/new_device_draft/tests/activation_lock.rs|current_exe() re-runs this test binary as the second process of the race (card PS-866); it reads no file outside the crate'
)

# scan_guard <root> <exclusions-file>: prints each problem, returns 1 on any.
scan_guard() {
    python3 -I - "$1" "$2" "${CC_SCAN_COVERS[@]}" <<'PY'
import fnmatch
import os
import re
import sys

root, exclusion_file, covers = sys.argv[1], sys.argv[2], sys.argv[3:]
marker = re.compile(
    r""""/?\.\.|ancestors\(\)|cargo build -p|\["build"[^\]]*"-p\""""
    r"""|parent\(\)[^;{}]*?(?:\.parent\(\)|Path::parent)"""
    r"""|CARGO_MANIFEST_DIR|ParentDir|current_dir\(\)|current_exe\(\)|file!\(\)"""
    r"""|var_os\("CARGO"\)|var\("CARGO"\)|env!\("CARGO"\)|Command::new\("cargo"\)"""
)
binary = re.compile(r"CARGO_BIN_EXE_([A-Za-z0-9_-]+)")
exclusions = []
with open(exclusion_file, encoding="utf-8") as handle:
    for line in handle:
        line = line.rstrip("\n")
        if line:
            glob, _, reason = line.partition("|")
            exclusions.append((glob, reason))

marked = []
for top in ("crates", "apps"):
    for directory, subdirectories, names in os.walk(os.path.join(root, top)):
        subdirectories[:] = [d for d in subdirectories if d not in ("target", "node_modules")]
        for name in names:
            if not name.endswith(".rs"):
                continue
            path = os.path.join(directory, name)
            relative = os.path.relpath(path, root).replace(os.sep, "/")
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
            own = "pigeon-" + relative.split("/")[1]
            foreign = [b for b in binary.findall(text) if b != own]
            if marker.search(text) or foreign:
                marked.append(relative)

problems = []
for relative in sorted(marked):
    if not any(fnmatch.fnmatchcase(relative, glob) for glob in covers):
        if not any(fnmatch.fnmatchcase(relative, glob) for glob, _ in exclusions):
            problems.append("marker file not covered by a cc_scan entry or the exclusion list: " + relative)
for glob, reason in exclusions:
    if not reason.strip():
        problems.append("exclusion without a reason: " + glob)
    if not any(fnmatch.fnmatchcase(relative, glob) for relative in marked):
        problems.append("exclusion matches no marker file (stale): " + glob)
for glob in covers:
    if not any(fnmatch.fnmatchcase(relative, glob) for relative in marked):
        problems.append("cc_scan covers glob matches no marker file (stale): " + glob)
if not marked:
    problems.append("no marker file found: the scan is broken")
for problem in problems:
    sys.stderr.write("scan guard: " + problem + "\n")
sys.exit(1 if problems else 0)
PY
}

echo "== scan completeness guard =="
printf '%s\n' "${scan_exclusions[@]}" >"$work/exclusions.txt"
scan_guard . "$work/exclusions.txt" 2>"$work/guard.err" || fail "scan guard on this repository: $(cat "$work/guard.err")"
# Controls: a marker planted in a scratch copy of the sources, a stale
# exclusion and a missing reason must each be refused, for the stated reason.
cp -R crates apps "$work/" || fail "scan guard control: cannot copy the sources"
mkdir -p "$work/crates/sdk/tests"
printf 'fn planted() { let _ = "/../../docs/x"; }\n' >"$work/crates/sdk/tests/ps670_planted_marker.rs"
if scan_guard "$work" "$work/exclusions.txt" 2>"$work/guard.err"; then
    fail "scan guard control: a planted marker file passed"
elif ! grep -qF 'not covered' "$work/guard.err" || ! grep -qF 'ps670_planted_marker.rs' "$work/guard.err"; then
    fail "scan guard control: planted marker refused for another reason: $(cat "$work/guard.err")"
fi
rm -f "$work/crates/sdk/tests/ps670_planted_marker.rs"
# One fixture per way of climbing out of a crate that the literal markers miss
# (SL-PS670R1 R2 F1). Each file carries ONE shape and must be refused on its own.
# They live in the scratch copy only; a real file of these shapes is the case.
shape_names=(concat_dotdot path_new_dotdot join_dotdot_twice parent_parent ancestors_nth env_var_cargo parent_parent_lines
    manifest_join_dotdot manifest_concat_dotdot cwd_relative_read manifest_parent_join parent_dir_twice
    current_dir_call current_exe_call file_macro)
shape_sources=(
    'fn planted() { let _ = concat!(env!("CARGO_MANIFEST_DIR"), "/../.."); }'
    'fn planted() { let _ = std::path::Path::new("../.."); }'
    'fn planted(base: &std::path::Path) { let _ = base.join("..").join(".."); }'
    'fn planted(base: &std::path::Path) { let _ = base.parent().unwrap().parent().unwrap(); }'
    'fn planted(base: &std::path::Path) { let _ = base.ancestors().nth(2); }'
    'fn planted() { let _ = std::env::var("CARGO"); }'
    $'fn planted(base: &std::path::Path) {\n    let _ = base\n        .parent()\n        .unwrap()\n        .parent();\n}'
    'fn planted() { let _ = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../proto/src"); }'
    'fn planted() { let _ = concat!(env!("CARGO_MANIFEST_DIR"), "/../proto/src/lib.rs"); }'
    'fn planted() { let _ = std::fs::read_to_string("../proto/src/lib.rs"); }'
    'fn planted() { let _ = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().join("proto/src"); }'
    'fn planted(base: &std::path::Path) { let _ = base.join(std::path::Component::ParentDir).join(std::path::Component::ParentDir); }'
    'fn planted() { let _ = std::env::current_dir(); }'
    'fn planted() { let _ = std::env::current_exe(); }'
    'fn planted() { let _ = file!(); }'
)
for ((shape = 0; shape < ${#shape_names[@]}; shape++)); do
    shape_file="crates/sdk/tests/ps670_planted_shape_${shape_names[shape]}.rs"
    printf '%s\n' "${shape_sources[shape]}" >"$work/$shape_file"
    if scan_guard "$work" "$work/exclusions.txt" 2>"$work/guard.err"; then
        fail "scan guard control: planted shape ${shape_names[shape]} passed"
    elif ! grep -qF "not covered by a cc_scan entry or the exclusion list: $shape_file" "$work/guard.err"; then
        fail "scan guard control: planted shape ${shape_names[shape]} not refused as 'not covered': $(cat "$work/guard.err")"
    fi
    rm -f "$work/$shape_file"
done
# A bare parent() is everywhere and must stay unmarked, or the guard drowns.
printf 'fn planted(base: &std::path::Path) { let _ = base.parent().expect("has a parent"); }\n' >"$work/crates/sdk/tests/ps670_planted_bare_parent.rs"
scan_guard "$work" "$work/exclusions.txt" 2>"$work/guard.err" || fail "scan guard control: a bare parent() call is refused: $(cat "$work/guard.err")"
rm -f "$work/crates/sdk/tests/ps670_planted_bare_parent.rs"
printf '%s\n' "${scan_exclusions[@]}" 'crates/crypto/src/no_such_file.rs|stale' >"$work/exclusions-stale.txt"
if scan_guard . "$work/exclusions-stale.txt" 2>"$work/guard.err"; then
    fail "scan guard control: a stale exclusion passed"
elif ! grep -qF 'stale' "$work/guard.err"; then
    fail "scan guard control: stale exclusion refused for another reason: $(cat "$work/guard.err")"
fi
printf '%s\n' "${scan_exclusions[@]}" | grep -v 'password.rs' >"$work/exclusions-gap.txt"
if scan_guard . "$work/exclusions-gap.txt" 2>"$work/guard.err"; then
    fail "scan guard control: a marker file dropped from the exclusions passed"
elif ! grep -qF 'password.rs' "$work/guard.err"; then
    fail "scan guard control: dropped exclusion refused for another reason: $(cat "$work/guard.err")"
fi
rm -rf "$work/crates" "$work/apps"

echo "== golden plan: every command line verbatim =="
# The plan IS the contract between this script and the card tier: a stage that
# quietly gained, lost or reordered a command would still look green, and the
# greps above would not notice. So the whole text is compared. CI_CRATE_JUST is
# `echo` here, which is why the last stages read `echo <stage>`; a real run puts
# `just <stage>` there instead. The expected text is written out in full (no
# variables inside the quoted heredocs) so a reviewer can read the exact plan.
export CI_CRATE_JUST=echo
golden_platform=$(cat <<'EOF'
crates: pigeon-cli pigeon-client pigeon-core pigeon-crypto pigeon-node pigeon-platform pigeon-sdk pigeon-sdk-node
stages: fmt clippy members test doc guards reuse flows product wasm secret-service
+ cargo fmt -p pigeon-cli -p pigeon-client -p pigeon-core -p pigeon-crypto -p pigeon-node -p pigeon-platform -p pigeon-sdk -p pigeon-sdk-node --check
+ cargo clippy --locked --all-targets -p pigeon-cli -p pigeon-client -p pigeon-core -p pigeon-crypto -p pigeon-node -p pigeon-platform -p pigeon-sdk -p pigeon-sdk-node -- -D warnings
+ cargo clippy -p pigeon-platform --target wasm32-unknown-unknown --locked --no-deps -- -D warnings
+ bash tools/dev/product-member-check.sh pigeon-cli pigeon-client pigeon-core pigeon-crypto pigeon-node pigeon-platform pigeon-sdk pigeon-sdk-node
+ python3 -I tools/dev/nextest-groups-check.py
+ echo node-prebuild
+ cargo nextest run --locked --workspace --no-tests=pass -E package(pigeon-platform) | (package(pigeon-proto) & test(signing_domains::)) | (package(pigeon-crypto) & binary(trusted_revocations)) | (package(pigeon-sdk) & binary(node_wire)) | (package(pigeon-sdk) & binary(f06_link_device)) | (package(pigeon-cli) & binary(notices)) | (package(pigeon-cli) & test(guide_tests::)) | (package(pigeon-node) & test(guide_tests::)) | (package(pigeon-node) & test(request_limiter::tests::the_stated_prefix_count_is_the_first_that_evicts_at_the_default_limits))
+ env RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps --locked -p pigeon-cli -p pigeon-client -p pigeon-core -p pigeon-crypto -p pigeon-node -p pigeon-platform -p pigeon-sdk -p pigeon-sdk-node
+ echo guards-card
+ echo reuse
+ echo flows
+ echo product
+ echo wasm
+ echo secret-service
EOF
)
plan_run pigeon-platform
if [[ $plan_code -ne 0 ]]; then
    fail "golden platform: exit $plan_code: $plan_out"
elif [[ $plan_out != "$golden_platform" ]]; then
    fail "golden platform: plan differs (want '<' then the real output):
$(diff <(printf '%s\n' "$golden_platform") <(printf '%s\n' "$plan_out"))"
fi

# The other direction: a closure of one crate must get one crate's command
# lines, no wasm clippy run and no wasm stage.
golden_cli=$(cat <<'EOF'
crates: pigeon-cli
stages: fmt clippy members test doc guards reuse flows product secret-service
+ cargo fmt -p pigeon-cli --check
+ cargo clippy --locked --all-targets -p pigeon-cli -- -D warnings
+ bash tools/dev/product-member-check.sh pigeon-cli
+ python3 -I tools/dev/nextest-groups-check.py
+ echo node-prebuild
+ cargo nextest run --locked --workspace --no-tests=pass -E package(pigeon-cli) | (package(pigeon-proto) & test(signing_domains::)) | (package(pigeon-crypto) & binary(trusted_revocations)) | (package(pigeon-sdk) & binary(node_wire)) | (package(pigeon-sdk) & binary(f06_link_device)) | (package(pigeon-cli) & binary(notices)) | (package(pigeon-cli) & test(guide_tests::)) | (package(pigeon-node) & test(guide_tests::)) | (package(pigeon-node) & test(request_limiter::tests::the_stated_prefix_count_is_the_first_that_evicts_at_the_default_limits))
+ env RUSTDOCFLAGS=-Dwarnings cargo doc --no-deps --locked -p pigeon-cli
+ echo guards-card
+ echo reuse
+ echo flows
+ echo product
+ echo secret-service
EOF
)
plan_run pigeon-cli
if [[ $plan_code -ne 0 ]]; then
    fail "golden cli: exit $plan_code: $plan_out"
elif [[ $plan_out != "$golden_cli" ]]; then
    fail "golden cli: plan differs (want '<' then the real output):
$(diff <(printf '%s\n' "$golden_cli") <(printf '%s\n' "$plan_out"))"
fi

echo "== wasm stage fails loudly outside the wasm image =="
# A skipped wasm stage would report a green card that never ran the wasm tests.
CC_PLAN=0
code=0
out=$(PATH=$work/no-tools cc_stage_wasm 2>&1) || code=$?
[[ $code -ne 0 ]] || fail "wasm without node: stage passed"
grep -qF 'run DEV_WASM=1 ./dev just ci-crate' <<<"$out" || fail "wasm without node: no hint: $out"

echo "== secret-service stage fails loudly without the test daemons =="
# A skipped stage would report a green card whose T1 adapter never met a real daemon.
CC_PLAN=0
code=0
out=$(PATH=$work/no-tools cc_stage_secret-service 2>&1) || code=$?
[[ $code -ne 0 ]] || fail "secret-service without daemons: stage passed"
grep -qF 'run DEV_WASM=1 ./dev just ci-crate' <<<"$out" || fail "secret-service without daemons: no hint: $out"

echo "== keep-going: a failing stage does not stop later stages =="
# Driving the real cargo/nextest commands would need a toolchain, so a fake
# cc_exec stands in for them: it logs every command and fails only `just reuse`.
# Everything else (dispatch, stage order, summary) is the real code path.
export CI_CRATE_JUST=just
CC_PLAN=0
CC_CLOSURE=(pigeon-image)
CC_GIVEN=(pigeon-image)
exec_log=$work/exec.log
cc_fail_cmd=""
: >"$exec_log"
cc_exec() {
    printf '%s\n' "$*" >>"$exec_log"
    if [[ -n ${cc_fail_cmd:-} && $* == "${cc_fail_cmd}"* ]]; then
        return 1
    fi
    return 0
}
cc_fail_cmd="just reuse"

code=0
out=$(ci_run_stages fmt clippy test doc guards reuse flows product 2>&1) || code=$?
[[ $code -eq 1 ]] || fail "keep-going: exit $code, want 1"
[[ $(grep -c '^FAIL ' <<<"$out") -eq 1 ]] || fail "keep-going: want exactly 1 FAIL line"
grep -q '^FAIL  reuse ' <<<"$out" || fail "keep-going: reuse is not the failing stage"
[[ $(grep -c '^PASS ' <<<"$out") -eq 7 ]] || fail "keep-going: want 7 PASS lines"
grep -qx 'just reuse' "$exec_log" || fail "keep-going: reuse command did not run"
grep -qx 'just product' "$exec_log" || fail "keep-going: product did not run"
[[ $(tail -n 1 "$exec_log") == "just product" ]] \
    || fail "keep-going: product is not the last command run"

# A stage is several commands (the test stage runs the group checker first).
# ci-stages.sh runs stages inside `if`, which switches `set -e` off for the
# whole stage, so a red first command must not be masked by a green last one.
cc_fail_cmd="python3"
: >"$exec_log"
code=0
out=$(ci_run_stages fmt test doc 2>&1) || code=$?
[[ $code -eq 1 ]] || fail "early command: exit $code, want 1"
grep -q '^FAIL  test ' <<<"$out" || fail "early command: test stage not red"
grep -q '^PASS  doc ' <<<"$out" || fail "early command: later stage did not run"

echo "== end to end: cc_main through a child shell, a fake cc_exec, errexit on =="
# The keep-going section above swapped cc_exec for a fake that only logs; plan
# mode below needs the real one back, and these runs start from clean globals.
# shellcheck source=/dev/null
# (The file was already followed at the top; following it a second time makes
# the linter call the fake cc_exec above never-invoked, which is wrong: stages
# reach it through ci_stage_invoke.)
source "$here/ci-crate.sh"

# Production runs the script as `bash tools/dev/ci-crate.sh ...`, which turns on
# `set -euo pipefail`. Run it exactly that way, in a child bash, so `set -e` is
# real: an in-process call cannot tell whether a red command would have stopped
# the run. The child logs every command a stage tries to run and fails only the
# one whose text starts with FAIL_PREFIX, so a table of single-command failures
# is possible without cargo, just or nextest.
cat >"$work/driver.sh" <<'EOF'
set -euo pipefail
# shellcheck source=/dev/null
source "$CC_SCRIPT"
cc_exec() {
    printf '%s\n' "$*" >>"$EXEC_LOG"
    if [[ -n ${FAIL_PREFIX:-} && $* == "$FAIL_PREFIX"* ]]; then
        return 1
    fi
    return 0
}
cc_main "$@"
EOF

# The wasm stage refuses to run without node in a real run; a fake node keeps
# that refusal (checked above) out of the way of the dispatch/exit-code checks.
mkdir -p "$work/fake-bin"
printf '#!/bin/sh\nexit 0\n' >"$work/fake-bin/node"
chmod +x "$work/fake-bin/node"
printf '#!/bin/sh\nexit 0\n' >"$work/fake-bin/dbus-run-session"
chmod +x "$work/fake-bin/dbus-run-session"

# main_run <fail-prefix> <pkg>... sets main_code and main_out (stderr included:
# the override warnings are on stderr) and starts from an empty command log.
main_code=0
main_out=""
main_run() {
    main_code=0
    : >"$work/main-exec.log"
    main_out=$(CC_SCRIPT="$here/ci-crate.sh" EXEC_LOG="$work/main-exec.log" FAIL_PREFIX="$1" \
        CI_CRATE_METADATA="$fixture" CI_CRATE_JUST=just PATH="$work/fake-bin:$PATH" \
        bash "$work/driver.sh" "${@:2}" 2>&1) || main_code=$?
}

# Green run: every stage green, so the last line is the runner's own verdict.
main_run "" pigeon-platform
[[ $main_code -eq 0 ]] || fail "e2e green: exit $main_code, want 0: $main_out"
grep -qx 'ci: all stages passed' <<<"$main_out" || fail "e2e green: no 'ci: all stages passed': $main_out"
green_out=$main_out
# What the stages actually tried to execute must be exactly the golden plan with
# its two header lines dropped, the '+' markers gone and `echo` turned back into
# `just` (the plan uses echo only because CI_CRATE_JUST=echo, this run uses just).
log_want=$(printf '%s\n' "$golden_platform" | tail -n +3 | while IFS= read -r line; do
    line=${line#+ }
    printf '%s\n' "${line/#echo /just }"
done)
if [[ $(<"$work/main-exec.log") != "$log_want" ]]; then
    fail "e2e green: commands run differ from the plan (want '<' then the log):
$(diff <(printf '%s\n' "$log_want") "$work/main-exec.log")"
fi

# One row per command of the plan: make just that command red and the stage that
# owns it must be the ONLY red stage. Counting the PASS lines (eleven stages minus
# the red one) and requiring the last command to be `just secret-service` is what proves
# keep-going really went on after the red stage instead of stopping there.
while IFS='|' read -r prefix stage; do
    main_run "$prefix" pigeon-platform
    # Failure messages carry only the PASS/FAIL table: the stage output above it
    # is long, and repeating it for every broken expectation hides the point.
    summary=$(grep -E '^(PASS|FAIL) ' <<<"$main_out" | tr '\n' ' ' || true)
    [[ $main_code -eq 1 ]] || fail "e2e $stage: exit $main_code, want 1: $summary"
    [[ $(grep -c '^FAIL ' <<<"$main_out") -eq 1 ]] \
        || fail "e2e $stage: want exactly 1 FAIL line: $summary"
    grep -q "^FAIL  $stage " <<<"$main_out" \
        || fail "e2e $stage: the red stage is not $stage: $summary"
    [[ $(grep -c '^PASS ' <<<"$main_out") -eq 10 ]] \
        || fail "e2e $stage: want 10 PASS lines: $summary"
    [[ $(tail -n 1 "$work/main-exec.log") == "just secret-service" ]] \
        || fail "e2e $stage: the secret-service stage did not run after the red stage"
done <<'ROWS'
cargo fmt|fmt
cargo clippy --locked|clippy
cargo clippy -p pigeon-platform|clippy
bash tools/dev/product-member-check.sh|members
python3|test
just node-prebuild|test
cargo nextest|test
env RUSTDOCFLAGS|doc
just guards-card|guards
just reuse|reuse
just flows|flows
just product|product
just wasm|wasm
just secret-service|secret-service
ROWS
# PS-830: the groups check is a gate of the test stage, not a hint: when it is red
# the card tier fails and nextest does not start (a heavy test outside its group
# would run next to the others and could OOM the run it is meant to protect).
main_run "python3" pigeon-platform
if grep -q '^cargo nextest' "$work/main-exec.log"; then
    fail "e2e groups check red: nextest ran after the red groups check"
fi
grep -qx 'python3 -I tools/dev/nextest-groups-check.py' "$work/main-exec.log" \
    || fail "e2e groups check red: the groups check did not run: $(<"$work/main-exec.log")"
# PS-1126: a node that does not build stops the test stage before nextest starts, so no
# node-spawn test can run against a missing or stale binary.
main_run "just node-prebuild" pigeon-platform
if grep -q '^cargo nextest' "$work/main-exec.log"; then
    fail "e2e node prebuild red: nextest ran after the red node build"
fi
# A red FIRST command is not hidden by a green later one: the rows above include
# `cargo clippy --locked` (the wasm clippy after it is green) and `python3` (the
# nextest run after it is green), and both stages must still be the only FAIL.

# Exit paths: a usage error must be 2, must say what is wrong, and must not have
# started a single stage.
main_run "" pigeon-missing
[[ $main_code -eq 2 ]] || fail "e2e unknown package: exit $main_code, want 2: $main_out"
grep -qF 'not a workspace member' <<<"$main_out" \
    || fail "e2e unknown package: no message: $main_out"
[[ ! -s $work/main-exec.log ]] \
    || fail "e2e unknown package: a stage ran anyway: $(<"$work/main-exec.log")"

main_run ""
[[ $main_code -eq 2 ]] || fail "e2e no package: exit $main_code, want 2: $main_out"
grep -qF 'no package given' <<<"$main_out" || fail "e2e no package: no message: $main_out"

main_run "" pigeon-guards
[[ $main_code -eq 2 ]] || fail "e2e guards package: exit $main_code, want 2: $main_out"
# grep -qF, not string equality: a real run prints its override warning too.
grep -qF 'tools/guards is its own workspace: use just guards' <<<"$main_out" \
    || fail "e2e guards package: no hint: $main_out"

# The overrides are loud in a real run, because a green result with them proves
# nothing about the card; plan mode is diagnostic only and must stay quiet.
grep -qF 'WARNING CI_CRATE_METADATA is set' <<<"$green_out" \
    || fail "override warning: metadata warning missing from a real run"
grep -qF 'WARNING CI_CRATE_JUST is set' <<<"$green_out" \
    || fail "override warning: just warning missing from a real run"
export CI_CRATE_JUST=echo
plan_run pigeon-image
[[ $plan_code -eq 0 ]] || fail "override warning: plan image exit $plan_code: $plan_out"
if grep -qF 'WARNING' <<<"$plan_out"; then
    fail "override warning: plan mode must not warn: $plan_out"
fi

# A real run reads the workspace with `cargo metadata`; the flags decide what the
# closure can see. --all-features keeps an optional internal dependent in the set
# (closure ⊇ nextest's rdeps(), see the script header), --locked keeps the run from
# touching Cargo.lock. A fake cargo records its arguments and serves the fixture.
cat >"$work/fake-bin/cargo" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >>"$CARGO_ARGS_LOG"
cat "$FIXTURE"
EOF
chmod +x "$work/fake-bin/cargo"
: >"$work/cargo-args.log"
code=0
out=$(env -u CI_CRATE_METADATA CC_SCRIPT="$here/ci-crate.sh" EXEC_LOG="$work/main-exec.log" FAIL_PREFIX="" \
    CI_CRATE_JUST=just CARGO_ARGS_LOG="$work/cargo-args.log" FIXTURE="$fixture" \
    PATH="$work/fake-bin:$PATH" bash "$work/driver.sh" pigeon-image 2>&1) || code=$?
[[ $code -eq 0 ]] || fail "real metadata run: exit $code, want 0: $out"
[[ $(<"$work/cargo-args.log") == "metadata --format-version 1 --locked --all-features" ]] \
    || fail "real metadata run: cargo was called as '$(<"$work/cargo-args.log")'"
grep -qF 'ci-crate: crates: pigeon-image' <<<"$out" || fail "real metadata run: no crates line: $out"
if grep -qF 'WARNING CI_CRATE_METADATA' <<<"$out"; then
    fail "real metadata run: the metadata override is not set but the warning was printed"
fi

# The self-test step of a real run (PS-790): it runs before any stage, a red
# self-test stops the run with exit 1 before a single stage starts, and the runs
# this file starts itself skip it. A stub stands in for the self-test in a copy of
# the scripts (the real one would start itself again); the stub records its call
# in the same log as the fake cc_exec, so the order is visible.
echo "== self-test step: first, fatal, skipped inside the self-test =="
step_dir=$work/selftest-step
mkdir -p "$step_dir"
cp "$here/ci-crate.sh" "$here/ci-stages.sh" "$step_dir/"
cat >"$step_dir/ci-crate-selftest.sh" <<'EOF'
printf 'selftest-stub\n' >>"$EXEC_LOG"
exit "${STUB_EXIT:-0}"
EOF
step_code=0
step_out=""
# step_run <stub exit> <env assignment or empty> <package>... sets step_code and step_out.
step_run() {
    local stub_exit=$1 guard=$2
    shift 2
    step_code=0
    : >"$work/main-exec.log"
    step_out=$(env -u CI_CRATE_SELFTEST_RUNNING ${guard:+"$guard"} STUB_EXIT="$stub_exit" \
        CC_SCRIPT="$step_dir/ci-crate.sh" EXEC_LOG="$work/main-exec.log" FAIL_PREFIX="" \
        CI_CRATE_METADATA="$fixture" CI_CRATE_JUST=just PATH="$work/fake-bin:$PATH" \
        bash "$work/driver.sh" "$@" 2>&1) || step_code=$?
}

step_run 0 "" pigeon-platform
[[ $step_code -eq 0 ]] || fail "selftest step green: exit $step_code, want 0: $step_out"
[[ $(head -n 1 "$work/main-exec.log") == selftest-stub ]] \
    || fail "selftest step green: the self-test did not run first: $(head -n 2 "$work/main-exec.log")"
[[ $(grep -c '^selftest-stub$' "$work/main-exec.log") -eq 1 ]] \
    || fail "selftest step green: the self-test must run exactly once"
grep -q '^ci-crate: selftest passed in [0-9]* s$' <<<"$step_out" \
    || fail "selftest step green: the cost line is missing: $step_out"
[[ $(sed -n '2p' "$work/main-exec.log") == 'cargo fmt '* ]] \
    || fail "selftest step green: the stages did not start after it: $(head -n 3 "$work/main-exec.log")"

step_run 1 "" pigeon-platform
[[ $step_code -eq 1 ]] || fail "selftest step red: exit $step_code, want 1: $step_out"
[[ $(<"$work/main-exec.log") == selftest-stub ]] \
    || fail "selftest step red: a stage ran after a red self-test: $(<"$work/main-exec.log")"
grep -qF 'selftest FAILED' <<<"$step_out" || fail "selftest step red: no failure line: $step_out"

step_run 1 "CI_CRATE_SELFTEST_RUNNING=1" pigeon-platform
[[ $step_code -eq 0 ]] || fail "selftest step skipped: exit $step_code, want 0: $step_out"
if grep -q '^selftest-stub$' "$work/main-exec.log"; then
    fail "selftest step skipped: the self-test ran inside the self-test"
fi
grep -qF 'WARNING CI_CRATE_SELFTEST_RUNNING is set' <<<"$step_out" \
    || fail "selftest step skipped: no override warning: $step_out"

# Plan mode runs nothing, the self-test included.
: >"$work/main-exec.log"
plan_step_code=0
env -u CI_CRATE_SELFTEST_RUNNING STUB_EXIT=1 CC_SCRIPT="$step_dir/ci-crate.sh" EXEC_LOG="$work/main-exec.log" \
    FAIL_PREFIX="" CI_CRATE_METADATA="$fixture" CI_CRATE_JUST=echo \
    bash "$work/driver.sh" --plan pigeon-platform >/dev/null 2>&1 || plan_step_code=$?
[[ $plan_step_code -eq 0 ]] || fail "selftest step plan: exit $plan_step_code, want 0"
if grep -q '^selftest-stub$' "$work/main-exec.log"; then
    fail "selftest step plan: plan mode started the self-test"
fi

# ---------------------------------------------------------------------------
# Review mode (PS-953, SL-HOLD-PS953): cases 1 to 17 of the holder, docker-free. A fake cargo records
# its calls; the tag, the sweep and the post-check run for real on a scratch target directory.
# ---------------------------------------------------------------------------
echo "== review mode: plan, clean, sweep, stages =="
export CI_CRATE_JUST=echo

review_names="pigeon-cli pigeon-client pigeon-codegen pigeon-core pigeon-crypto pigeon-image pigeon-net pigeon-node pigeon-platform pigeon-proto pigeon-sdk pigeon-sdk-node pigeon-winshim"
review_scan_tail='(package(pigeon-proto) & test(signing_domains::)) | (package(pigeon-crypto) & binary(trusted_revocations)) | (package(pigeon-sdk) & binary(node_wire)) | (package(pigeon-sdk) & binary(f06_link_device)) | (package(pigeon-cli) & binary(notices)) | (package(pigeon-cli) & test(guide_tests::)) | (package(pigeon-node) & test(guide_tests::)) | (package(pigeon-node) & test(request_limiter::tests::the_stated_prefix_count_is_the_first_that_evicts_at_the_default_limits))'

# review_golden <target directory> <given package> <wasm row: 0|1>: the whole review plan, written out.
review_golden() {
    local target=$1 given=$2 wasm=$3 name
    printf 'mode: review\n'
    printf 'given: %s\n' "$given"
    printf 'stages: review_test review_clippy\n'
    printf '+ cc_tag_target_root %s\n' "$target"
    for name in $review_names; do
        printf '+ cargo clean --locked -p %s\n' "$name"
    done
    printf '+ cc_sweep_fingerprints %s %s\n' "$target" "$review_names"
    printf '+ cc_check_fingerprints %s %s\n' "$target" "$review_names"
    printf '+ python3 -I tools/dev/nextest-groups-check.py\n'
    printf '+ echo node-prebuild\n'
    printf '+ cargo nextest run --locked --workspace --no-fail-fast --no-tests=fail -E rdeps(%s) | %s\n' "$given" "$review_scan_tail"
    printf '+ cargo clippy --locked --all-targets -p %s -- -D warnings\n' "$given"
    if [[ $wasm -eq 1 ]]; then
        printf '+ cargo clippy -p %s --target wasm32-unknown-unknown --locked --no-deps -- -D warnings\n' "$given"
    fi
}

# Case 1: the plan is the contract. A reviewer reads the exact commands.
review_plan_run() {
    plan_code=0
    plan_out=$(cc_main --plan --review "$@" 2>&1) || plan_code=$?
}
review_plan_run pigeon-platform
if [[ $plan_code -ne 0 ]]; then
    fail "review_plan_is_the_golden_plan: exit $plan_code: $plan_out"
elif [[ $plan_out != "$(review_golden /target pigeon-platform 1)" ]]; then
    fail "review_plan_is_the_golden_plan (platform): plan differs (want '<' then the real output):
$(diff <(review_golden /target pigeon-platform 1) <(printf '%s\n' "$plan_out"))"
fi
review_plan_run pigeon-image
if [[ $plan_code -ne 0 ]]; then
    fail "review_plan_is_the_golden_plan (image): exit $plan_code: $plan_out"
elif [[ $plan_out != "$(review_golden /target pigeon-image 0)" ]]; then
    fail "review_plan_is_the_golden_plan (image): plan differs:
$(diff <(review_golden /target pigeon-image 0) <(printf '%s\n' "$plan_out"))"
fi

# Case 12: the plan reads no changed-file list and never calls git. A fake git that records and fails sits
# first in PATH; a file planted next to the run changes nothing.
mkdir -p "$work/rv-git-bin"
printf '#!/bin/sh\necho "$*" >>"%s/rv-git.log"\nexit 1\n' "$work" >"$work/rv-git-bin/git"
chmod +x "$work/rv-git-bin/git"
: >"$work/rv-git.log"
printf 'planted\n' >"$work/rv-changed-file.txt"
review_git_out=$(PATH="$work/rv-git-bin:$PATH" cc_main --plan --review pigeon-platform 2>&1) \
    || fail "review_plan_ignores_the_changed_files_and_never_calls_git: plan failed: $review_git_out"
[[ $review_git_out == "$(review_golden /target pigeon-platform 1)" ]] \
    || fail "review_plan_ignores_the_changed_files_and_never_calls_git: the plan changed with a planted file"
[[ ! -s $work/rv-git.log ]] || fail "review_plan_ignores_the_changed_files_and_never_calls_git: git was called: $(<"$work/rv-git.log")"
if declare -f cc_review_main cc_review_clean cc_read_review_inputs cc_review_inputs cc_stage_review_test cc_stage_review_clippy cc_walk_fingerprints \
    | grep -E '(^|[^a-z_-])git([^a-z_-]|$)' >/dev/null; then
    fail "review_plan_ignores_the_changed_files_and_never_calls_git: the review functions name git"
fi

# Case 13: review clippy is the card-tier clippy stage over the given packages, no clippy command of its
# own: the one place that starts clippy is the one place that drops the configuration directory variable.
review_clippy_body=$(declare -f cc_stage_review_clippy)
if ! grep -q 'cc_stage_clippy' <<<"$review_clippy_body" || grep -q 'cargo' <<<"$review_clippy_body"; then
    fail "review_clippy_runs_without_the_clippy_conf_dir_variable: cc_stage_review_clippy is not a plain call of cc_stage_clippy: $review_clippy_body"
fi

# Case 14: the owner runs the given packages, not their dependents.
plan_run pigeon-platform
if grep -qF 'rdeps(' <<<"$plan_out" || grep -qF -- '--no-fail-fast' <<<"$plan_out"; then
    fail "owner_plan_runs_given_packages_and_scan_terms_only: the owner plan carries a dependents run: $plan_out"
fi
grep -qF -- "-E package(pigeon-platform) | $review_scan_tail" <<<"$plan_out" \
    || fail "owner_plan_runs_given_packages_and_scan_terms_only: the owner nextest expression is not package() then the scan terms"
grep -qF -- 'cargo clippy --locked --all-targets -p pigeon-cli -p pigeon-client -p pigeon-core -p pigeon-crypto -p pigeon-node -p pigeon-platform -p pigeon-sdk -p pigeon-sdk-node -- -D warnings' <<<"$plan_out" \
    || fail "owner_plan_runs_given_packages_and_scan_terms_only: owner clippy is not on the closure"
if grep -q 'cargo clean' <<<"$plan_out"; then
    fail "owner_plan_runs_given_packages_and_scan_terms_only: the owner plan cleans"
fi

# Case 15: a real owner run says it is not review evidence; a real review run does not say it.
grep -qF 'owner mode: the tests of the dependents are NOT run and this is not review evidence' <<<"$green_out" \
    || fail "owner_mode_says_it_is_not_review_evidence: no banner in a real owner run"

# --- the end-to-end review runs: a fake cargo, real tag, clean order, sweep and post-check ---
mkdir -p "$work/rv-bin" "$work/rv-cwd/tools/dev"
cat >"$work/rv-bin/cargo" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >>"$RV_CARGO_LOG"
case "$1" in
    metadata) cat "$RV_FIXTURE" ;;
    clean)
        case " $* " in
            *" ${RV_FAIL_CLEAN:-@none@} "*) echo "error: fake cargo: clean refused" >&2; exit 101 ;;
        esac
        ;;
    nextest) exit "${RV_NEXTEST_RC:-0}" ;;
    clippy) exit "${RV_CLIPPY_RC:-0}" ;;
esac
exit 0
EOF
chmod +x "$work/rv-bin/cargo"
# The group check reads the whole repository (12 s); a stub stands in, the scan anchors read the real crates.
printf 'import sys\nsys.exit(0)\n' >"$work/rv-cwd/tools/dev/nextest-groups-check.py"
ln -s "$PWD/crates" "$work/rv-cwd/crates"
cat >"$work/rv-driver.sh" <<'EOF'
set -euo pipefail
# shellcheck source=/dev/null
source "$CC_SCRIPT"
cd "$RV_CWD"
cc_main "$@"
EOF

# rv_variant <out> <target directory> <python statements that edit data>: the fixture with another target directory.
rv_variant() {
    python3 -I - "$fixture" "$1" "$2" "$3" <<'PY'
import json
import sys

source, out, target, edit = sys.argv[1:5]
with open(source, encoding="utf-8") as handle:
    data = json.load(handle)
data["target_directory"] = target
exec(edit, {"data": data})
with open(out, "w", encoding="utf-8") as handle:
    json.dump(data, handle)
PY
}

# rv_fingerprints <target directory>: a target directory shaped like a reused volume, with a stale entry of
# a member and of its generated tests package in every kind of folder, and one of a registry crate.
rv_fingerprints() {
    local folder
    for folder in debug release wasm32-unknown-unknown/debug tests/trybuild/debug tests/trybuild/x86_64-unknown-linux-gnu/debug; do
        mkdir -p "$1/$folder/.fingerprint/pigeon-core-aaaa" "$1/$folder/.fingerprint/pigeon-core-tests-bbbb" \
            "$1/$folder/.fingerprint/pigeon-platform-cccc" "$1/$folder/.fingerprint/serde-dddd"
        printf 'stale\n' >"$1/$folder/.fingerprint/pigeon-core-aaaa/lib-pigeon_core.json"
    done
}

# rv_run <fixture> <option or package>...: a real run of the script in a child shell, fake cargo, own target.
rv_code=0
rv_out=""
rv_run() {
    local metadata=$1
    shift
    rv_code=0
    : >"$work/rv-cargo.log"
    rv_out=$(CC_SCRIPT="$here/ci-crate.sh" RV_CWD="$work/rv-cwd" RV_CARGO_LOG="$work/rv-cargo.log" RV_FIXTURE="$metadata" \
        CI_CRATE_METADATA="$metadata" CI_CRATE_SELFTEST_RUNNING=1 PATH="$work/rv-bin:$PATH" \
        bash "$work/rv-driver.sh" "$@" 2>&1) || rv_code=$?
}

rv_target=$work/rv-target
rv_variant "$work/rv-fixture.json" "$rv_target" ''

# Case 2 and 8 (green): a green review of the leaf crate cleans every member, the ones outside its closure too.
rm -rf "$rv_target"
rv_fingerprints "$rv_target"
rv_run "$work/rv-fixture.json" --review pigeon-image
[[ $rv_code -eq 0 ]] || fail "review green run: exit $rv_code, want 0: $rv_out"
grep -qx 'ci: all stages passed' <<<"$rv_out" || fail "review green run: no 'ci: all stages passed': $rv_out"
grep -q '^PASS  review_test ' <<<"$rv_out" || fail "review green run: no PASS review_test line: $rv_out"
grep -q '^PASS  review_clippy ' <<<"$rv_out" || fail "review green run: no PASS review_clippy line: $rv_out"
rv_cleaned=$(grep '^clean ' "$work/rv-cargo.log" | sed 's/^clean --locked -p //' | tr '\n' ' ')
[[ $rv_cleaned == "$review_names " ]] \
    || fail "review_clean_names_every_member_outside_the_closure: cleaned '$rv_cleaned', want '$review_names '"
[[ $(grep -c '^clean ' "$work/rv-cargo.log") -eq 13 ]] || fail "review_clean_names_every_member_outside_the_closure: not 13 clean calls"
if grep '^clean ' "$work/rv-cargo.log" | grep 'serde' >/dev/null; then
    fail "review_clean_names_every_member_outside_the_closure: a registry crate was cleaned"
fi
[[ $(grep -n -m1 -E 'nextest|clippy' "$work/rv-cargo.log" | cut -d: -f1) -gt 13 ]] \
    || fail "review green run: a test or clippy command ran before the 13 cleans: $(<"$work/rv-cargo.log")"
grep -qxF 'nextest run --locked --workspace --no-fail-fast --no-tests=fail -E rdeps(pigeon-image) | '"$review_scan_tail" "$work/rv-cargo.log" \
    || fail "review green run: the nextest call differs: $(grep nextest "$work/rv-cargo.log")"
grep -qx 'clippy --locked --all-targets -p pigeon-image -- -D warnings' "$work/rv-cargo.log" \
    || fail "review green run: the clippy call differs: $(grep clippy "$work/rv-cargo.log")"
[[ -f $rv_target/CACHEDIR.TAG ]] || fail "review green run: the target root was not tagged"
# Case 5 on the real tree of the run: no member entry is left, the registry crate stays, in every folder.
if find "$rv_target" -path '*/.fingerprint/pigeon-*' | grep . >/dev/null; then
    fail "review_sweep_reaches_every_nested_fingerprint_folder: entries survived: $(find "$rv_target" -path '*/.fingerprint/pigeon-*' | tr '\n' ' ')"
fi
[[ $(find "$rv_target" -path '*/.fingerprint/serde-dddd' | wc -l | tr -d ' ') -eq 5 ]] \
    || fail "review_sweep_reaches_every_nested_fingerprint_folder: a registry crate entry was removed"
grep -qF 'WARNING CI_CRATE_METADATA is set' <<<"$rv_out" || fail "review_with_a_test_override_prints_not_a_review_result: no warning"
grep -qF 'is not a review result' <<<"$rv_out" || fail "review_with_a_test_override_prints_not_a_review_result: the warning does not say review: $rv_out"
if grep -qF 'owner mode' <<<"$rv_out"; then
    fail "owner_mode_says_it_is_not_review_evidence: a review run printed the owner banner"
fi

# Case 3: a path dependency outside the workspace is cleaned; case 4: a new member needs no script edit.
rv_variant "$work/rv-path.json" "$rv_target" 'data["packages"].append({"name": "pigeon-extra-path", "id": "path+file:///x/extra#pigeon-extra-path@0.0.0", "source": None})'
rv_run "$work/rv-path.json" --review pigeon-image
[[ $rv_code -eq 0 ]] || fail "review_clean_covers_a_path_dependency_outside_the_workspace: exit $rv_code: $rv_out"
grep -qx 'clean --locked -p pigeon-extra-path' "$work/rv-cargo.log" \
    || fail "review_clean_covers_a_path_dependency_outside_the_workspace: not cleaned: $(grep '^clean ' "$work/rv-cargo.log" | tr '\n' ' ')"
rv_variant "$work/rv-member.json" "$rv_target" 'data["packages"].append({"name": "pigeon-newmember", "id": "path+file:///w/crates/newmember#pigeon-newmember@0.0.0", "source": None}); data["workspace_members"].append("path+file:///w/crates/newmember#pigeon-newmember@0.0.0")'
rv_run "$work/rv-member.json" --review pigeon-image
[[ $rv_code -eq 0 ]] || fail "a_new_member_in_metadata_is_cleaned_without_a_script_edit: exit $rv_code: $rv_out"
grep -qx 'clean --locked -p pigeon-newmember' "$work/rv-cargo.log" \
    || fail "a_new_member_in_metadata_is_cleaned_without_a_script_edit: not cleaned"

# Case 5 on its own: every kind of folder, planted fresh.
rm -rf "$rv_target"
rv_fingerprints "$rv_target"
cc_sweep_fingerprints "$rv_target" pigeon-core pigeon-platform >/dev/null \
    || fail "review_sweep_reaches_every_nested_fingerprint_folder: the sweep failed"
if find "$rv_target" -path '*/.fingerprint/pigeon-*' | grep . >/dev/null; then
    fail "review_sweep_reaches_every_nested_fingerprint_folder: entries survived the sweep: $(find "$rv_target" -path '*/.fingerprint/pigeon-*' | tr '\n' ' ')"
fi
[[ $(find "$rv_target" -path '*/.fingerprint/serde-dddd' | wc -l | tr -d ' ') -eq 5 ]] \
    || fail "review_sweep_reaches_every_nested_fingerprint_folder: serde entries are not all kept"

# Case 6: a member fingerprint that survives the sweep fails the clean and names the path (the sweep is
# neutralised in a subshell: the planted bug; the post-check is the real one).
rm -rf "$rv_target"
rv_fingerprints "$rv_target"
rv_survivor_code=0
rv_survivor_out=$(
    # shellcheck disable=SC2329 # replaces the sourced function that cc_review_clean calls
    cc_sweep_fingerprints() { :; }
    export CC_MANIFEST=""
    PATH="$work/rv-bin:$PATH" RV_CARGO_LOG="$work/rv-cargo.log" RV_FIXTURE="$fixture" cc_review_clean "$rv_target" pigeon-core pigeon-platform 2>&1
) || rv_survivor_code=$?
[[ $rv_survivor_code -ne 0 ]] || fail "review_fails_when_a_member_fingerprint_survives_the_sweep: the clean passed"
grep -qF "survived the sweep: $rv_target/" <<<"$rv_survivor_out" \
    || fail "review_fails_when_a_member_fingerprint_survives_the_sweep: the surviving path is not named: $rv_survivor_out"

# Case 7: a clean that fails stops the run before any test or clippy command.
rm -rf "$rv_target"
rv_fingerprints "$rv_target"
RV_FAIL_CLEAN=pigeon-core rv_run "$work/rv-fixture.json" --review pigeon-image
[[ $rv_code -eq 1 ]] || fail "review_stops_before_tests_when_the_member_clean_fails: exit $rv_code, want 1: $rv_out"
if grep -Eq '^(nextest|clippy) ' "$work/rv-cargo.log"; then
    fail "review_stops_before_tests_when_the_member_clean_fails: a test or clippy command ran: $(<"$work/rv-cargo.log")"
fi
grep -qF 'no test ran' <<<"$rv_out" || fail "review_stops_before_tests_when_the_member_clean_fails: no message: $rv_out"
[[ $(find "$rv_target" -path '*/.fingerprint/pigeon-core-aaaa' | wc -l | tr -d ' ') -eq 5 ]] \
    || fail "review_stops_before_tests_when_the_member_clean_fails: the sweep ran after a refused clean"

# Case 8: a red test or a red clippy exits 1 on its own stage, the other stage still runs.
RV_NEXTEST_RC=1 rv_run "$work/rv-fixture.json" --review pigeon-image
[[ $rv_code -eq 1 ]] || fail "review_red_test_or_clippy_exits_one_on_its_own_stage: red test: exit $rv_code: $rv_out"
grep -q '^FAIL  review_test ' <<<"$rv_out" || fail "review_red_test_or_clippy_exits_one_on_its_own_stage: red test is not FAIL review_test: $rv_out"
grep -q '^PASS  review_clippy ' <<<"$rv_out" || fail "review_red_test_or_clippy_exits_one_on_its_own_stage: clippy did not run after the red test"
RV_CLIPPY_RC=1 rv_run "$work/rv-fixture.json" --review pigeon-image
[[ $rv_code -eq 1 ]] || fail "review_red_test_or_clippy_exits_one_on_its_own_stage: red clippy: exit $rv_code: $rv_out"
grep -q '^FAIL  review_clippy ' <<<"$rv_out" || fail "review_red_test_or_clippy_exits_one_on_its_own_stage: red clippy is not FAIL review_clippy: $rv_out"
grep -q '^PASS  review_test ' <<<"$rv_out" || fail "review_red_test_or_clippy_exits_one_on_its_own_stage: the test stage is not PASS"

# Cases 9 and 10: metadata a sweep must not run on is refused with exit 2, and nothing is cleaned or swept.
rv_refused() { # rv_refused <label> <python edit> <message fragment>
    rv_variant "$work/rv-bad.json" "$rv_target" "$2"
    rm -rf "$rv_target"
    rv_fingerprints "$rv_target"
    rv_run "$work/rv-bad.json" --review pigeon-image
    [[ $rv_code -eq 2 ]] || fail "$1: exit $rv_code, want 2: $rv_out"
    grep -qF -- "$3" <<<"$rv_out" || fail "$1: message lacks '$3': $rv_out"
    if [[ -s $work/rv-cargo.log ]] && grep -Eq '^(clean|nextest|clippy) ' "$work/rv-cargo.log"; then
        fail "$1: a command ran: $(<"$work/rv-cargo.log")"
    fi
    [[ $(find "$rv_target" -path '*/.fingerprint/pigeon-core-aaaa' | wc -l | tr -d ' ') -eq 5 ]] || fail "$1: the target was swept"
}
rv_refused review_refuses_metadata_without_members_or_target_directory 'del data["workspace_members"]' 'no workspace_members'
rv_refused review_refuses_metadata_without_members_or_target_directory 'del data["target_directory"]' 'no target_directory'
rv_refused review_refuses_metadata_without_members_or_target_directory 'data["packages"] = []' 'no packages'
rv_refused review_refuses_metadata_without_members_or_target_directory 'del data["packages"][0]["source"]' 'has no source key'
rv_refused review_refuses_a_relative_target_directory_or_unsafe_member_name 'data["target_directory"] = "target"' 'unsafe target_directory'
rv_refused review_refuses_a_relative_target_directory_or_unsafe_member_name 'data["target_directory"] = ""' 'no target_directory'
rv_refused review_refuses_a_relative_target_directory_or_unsafe_member_name 'data["target_directory"] = "/"' 'unsafe target_directory'
rv_refused review_refuses_a_relative_target_directory_or_unsafe_member_name 'data["target_directory"] = "/tmp/../etc"' 'unsafe target_directory'
rv_refused review_refuses_a_relative_target_directory_or_unsafe_member_name 'data["packages"][0]["name"] = "pigeon-x;touch"' 'unsafe package name'
rv_refused review_refuses_a_relative_target_directory_or_unsafe_member_name 'data["packages"][0]["name"] = "-x"' 'unsafe package name'

# Case 11: the target root is tagged when it has no tag, and an existing tag is left alone.
rv_tag_dir=$work/rv-tag
rm -rf "$rv_tag_dir"
cc_tag_target_root "$rv_tag_dir" || fail "review_tags_a_target_root_without_cachedir_tag: the tag function failed"
grep -qx 'Signature: 8a477f597d28d172789f06886806bc55' "$rv_tag_dir/CACHEDIR.TAG" \
    || fail "review_tags_a_target_root_without_cachedir_tag: no signature line"
printf 'kept\n' >"$rv_tag_dir/CACHEDIR.TAG"
cc_tag_target_root "$rv_tag_dir"
[[ $(<"$rv_tag_dir/CACHEDIR.TAG") == kept ]] || fail "review_tags_a_target_root_without_cachedir_tag: an existing tag was overwritten"

# Case 17: no package, an unknown package, the guard tool and an unknown option are usage errors (exit 2).
rv_run "$work/rv-fixture.json" --review
[[ $rv_code -eq 2 ]] || fail "review_without_a_package_or_with_guards_exits_two: no package: exit $rv_code: $rv_out"
rv_run "$work/rv-fixture.json" --review pigeon-guards
[[ $rv_code -eq 2 ]] || fail "review_without_a_package_or_with_guards_exits_two: guards: exit $rv_code: $rv_out"
grep -qF 'tools/guards is its own workspace: use just guards' <<<"$rv_out" || fail "review_without_a_package_or_with_guards_exits_two: no hint: $rv_out"
rv_run "$work/rv-fixture.json" --review pigeon-missing
[[ $rv_code -eq 2 ]] || fail "review_without_a_package_or_with_guards_exits_two: unknown package: exit $rv_code: $rv_out"
rv_run "$work/rv-fixture.json" --reviw pigeon-image
[[ $rv_code -eq 2 ]] || fail "review_without_a_package_or_with_guards_exits_two: unknown option: exit $rv_code: $rv_out"
if [[ -s $work/rv-cargo.log ]] && grep -Eq '^(clean|nextest|clippy) ' "$work/rv-cargo.log"; then
    fail "review_without_a_package_or_with_guards_exits_two: a command ran"
fi

# Clean only (PS-1170): `--clean-only <target> [--prebuilt <package>...]` is steps 2 and 3 of the review mode alone, for the
# in-place group mutant runner. It cleans EVERY package whose source is null, sweeps every fingerprint folder, removes the
# prebuilt node only on request, refuses with exit 3 before removing anything, and runs no self-test and no stage.
rv_prepare() { # rv_prepare: a fresh target directory with stale fingerprints, a prebuilt node and third-party output
    rm -rf "$rv_target"
    rv_fingerprints "$rv_target"
    mkdir -p "$rv_target/prebuilt" "$rv_target/debug/deps"
    printf 'node\n' >"$rv_target/prebuilt/pigeon-node"
    printf 'dep\n' >"$rv_target/debug/deps/libserde-dddd.rlib"
}
rv_untouched() { # rv_untouched <label>: nothing was cleaned or swept, the prebuilt node and the third-party output stay
    if [[ -s $work/rv-cargo.log ]] && grep -Eq '^(clean|nextest|clippy) ' "$work/rv-cargo.log"; then
        fail "$1: a command ran: $(<"$work/rv-cargo.log")"
    fi
    [[ $(find "$rv_target" -path '*/.fingerprint/pigeon-core-aaaa' | wc -l | tr -d ' ') -eq 5 ]] || fail "$1: the target was swept"
    [[ -f $rv_target/prebuilt/pigeon-node ]] || fail "$1: the prebuilt node was removed"
    [[ -f $rv_target/debug/deps/libserde-dddd.rlib ]] || fail "$1: the third-party output was removed"
}

# Case 50: a plain clean-only run cleans every package of the metadata (13 calls), sweeps every kind of folder, keeps the
# prebuilt node and the third-party output, runs no test and no clippy, and says it is no card-tier result.
rv_prepare
rv_run "$work/rv-fixture.json" --clean-only "$rv_target"
[[ $rv_code -eq 0 ]] || fail "clean_only_cleans_every_package_and_sweeps_every_folder: exit $rv_code, want 0: $rv_out"
rv_cleaned=$(grep '^clean ' "$work/rv-cargo.log" | sed 's/^clean --locked -p //' | tr '\n' ' ' || true)
[[ $rv_cleaned == "$review_names " ]] \
    || fail "clean_only_cleans_every_package_and_sweeps_every_folder: cleaned '$rv_cleaned', want '$review_names '"
if grep -Eq '^(nextest|clippy|metadata) ' "$work/rv-cargo.log"; then
    fail "clean_only_cleans_every_package_and_sweeps_every_folder: a test, clippy or metadata command ran: $(<"$work/rv-cargo.log")"
fi
if find "$rv_target" -path '*/.fingerprint/pigeon-*' | grep . >/dev/null; then
    fail "clean_only_cleans_every_package_and_sweeps_every_folder: entries survived: $(find "$rv_target" -path '*/.fingerprint/pigeon-*' | tr '\n' ' ')"
fi
[[ $(find "$rv_target" -path '*/.fingerprint/serde-dddd' | wc -l | tr -d ' ') -eq 5 ]] \
    || fail "clean_only_cleans_every_package_and_sweeps_every_folder: a registry crate entry was removed"
[[ -f $rv_target/prebuilt/pigeon-node ]] || fail "clean_only_keeps_the_prebuilt_node_without_the_option: the prebuilt node was removed"
[[ -f $rv_target/debug/deps/libserde-dddd.rlib ]] || fail "clean_only_cleans_every_package_and_sweeps_every_folder: the third-party output was removed"
grep -q '^ci-crate: sweep: 5 .fingerprint folders under .*, 15 entries removed$' <<<"$rv_out" \
    || fail "clean_only_cleans_every_package_and_sweeps_every_folder: no sweep line (the runner reads it): $rv_out"
grep -q '^ci-crate: check: 5 .fingerprint folders under .*, 0 entries removed$' <<<"$rv_out" \
    || fail "clean_only_cleans_every_package_and_sweeps_every_folder: no check line: $rv_out"
grep -qF 'is not a clean-only result' <<<"$rv_out" || fail "clean_only_says_it_is_no_card_tier_result: no override warning: $rv_out"
if grep -qE 'selftest|owner mode|ci: all stages' <<<"$rv_out"; then
    fail "clean_only_runs_no_selftest_and_no_stage: $rv_out"
fi

# Case 51: with --prebuilt the prebuilt node goes too, and all the other packages are cleaned all the same (13 calls, not 2).
rv_prepare
rv_run "$work/rv-fixture.json" --clean-only "$rv_target" --prebuilt pigeon-core pigeon-platform
[[ $rv_code -eq 0 ]] || fail "clean_only_removes_the_prebuilt_node_and_cleans_every_package: exit $rv_code, want 0: $rv_out"
[[ ! -e $rv_target/prebuilt ]] || fail "clean_only_removes_the_prebuilt_node_and_cleans_every_package: the prebuilt node is left"
[[ $(grep -c '^clean ' "$work/rv-cargo.log" || true) -eq 13 ]] \
    || fail "clean_only_removes_the_prebuilt_node_and_cleans_every_package: $(grep -c '^clean ' "$work/rv-cargo.log" || true) clean calls, want 13"
[[ -f $rv_target/debug/deps/libserde-dddd.rlib ]] || fail "clean_only_removes_the_prebuilt_node_and_cleans_every_package: the third-party output was removed"
if find "$rv_target" -path '*/.fingerprint/pigeon-*' | grep . >/dev/null; then
    fail "clean_only_removes_the_prebuilt_node_and_cleans_every_package: entries survived"
fi

# Case 52: refusals with exit 3, before anything is removed: a target that is not the metadata's own, a name that is no
# package to clean (the first, the last or the only one), metadata without members, an unsafe target directory, and a
# `cargo metadata` that fails.
rv_prepare
rv_run "$work/rv-fixture.json" --clean-only "$work/rv-other-target" --prebuilt pigeon-core
[[ $rv_code -eq 3 ]] || fail "clean_only_refuses_a_foreign_target_with_exit_3: exit $rv_code, want 3: $rv_out"
grep -qF 'is not the target directory of the metadata' <<<"$rv_out" || fail "clean_only_refuses_a_foreign_target_with_exit_3: no reason: $rv_out"
rv_untouched clean_only_refuses_a_foreign_target_with_exit_3
for rv_names in 'pigeon-nope' 'pigeon-nope pigeon-core' 'pigeon-core pigeon-nope' 'pigeon-core serde'; do
    rv_prepare
    # shellcheck disable=SC2086 # the names are words
    rv_run "$work/rv-fixture.json" --clean-only "$rv_target" --prebuilt $rv_names
    [[ $rv_code -eq 3 ]] || fail "clean_only_refuses_a_name_that_is_no_package_to_clean: '$rv_names': exit $rv_code, want 3: $rv_out"
    grep -qF 'is not a package to clean' <<<"$rv_out" || fail "clean_only_refuses_a_name_that_is_no_package_to_clean: '$rv_names': no reason: $rv_out"
    rv_untouched "clean_only_refuses_a_name_that_is_no_package_to_clean ($rv_names)"
done
rv_variant "$work/rv-bad.json" "$rv_target" 'del data["workspace_members"]'
rv_prepare
rv_run "$work/rv-bad.json" --clean-only "$rv_target"
[[ $rv_code -eq 3 ]] || fail "clean_only_refuses_unsafe_metadata_with_exit_3: no members: exit $rv_code, want 3: $rv_out"
rv_untouched "clean_only_refuses_unsafe_metadata_with_exit_3 (no members)"
rv_variant "$work/rv-bad.json" "/" ''
rv_prepare
rv_run "$work/rv-bad.json" --clean-only /
[[ $rv_code -eq 3 ]] || fail "clean_only_refuses_unsafe_metadata_with_exit_3: root target: exit $rv_code, want 3: $rv_out"
rv_untouched "clean_only_refuses_unsafe_metadata_with_exit_3 (root target)"
rv_prepare
rv_code=0
rv_out=$(CC_SCRIPT="$here/ci-crate.sh" RV_CWD="$work/rv-cwd" RV_CARGO_LOG="$work/rv-cargo.log" RV_FIXTURE="$work/rv-no-such-metadata.json" \
    CI_CRATE_METADATA='' CI_CRATE_SELFTEST_RUNNING=1 PATH="$work/rv-bin:$PATH" bash "$work/rv-driver.sh" --clean-only "$rv_target" 2>&1) || rv_code=$?
[[ $rv_code -eq 3 ]] || fail "clean_only_refuses_when_cargo_metadata_fails_with_exit_3: exit $rv_code, want 3: $rv_out"
grep -qF 'cargo metadata failed' <<<"$rv_out" || fail "clean_only_refuses_when_cargo_metadata_fails_with_exit_3: no reason: $rv_out"
if grep -Eq '^clean ' "$work/rv-cargo.log"; then fail "clean_only_refuses_when_cargo_metadata_fails_with_exit_3: a clean ran"; fi
[[ -f $rv_target/prebuilt/pigeon-node ]] || fail "clean_only_refuses_when_cargo_metadata_fails_with_exit_3: the prebuilt node was removed"

# Case 53: a clean that fails (exit 1) stops before the sweep and before the prebuilt removal; a fingerprint that survives the
# sweep, a prebuilt node that is still there and a removal that fails are exit 1 too.
rv_prepare
RV_FAIL_CLEAN=pigeon-core rv_run "$work/rv-fixture.json" --clean-only "$rv_target" --prebuilt pigeon-core
[[ $rv_code -eq 1 ]] || fail "clean_only_failure_is_exit_1_and_removes_nothing_more: exit $rv_code, want 1: $rv_out"
[[ -f $rv_target/prebuilt/pigeon-node ]] || fail "clean_only_failure_is_exit_1_and_removes_nothing_more: the prebuilt node was removed after a failed clean"
[[ $(find "$rv_target" -path '*/.fingerprint/pigeon-core-aaaa' | wc -l | tr -d ' ') -eq 5 ]] \
    || fail "clean_only_failure_is_exit_1_and_removes_nothing_more: the sweep ran after a refused clean"
rv_prepare
rv_co_code=0
rv_co_out=$(
    # shellcheck disable=SC2329 # replaces the sourced function that cc_review_clean calls
    cc_sweep_fingerprints() { :; }
    CI_CRATE_METADATA="$work/rv-fixture.json" CI_CRATE_SELFTEST_RUNNING=1 PATH="$work/rv-bin:$PATH" RV_CARGO_LOG="$work/rv-cargo.log" RV_FIXTURE="$fixture" \
        cc_clean_only_main "$rv_target" --prebuilt pigeon-core 2>&1
) || rv_co_code=$?
[[ $rv_co_code -eq 1 ]] || fail "clean_only_failure_is_exit_1_and_removes_nothing_more: a surviving fingerprint: exit $rv_co_code, want 1: $rv_co_out"
grep -qF "survived the sweep: $rv_target/" <<<"$rv_co_out" || fail "clean_only_failure_is_exit_1_and_removes_nothing_more: the survivor is not named: $rv_co_out"
[[ -f $rv_target/prebuilt/pigeon-node ]] || fail "clean_only_failure_is_exit_1_and_removes_nothing_more: the prebuilt node was removed after a failed post-check"
rv_prepare
rv_co_code=0
rv_co_out=$(
    # shellcheck disable=SC2329 # replaces the command that cc_remove_prebuilt calls: it exits 0 and removes nothing
    rm() { :; }
    CI_CRATE_METADATA="$work/rv-fixture.json" CI_CRATE_SELFTEST_RUNNING=1 PATH="$work/rv-bin:$PATH" RV_CARGO_LOG="$work/rv-cargo.log" RV_FIXTURE="$fixture" \
        cc_clean_only_main "$rv_target" --prebuilt pigeon-core 2>&1
) || rv_co_code=$?
[[ $rv_co_code -eq 1 ]] || fail "clean_only_fails_when_the_prebuilt_node_is_still_there: exit $rv_co_code, want 1: $rv_co_out"
grep -qF 'is still there after its removal' <<<"$rv_co_out" || fail "clean_only_fails_when_the_prebuilt_node_is_still_there: no reason: $rv_co_out"

# Case 54: usage errors (exit 2): no target, an unknown word after the target, --prebuilt without a name. Nothing is cleaned.
for rv_args in '' "$rv_target --bogus" "$rv_target --prebuilt" "$rv_target extra"; do
    rv_prepare
    # shellcheck disable=SC2086 # the arguments are words
    rv_run "$work/rv-fixture.json" --clean-only $rv_args
    [[ $rv_code -eq 2 ]] || fail "clean_only_usage_errors_exit_2: '$rv_args': exit $rv_code, want 2: $rv_out"
    rv_untouched "clean_only_usage_errors_exit_2 ($rv_args)"
done

# Case 55: the script can be sourced by another script (tools/dev/warm-target.sh does): sourcing prints nothing, runs
# nothing and defines the entry.
rv_source_out=$(bash -c 'source "$1"; declare -F cc_clean_only_main cc_remove_prebuilt cc_clean_only_inputs' _ "$here/ci-crate.sh" 2>&1) \
    || fail "clean_only_is_functions_only_when_sourced: sourcing failed: $rv_source_out"
[[ $(grep -c -E '^(cc_clean_only_main|cc_remove_prebuilt|cc_clean_only_inputs)$' <<<"$rv_source_out") -eq 3 ]] \
    || fail "clean_only_is_functions_only_when_sourced: the entry functions are missing or sourcing printed something: $rv_source_out"

# Preconditions of the stages (card tier, owner mode): a real owner run that selected the wasm stage needs `node`, one that
# selected the secret-service stage needs `dbus-run-session`, and cc_main stops BEFORE the first stage when one is
# missing. The host that runs this self-test may have node (and the wasm image always has both), so the "without" runs
# take a PATH of their own: symlinks to the few tools the child needs, and none of the two. The check below proves the
# two are absent from it, so a case cannot pass because the host has no node, or fail because it has one.
pre_bin=$work/pre-bin
mkdir -p "$pre_bin" "$work/pre-only-node" "$work/pre-only-dbus"
for pre_tool in bash python3 env cat rm mktemp tr sed grep sort dirname basename head tail wc date uname find ls mkdir cp mv sh; do
    pre_path=$(type -P "$pre_tool") || fail "preconditions: the host has no $pre_tool, the child cannot run without it"
    ln -sf "$pre_path" "$pre_bin/$pre_tool"
done
printf '#!/bin/sh\nexit 0\n' >"$work/pre-only-node/node"
printf '#!/bin/sh\nexit 0\n' >"$work/pre-only-dbus/dbus-run-session"
chmod +x "$work/pre-only-node/node" "$work/pre-only-dbus/dbus-run-session"
pre_bin_checked=$(PATH=$pre_bin "$BASH" -c 'command -v node; command -v dbus-run-session; command -v python3' || true)
[[ $pre_bin_checked == "$pre_bin/python3" ]] \
    || fail "preconditions: the curated PATH must hold python3 and neither node nor dbus-run-session, it shows: $pre_bin_checked"

# pre_run <extra PATH directories, colon-joined, or ''> <ci-crate arguments>...: a real run of cc_main in the child shell of
# driver.sh (fake cc_exec, so no stage command runs) with the curated PATH plus the directories. Sets pre_code and pre_out;
# the log of the commands the stages tried to run is main-exec.log.
pre_code=0
pre_out=""
pre_run() {
    local extra=$1
    shift
    pre_code=0
    : >"$work/main-exec.log"
    pre_out=$(CC_SCRIPT="$here/ci-crate.sh" EXEC_LOG="$work/main-exec.log" FAIL_PREFIX="" \
        CI_CRATE_METADATA="$fixture" CI_CRATE_JUST=just PATH="${extra:+$extra:}$pre_bin" \
        "$BASH" "$work/driver.sh" "$@" 2>&1) || pre_code=$?
}
# pre_expect_stop <label> <stage>: the run stopped before the first stage, with the hint of <stage> and no stage result.
pre_expect_stop() {
    [[ $pre_code -eq 2 ]] || fail "$1: exit $pre_code, want 2: $pre_out"
    [[ ! -s $work/main-exec.log ]] || fail "$1: a stage started: $(<"$work/main-exec.log")"
    grep -qF "$2 stage needs " <<<"$pre_out" || fail "$1: no hint of the $2 stage: $pre_out"
    grep -qF 'run DEV_WASM=1 ./dev just ci-crate <packages>' <<<"$pre_out" || fail "$1: not the existing hint text: $pre_out"
    if grep -qE '^(PASS|FAIL|SKIP)|all stages passed|ci-crate: stages:' <<<"$pre_out"; then
        fail "$1: the run reported a stage or a verdict: $pre_out"
    fi
}
# pre_expect_goes_on <label>: the run went past the check into its first stage (the fake cc_exec logged `cargo fmt`) and is green.
pre_expect_goes_on() {
    [[ $pre_code -eq 0 ]] || fail "$1: exit $pre_code, want 0: $pre_out"
    [[ $(head -n 1 "$work/main-exec.log") == 'cargo fmt '* ]] || fail "$1: the first stage did not run: $(<"$work/main-exec.log")"
    if grep -qF ' stage needs ' <<<"$pre_out"; then fail "$1: a hint was printed although the tools are there: $pre_out"; fi
}

# The plans the cases are about (read from the run itself: the same cc_select_stages result the check reads).
pre_run '' --plan pigeon-platform
grep -q '^stages: .* wasm secret-service$' <<<"$pre_out" || fail "preconditions: pigeon-platform no longer selects wasm and secret-service: $pre_out"
pre_run '' --plan pigeon-node
if ! grep -q '^stages: .* secret-service$' <<<"$pre_out" || grep -q '^stages: .* wasm' <<<"$pre_out"; then
    fail "preconditions: pigeon-node must select secret-service and not wasm: $pre_out"
fi
pre_run '' --plan pigeon-image
if grep -qE '^stages: .*(wasm|secret-service)' <<<"$pre_out"; then fail "preconditions: pigeon-image selects a stage with a precondition: $pre_out"; fi

# wasm_stage_needs_node_before_the_first_stage: without node a plan that lists wasm stops at once; with node it goes on.
pre_run "$work/pre-only-dbus" pigeon-platform
pre_expect_stop 'wasm_stage_needs_node_before_the_first_stage (no node)' wasm
if grep -qF 'secret-service stage needs' <<<"$pre_out"; then fail "wasm_stage_needs_node_before_the_first_stage: the hint names a tool that is there: $pre_out"; fi
pre_run "$work/pre-only-node:$work/pre-only-dbus" pigeon-platform
pre_expect_goes_on 'wasm_stage_needs_node_before_the_first_stage (node)'

# secret_service_stage_needs_dbus_before_the_first_stage: the pair for the daemon launcher, on a plan without the wasm stage.
pre_run "$work/pre-only-node" pigeon-node
pre_expect_stop 'secret_service_stage_needs_dbus_before_the_first_stage (no dbus-run-session)' secret-service
pre_run "$work/pre-only-dbus" pigeon-node
pre_expect_goes_on 'secret_service_stage_needs_dbus_before_the_first_stage (dbus-run-session, no node)'

# Both missing: both hints, still no stage.
pre_run '' pigeon-platform
pre_expect_stop 'preconditions_both_missing' wasm
grep -qF 'secret-service stage needs the test daemons' <<<"$pre_out" || fail "preconditions_both_missing: no hint of the secret-service stage: $pre_out"

# a_plan_without_those_stages_needs_neither_tool
pre_run '' pigeon-image
pre_expect_goes_on 'a_plan_without_those_stages_needs_neither_tool'

# The check runs only in a real owner run: not --plan, not --review, not --clean-only (which also runs before the name check).
pre_run '' --plan pigeon-platform
[[ $pre_code -eq 0 ]] || fail "precondition_check_never_runs_in_plan_mode: exit $pre_code, want 0: $pre_out"
if grep -qF ' stage needs ' <<<"$pre_out"; then fail "precondition_check_never_runs_in_plan_mode: a hint in plan mode: $pre_out"; fi
rv_prepare
rv_code=0
rv_out=$(CC_SCRIPT="$here/ci-crate.sh" RV_CWD="$work/rv-cwd" RV_CARGO_LOG="$work/rv-cargo.log" RV_FIXTURE="$work/rv-fixture.json" \
    CI_CRATE_METADATA="$work/rv-fixture.json" CI_CRATE_SELFTEST_RUNNING=1 PATH="$work/rv-bin:$pre_bin" \
    "$BASH" "$work/rv-driver.sh" --clean-only "$rv_target" 2>&1) || rv_code=$?
[[ $rv_code -eq 0 ]] || fail "precondition_check_never_runs_in_clean_only_mode: no node: exit $rv_code, want 0: $rv_out"
if grep -qF ' stage needs ' <<<"$rv_out"; then fail "precondition_check_never_runs_in_clean_only_mode: a hint: $rv_out"; fi
[[ $(grep -c '^clean ' "$work/rv-cargo.log" || true) -eq 13 ]] || fail "precondition_check_never_runs_in_clean_only_mode: the clean did not run (13 calls): $(<"$work/rv-cargo.log")"
rv_prepare
rv_code=0
rv_out=$(CC_SCRIPT="$here/ci-crate.sh" RV_CWD="$work/rv-cwd" RV_CARGO_LOG="$work/rv-cargo.log" RV_FIXTURE="$work/rv-fixture.json" \
    CI_CRATE_METADATA="$work/rv-fixture.json" CI_CRATE_SELFTEST_RUNNING=1 PATH="$work/rv-bin:$pre_bin" \
    "$BASH" "$work/rv-driver.sh" --review pigeon-platform 2>&1) || rv_code=$?
if grep -qF ' stage needs ' <<<"$rv_out"; then fail "precondition_check_never_runs_in_review_mode: a hint although review runs no wasm stage: $rv_out"; fi
grep -qx 'ci: all stages passed' <<<"$rv_out" || fail "precondition_check_never_runs_in_review_mode: exit $rv_code, no green review without node: $rv_out"

# Case 27: the recipes that build the guard tool depend on a private recipe that runs tools/dev/guards-clean.sh
# (one variable-free line, so the dry-run pin of case 40 in guards-select-selftest.sh holds), and the script tags
# the target root and then cleans the guard tool package. The texts are the contract (the guard tool is one
# package, no nested build).
guard_recipes_clean_first() { # guard_recipes_clean_first <justfile text> <script text>: prints each problem, returns 1 on any
    python3 -I - "$1" "$2" <<'PY'
import sys

lines = sys.argv[1].splitlines()
script = [line.strip() for line in sys.argv[2].splitlines() if line.strip() and not line.strip().startswith("#")]
problems = []


def recipe(name):
    """The header line and the body lines of one recipe, comments dropped."""
    start = [i for i, line in enumerate(lines) if line.startswith(name + ":")]
    if len(start) != 1:
        problems.append("recipe %s: %d definitions" % (name, len(start)))
        return None, []
    body = []
    for line in lines[start[0] + 1:]:
        if line and not line.startswith((" ", "\t")):
            break
        if line.strip() and not line.strip().startswith("#"):
            body.append(line.strip())
    return lines[start[0]], body


for name in ("guards-self-tests", "guards-scan"):
    header, _ = recipe(name)
    if header is not None and header.split(":", 1)[1].split() != ["_guards-clean"]:
        problems.append("recipe %s does not depend on _guards-clean alone: %s" % (name, header))
_, body = recipe("_guards-clean")
if body != ["bash tools/dev/guards-clean.sh"]:
    problems.append("_guards-clean is not the one line bash tools/dev/guards-clean.sh: %s" % body)
tag = [i for i, line in enumerate(script) if "CACHEDIR.TAG" in line and line.startswith("printf ")]
clean = [i for i, line in enumerate(script) if line == "cargo clean --manifest-path tools/guards/Cargo.toml --locked --package pigeon-guards"]
if len(tag) != 1 or len(clean) != 1 or tag[0] > clean[0]:
    problems.append("guards-clean.sh does not tag the target root and then clean pigeon-guards")
for problem in problems:
    sys.stderr.write(problem + "\n")
sys.exit(1 if problems else 0)
PY
}
justfile_text=$(<justfile)
guard_clean_text=$(<tools/dev/guards-clean.sh)
guard_recipes_clean_first "$justfile_text" "$guard_clean_text" 2>"$work/guard-recipes.err" \
    || fail "guard_recipes_clean_the_guard_tool_first: $(<"$work/guard-recipes.err")"
for guard_planted in \
    "${justfile_text//guards-self-tests: _guards-clean/guards-self-tests:}" \
    "${justfile_text//guards-scan: _guards-clean/guards-scan:}" \
    "${justfile_text//bash tools\/dev\/guards-clean.sh/true}"; do
    if [[ $guard_planted == "$justfile_text" ]]; then
        fail "guard_recipes_clean_the_guard_tool_first: control: a planted justfile is the unchanged justfile"
    elif guard_recipes_clean_first "$guard_planted" "$guard_clean_text" 2>/dev/null; then
        fail "guard_recipes_clean_the_guard_tool_first: control: a justfile that does not clean first passed"
    fi
done
for guard_planted in \
    "${guard_clean_text//cargo clean --manifest-path tools\/guards\/Cargo.toml --locked --package pigeon-guards/true}" \
    "${guard_clean_text//CACHEDIR.TAG/CACHEDIR.TXT}"; do
    if [[ $guard_planted == "$guard_clean_text" ]]; then
        fail "guard_recipes_clean_the_guard_tool_first: control: a planted script is the unchanged script"
    elif guard_recipes_clean_first "$justfile_text" "$guard_planted" 2>/dev/null; then
        fail "guard_recipes_clean_the_guard_tool_first: control: a script that does not clean first passed"
    fi
done

clippy_conf_dir_fake_checks

if [[ $failures -ne 0 ]]; then
    echo "ci-crate selftest: $failures FAILED" >&2
    exit 1
fi
echo "ci-crate selftest: all checks passed"
