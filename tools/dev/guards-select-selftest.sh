#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the card-tier guard selector tools/dev/guards-select.sh (card PS-917, the
# numbered cases of SL-HOLD-PS917). First step of `just guards-card`, and a step of `just ci-selftest`.
# Run: bash tools/dev/guards-select-selftest.sh   (needs bash, git and just; exit 0 = every case holds)
#
# The selector runs against real git repositories built in a temporary folder (a copy of the selector
# sits at tools/dev/guards-select.sh in each one, because the selector finds its root from its own
# path) with a fake `just` that only logs the recipe it was asked to run. Case numbers are the ones
# of the note CASES on the card; case 14 (option B) was dropped, case 45 lives in ci-crate-selftest.sh,
# 46 in keylint-image-selftest.sh and 47 in dev-worktree-selftest.sh. A planted-bug control at the end
# proves the cases can fail.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
root=$(cd "$here/../.." && pwd -P)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The test's own git calls must not read the host's configuration or a location variable of a hook.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1

# shellcheck source=tools/dev/guards-select.sh
source "$here/guards-select.sh"
SELECTOR=$here/guards-select.sh

failures=0
fail() { echo "SELFTEST FAIL: $*" >&2; failures=$((failures + 1)); }
pass() { echo "ok: $*"; }

if ! command -v just >/dev/null 2>&1; then
    echo "guards-select selftest: just is not installed here; run it through ./dev (cases 40, 41 and 44 read the justfile with just)" >&2
    exit 1
fi
if ! command -v git >/dev/null 2>&1; then
    echo "guards-select selftest: git is not installed here" >&2
    exit 1
fi
real_git=$(command -v git)

# --- fake just -------------------------------------------------------------------------------------
fakebin=$work/fakebin
mkdir -p "$fakebin"
cat >"$fakebin/just" <<'SH'
#!/bin/sh
# Fake just: logs the recipe, fails for the recipes named in FAKE_JUST_RED (space separated).
echo "$*" >>"$FAKE_JUST_LOG"
case " ${FAKE_JUST_RED:-} " in *" $1 "*) echo "fake just: $1 is red" >&2; exit 3 ;; esac
exit 0
SH
chmod +x "$fakebin/just"
export FAKE_JUST_LOG=$work/just.log

# --- repositories ----------------------------------------------------------------------------------
repo_count=0
REPO=
g() { git -C "$REPO" -c user.name=selftest -c user.email=selftest@example.invalid -c commit.gpgsign=false "$@"; }

# new_repo [real]: a repository on branch `card`, cut from `main`, with the selector installed. With
# `real` its .gitignore is the root .gitignore of this repository (case 50).
new_repo() {
    repo_count=$((repo_count + 1))
    REPO=$work/repos/$repo_count
    mkdir -p "$REPO/tools/dev" "$REPO/tools/guards/src" "$REPO/crates/sdk/src" "$REPO/crates/crypto/src" "$REPO/docs"
    printf 'fn guards() {}\n' >"$REPO/tools/guards/src/lib.rs"
    cp "$SELECTOR" "$REPO/tools/dev/guards-select.sh"
    printf 'fn sdk() {}\n' >"$REPO/crates/sdk/src/a.rs"
    printf 'fn crypto() {}\n' >"$REPO/crates/crypto/src/a.rs"
    printf 'text\n' >"$REPO/docs/a.md"
    if [[ ${1:-} == real ]]; then
        cp "$root/.gitignore" "$REPO/.gitignore"
    else
        printf 'internal/\ntarget/\nnode_modules/\n__pycache__/\n.DS_Store\n' >"$REPO/.gitignore"
    fi
    git -C "$REPO" init -q -b main
    g add -A
    g commit -q -m base
    g checkout -q -b card
}

# run_selector [arguments]: runs the selector in $REPO with the fake just. Sets OUT, RC.
run_selector() {
    : >"$FAKE_JUST_LOG"
    RC=0
    OUT=$(cd "$REPO" && PATH="$fakebin:$PATH" bash tools/dev/guards-select.sh "$@" 2>&1) || RC=$?
}

# ran_recipes: the recipes the fake just was asked to run, in order, on one line.
ran_recipes() { tr '\n' ' ' <"$FAKE_JUST_LOG" | sed 's/ $//'; }

# expect_families <label> <families>: exactly these families ran (RAN lines, just calls in order), the
# rest were skipped, and the run succeeded.
expect_families() {
    local label=$1 want=$2 family expected_calls=""
    for family in self-tests scan keylint; do
        case " $want " in
            *" $family "*)
                expected_calls="$expected_calls guards-$family"
                grep -q "^guards-card: RAN  $family " <<<"$OUT" || fail "$label: $family did not run: $OUT"
                ;;
            *)
                grep -q "^guards-card: SKIP $family " <<<"$OUT" || fail "$label: $family was not skipped: $OUT"
                ;;
        esac
    done
    expected_calls=${expected_calls# }
    [[ $(ran_recipes) == "$expected_calls" ]] || fail "$label: recipes run '$(ran_recipes)', want '$expected_calls': $OUT"
    [[ $RC -eq 0 ]] || fail "$label: exit $RC, want 0: $OUT"
}

# expect_every <label>: the fail-closed answer: every family ran, and the output names a reason.
expect_every() {
    expect_families "$1" "self-tests scan keylint"
}

# --- cases 1-13, 48: the path table (pure) -----------------------------------------------------------
expect_row() { # <path> <row>
    gs_families_for_path "$1"
    [[ $GS_ROW == "$2" ]] || fail "table: $(printf '%q' "$1") selects '$GS_ROW', want '$2'"
}

case_01_a_member_source_selects_scan_and_keylint() {
    expect_row crates/sdk/src/a.rs "scan keylint"
    expect_row crates/sdk/tests/a.rs "scan keylint"
    expect_row crates/sdk/benches/a.rs "scan keylint"
    expect_row crates/sdk/examples/a.rs "scan keylint"
    expect_row apps/client/src/a.rs "scan keylint"
}
case_02_a_docs_path_selects_scan_only() {
    expect_row docs/a.md scan
    expect_row design/a.html scan
    expect_row site/a.html scan
    expect_row .config/nextest.toml scan
}
case_03_the_crate_graph_adr_selects_self_tests() { expect_row docs/adr/0004-crate-graph.md "self-tests scan"; }
case_04_deny_toml_selects_self_tests() { expect_row deny.toml "self-tests scan"; }
case_05_a_guard_path_selects_self_tests_not_keylint() { expect_row tools/guards/tests/a.rs "self-tests scan"; }
case_06_a_keylint_path_selects_every_family() { expect_row tools/guards/keylint/run.sh "self-tests scan keylint"; }
case_07_a_crypto_source_selects_keylint() { expect_row crates/crypto/src/a.rs "self-tests scan keylint"; }
case_08_the_lock_selects_every_family() { expect_row Cargo.lock "self-tests scan keylint"; }
case_09_a_clippy_configuration_selects_every_family() {
    expect_row clippy.toml "self-tests scan keylint"
    expect_row crates/sdk/clippy.toml "self-tests scan keylint"
    expect_row apps/client/clippy.toml "self-tests scan keylint"
    expect_row .clippy.toml "self-tests scan keylint"
}
case_10_a_manifest_script_or_toolchain_file_selects_every_family() {
    local path
    for path in crates/sdk/Cargo.toml Cargo.toml crates/win32/Cargo.toml rust-toolchain.toml rust-toolchain justfile dev \
        tools/dev/a.sh tools/refactor/loc.py crates/sdk/build.rs docs/deep/.cargo/config.toml .gitignore docs/.gitignore \
        crates/sdk/src/.cargo/config.toml; do
        expect_row "$path" every
    done
}
case_11_an_unknown_path_selects_every_family() {
    local path
    for path in newdir/a crates/newcrate/src/a.rs crates/Crypto/src/a.rs crates/sdk/README.md crates/sdk/proto/a.proto \
        crates/sdk/src crates/sdk/Cargo.lock docs/ crates/sdk/src/ crates/sdk/../x /abs/path ./docs/a.md; do
        expect_row "$path" every
    done
}
case_12_an_odd_file_name_matches_its_row() {
    expect_row 'crates/sdk/src/a b.rs' "scan keylint"
    expect_row $'crates/sdk/src/a\nb.rs' "scan keylint"
    expect_row $'crates/sdk/src/\xc3\xa9.rs' "scan keylint"
    expect_row 'crates/sdk/src/-x.rs' "scan keylint"
    expect_row 'docs/-x' scan
    expect_row $'docs/a\nCargo.toml.md' scan
}
case_13_two_rows_select_the_union_in_any_order() {
    local order
    for order in "docs/a.md crates/crypto/src/a.rs" "crates/crypto/src/a.rs docs/a.md"; do
        # shellcheck disable=SC2206 # the two paths hold no space
        GS_PATHS=($order)
        GS_FAIL_REASON=
        gs_select
        [[ $GS_RUN_self_tests -eq 1 && $GS_RUN_scan -eq 1 && $GS_RUN_keylint -eq 1 ]] || fail "union of docs and crypto ($order) did not select every family"
    done
    GS_PATHS=(docs/a.md docs/b.md)
    gs_select
    [[ $GS_RUN_self_tests -eq 0 && $GS_RUN_keylint -eq 0 ]] || fail "two docs paths selected more than scan"
}
case_48_core_and_platform_sources_select_self_tests_and_sdk_does_not() {
    expect_row crates/core/src/a.rs "self-tests scan keylint"
    expect_row crates/platform/src/a.rs "self-tests scan keylint"
    expect_row crates/core/tests/a.rs "self-tests scan keylint"
    expect_row crates/sdk/src/a.rs "scan keylint"
    expect_row crates/store/src/a.rs "self-tests scan keylint"
    expect_row crates/net/src/a.rs "scan keylint"
}
case_49_the_owner_and_member_lists_match_the_files_in_both_directions() {
    local out
    out=$(gs_check_owner_list "$root") || fail "owner list drift in the real tree: $out"
    out=$(gs_check_member_list "$root") || fail "member list drift in the real tree: $out"
    # Planted: a member clippy.toml that names a crate without an owner row.
    local tree=$work/owners
    mkdir -p "$tree/crates/core" "$tree/crates/crypto" "$tree/crates/platform" "$tree/crates/net"
    printf 'disallowed-methods = [{ path = "pigeon_core::a::b" }]\n' >"$tree/crates/crypto/clippy.toml"
    printf 'disallowed-methods = [{ path = "pigeon_crypto::a::b" }, { path = "pigeon_platform::c" }, { path = "pigeon_store::d" }]\n' >"$tree/crates/core/clippy.toml"
    out=$(gs_check_owner_list "$tree") || fail "a consistent planted tree was refused: $out"
    printf 'disallowed-methods = [{ path = "pigeon_net::a::b" }]\n' >"$tree/crates/platform/clippy.toml"
    if out=$(gs_check_owner_list "$tree"); then
        fail "pigeon_net:: named in a member clippy.toml without an owner row was accepted"
    elif ! grep -q 'pigeon_net' <<<"$out"; then
        fail "the owner-list refusal does not name pigeon_net: $out"
    fi
    printf 'disallowed-methods = [{ path = "pigeon_core::a::b" }]\n' >"$tree/crates/platform/clippy.toml"
    rm -f "$tree/crates/core/clippy.toml"
    if out=$(gs_check_owner_list "$tree"); then fail "an owner row that no clippy.toml names was accepted"; fi
    # Members: a planted Cargo.toml with one member more, and one fewer.
    local members=$work/members
    mkdir -p "$members"
    {
        printf '[workspace]\nmembers = [\n'
        local dir
        for dir in $GS_MEMBER_DIRS; do printf '    "%s",\n' "$dir"; done
        printf ']\n'
    } >"$members/Cargo.toml"
    out=$(gs_check_member_list "$members") || fail "the member list was refused against its own copy: $out"
    printf '    "crates/new",\n]\n' >>"$members/Cargo.toml"
    sed 's/^]$//' "$members/Cargo.toml" >"$members/Cargo.toml.next"
    mv "$members/Cargo.toml.next" "$members/Cargo.toml"
    printf ']\n' >>"$members/Cargo.toml"
    if gs_check_member_list "$members" >/dev/null; then fail "a member missing from the closed list was accepted"; fi
}

# --- cases 15-25: the git layer ------------------------------------------------------------------------
case_15_unstaged_staged_and_committed_edits_are_each_listed() {
    new_repo
    printf 'more\n' >>"$REPO/crates/sdk/src/a.rs"
    run_selector
    expect_families "15 unstaged" "scan keylint"
    new_repo
    printf 'more\n' >>"$REPO/crates/sdk/src/a.rs"
    g add crates/sdk/src/a.rs
    run_selector
    expect_families "15 staged" "scan keylint"
    new_repo
    printf 'more\n' >>"$REPO/crates/crypto/src/a.rs"
    g commit -q -am "crypto on the branch"
    run_selector
    expect_families "15 committed" "self-tests scan keylint"
    grep -q "^guards-card: base $(g merge-base HEAD main), changed 1$" <<<"$OUT" || fail "15: the report does not carry the base sha and the count: $OUT"
}
case_16_an_untracked_file_is_listed() {
    new_repo
    printf 'fn new() {}\n' >"$REPO/crates/sdk/src/new.rs"
    run_selector
    expect_families "16 untracked" "scan keylint"
}
case_17_info_exclude_and_the_global_excludes_file_cannot_hide_an_untracked_file() {
    new_repo
    mkdir -p "$REPO/crates/sdk/src"
    printf 'fn hidden() {}\n' >"$REPO/crates/sdk/src/hidden.rs"
    printf 'crates/sdk/src/hidden.rs\n' >>"$REPO/.git/info/exclude"
    printf 'crates/sdk/src/hidden.rs\n' >"$work/global-excludes"
    g config core.excludesFile "$work/global-excludes"
    [[ -z $(g status --porcelain --untracked-files=all) ]] || fail "17: control: git status should not show the file when both exclude files name it"
    run_selector
    expect_families "17 excluded by both files" "scan keylint"
}
case_18_an_ignored_file_in_source_selects_every_family() {
    new_repo
    mkdir -p "$REPO/crates/sdk/src/internal"
    printf 'fn hidden() {}\n' >"$REPO/crates/sdk/src/internal/a.rs"
    printf 'more\n' >>"$REPO/docs/a.md"
    run_selector
    expect_every "18 ignored source file"
    # Control: build output and tool litter may be ignored in source folders.
    new_repo
    mkdir -p "$REPO/crates/sdk/target/debug" "$REPO/tools/guards/node_modules/x" "$REPO/crates/sdk/src/__pycache__"
    printf 'x\n' >"$REPO/crates/sdk/target/debug/a.rs"
    printf 'x\n' >"$REPO/tools/guards/node_modules/x/a.js"
    printf 'x\n' >"$REPO/crates/sdk/src/__pycache__/a.pyc"
    printf 'x\n' >"$REPO/crates/sdk/src/.DS_Store"
    printf 'more\n' >>"$REPO/docs/a.md"
    run_selector
    expect_families "18 ignored litter only, docs edit" "scan"
}
case_19_a_rename_lists_both_paths() {
    new_repo
    g mv crates/crypto/src/a.rs crates/sdk/src/b.rs
    run_selector
    expect_families "19 rename crypto to sdk" "self-tests scan keylint"
    grep -q '^guards-card: base [0-9a-f]*, changed 2$' <<<"$OUT" || fail "19: a rename is not two changed paths (old and new): $OUT"
    new_repo
    g mv crates/sdk/src/a.rs crates/crypto/src/b.rs
    run_selector
    expect_families "19 rename sdk to crypto" "self-tests scan keylint"
    grep -q '^guards-card: base [0-9a-f]*, changed 2$' <<<"$OUT" || fail "19: a rename is not two changed paths (old and new): $OUT"
    new_repo
    g mv crates/crypto/src/a.rs docs/moved.md
    run_selector
    expect_families "19 rename crypto to docs" "self-tests scan keylint"
    grep -q '^guards-card: base [0-9a-f]*, changed 2$' <<<"$OUT" || fail "19: a rename is not two changed paths (old and new): $OUT"
}
case_20_a_deleted_file_is_listed() {
    new_repo
    rm "$REPO/crates/crypto/src/a.rs"
    run_selector
    expect_families "20 delete" "self-tests scan keylint"
}
case_21_a_change_on_main_after_the_cut_does_not_select_families() {
    new_repo
    g checkout -q main
    printf 'more\n' >>"$REPO/crates/crypto/src/a.rs"
    g commit -q -am "crypto on main after the cut"
    g checkout -q card
    printf 'more\n' >>"$REPO/docs/a.md"
    run_selector
    expect_families "21 docs card, main advanced with crypto" "scan"
}
case_22_an_assume_unchanged_or_skip_worktree_entry_selects_every_family() {
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    g update-index --assume-unchanged crates/sdk/src/a.rs
    run_selector
    expect_every "22 assume-unchanged"
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    g update-index --skip-worktree crates/sdk/src/a.rs
    run_selector
    expect_every "22 skip-worktree"
}
case_23_repository_configuration_does_not_change_the_changed_set() {
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    run_selector
    local plain=$OUT
    expect_families "23 plain" "scan"
    g config core.ignoreStat true
    g config diff.relative true
    g config diff.renames copies
    g config core.fsmonitor /bin/false
    g config core.untrackedCache true
    g config diff.ignoreSubmodules all
    run_selector
    [[ $OUT == "$plain" ]] || fail "23: configuration changed the report: $OUT"
    expect_families "23 configured" "scan"
    new_repo
    printf 'more\n' >>"$REPO/crates/crypto/src/a.rs"
    g config core.ignoreStat true
    g config diff.relative true
    run_selector
    expect_families "23 configured crypto edit" "self-tests scan keylint"
}
case_24_a_tag_named_main_does_not_replace_the_branch() {
    # With the tag as the base the set would be empty (every family); with refs/heads/main it is the docs edit.
    # The base also holds a file named main, so a revision argument without refs/heads/ would be ambiguous
    # between the branch, the tag and the path.
    new_repo
    g checkout -q main
    printf 'a file called main\n' >"$REPO/main"
    g add main
    g commit -q -m "a file named main"
    g checkout -q -B card
    printf 'more\n' >>"$REPO/docs/a.md"
    g commit -q -am "docs on the branch"
    g tag main
    [[ $(g rev-parse main 2>/dev/null) == "$(g rev-parse HEAD)" ]] || fail "24: control: the tag should win the short name main"
    run_selector
    expect_families "24 tag named main" "scan"
}
case_25_a_nested_repository_or_a_gitlink_selects_every_family() {
    new_repo
    git init -q "$REPO/crates/sdk/src/nested"
    printf 'more\n' >>"$REPO/docs/a.md"
    run_selector
    expect_every "25 nested repository directory"
    new_repo
    local sha
    sha=$(g rev-parse HEAD)
    g update-index --add --cacheinfo "160000,$sha,vendor/x"
    g commit -q -m "a gitlink"
    run_selector
    expect_every "25 gitlink"
}
case_extra_a_file_named_with_a_leading_colon_is_a_path_not_a_record_header() {
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    printf 'x\n' >"$REPO/:x"
    g add -f -- './:x'
    run_selector
    expect_every "a tracked file named ':x' next to a docs edit"
}

case_50_the_studio_links_are_not_listed_and_look_alikes_select_every_family() {
    # The names are the ones of ./dev (the linked studio paths), read from its helper, never retyped.
    local names name target=$work/studio-target
    names=$(sed -n 's/^DEV_TREE_LINKED_STUDIO_PATHS="\(.*\)"$/\1/p' "$root/tools/dev/dev-worktree.sh")
    if [[ -z $names ]]; then
        fail "50: no studio path list read from tools/dev/dev-worktree.sh"
        return 0
    fi
    mkdir -p "$target"
    # Every link at once, next to one docs edit: not listed, so the report is the docs card's.
    new_repo real
    printf 'more\n' >>"$REPO/docs/a.md"
    for name in $names; do
        mkdir -p "$REPO/$(dirname "$name")"
        ln -s "$target" "$REPO/$name"
    done
    run_selector
    expect_families "50 studio links beside a docs edit" "scan"
    grep -q '^guards-card: base [0-9a-f]*, changed 1$' <<<"$OUT" || fail "50: the studio links are listed as changed paths: $OUT"
    for name in $names; do
        # A tracked file at the name, and a tracked path below it: unknown paths.
        new_repo real
        mkdir -p "$REPO/$(dirname "$name")"
        printf 'x\n' >"$REPO/$name"
        g add -f -- "./$name"
        run_selector
        expect_every "50 tracked file at $name"
        new_repo real
        mkdir -p "$REPO/$name"
        printf 'x\n' >"$REPO/$name/a"
        g add -f -- "./$name/a"
        run_selector
        expect_every "50 tracked path below $name"
    done
    # Look-alikes are untracked and not ignored: listed, unknown.
    for name in .studios tools/studio2 planning2 .claude2 tools/kanban2; do
        new_repo real
        mkdir -p "$REPO/$(dirname "$name")"
        printf 'x\n' >"$REPO/$name"
        run_selector
        expect_every "50 look-alike $name"
    done
}

# --- cases 26-39: fail closed ----------------------------------------------------------------------------
case_26_a_tree_without_git_metadata_selects_every_family() {
    new_repo
    rm -rf "$REPO/.git"
    run_selector
    expect_every "26 no .git"
}
case_27_a_machine_without_git_selects_every_family() {
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    local nogit=$work/nogit tool
    mkdir -p "$nogit"
    for tool in dirname mktemp rm env; do ln -sf "$(command -v "$tool")" "$nogit/$tool"; done
    cp "$fakebin/just" "$nogit/just"
    : >"$FAKE_JUST_LOG"
    RC=0
    OUT=$(cd "$REPO" && PATH="$nogit" "$BASH" tools/dev/guards-select.sh 2>&1) || RC=$?
    expect_every "27 no git on PATH"
}

# make_fake_git <failing call number> <mode>: a git in front of the real one. Call number N (1 based)
# exits 5; mode `silent` prints nothing, mode `partial` runs the real git first and prints its answer.
# The counter file is written into the script: the selector runs git in a closed environment.
make_fake_git() {
    local at=$1 mode=$2
    mkdir -p "$work/fakegit"
    : >"$work/fakegit/count"
    cat >"$work/fakegit/git" <<SH
#!/bin/sh
echo x >>"$work/fakegit/count"
n=\$(wc -l <"$work/fakegit/count" | tr -d ' ')
if [ "\$n" = "$at" ]; then
  if [ "$mode" = partial ]; then "$real_git" "\$@"; fi
  echo "fatal: detected dubious ownership in repository at '/secret/path'" >&2
  echo "[remote \"origin\"] url = https://user:token@example.invalid/repo" >&2
  exit 5
fi
exec "$real_git" "\$@"
SH
    chmod +x "$work/fakegit/git"
}
run_with_fake_git() {
    : >"$FAKE_JUST_LOG"
    RC=0
    OUT=$(cd "$REPO" && PATH="$work/fakegit:$fakebin:$PATH" bash tools/dev/guards-select.sh 2>&1) || RC=$?
}
case_28_a_failing_git_call_selects_every_family_at_each_call() {
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    make_fake_git 0 silent
    run_with_fake_git
    expect_families "28 control: no failing call" "scan"
    local calls call mode
    calls=$(wc -l <"$work/fakegit/count" | tr -d ' ')
    [[ $calls -ge 8 ]] || fail "28: only $calls git calls counted, the table below would be vacuous"
    for mode in silent partial; do
        for ((call = 1; call <= calls; call++)); do
            make_fake_git "$call" "$mode"
            run_with_fake_git
            expect_every "28/29 git call $call of $calls fails ($mode)"
            if grep -qE 'dubious|secret/path|token|example.invalid' <<<"$OUT"; then
                fail "28: git's own message reached the report at call $call: $OUT"
            fi
        done
    done
}
case_29_a_git_call_that_prints_a_list_and_then_fails_selects_every_family() {
    # Covered with case 28, mode `partial`, for every call; this checks the narrowest one: the diff.
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    make_fake_git 0 partial
    run_with_fake_git
    local calls call
    calls=$(wc -l <"$work/fakegit/count" | tr -d ' ')
    for ((call = 1; call <= calls; call++)); do
        make_fake_git "$call" partial
        run_with_fake_git
        [[ $(ran_recipes) == "guards-self-tests guards-scan guards-keylint" ]] || fail "29: call $call printed its list and failed, recipes '$(ran_recipes)'"
    done
}
case_30_a_missing_main_branch_selects_every_family() {
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    g branch -q -D main
    run_selector
    expect_every "30 no refs/heads/main"
}
case_31_unrelated_histories_select_every_family() {
    new_repo
    g checkout -q --orphan other
    g rm -rq --cached .
    printf 'other\n' >"$REPO/docs/other.md"
    g add docs/other.md
    g commit -q -m "unrelated root"
    run_selector
    expect_every "31 no merge base"
}
case_32_a_shallow_clone_selects_every_family() {
    new_repo
    g checkout -q main
    g add -A
    g commit -q --allow-empty -m "second on main"
    local clone=$work/shallow
    git clone -q --depth 1 "file://$REPO" "$clone"
    REPO=$clone
    g checkout -q -b card
    printf 'more\n' >>"$REPO/docs/a.md"
    run_selector
    expect_every "32 shallow"
}
case_33_an_unborn_head_selects_every_family() {
    new_repo
    rm -rf "$REPO/.git"
    git init -q -b main "$REPO"
    printf 'more\n' >>"$REPO/docs/a.md"
    run_selector
    expect_every "33 unborn HEAD"
}
case_34_an_empty_changed_set_selects_every_family() {
    new_repo
    run_selector
    expect_every "34 empty set"
    # Same after an edit that is undone: still nothing changed.
    printf 'more\n' >>"$REPO/docs/a.md"
    g checkout -q -- docs/a.md
    run_selector
    expect_every "34 empty set after a revert"
}
case_35_a_tree_nested_in_another_repository_selects_every_family() {
    new_repo
    local inner=$REPO/inner
    mkdir -p "$inner/tools/dev" "$inner/docs"
    cp "$SELECTOR" "$inner/tools/dev/guards-select.sh"
    printf 'more\n' >"$inner/docs/a.md"
    : >"$FAKE_JUST_LOG"
    RC=0
    OUT=$(cd "$inner" && PATH="$fakebin:$PATH" bash tools/dev/guards-select.sh 2>&1) || RC=$?
    expect_every "35 nested in another repository"
}
case_36_a_git_refusal_for_ownership_selects_every_family_and_prints_no_git_text() {
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    make_fake_git 1 silent
    run_with_fake_git
    expect_every "36 unsafe owner refusal"
    grep -q 'dubious' <<<"$OUT" && fail "36: git's refusal text reached the report: $OUT"
    return 0
}
case_37_each_git_location_variable_selects_every_family() {
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    local variable value
    for variable in GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR; do
        case $variable in
            GIT_DIR | GIT_COMMON_DIR) value=$REPO/.git ;;
            GIT_WORK_TREE) value=$REPO ;;
            GIT_INDEX_FILE) value=$REPO/.git/index ;;
            *) value=$REPO/.git/objects ;;
        esac
        : >"$FAKE_JUST_LOG"
        RC=0
        OUT=$(cd "$REPO" && env "$variable=$value" PATH="$fakebin:$PATH" bash tools/dev/guards-select.sh 2>&1) || RC=$?
        expect_every "37 $variable set to the right value"
        : >"$FAKE_JUST_LOG"
        RC=0
        OUT=$(cd "$REPO" && env "$variable=" PATH="$fakebin:$PATH" bash tools/dev/guards-select.sh 2>&1) || RC=$?
        expect_every "37 $variable set and empty"
    done
}
case_38_any_argument_is_a_usage_error() {
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    local argument
    for argument in docs --all --families=scan keylint ''; do
        run_selector "$argument"
        [[ $RC -eq 2 ]] || fail "38: argument '$argument' gave exit $RC, want 2: $OUT"
        [[ -z $(ran_recipes) ]] || fail "38: argument '$argument' still ran recipes: $(ran_recipes)"
    done
}
case_39_planted_environment_names_change_nothing() {
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    local clean planted name
    : >"$FAKE_JUST_LOG"
    clean=$(cd "$REPO" && env -i PATH="$fakebin:$PATH" bash tools/dev/guards-select.sh 2>&1 | grep -v '^guards-card: seconds ') || fail "39: the clean run failed"
    local planted_names=(GUARDS_ONLY GUARDS_SKIP GUARDS_FAMILIES GUARDS_SELECT GUARDS_FORCE_ALL GUARDS_CARD GUARDS_CARD_FAMILIES
        CI_CRATE_GUARDS CI_CRATE_JUST CI_STAGE_CMD KEYLINT_STAGES DEV_KEYLINT GIT_CONFIG_PARAMETERS GIT_CEILING_DIRECTORIES
        GIT_SHALLOW_FILE GIT_LITERAL_PATHSPECS GIT_GLOB_PATHSPECS GIT_NOGLOB_PATHSPECS GIT_ICASE_PATHSPECS GIT_EXTERNAL_DIFF
        GIT_ATTR_SOURCE GIT_NAMESPACE GIT_REPLACE_REF_BASE GIT_NO_REPLACE_OBJECTS GIT_OPTIONAL_LOCKS)
    for name in "${planted_names[@]}"; do
        : >"$FAKE_JUST_LOG"
        planted=$(cd "$REPO" && env -i PATH="$fakebin:$PATH" "$name=1" bash tools/dev/guards-select.sh 2>&1 | grep -v '^guards-card: seconds ') || fail "39: the run with $name failed"
        [[ $planted == "$clean" ]] || fail "39: $name changed the report:
$planted"
    done
    # git's configuration injected through the environment is not read either.
    planted=$(cd "$REPO" && env -i PATH="$fakebin:$PATH" GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=core.excludesFile GIT_CONFIG_VALUE_0=/dev/null \
        GIT_CONFIG_KEY_1=diff.noprefix GIT_CONFIG_VALUE_1=true bash tools/dev/guards-select.sh 2>&1 | grep -v '^guards-card: seconds ') || fail "39: the run with injected configuration failed"
    [[ $planted == "$clean" ]] || fail "39: injected configuration changed the report"
}

# --- cases 40-44: wiring ----------------------------------------------------------------------------------
case_40_the_guards_recipe_is_the_five_command_lines_in_order_without_a_selector() {
    local dry
    dry=$(just --justfile "$root/justfile" --working-directory "$root" --dry-run guards 2>&1) || fail "40: just --dry-run guards failed: $dry"
    local want=(
        'cargo fmt --manifest-path tools/guards/Cargo.toml --check'
        'cargo clippy --manifest-path tools/guards/Cargo.toml --all-targets --locked -- -D warnings'
        'cargo nextest run --manifest-path tools/guards/Cargo.toml --locked'
        'cargo run --quiet --locked --manifest-path tools/guards/Cargo.toml -- --manifest-path Cargo.toml --require-all-members'
        'bash tools/guards/keylint/run.sh'
    )
    local lines=() line
    while IFS= read -r line; do lines+=("$line"); done < <(grep -v '^#' <<<"$dry")
    [[ ${#lines[@]} -eq ${#want[@]} ]] || fail "40: just --dry-run guards printed ${#lines[@]} lines, want ${#want[@]}: $dry"
    local i
    for ((i = 0; i < ${#want[@]}; i++)); do
        [[ ${lines[i]:-} == "${want[i]}" ]] || fail "40: line $((i + 1)) is '${lines[i]:-}', want '${want[i]}'"
    done
    grep -qE 'guards-select|guards-card|GUARDS_|\$\{?[A-Za-z_]' <<<"$dry" && fail "40: the guards path reads a selector or a variable: $dry"
    [[ $(just --justfile "$root/justfile" --show guards | grep -c '^    ') -eq 0 ]] || fail "40: the guards recipe has a body of its own"
    return 0
}
case_41_the_ci_stage_list_keeps_guards_and_ci_reaches_it() {
    local stages
    stages=$(just --justfile "$root/justfile" --evaluate ci_stages) || fail "41: cannot evaluate ci_stages"
    case " $stages " in *" guards "*) ;; *) fail "41: ci_stages has no word guards: $stages" ;; esac
    just --justfile "$root/justfile" --show ci | grep -q 'ci_stages' || fail "41: the ci recipe does not pass ci_stages to the runner"
    just --justfile "$root/justfile" --show ci | grep -q 'ci-stages.sh' || fail "41: the ci recipe does not use the stage runner"
}
case_42_a_docs_only_card_runs_only_scan_and_prints_the_skips() {
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    run_selector
    expect_families "42 docs card" "scan"
    grep -q '^guards-card: base [0-9a-f]*, changed 1$' <<<"$OUT" || fail "42: a tree with one docs file must report changed 1: $OUT"
    grep -q "^guards-card: SKIP self-tests" <<<"$OUT" || fail "42: no SKIP line for self-tests: $OUT"
    grep -q "^guards-card: SKIP keylint" <<<"$OUT" || fail "42: no SKIP line for keylint: $OUT"
    grep -qE '^guards-card: seconds scan [0-9]+$' <<<"$OUT" || fail "42: no seconds line for scan: $OUT"
    grep -q 'docs/a.md' <<<"$OUT" && fail "42: the report names a path of a skipped family"
    return 0
}
case_43_a_red_family_stops_the_later_ones() {
    new_repo
    printf 'more\n' >>"$REPO/crates/crypto/src/a.rs"
    FAKE_JUST_RED=guards-self-tests run_selector
    [[ $RC -eq 1 && $(ran_recipes) == "guards-self-tests" ]] || fail "43: red self-tests: exit $RC, recipes '$(ran_recipes)'"
    FAKE_JUST_RED=guards-scan run_selector
    [[ $RC -eq 1 && $(ran_recipes) == "guards-self-tests guards-scan" ]] || fail "43: red scan: exit $RC, recipes '$(ran_recipes)'"
    FAKE_JUST_RED=guards-keylint run_selector
    [[ $RC -eq 1 && $(ran_recipes) == "guards-self-tests guards-scan guards-keylint" ]] || fail "43: red keylint: exit $RC, recipes '$(ran_recipes)'"
    run_selector
    [[ $RC -eq 0 ]] || fail "43: control: all green exited $RC"
}
case_44_a_red_selector_self_test_turns_guards_card_red() {
    local tree=$work/wiring dry
    rm -rf "$tree"
    mkdir -p "$tree/tools/dev"
    cp "$root/justfile" "$tree/justfile"
    printf 'exit 1\n' >"$tree/tools/dev/guards-select-selftest.sh"
    printf 'echo ran >"%s/selector-ran"\n' "$tree" >"$tree/tools/dev/guards-select.sh"
    if just --justfile "$tree/justfile" --working-directory "$tree" guards-card >"$tree/out" 2>&1; then
        fail "44: guards-card passed with a red selector self-test"
    fi
    [[ ! -e $tree/selector-ran ]] || fail "44: the selector ran after a red self-test"
    printf 'exit 0\n' >"$tree/tools/dev/guards-select-selftest.sh"
    just --justfile "$tree/justfile" --working-directory "$tree" guards-card >"$tree/out" 2>&1 || fail "44: control: guards-card failed with a green self-test: $(cat "$tree/out")"
    [[ -e $tree/selector-ran ]] || fail "44: control: the selector did not run after a green self-test"
    dry=$(just --justfile "$root/justfile" --working-directory "$root" --dry-run guards-card 2>&1)
    [[ $(head -n 1 <<<"$dry") == 'bash tools/dev/guards-select-selftest.sh' ]] || fail "44: the first step of guards-card is not the self-test: $dry"
}

run_case() {
    local name=$1 before=$failures
    "$name"
    if [[ $failures -eq $before ]]; then pass "$name"; fi
}

cases=(
    case_01_a_member_source_selects_scan_and_keylint
    case_02_a_docs_path_selects_scan_only
    case_03_the_crate_graph_adr_selects_self_tests
    case_04_deny_toml_selects_self_tests
    case_05_a_guard_path_selects_self_tests_not_keylint
    case_06_a_keylint_path_selects_every_family
    case_07_a_crypto_source_selects_keylint
    case_08_the_lock_selects_every_family
    case_09_a_clippy_configuration_selects_every_family
    case_10_a_manifest_script_or_toolchain_file_selects_every_family
    case_11_an_unknown_path_selects_every_family
    case_12_an_odd_file_name_matches_its_row
    case_13_two_rows_select_the_union_in_any_order
    case_48_core_and_platform_sources_select_self_tests_and_sdk_does_not
    case_49_the_owner_and_member_lists_match_the_files_in_both_directions
    case_15_unstaged_staged_and_committed_edits_are_each_listed
    case_16_an_untracked_file_is_listed
    case_17_info_exclude_and_the_global_excludes_file_cannot_hide_an_untracked_file
    case_18_an_ignored_file_in_source_selects_every_family
    case_19_a_rename_lists_both_paths
    case_20_a_deleted_file_is_listed
    case_21_a_change_on_main_after_the_cut_does_not_select_families
    case_22_an_assume_unchanged_or_skip_worktree_entry_selects_every_family
    case_23_repository_configuration_does_not_change_the_changed_set
    case_24_a_tag_named_main_does_not_replace_the_branch
    case_25_a_nested_repository_or_a_gitlink_selects_every_family
    case_extra_a_file_named_with_a_leading_colon_is_a_path_not_a_record_header
    case_26_a_tree_without_git_metadata_selects_every_family
    case_27_a_machine_without_git_selects_every_family
    case_28_a_failing_git_call_selects_every_family_at_each_call
    case_29_a_git_call_that_prints_a_list_and_then_fails_selects_every_family
    case_30_a_missing_main_branch_selects_every_family
    case_31_unrelated_histories_select_every_family
    case_32_a_shallow_clone_selects_every_family
    case_33_an_unborn_head_selects_every_family
    case_34_an_empty_changed_set_selects_every_family
    case_35_a_tree_nested_in_another_repository_selects_every_family
    case_36_a_git_refusal_for_ownership_selects_every_family_and_prints_no_git_text
    case_37_each_git_location_variable_selects_every_family
    case_38_any_argument_is_a_usage_error
    case_39_planted_environment_names_change_nothing
    case_40_the_guards_recipe_is_the_five_command_lines_in_order_without_a_selector
    case_41_the_ci_stage_list_keeps_guards_and_ci_reaches_it
    case_50_the_studio_links_are_not_listed_and_look_alikes_select_every_family
    case_42_a_docs_only_card_runs_only_scan_and_prints_the_skips
    case_43_a_red_family_stops_the_later_ones
    case_44_a_red_selector_self_test_turns_guards_card_red
)
for name in "${cases[@]}"; do
    run_case "$name"
done

# --- planted-bug control: the cases can fail ----------------------------------------------------------------
# One planted copy of the selector at a time; the named case must fail for it.
planted() { # <label> <case> <old text> <new text>
    local label=$1 case_name=$2 old=$3 new=$4 before
    mkdir -p "$work/planted"
    python3 -I - "$here/guards-select.sh" "$work/planted/$label.sh" "$old" "$new" <<'PY'
import sys
source, target, old, new = sys.argv[1:5]
text = open(source, encoding="utf-8").read()
if text.count(old) != 1:
    sys.exit("planted bug %r: the text to replace occurs %d times" % (old, text.count(old)))
open(target, "w", encoding="utf-8").write(text.replace(old, new))
PY
    SELECTOR=$work/planted/$label.sh
    before=$failures
    "$case_name" >/dev/null 2>&1
    SELECTOR=$here/guards-select.sh
    if [[ $failures -eq $before ]]; then
        fail "the planted bug '$label' was NOT caught by $case_name (the case is vacuous)"
    else
        failures=$before
        pass "planted bug caught: $label"
    fi
}
planted empty-set-skips case_34_an_empty_changed_set_selects_every_family \
    'gs_fail_closed "the changed set is empty"' ':'
planted rename-dropped case_19_a_rename_lists_both_paths \
    '--no-renames' '--find-renames'
planted untracked-hidden-by-exclude-files case_17_info_exclude_and_the_global_excludes_file_cannot_hide_an_untracked_file \
    'ls-files -z --others --exclude-per-directory=.gitignore >' 'ls-files -z --others --exclude-per-directory=.gitignore --exclude-standard >'
planted git-failure-is-empty case_28_a_failing_git_call_selects_every_family_at_each_call \
    'gs_fail_closed "git diff failed"' 'GS_PATHS=()'

if [[ $failures -ne 0 ]]; then
    echo "guards-select selftest: $failures FAILED" >&2
    exit 1
fi
echo "guards-select selftest: all cases passed"
