#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the card-tier guard selector tools/dev/guards-select.sh (numbered cases). First step of `just guards-card`, and a step of `just ci-selftest`. Why not a standard tool: plain bash with planted-bug copies of the script under test; bats is the candidate framework but is not in the ./dev image.
# Run: bash tools/dev/guards-select-selftest.sh   (needs bash, git and just; exit 0 = every case holds)
#
# The selector runs against real git repositories built in a temporary folder (a copy of the selector
# sits at tools/dev/guards-select.sh in each one, because the selector finds its root from its own
# path) with a fake `just` that only logs the recipe it was asked to run. Case numbers are the ones
# of the case list. Case 55 is the control of the clean-first guard recipes. Cases n1 to n8 are the negative controls
# of the group-run selection and of the card base.
# Case p2 is the control of the crate plan (`just ci-crate-plan`).
# A planted-bug control at the end proves the cases can fail.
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
# selector_files <entry>: the files of the selector, relative to the folder of the entry: the entry and every file that one of its
# literal source lines names (the parts under guards-select/). One list for the copies, the planted bugs and
# the split case, read from the entry itself so that a part that is not sourced is not part of the selector.
selector_files() {
    printf '%s\n' "$(basename "$1")"
    # shellcheck disable=SC2016 # the pattern holds the text of the source lines: nothing may expand here
    sed -n 's|^source "\$(dirname "\${BASH_SOURCE\[0\]}")/\([^"]*\)" .*|\1|p' "$1"
}
# install_selector <dir> [<entry>]: the selector under test (or the entry given) and every file it sources, side by side in <dir>.
install_selector() {
    local entry=${2:-$SELECTOR} file
    while IFS= read -r file; do
        mkdir -p "$1/$(dirname "$file")"
        cp "$(dirname "$entry")/$file" "$1/$file"
    done < <(selector_files "$entry")
}
# The justfile that fake_cargo_tree copies: the real one, or a planted copy (planted_justfile).
JUSTFILE_UNDER_TEST=$root/justfile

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

# --- fake just --------------------------------------------------------------------------------------
# It runs only shell builtins (case 27 runs the selector with a PATH of a few tools) and starts the bash of this
# test by its absolute path.
fakebin=$work/fakebin
mkdir -p "$fakebin"
printf '#!%s\n' "$BASH" >"$fakebin/just"
cat >>"$fakebin/just" <<'SH'
# Fake just: logs the recipe and fails for the recipes named in FAKE_JUST_RED (space separated) with exit 3.
[[ -z ${FAKE_JUST_LOG:-} ]] || echo "$*" >>"$FAKE_JUST_LOG"
case " ${FAKE_JUST_RED:-} " in *" $1 "*) echo "fake just: $1 is red" >&2; exit 3 ;; esac
exit 0
SH
chmod +x "$fakebin/just"
export FAKE_JUST_LOG=$work/just.log

# --- repositories ----------------------------------------------------------------------------------
repo_count=0
REPO=
g() { git -C "$REPO" -c user.name=selftest -c user.email=selftest@example.invalid -c commit.gpgsign=false "$@"; }

# new_repo [real]: a repository on branch `card`, cut from `main`, with the selector installed and
# `branch.card.pigeonBase` set to the cut, as the tooling sets it. With `real` its .gitignore is the
# root .gitignore of this repository (case 50).
new_repo() {
    repo_count=$((repo_count + 1))
    REPO=$work/repos/$repo_count
    mkdir -p "$REPO/tools/dev" "$REPO/tools/guards/src" "$REPO/crates/net/src" "$REPO/crates/crypto/src" "$REPO/docs" \
        "$REPO/crates/sdk/src" "$REPO/crates/sdk-node/src"
    printf 'fn guards() {}\n' >"$REPO/tools/guards/src/lib.rs"
    install_selector "$REPO/tools/dev"
    printf 'fn net() {}\n' >"$REPO/crates/net/src/a.rs"
    printf 'fn crypto() {}\n' >"$REPO/crates/crypto/src/a.rs"
    printf 'fn sdk() {}\n' >"$REPO/crates/sdk/src/a.rs"
    printf 'fn sdk_node() {}\n' >"$REPO/crates/sdk-node/src/a.rs"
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
    g config branch.card.pigeonBase "$(g rev-parse HEAD)"
}

# card_base: the pigeonBase of the branch `card` of $REPO.
card_base() { g config --get branch.card.pigeonBase; }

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
    for family in self-tests scan; do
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
    expect_families "$1" "self-tests scan"
}

# --- cases 1-13, 48: the path table (pure) -----------------------------------------------------------
expect_row() { # <path> <row>
    gs_families_for_path "$1"
    [[ $GS_ROW == "$2" ]] || fail "table: $(printf '%q' "$1") selects '$GS_ROW', want '$2'"
}

case_01_a_member_source_selects_scan() {
    expect_row crates/net/src/a.rs scan
    expect_row crates/net/tests/a.rs scan
    expect_row crates/net/benches/a.rs scan
    expect_row crates/net/examples/a.rs scan
    expect_row apps/client/src/a.rs scan
}
case_02_a_docs_path_selects_scan_only() {
    expect_row docs/a.md scan
    expect_row design/a.html scan
    expect_row .config/nextest.toml scan
}
case_03_the_crate_graph_adr_selects_self_tests() { expect_row docs/adr/0004-crate-graph.md "self-tests scan"; }
case_04_deny_toml_selects_self_tests() { expect_row deny.toml "self-tests scan"; }
case_05_a_guard_path_selects_self_tests_and_scan() { expect_row tools/guards/tests/a.rs "self-tests scan"; }
case_07_a_crypto_source_selects_self_tests_and_scan() { expect_row crates/crypto/src/a.rs "self-tests scan"; }
case_08_the_lock_selects_every_family() { expect_row Cargo.lock "self-tests scan"; }
case_09_a_clippy_configuration_selects_every_family() {
    # A build shape of the shared pre-check (gs_is_build_shape), wherever it sits.
    expect_row clippy.toml every
    expect_row crates/net/clippy.toml every
    expect_row apps/client/clippy.toml every
    expect_row .clippy.toml every
    expect_row docs/x/.clippy.toml every
    # The guard tool's own clippy file is a row of the guard tool.
    expect_row tools/guards/clippy.toml "self-tests scan"
}
case_10_a_manifest_script_or_toolchain_file_selects_every_family() {
    local path
    for path in crates/net/Cargo.toml Cargo.toml crates/win32/Cargo.toml rust-toolchain.toml rust-toolchain justfile dev \
        tools/dev/a.sh tools/refactor/loc.py crates/net/build.rs docs/deep/.cargo/config.toml .gitignore docs/.gitignore \
        crates/net/src/.cargo/config.toml; do
        expect_row "$path" every
    done
}
case_11_an_unknown_path_selects_every_family() {
    local path
    for path in newdir/a crates/newcrate/src/a.rs crates/Crypto/src/a.rs crates/net/README.md crates/net/proto/a.proto \
        crates/net/src crates/net/Cargo.lock docs/ crates/net/src/ crates/net/../x /abs/path ./docs/a.md; do
        expect_row "$path" every
    done
}
case_12_an_odd_file_name_matches_its_row() {
    expect_row 'crates/net/src/a b.rs' scan
    expect_row $'crates/net/src/a\nb.rs' scan
    expect_row $'crates/net/src/\xc3\xa9.rs' scan
    expect_row 'crates/net/src/-x.rs' scan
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
        [[ $GS_RUN_self_tests -eq 1 && $GS_RUN_scan -eq 1 ]] || fail "union of docs and crypto ($order) did not select every family"
    done
    GS_PATHS=(docs/a.md docs/b.md)
    gs_select
    [[ $GS_RUN_self_tests -eq 0 ]] || fail "two docs paths selected more than scan"
}
case_48_every_crate_a_clippy_toml_names_selects_self_tests_and_a_crate_none_names_does_not() {
    # The rule: a crate is an owner crate when a member clippy.toml names a
    # `pigeon_<crate>::` path, because its source can invalidate that ban row; its source then
    # selects every family. A crate that no file names selects scan only. case_49 holds
    # the list against the files, so this case names the crates of today: crypto, platform, store,
    # keys (crates/crypto/clippy.toml names pigeon_keys::) and sdk (apps/client/clippy.toml names
    # pigeon_sdk::). The core is not: no member clippy.toml names a `pigeon_core::` path.
    expect_row crates/core/src/a.rs scan
    expect_row crates/platform/src/a.rs "self-tests scan"
    expect_row crates/core/tests/a.rs scan
    expect_row crates/sdk/src/a.rs "self-tests scan"
    expect_row crates/sdk/tests/a.rs "self-tests scan"
    expect_row crates/sdk/examples/a.rs "self-tests scan"
    expect_row crates/store/src/a.rs "self-tests scan"
    expect_row crates/keys/src/a.rs "self-tests scan"
    expect_row crates/net/src/a.rs scan
}
case_49_the_owner_and_member_lists_match_the_files_in_both_directions() {
    local out
    out=$(gs_check_owner_list "$root") || fail "owner list drift in the real tree: $out"
    out=$(gs_check_member_list "$root") || fail "member list drift in the real tree: $out"
    # Planted: a member clippy.toml that names a crate without an owner row.
    local tree=$work/owners
    mkdir -p "$tree/crates/core" "$tree/crates/crypto" "$tree/crates/platform" "$tree/crates/net"
    printf 'disallowed-methods = [{ path = "pigeon_store::a::b" }]\n' >"$tree/crates/crypto/clippy.toml"
    printf 'disallowed-methods = [{ path = "pigeon_crypto::a::b" }, { path = "pigeon_platform::c" }, { path = "pigeon_store::d" }, { path = "pigeon_keys::f" }, { path = "pigeon_sdk::g" }]\n' >"$tree/crates/core/clippy.toml"
    out=$(gs_check_owner_list "$tree") || fail "a consistent planted tree was refused: $out"
    printf 'disallowed-methods = [{ path = "pigeon_net::a::b" }]\n' >"$tree/crates/platform/clippy.toml"
    if out=$(gs_check_owner_list "$tree"); then
        fail "pigeon_net:: named in a member clippy.toml without an owner row was accepted"
    elif ! grep -qx '> net' <<<"$out"; then
        fail "the owner-list refusal does not name net: $out"
    fi
    printf 'disallowed-methods = [{ path = "pigeon_store::a::b" }]\n' >"$tree/crates/platform/clippy.toml"
    rm -f "$tree/crates/core/clippy.toml"
    if out=$(gs_check_owner_list "$tree"); then fail "an owner row that no clippy.toml names was accepted"; fi
    # A row is a folder name: the underscore spelling of the path would never match `gs_families_for_path`.
    printf 'disallowed-methods = [{ path = "pigeon_key_protection::a" }]\n' >"$tree/crates/crypto/clippy.toml"
    rm -f "$tree/crates/platform/clippy.toml"
    if GS_OWNER_CRATES=key_protection gs_check_owner_list "$tree" >/dev/null; then fail "an owner row with an underscore was accepted"; fi
    GS_OWNER_CRATES=key-protection gs_check_owner_list "$tree" || fail "an owner row with the folder name was refused"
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
    printf 'more\n' >>"$REPO/crates/net/src/a.rs"
    run_selector
    expect_families "15 unstaged" scan
    new_repo
    printf 'more\n' >>"$REPO/crates/net/src/a.rs"
    g add crates/net/src/a.rs
    run_selector
    expect_families "15 staged" scan
    new_repo
    printf 'more\n' >>"$REPO/crates/crypto/src/a.rs"
    g commit -q -am "crypto on the branch"
    run_selector
    expect_families "15 committed" "self-tests scan"
    grep -q "^guards-card: base $(card_base), changed 1$" <<<"$OUT" || fail "15: the report does not carry the pigeonBase sha and the count: $OUT"
}
case_16_an_untracked_file_is_listed() {
    new_repo
    printf 'fn new() {}\n' >"$REPO/crates/net/src/new.rs"
    run_selector
    expect_families "16 untracked" scan
}
case_17_info_exclude_and_the_global_excludes_file_cannot_hide_an_untracked_file() {
    new_repo
    mkdir -p "$REPO/crates/net/src"
    printf 'fn hidden() {}\n' >"$REPO/crates/net/src/hidden.rs"
    printf 'crates/net/src/hidden.rs\n' >>"$REPO/.git/info/exclude"
    printf 'crates/net/src/hidden.rs\n' >"$work/global-excludes"
    g config core.excludesFile "$work/global-excludes"
    [[ -z $(g status --porcelain --untracked-files=all) ]] || fail "17: control: git status should not show the file when both exclude files name it"
    run_selector
    expect_families "17 excluded by both files" scan
}
case_18_an_ignored_file_in_source_selects_every_family() {
    new_repo
    mkdir -p "$REPO/crates/net/src/internal"
    printf 'fn hidden() {}\n' >"$REPO/crates/net/src/internal/a.rs"
    printf 'more\n' >>"$REPO/docs/a.md"
    run_selector
    expect_every "18 ignored source file"
    # Control: build output and tool litter may be ignored in source folders.
    new_repo
    mkdir -p "$REPO/crates/net/target/debug" "$REPO/tools/guards/node_modules/x" "$REPO/crates/net/src/__pycache__"
    printf 'x\n' >"$REPO/crates/net/target/debug/a.rs"
    printf 'x\n' >"$REPO/tools/guards/node_modules/x/a.js"
    printf 'x\n' >"$REPO/crates/net/src/__pycache__/a.pyc"
    printf 'x\n' >"$REPO/crates/net/src/.DS_Store"
    printf 'more\n' >>"$REPO/docs/a.md"
    run_selector
    expect_families "18 ignored litter only, docs edit" "scan"
}
case_19_a_rename_lists_both_paths() {
    new_repo
    g mv crates/crypto/src/a.rs crates/net/src/b.rs
    run_selector
    expect_families "19 rename crypto to net" "self-tests scan"
    grep -q '^guards-card: base [0-9a-f]*, changed 2$' <<<"$OUT" || fail "19: a rename is not two changed paths (old and new): $OUT"
    new_repo
    g mv crates/net/src/a.rs crates/crypto/src/b.rs
    run_selector
    expect_families "19 rename net to crypto" "self-tests scan"
    grep -q '^guards-card: base [0-9a-f]*, changed 2$' <<<"$OUT" || fail "19: a rename is not two changed paths (old and new): $OUT"
    new_repo
    g mv crates/crypto/src/a.rs docs/moved.md
    run_selector
    expect_families "19 rename crypto to docs" "self-tests scan"
    grep -q '^guards-card: base [0-9a-f]*, changed 2$' <<<"$OUT" || fail "19: a rename is not two changed paths (old and new): $OUT"
}
case_20_a_deleted_file_is_listed() {
    new_repo
    rm "$REPO/crates/crypto/src/a.rs"
    run_selector
    expect_families "20 delete" "self-tests scan"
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
    g update-index --assume-unchanged crates/net/src/a.rs
    run_selector
    expect_every "22 assume-unchanged"
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    g update-index --skip-worktree crates/net/src/a.rs
    run_selector
    expect_every "22 skip-worktree"
}
case_23_repository_configuration_does_not_change_the_changed_set() {
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    run_selector
    local plain; plain=$(grep -v '^guards-card: seconds ' <<<"$OUT")
    expect_families "23 plain" "scan"
    g config core.ignoreStat true
    g config diff.relative true
    g config diff.renames copies
    g config core.fsmonitor /bin/false
    g config core.untrackedCache true
    g config diff.ignoreSubmodules all
    run_selector
    [[ $(grep -v '^guards-card: seconds ' <<<"$OUT") == "$plain" ]] || fail "23: configuration changed the report: $OUT"
    expect_families "23 configured" "scan"
    new_repo
    printf 'more\n' >>"$REPO/crates/crypto/src/a.rs"
    g config core.ignoreStat true
    g config diff.relative true
    run_selector
    expect_families "23 configured crypto edit" "self-tests scan"
}
case_24_neither_the_main_branch_nor_a_tag_named_main_replaces_the_card_base() {
    # Moved onto pigeonBase. The base is the commit that pigeonBase names, never a name: main
    # advances with a crypto edit after the cut (as base it would select self-tests), a tag main points at HEAD (as base
    # the set would be empty, every family) and a file is called main. Only the docs edit is the card's.
    new_repo
    printf 'a file called main\n' >"$REPO/main"
    g add main
    g commit -q -m "a file named main, in the base"
    g config branch.card.pigeonBase "$(g rev-parse HEAD)"
    g switch -q main
    printf 'more\n' >>"$REPO/crates/crypto/src/a.rs"
    g commit -q -am "crypto on main after the cut"
    g switch -q card
    printf 'more\n' >>"$REPO/docs/a.md"
    g commit -q -am "docs on the branch"
    g tag main
    run_selector
    expect_families "24 main advanced, tag main at HEAD" "scan"
    grep -q "^guards-card: base $(card_base), changed 1$" <<<"$OUT" || fail "24: the base is not pigeonBase, or the set is not the docs edit alone: $OUT"
}
case_25_a_nested_repository_or_a_gitlink_selects_every_family() {
    new_repo
    git init -q "$REPO/crates/net/src/nested"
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
    # The names are the ones of ./dev (the linked tooling paths), read from its helper, never retyped.
    local names name target=$work/studio-target
    names=$(sed -n 's/^DEV_TREE_LINKED_STUDIO_PATHS="\(.*\)"$/\1/p' "$root/tools/dev/dev-worktree.sh")
    if [[ -z $names ]]; then
        fail "50: no tooling path list read from tools/dev/dev-worktree.sh"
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
    expect_families "50 tooling links beside a docs edit" "scan"
    grep -q '^guards-card: base [0-9a-f]*, changed 1$' <<<"$OUT" || fail "50: the tooling links are listed as changed paths: $OUT"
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
    for name in .studio2 tools/studio2 planning2 .claude2 tools/kanban2; do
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
    # The tools the selector needs besides git.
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
        [[ $(ran_recipes) == "guards-self-tests guards-scan" ]] || fail "29: call $call printed its list and failed, recipes '$(ran_recipes)'"
    done
}
case_30_the_card_base_needs_no_main_branch() {
    # Moved onto pigeonBase: without refs/heads/main the card base still holds.
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    g branch -q -D main
    run_selector
    expect_families "30 no refs/heads/main" "scan"
}
case_31_a_card_base_of_an_unrelated_history_selects_every_family() {
    # Moved onto pigeonBase: the base of the orphan branch is the main commit, no ancestor of HEAD.
    new_repo
    local main_commit
    main_commit=$(g rev-parse main)
    g checkout -q --orphan other
    g rm -rq --cached .
    printf 'other\n' >"$REPO/docs/other.md"
    g add docs/other.md
    g commit -q -m "unrelated root"
    g config branch.other.pigeonBase "$main_commit"
    run_selector
    expect_every "31 pigeonBase not an ancestor of HEAD"
    grep -q 'the base is not an ancestor of HEAD' <<<"$OUT" || fail "31: the reason is not the missing ancestry: $OUT"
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
    install_selector "$inner/tools/dev"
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
    for argument in docs --all --families=scan ''; do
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
        GIT_CONFIG_PARAMETERS GIT_CEILING_DIRECTORIES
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
case_40_the_guards_recipe_is_the_clean_line_the_oracle_line_then_the_five_command_lines_in_order_without_a_selector() {
    local dry
    dry=$(just --justfile "$root/justfile" --working-directory "$root" --dry-run guards 2>&1) || fail "40: just --dry-run guards failed: $dry"
    local want=(
        'bash tools/dev/guards-clean.sh'
        'bash tools/dev/lint-oracle.sh'
        'cargo fmt --manifest-path tools/guards/Cargo.toml --check'
        'cargo clippy --manifest-path tools/guards/Cargo.toml --all-targets --locked -- -D warnings'
        'cargo nextest run --manifest-path tools/guards/Cargo.toml --locked'
        'cargo run --quiet --locked --manifest-path tools/guards/Cargo.toml -- --manifest-path Cargo.toml --require-all-members'
        'python3 -B tools/refactor/loc.py --limit 400 crates apps'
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
    just --justfile "$root/justfile" --show ci | grep 'ci_stages' >/dev/null || fail "41: the ci recipe does not pass ci_stages to the stage loop"
    just --justfile "$root/justfile" --show ci | grep '/usr/bin/env -i' >/dev/null || fail "41: the ci recipe does not start its stages under /usr/bin/env -i"
}
case_42_a_docs_only_card_runs_only_scan_and_prints_the_skips() {
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    run_selector
    expect_families "42 docs card" "scan"
    grep -q '^guards-card: base [0-9a-f]*, changed 1$' <<<"$OUT" || fail "42: a tree with one docs file must report changed 1: $OUT"
    grep -q "^guards-card: SKIP self-tests" <<<"$OUT" || fail "42: no SKIP line for self-tests: $OUT"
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

# --- case 51: the cross-namespace table (gs_cross_ns_for_path, read by the gate run) ----------------------------------------------
expect_cross_ns() { # <path> <yes|no>
    local got=no
    if gs_cross_ns_for_path "$1"; then got=yes; fi
    [[ $got == "$2" ]] || fail "cross-ns table: $(printf '%q' "$1") answers $got, want $2"
}
case_51_the_cross_ns_table_lists_the_manifests_the_lock_and_the_bus_adapter() {
    # The table of the selector under test (a planted copy during the controls), not of the sourced one.
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local path
    for path in Cargo.lock Cargo.toml crates/platform/Cargo.toml crates/sdk/Cargo.toml apps/client/Cargo.toml crates/secret-bus/src/bus.rs \
        crates/secret-bus/src/bus/first_call.rs crates/platform/src/keystore/secret_service/daemon_tests/cross_namespace.rs \
        tools/dev/secret-service/cross-ns.sh tools/dev/secret-service/cross-ns-daemons.sh tools/dev/secret-service/count-check.sh; do
        expect_cross_ns "$path" yes
    done
    for path in tools/dev/secret-service/run.sh crates/net/src/cross_namespace.rs docs/dev.md docs/adr/0008-factor-port.md \
        crates/platform/src/keystore/secret_service/other.rs crates/net/src/bus.rs crates/secret-bus-x/src/bus.rs \
        crates/platform/src/keystore/secret_service/bus.rs tools/guards/Cargo.toml tools/dev/guards-select.sh; do
        expect_cross_ns "$path" no
    done
    # A shape the table cannot read asks for the host step, as the family table selects every family for it.
    for path in '' /abs/path ../up/path 'a//b' 'crates/' ./a a/./b a/../b a/. a/.. . .. /; do
        expect_cross_ns "$path" yes
    done
}

# --- case 55: the guard recipes clean first ----------------
# The recipes that build the guard tool depend on a private recipe that runs tools/dev/guards-clean.sh
# (one variable-free line, so the dry-run pin of case 40 holds), and the script tags the target root and
# then cleans the guard tool package. `guards-self-tests` depends on the compiler oracle after the clean, so its
# clippy row starts only behind a green oracle (ADR 0029 row 7). The texts are the contract (the guard tool is one
# package, no nested build).
guard_recipes_clean_first() { # guard_recipes_clean_first <justfile text> <script text>: prints each problem, returns 1 on any
    printf '%s' "$1" >"$work/guard-justfile.txt"; printf '%s' "$2" >"$work/guard-script.txt"; python3 -I - "$work/guard-justfile.txt" "$work/guard-script.txt" <<'PY' # files: the justfile is over the 128 KiB limit of one argument
import sys

lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
script = [line.strip() for line in open(sys.argv[2], encoding="utf-8").read().splitlines() if line.strip() and not line.strip().startswith("#")]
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


for name, wanted in (("guards-self-tests", ["_guards-clean", "lint-oracle"]), ("guards-scan", ["_guards-clean"])):
    header, _ = recipe(name)
    if header is not None and header.split(":", 1)[1].split() != wanted:
        problems.append("recipe %s does not depend on exactly %s, in that order: %s" % (name, " ".join(wanted), header))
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
case_55_the_recipes_that_build_the_guard_tool_depend_on_the_clean_recipe() {
    local justfile_text guard_clean_text guard_planted
    justfile_text=$(<"$root/justfile")
    guard_clean_text=$(<"$root/tools/dev/guards-clean.sh")
    guard_recipes_clean_first "$justfile_text" "$guard_clean_text" 2>"$work/guard-recipes.err" \
        || fail "55: the guard recipes do not clean the guard tool first: $(<"$work/guard-recipes.err")"
    for guard_planted in \
        "${justfile_text//guards-self-tests: _guards-clean lint-oracle/guards-self-tests:}" \
        "${justfile_text//guards-self-tests: _guards-clean lint-oracle/guards-self-tests: _guards-clean}" \
        "${justfile_text//guards-self-tests: _guards-clean lint-oracle/guards-self-tests: lint-oracle _guards-clean}" \
        "${justfile_text//guards-scan: _guards-clean/guards-scan:}" \
        "${justfile_text//bash tools\/dev\/guards-clean.sh/true}"; do
        if [[ $guard_planted == "$justfile_text" ]]; then
            fail "55: control: a planted justfile is the unchanged justfile"
        elif guard_recipes_clean_first "$guard_planted" "$guard_clean_text" 2>/dev/null; then
            fail "55: control: a justfile that does not clean first passed"
        fi
    done
    for guard_planted in \
        "${guard_clean_text//cargo clean --manifest-path tools\/guards\/Cargo.toml --locked --package pigeon-guards/true}" \
        "${guard_clean_text//CACHEDIR.TAG/CACHEDIR.TXT}"; do
        if [[ $guard_planted == "$guard_clean_text" ]]; then
            fail "55: control: a planted script is the unchanged script"
        elif guard_recipes_clean_first "$justfile_text" "$guard_planted" 2>/dev/null; then
            fail "55: control: a script that does not clean first passed"
        fi
    done
}

# --- cases n1-n8: the group-run selection and the card base ----------------------
# The gate run (`just group-run`) cannot run here: it needs the container, a volume and the advisory database. Its
# selection is the functions of the selector that the recipe sources, so these cases call them, composed as the recipe
# composes them, in planted repositories. Each case names its row of docs/dev.md "What the diff selects" or "Per-card
# input".

# write_list <name> <line>...: a paths.list in the work folder, never inside a planted repository (where it would be a
# changed path). Sets LIST to its path.
write_list() {
    local name=$1
    shift
    mkdir -p "$work/lists"
    LIST=$work/lists/$name
    printf '%s\n' "$@" >"$LIST"
}

# The selection of `just group-run`, run in a planted repository: gs_group_changed_set over the named paths.list files,
# then gs_group_select on an accepted tree. One line per fact, so a case compares whole lines.
cat >"$work/group-select.sh" <<'SH'
set -uo pipefail
# shellcheck source=tools/dev/guards-select.sh
source tools/dev/guards-select.sh
GS_ROOT=$(pwd -P)
GS_WORK=$(mktemp -d)
trap 'rm -rf "$GS_WORK"' EXIT
gs_group_changed_set "$@"
printf 'refusal=%s\n' "$GS_REFUSAL"
for path in "${GS_FOREIGN[@]+"${GS_FOREIGN[@]}"}"; do printf 'foreign=%q\n' "$path"; done
if [[ -z $GS_REFUSAL ]]; then
    gs_group_select
    printf 'packages=%s\n' "${GS_GROUP_PACKAGES[*]+${GS_GROUP_PACKAGES[*]}}"
    printf 'docs-only=%s every=%s guards=%s\n' "$GS_GROUP_DOCS_ONLY" "$GS_GROUP_EVERY" "$GS_GROUP_GUARDS"
fi
SH

# group_select <paths.list>...: runs that selection in $REPO with the selector copy of the repository. Sets GOUT.
group_select() {
    GOUT=$(cd "$REPO" && bash "$work/group-select.sh" "$@" 2>&1)
}
expect_accepted() { # <label> <packages> <docs-only>
    grep -qx 'refusal=' <<<"$GOUT" || fail "$1: the tree was refused: $GOUT"
    grep -qx "packages=$2" <<<"$GOUT" || fail "$1: packages, want '$2': $GOUT"
    grep -qx "docs-only=$3 .*" <<<"$GOUT" || fail "$1: docs-only, want $3: $GOUT"
}
expect_refused() { # <label> <regular expression of the refusal text>
    grep -q "^refusal=.*$2" <<<"$GOUT" || fail "$1: not refused with '$2': $GOUT"
    grep -q '^packages=' <<<"$GOUT" && fail "$1: a refused tree still selected: $GOUT"
    return 0
}
expect_foreign() { # <label> <path as %q prints it>
    expect_refused "$1" "outside the card paths"
    grep -qxF "foreign=$2" <<<"$GOUT" || fail "$1: the foreign path $2 is not named: $GOUT"
}
# other_commit: a commit on main's tree whose parent is main, on no branch: never an ancestor of the card's HEAD.
other_commit() { g commit-tree -p main -m "another line of history" "$(g rev-parse 'main^{tree}')"; }

case_n1_a_changed_path_outside_the_card_paths_refuses_the_tree() {
    local sdk_list
    write_list sdk crates/sdk/
    sdk_list=$LIST
    # Control: the card's own paths only, an edit and an untracked file.
    new_repo
    printf 'more\n' >>"$REPO/crates/sdk/src/a.rs"
    printf 'fn b() {}\n' >"$REPO/crates/sdk/src/b.rs"
    group_select "$sdk_list"
    expect_accepted "n1 control: card paths only" pigeon-sdk 0
    # A foreign edit, deletion, untracked file, mode-only change and committed change, each named.
    new_repo
    printf 'more\n' >>"$REPO/crates/sdk/src/a.rs"
    printf 'more\n' >>"$REPO/docs/a.md"
    group_select "$sdk_list"
    expect_foreign "n1 foreign edit" docs/a.md
    new_repo
    rm "$REPO/crates/net/src/a.rs"
    group_select "$sdk_list"
    expect_foreign "n1 foreign deletion" crates/net/src/a.rs
    new_repo
    printf 'x\n' >"$REPO/tools/x.sh"
    group_select "$sdk_list"
    expect_foreign "n1 foreign untracked file" tools/x.sh
    new_repo
    chmod +x "$REPO/crates/net/src/a.rs"
    group_select "$sdk_list"
    expect_foreign "n1 foreign mode-only change" crates/net/src/a.rs
    new_repo
    printf 'more\n' >>"$REPO/crates/crypto/src/a.rs"
    g commit -q -am "crypto on the card branch"
    group_select "$sdk_list"
    expect_foreign "n1 foreign committed change" crates/crypto/src/a.rs
    new_repo
    printf 'more\n' >>"$REPO/docs/a b.md"
    group_select "$sdk_list"
    expect_foreign "n1 foreign path with a space, printed with %q" 'docs/a\ b.md'
    # Shared files taken from main after the cut: foreign until pigeonBase names the new main commit.
    new_repo
    g switch -q main
    printf 'tooling\n' >"$REPO/dev"
    g add dev
    g commit -q -m "tooling on main after the cut"
    g switch -q card
    g merge -q --ff-only main
    printf 'more\n' >>"$REPO/crates/sdk/src/a.rs"
    group_select "$sdk_list"
    expect_foreign "n1 main merged, pigeonBase not moved" dev
    g config branch.card.pigeonBase "$(g rev-parse HEAD)"
    group_select "$sdk_list"
    expect_accepted "n1 control: main merged and pigeonBase moved" pigeon-sdk 0
    # A folder entry admits the paths below it only, per component and byte for byte.
    new_repo
    printf 'more\n' >>"$REPO/crates/sdk-node/src/a.rs"
    group_select "$sdk_list"
    expect_foreign "n1 crates/sdk-node under crates/sdk/" crates/sdk-node/src/a.rs
    new_repo
    mkdir -p "$REPO/crates/Sdk/src"
    printf 'x\n' >"$REPO/crates/Sdk/src/a.rs"
    group_select "$sdk_list"
    expect_foreign "n1 crates/Sdk under crates/sdk/" crates/Sdk/src/a.rs
    # An exact entry admits that file only.
    write_list exact docs/a.md
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    group_select "$LIST"
    expect_accepted "n1 control: exact entry" "" 1
    printf 'x\n' >"$REPO/docs/a.md.orig"
    group_select "$LIST"
    expect_foreign "n1 a file that extends an exact entry" docs/a.md.orig
    # The admitted set is the union over the named cards.
    write_list docs docs/
    new_repo
    printf 'more\n' >>"$REPO/crates/sdk/src/a.rs"
    printf 'more\n' >>"$REPO/docs/a.md"
    group_select "$sdk_list" "$LIST"
    expect_accepted "n1 control: union of two cards" pigeon-sdk 0
}

# expect_list_refused <label> <text of the reason> <file>: gs_paths_list_read refuses the file for that reason.
expect_list_refused() {
    GS_ADMITTED=()
    if gs_paths_list_read "$3"; then
        fail "n2 $1: accepted"
    elif [[ $GS_LIST_REASON != *"$2"* ]]; then
        fail "n2 $1: refused for '$GS_LIST_REASON', want '$2'"
    fi
}
case_n2_a_paths_list_outside_its_grammar_is_refused() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local entry
    GS_ADMITTED=()
    write_list valid crates/sdk/ docs/dev.md justfile tools/dev/a-b_c.1.sh
    gs_paths_list_read "$LIST" || fail "n2 control: a valid list was refused: $GS_LIST_REASON"
    [[ ${#GS_ADMITTED[@]} -eq 4 ]] || fail "n2 control: want 4 entries, got ${#GS_ADMITTED[@]}"
    printf 'crates/sdk/' >"$work/lists/no-newline"
    GS_ADMITTED=()
    gs_paths_list_read "$work/lists/no-newline" || fail "n2 control: a last line without a newline was refused: $GS_LIST_REASON"
    [[ ${GS_ADMITTED[*]-} == crates/sdk/ ]] || fail "n2 control: the last line without a newline was not read"
    expect_list_refused "missing file" "is missing" "$work/lists/none-such"
    : >"$work/lists/empty"
    expect_list_refused "no entry" "holds no entry" "$work/lists/empty"
    write_list empty-line crates/sdk/ ''
    expect_list_refused "empty line" "an empty line" "$LIST"
    for entry in /abs/x /crates/sdk/ /; do
        write_list absolute "$entry"
        expect_list_refused "absolute $entry" "an absolute path" "$LIST"
    done
    for entry in . .. ./x x/./y x/.. ../x x/../y/ x/./ ./; do
        write_list dot "$entry"
        expect_list_refused "dot component $entry" "a . or .. component" "$LIST"
    done
    for entry in a//b crates//; do
        write_list double "$entry"
        expect_list_refused "double slash $entry" "a double slash" "$LIST"
    done
    for entry in 'crates/*' 'a?' 'a[b' 'crates/sdk/**'; do
        write_list glob "$entry"
        expect_list_refused "glob $entry" "a glob character" "$LIST"
    done
    for entry in 'a b' $'a\tb' ' a' 'a '; do
        write_list space "$entry"
        expect_list_refused "whitespace $(printf '%q' "$entry")" "whitespace" "$LIST"
    done
    write_list cr $'crates/sdk/\r'
    expect_list_refused "carriage return" "a carriage return" "$LIST"
    for entry in 'a,b' 'a{b,c}' 'a(b)' $'caf\xc3\xa9' 'a:b' 'a~b' 'a#b'; do
        write_list char "$entry"
        expect_list_refused "character $(printf '%q' "$entry")" "a character outside" "$LIST"
    done
    printf 'crates/sdk/\0docs/\n' >"$work/lists/nul"
    expect_list_refused "NUL byte" "a NUL byte" "$work/lists/nul"
    write_list duplicate crates/sdk/ docs/ crates/sdk/
    expect_list_refused "duplicate" "a duplicate" "$LIST"
    # Through the group-run selection: a refused or missing list refuses the tree; every card needs its own list.
    write_list sdk crates/sdk/
    new_repo
    printf 'more\n' >>"$REPO/crates/sdk/src/a.rs"
    group_select "$LIST" "$work/lists/none-such"
    expect_refused "n2 one card without a paths.list" "a paths.list is refused: .*none-such is missing"
    group_select "$work/lists/duplicate"
    expect_refused "n2 a refused paths.list" "a paths.list is refused: .*a duplicate"
    group_select
    expect_refused "n2 no paths.list named" "no paths.list named"
}

case_n3_a_card_base_that_is_unset_malformed_or_not_an_ancestor_refuses_the_tree() {
    local value good other
    write_list sdk crates/sdk/
    new_repo
    other=$(other_commit)
    good=$(card_base)
    printf 'more\n' >>"$REPO/crates/sdk/src/a.rs"
    group_select "$LIST"
    expect_accepted "n3 control: pigeonBase at the cut" pigeon-sdk 0
    g config --unset branch.card.pigeonBase
    group_select "$LIST"
    expect_refused "n3 unset" "the pigeonBase of the current branch is unset"
    for value in main refs/heads/main HEAD "${good:0:12}" "${good:0:39}" "${good}0" "$(tr a-f A-F <<<"$good")" ''; do
        g config branch.card.pigeonBase "$value"
        group_select "$LIST"
        expect_refused "n3 malformed $(printf '%q' "$value")" "not one full commit id"
    done
    g config branch.card.pigeonBase "$good"
    g config --add branch.card.pigeonBase "$good"
    group_select "$LIST"
    expect_refused "n3 set twice" "not one full commit id"
    g config --unset-all branch.card.pigeonBase
    g config branch.card.pigeonBase 0000000000000000000000000000000000000000
    group_select "$LIST"
    expect_refused "n3 no such commit" "the base is not a commit of this repository"
    # A commit of another line of history is no ancestor of HEAD: its diff would count that line as the card's.
    g config branch.card.pigeonBase "$other"
    group_select "$LIST"
    expect_refused "n3 not an ancestor" "the base is not an ancestor of HEAD"
    g config branch.card.pigeonBase "$good"
    g checkout -q --detach
    group_select "$LIST"
    expect_refused "n3 detached HEAD" "HEAD is detached"
}

case_n4_an_index_flag_a_gitlink_or_an_ignored_source_file_refuses_the_tree() {
    write_list sdk crates/sdk/
    new_repo
    printf 'more\n' >>"$REPO/crates/sdk/src/a.rs"
    g update-index --assume-unchanged crates/net/src/a.rs
    group_select "$LIST"
    expect_refused "n4 assume-unchanged" "assume-unchanged, skip-worktree or unmerged"
    new_repo
    printf 'more\n' >>"$REPO/crates/sdk/src/a.rs"
    g update-index --skip-worktree crates/net/src/a.rs
    group_select "$LIST"
    expect_refused "n4 skip-worktree" "assume-unchanged, skip-worktree or unmerged"
    new_repo
    g update-index --add --cacheinfo "160000,$(g rev-parse HEAD),crates/sdk/vendor"
    g commit -q -m "a gitlink inside the card paths"
    printf 'more\n' >>"$REPO/crates/sdk/src/a.rs"
    group_select "$LIST"
    expect_refused "n4 gitlink beside an edit (git diff does not list an unpopulated gitlink)" "a gitlink sits in the index"
    new_repo
    mkdir -p "$REPO/crates/sdk/src/internal"
    printf 'fn hidden() {}\n' >"$REPO/crates/sdk/src/internal/a.rs"
    printf 'more\n' >>"$REPO/crates/sdk/src/a.rs"
    group_select "$LIST"
    expect_refused "n4 ignored source file" "an ignored file or folder sits in crates, apps or tools/guards"
}

case_n5_an_empty_diff_refuses_the_tree() {
    write_list sdk crates/sdk/
    new_repo
    group_select "$LIST"
    expect_refused "n5 empty diff" "the changed set is empty"
    printf 'more\n' >>"$REPO/crates/sdk/src/a.rs"
    g checkout -q -- crates/sdk/src/a.rs
    group_select "$LIST"
    expect_refused "n5 empty diff after a revert" "the changed set is empty"
}

# group_classes <path>...: the group-run table over the paths. Sets GCLASS to one line of the union.
group_classes() {
    GS_PATHS=("$@")
    gs_group_select
    GCLASS="packages=${GS_GROUP_PACKAGES[*]+${GS_GROUP_PACKAGES[*]}} docs-only=$GS_GROUP_DOCS_ONLY every=$GS_GROUP_EVERY guards=$GS_GROUP_GUARDS shell=$GS_GROUP_SHELL fuzz=$GS_GROUP_FUZZ cross-ns=$GS_GROUP_CROSS_NS"
}
expect_classes() { # <expected line> <path>...
    local expected=$1
    shift
    group_classes "$@"
    [[ $GCLASS == "$expected" ]] || fail "n6 $(printf '%q ' "$@"): got '$GCLASS', want '$expected'"
}
# The kinds of file under e2e/ that only the host step and the stages of every run read, one path each, and paths near them that are none.
LIGHT_E2E=(e2e/README.md e2e/flows.yaml e2e/flows/f01_x/run.sh e2e/harness/run.sh e2e/harness/derive_oracle.py)
OTHER_E2E=(e2e/cli/Dockerfile e2e/compose.yml e2e/.gitignore e2e/tcpdump/capture.sh e2e/flows/f09_x/tool.Dockerfile e2e/flows/f01_x/a.yaml
    e2e/flows/f01_x/deep/a.sh e2e/flows/a.sh e2e/flows/.cargo/a.sh e2e/harness/deep/a.sh e2e/harness/other.py e2e/README.md.bak e2e/newkind/a.sh)
case_n6_the_group_run_table_classes_each_path() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local path document="packages= docs-only=1 every=0 guards=0 shell=0 fuzz=0 cross-ns=0"
    local everything="packages= docs-only=0 every=1 guards=1 shell=1 fuzz=1 cross-ns=1"
    for path in docs/a.md README.md internal/a.md design/a.html planning/a.yaml LICENSES/MIT.txt \
        docs/adr/0008-keystore-second-factor.md docs/architecture/v1-design.md; do
        expect_classes "$document" "$path"
    done
    expect_classes "$document" docs/a.md docs/guide/cli.md README.md
    expect_classes "packages= docs-only=1 every=0 guards=0 shell=1 fuzz=0 cross-ns=0" docs/a.sh
    # A build shape in a doc folder selects everything.
    for path in docs/x/Cargo.toml docs/x/build.rs docs/x/.gitignore docs/x/clippy.toml docs/x/.clippy.toml \
        docs/.cargo/config.toml docs/rust-toolchain.toml internal/x/Cargo.toml; do
        expect_classes "$everything" "$path"
    done
    # The frozen vectors are test inputs of pigeon-crypto.
    expect_classes "packages=pigeon-crypto docs-only=0 every=0 guards=0 shell=0 fuzz=0 cross-ns=0" docs/adr/vectors/x.json
    expect_classes "packages=pigeon-crypto docs-only=0 every=0 guards=0 shell=0 fuzz=0 cross-ns=0" docs/adr/vectors/x.json docs/a.md
    # planted.txt is read by pigeon-crypto tests and guard tool tests only, so it selects the package and the families of `guards-card`.
    expect_classes "packages=pigeon-crypto docs-only=0 every=0 guards=0 shell=1 fuzz=0 cross-ns=0" tools/guards/fixtures/clippy-bans/planted.txt
    expect_classes "packages= docs-only=0 every=0 guards=1 shell=1 fuzz=0 cross-ns=0" tools/guards/src/lib.rs
    # deny.toml: the package whose closure runs `product` (the notices check) and the full guards. The two workflow files are documents
    # (reuse reads them); every other spelling near these exact paths selects everything.
    expect_classes "packages=pigeon-cli docs-only=0 every=0 guards=1 shell=0 fuzz=0 cross-ns=0" deny.toml
    # The unreadable and build-shape checks win first: none of the exact rows above may be a build shape.
    for path in tools/guards/fixtures/clippy-bans/planted.txt deny.toml; do
        ! gs_is_build_shape "$path" || fail "n6 $path: an exact row overrides a build shape"
    done
    for path in .github/workflows/pages.yml .github/workflows/probe.yml; do expect_classes "$document" "$path"; done
    for path in .github/workflows/other.yml deny.toml.bak deny.toml/x; do expect_classes "$everything" "$path"; done
    # A *.md is a document only at the root and in the doc folders.
    expect_classes "packages=pigeon-sdk docs-only=0 every=0 guards=0 shell=0 fuzz=0 cross-ns=0" crates/sdk/README.md
    expect_classes "packages= docs-only=0 every=0 guards=1 shell=1 fuzz=0 cross-ns=0" tools/guards/fixtures/a/README.md
    expect_classes "packages= docs-only=0 every=0 guards=1 shell=1 fuzz=0 cross-ns=0" tools/flows/fixtures/a.md
    # The light kinds of e2e/ select shellcheck and the host step (case n11), and in the family table the scan only; the oracle script also
    # selects the crate whose test runs it. Any other path selects everything in both tables.
    for path in "${LIGHT_E2E[@]:0:4}"; do expect_classes "packages= docs-only=0 every=0 guards=0 shell=1 fuzz=0 cross-ns=0" "$path"; done
    expect_classes "packages=pigeon-libp2p-client docs-only=0 every=0 guards=0 shell=1 fuzz=0 cross-ns=0" "${LIGHT_E2E[@]}"
    [[ $GS_GROUP_CRYPTO_UI -eq 0 ]] || fail "n6: a light kind of e2e/ selects the compile-fail run"
    for path in "${LIGHT_E2E[@]}"; do expect_row "$path" scan; done
    for path in "${OTHER_E2E[@]}"; do expect_classes "$everything" "$path"; expect_row "$path" every; done
    expect_classes "$everything" .github/a.md
    # A guard input in a doc folder is no document: ADR 0004 is read by the guard tool's own
    # tests (adr_graph), so its group takes the no-crate branch, whose guards-card runs the self-tests.
    expect_classes "packages= docs-only=0 every=0 guards=0 shell=0 fuzz=0 cross-ns=0" docs/adr/0004-crate-graph.md
    expect_classes "packages= docs-only=0 every=0 guards=0 shell=0 fuzz=0 cross-ns=0" docs/a.md docs/adr/0004-crate-graph.md
    expect_classes "$document" docs/guide/cli.md
    # fuzz keeps its own row: no document.
    expect_classes "packages= docs-only=0 every=0 guards=0 shell=0 fuzz=1 cross-ns=0" fuzz/x
    expect_classes "packages= docs-only=0 every=0 guards=0 shell=0 fuzz=1 cross-ns=0" fuzz/x docs/a.md
    # A document beside a crate is no documents-only diff; an empty set never is one.
    expect_classes "packages=pigeon-sdk docs-only=0 every=0 guards=0 shell=0 fuzz=0 cross-ns=0" docs/a.md crates/sdk/src/a.rs
    expect_classes "packages= docs-only=0 every=0 guards=0 shell=0 fuzz=0 cross-ns=0"
    # Rows kept from the table the recipe held before.
    expect_classes "$everything" tools/dev/a.sh
    expect_classes "$everything" justfile
    expect_classes "$everything" Cargo.lock
    expect_classes "$everything" docs/
    expect_classes "packages=pigeon-platform docs-only=0 every=0 guards=0 shell=0 fuzz=1 cross-ns=1" crates/platform/src/keystore/secret_service.rs
    expect_classes "packages=pigeon-sdk docs-only=0 every=0 guards=0 shell=0 fuzz=1 cross-ns=1" crates/sdk/Cargo.toml
    group_classes tools/dev/Dockerfile
    [[ $GS_GROUP_DOCKERFILE -eq 1 ]] || fail "n6 tools/dev/Dockerfile: no DOCKERFILE-CARD"
    group_classes docs/a.md
    [[ $GS_GROUP_DOCKERFILE -eq 0 ]] || fail "n6 docs/a.md: DOCKERFILE-CARD"
}

# The stage fuzz-check (docs/security/fuzzing.md): one union trigger for the three targets. Each path
# of the first list must select it, each of the second must not, a mixed set must, and the first trigger is named.
case_n9_the_fuzz_stage_follows_the_harness_the_platform_the_manifests_and_every_unknown_path() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local path
    for path in fuzz/fuzz_targets/canary.rs fuzz/src/frame.rs fuzz/tests/reply.rs fuzz/Cargo.lock fuzz/deny.toml \
        crates/platform/src/keystore.rs crates/platform/src/lib.rs crates/platform/Cargo.toml crates/platform/build.rs \
        crates/secret-bus/src/bus.rs crates/sdk/Cargo.toml apps/client/Cargo.toml \
        crates/sdk/build.rs crates/sdk/rust-toolchain.toml crates/sdk/clippy.toml crates/sdk/.cargo/config.toml \
        Cargo.lock Cargo.toml rust-toolchain.toml .cargo/config.toml tools/dev/fuzz/check.sh tools/dev/Dockerfile foo/bar a//b; do
        group_classes "$path"
        [[ $GS_GROUP_FUZZ -eq 1 ]] || fail "n9 $path: fuzz-check is not selected"
    done
    for path in crates/crypto/src/lib.rs crates/core/src/lib.rs crates/node/src/main.rs docs/security/fuzzing.md \
        tools/guards/src/main.rs crates/secret-bus-x/src/lib.rs; do
        group_classes "$path"
        [[ $GS_GROUP_FUZZ -eq 0 ]] || fail "n9 $path: fuzz-check is selected"
    done
    group_classes crates/core/src/lib.rs crates/platform/src/lib.rs
    [[ $GS_GROUP_FUZZ -eq 1 ]] || fail "n9: a core path beside a platform path does not select fuzz-check"
    [[ $GS_GROUP_FUZZ_PATH == crates/platform/src/lib.rs ]] || fail "n9: the first trigger is '$GS_GROUP_FUZZ_PATH'"
    group_classes crates/core/src/lib.rs
    [[ -z $GS_GROUP_FUZZ_PATH ]] || fail "n9: a diff with no trigger names '$GS_GROUP_FUZZ_PATH'"
    group_classes 'fuzz/a b'
    [[ $GS_GROUP_FUZZ_PATH == 'fuzz/a\ b' ]] || fail "n9: the trigger path is not printed with %q: '$GS_GROUP_FUZZ_PATH'"
}

# fake_cargo_tree <tree>: a copy of the justfile with a planted groups check and a fake cargo that logs each call (its
# arguments joined by the unit separator, one call per line) and lists one test per row, none for the row equal to
# FAKE_CARGO_EMPTY_ROW. `cargo tree` prints the text of FAKE_CARGO_TREE (the dependents of a crate, one `name version (path)` per line).
fake_cargo_tree() {
    local tree=$1
    rm -rf "$tree"
    mkdir -p "$tree/tools/dev" "$tree/bin" "$tree/target"
    cp "$JUSTFILE_UNDER_TEST" "$tree/justfile"
    printf 'pass\n' >"$tree/tools/dev/nextest-groups-check.py"
    # The thread table and its script are the real ones: card-test passes --test-threads from them.
    cp "$root/tools/dev/nextest-threads.sh" "$root/tools/dev/nextest-threads.conf" "$tree/tools/dev/"
    cat >"$tree/bin/cargo" <<'SH'
#!/usr/bin/env bash
(IFS=$'\x1f'; printf '%s\n' "$*") >>"$FAKE_CARGO_LOG"
expression=
previous=
for argument in "$@"; do
    if [[ $previous == -E ]]; then expression=$argument; fi
    previous=$argument
done
case "$1 ${2:-}" in
    'nextest run') if [[ $* == *dioxus-desktop* ]]; then exit "${FAKE_CARGO_COPY:-0}"; fi ;;
    'nextest list') if [[ $expression != "${FAKE_CARGO_EMPTY_ROW:-}" ]]; then echo "pigeon-x x::a_test"; fi ;;
    'build -'*) mkdir -p "$CARGO_TARGET_DIR/debug" && : >"$CARGO_TARGET_DIR/debug/pigeon-node" ;;
    'tree --locked') printf '%s\n' "${FAKE_CARGO_TREE:-}" ;;
esac
exit 0
SH
    chmod +x "$tree/bin/cargo"
}
# run_fake_recipe <tree> <recipe and arguments...>: runs the recipe of the copied justfile with the fake cargo. Sets OUT
# and RC; the calls are in <tree>/cargo.log.
run_fake_recipe() {
    local tree=$1
    shift
    : >"$tree/cargo.log"
    RC=0
    OUT=$(PATH="$tree/bin:$PATH" FAKE_CARGO_LOG=$tree/cargo.log CARGO_TARGET_DIR=$tree/target \
        just --justfile "$tree/justfile" --working-directory "$tree" "$@" 2>&1) || RC=$?
}
# expect_rows_listed_then_run <label> <tree> <rows> <flags> <run expression> [<run flags>]: one list per row under the flags, in the
# order of the rows, then exactly one run whose expression is the given one, and exit 0. The run flags are the list flags unless
# the sixth word says otherwise (the card-tier test run adds `--test-threads <n>` before `--workspace`).
expect_rows_listed_then_run() {
    local label=$1 tree=$2 rows=$3 flags=$4 expression=$5 run_flags=${6:-$4} row lists runs separated run_separated
    local -a list want=()
    separated=${flags// /$'\x1f'} run_separated=${run_flags// /$'\x1f'}
    IFS=';' read -r -a list <<<"$rows"
    for row in "${list[@]}"; do
        want+=("nextest"$'\x1f'"list"$'\x1f'"--locked"$'\x1f'"$separated"$'\x1f'"--message-format"$'\x1f'"oneline"$'\x1f'"-E"$'\x1f'"$row")
    done
    lists=$(grep "^nextest"$'\x1f'"list"$'\x1f' "$tree/cargo.log" || true)
    [[ $lists == "$(printf '%s\n' "${want[@]}")" ]] || fail "$label: the lists are not one per row under '$flags':
${lists//$'\x1f'/ }"
    runs=$(grep "^nextest"$'\x1f'"run"$'\x1f' "$tree/cargo.log" || true)
    [[ $(grep -c . <<<"$runs") -eq 1 ]] || fail "$label: want one nextest run, got: ${runs//$'\x1f'/ }"
    [[ $runs == "nextest"$'\x1f'"run"$'\x1f'"--locked"$'\x1f'"$run_separated"$'\x1f'* ]] || fail "$label: the run flags are not '$run_flags': ${runs//$'\x1f'/ }"
    [[ $runs == *$'\x1f'"-E"$'\x1f'"$expression" ]] || fail "$label: the run expression is not '$expression': ${runs//$'\x1f'/ }"
    [[ $RC -eq 0 ]] || fail "$label: exit $RC: $OUT"
}
# expect_red_before_the_run <label> <tree>: the recipe failed and ran no test.
expect_red_before_the_run() {
    [[ $RC -ne 0 ]] || fail "$1: passed"
    grep -q "^nextest"$'\x1f'"run"$'\x1f' "$2/cargo.log" && fail "$1: ran the tests"
    return 0
}
case_n7_a_reader_row_that_lists_no_test_turns_its_stage_red() {
    local tree=$work/fake-cargo doc_rows always_rows always_on packages row flags list
    fake_cargo_tree "$tree"
    doc_rows=$(just --justfile "$tree/justfile" --evaluate card_doc_readers)
    always_rows=$(just --justfile "$tree/justfile" --evaluate card_always_on_rows)
    always_on=$(just --justfile "$tree/justfile" --evaluate card_always_on)
    packages=$(just --justfile "$tree/justfile" --evaluate card_doc_reader_packages)
    [[ $packages == "pigeon-proto pigeon-cli pigeon-node pigeon-crypto" ]] || fail "n7: the doc-reader packages are '$packages'"
    flags=$(sed -E 's/([^ ]+)/-p \1/g' <<<"$packages")
    IFS=';' read -r -a list <<<"$doc_rows"
    [[ ${#list[@]} -eq 6 ]] || fail "n7: want the six rows R1 to R6, got ${#list[@]}"
    # R3 and R6 join the always-on union with the other readers; the union is the rows joined by |.
    for row in "${list[@]}"; do
        [[ ";$always_rows;" == *";$row;"* ]] || fail "n7: the doc-reader row $row is not an always-on row"
    done
    [[ $always_on == "${always_rows//;/ | }" ]] || fail "n7: card_always_on is not the union of card_always_on_rows"
    # card-doc-readers: each row listed under the -p flags, then the union; never --workspace, never the node build.
    run_fake_recipe "$tree" card-doc-readers
    expect_rows_listed_then_run "n7 control: card-doc-readers" "$tree" "$doc_rows" "$flags" "${doc_rows//;/ | }"
    grep -qE -- "--workspace|^build"$'\x1f' "$tree/cargo.log" && fail "n7: card-doc-readers called cargo with --workspace or built the node"
    for row in "${list[@]}"; do
        FAKE_CARGO_EMPTY_ROW=$row run_fake_recipe "$tree" card-doc-readers
        expect_red_before_the_run "n7: card-doc-readers with the row $row empty" "$tree"
        grep -qF "the row lists no test (renamed or moved?): $row" <<<"$OUT" || fail "n7: the empty row $row is not named: $OUT"
    done
    # card-always-on and card-test: the same per-row check over the always-on rows, under --workspace.
    run_fake_recipe "$tree" card-always-on
    expect_rows_listed_then_run "n7 control: card-always-on" "$tree" "$always_rows" "--workspace" "$always_on"
    run_fake_recipe "$tree" card-test package pigeon-sdk pigeon-cli
    expect_rows_listed_then_run "n7 control: card-test" "$tree" "$always_rows" "--workspace" "package(pigeon-sdk) | package(pigeon-cli) | $always_on" "--test-threads 16 --workspace"
    run_fake_recipe "$tree" card-test rdeps pigeon-sdk
    expect_rows_listed_then_run "n7: card-test rdeps" "$tree" "$always_rows" "--workspace" "rdeps(pigeon-sdk) | $always_on" "--test-threads 16 --workspace"
    # With the client, the patched copy runs first: its failed test stays red under a green workspace run, a failed build stops there.
    for row in 100:2 101:1; do
        FAKE_CARGO_COPY=${row%:*} run_fake_recipe "$tree" card-test rdeps pigeon-client
        [[ $RC:$(grep -c '^nextest.run' "$tree/cargo.log") == "$row" && $(grep -m1 '^nextest.run' "$tree/cargo.log") == *"-p"$'\x1f'"dioxus-desktop"$'\x1f'"--lib" ]] || fail "n7: the copy with exit ${row%:*}: exit $RC: $OUT"
    done
    IFS=';' read -r -a list <<<"$always_rows"
    for row in "${list[@]}"; do
        FAKE_CARGO_EMPTY_ROW=$row run_fake_recipe "$tree" card-always-on
        expect_red_before_the_run "n7: card-always-on with the row $row empty" "$tree"
    done
    FAKE_CARGO_EMPTY_ROW=${list[0]} run_fake_recipe "$tree" card-test package pigeon-sdk
    expect_red_before_the_run "n7: card-test with the row ${list[0]} empty" "$tree"
}

case_n8_guards_card_reads_the_card_base_never_main() {
    # main far behind: the card branch carries commits that main lacks, and pigeonBase is HEAD (a refreshed tree). A
    # merge base with main would count the crypto commit (every family); the card base counts only the docs edit.
    new_repo
    local other
    other=$(other_commit)
    printf 'more\n' >>"$REPO/crates/crypto/src/a.rs"
    g commit -q -am "crypto, on the milestone branch only"
    printf 'more\n' >>"$REPO/crates/net/src/a.rs"
    g commit -q -am "net, on the milestone branch only"
    g config branch.card.pigeonBase "$(g rev-parse HEAD)"
    printf 'more\n' >>"$REPO/docs/a.md"
    run_selector
    expect_families "n8 main far behind, pigeonBase at HEAD" "scan"
    grep -q "^guards-card: base $(g rev-parse HEAD), changed 1$" <<<"$OUT" || fail "n8: the base is not pigeonBase: $OUT"
    # Unset, malformed, not an ancestor, detached HEAD: every family.
    g config --unset branch.card.pigeonBase
    run_selector
    expect_every "n8 pigeonBase unset"
    g config branch.card.pigeonBase main
    run_selector
    expect_every "n8 pigeonBase malformed"
    g config branch.card.pigeonBase "$other"
    run_selector
    expect_every "n8 pigeonBase not an ancestor"
    g config branch.card.pigeonBase "$(g rev-parse HEAD)"
    g checkout -q --detach
    run_selector
    expect_every "n8 detached HEAD"
}

# The secret-type compile-fail run (`pigeon-crypto` binary `secret_types_ui`): the paths that
# make `ci-crate-review` add it (crypto-ui=1) and the ones that do not, a mixed set, the first trigger printed with %q, then
# the expression of `card-test` under the fake cargo: `rdeps-crypto-ui` adds the row to `rdeps()`, `rdeps` does not.
case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local path tree=$work/fake-cargo-ui always_rows always_on ui_row runs
    for path in crates/crypto/src/factor.rs crates/crypto/tests/ui/fail/seed_debug.stderr \
        crates/crypto/tests/ui/fail/seed_debug.stderr.license crates/crypto/tests/secret_types_ui.rs crates/crypto/Cargo.toml \
        crates/crypto/build.rs crates/crypto/clippy.toml crates/crypto/examples/a.rs crates/platform/src/keystore.rs \
        crates/keys/src/lib.rs crates/keys/tests/ui/fail/x.rs crates/crypto-base/src/lib.rs crates/crypto-primitives/src/lib.rs crates/fsio/src/lib.rs crates/secret-bus/src/lib.rs \
        crates/proto/src/lib.rs crates/win32/src/lib.rs crates/core/Cargo.toml apps/client/Cargo.toml crates/sdk/build.rs \
        crates/core/.cargo/config.toml docs/adr/vectors/x.json docs/x/Cargo.toml Cargo.lock Cargo.toml rust-toolchain.toml \
        clippy.toml .cargo/config.toml .gitignore .config/nextest.toml justfile tools/dev/Dockerfile tools/dev/a.sh foo/bar a//b; do
        group_classes "$path"
        [[ $GS_GROUP_CRYPTO_UI -eq 1 ]] || fail "n10 $path: crypto-ui is not selected"
    done
    for path in crates/core/src/lib.rs crates/net/src/lib.rs crates/image/src/lib.rs crates/node/tests/ui/x.rs \
        crates/sdk/src/lib.rs crates/store/src/lib.rs crates/sqlcipher/src/lib.rs docs/guide/cli.md docs/adr/0008-keystore-second-factor.md \
        fuzz/src/lib.rs fuzz/Cargo.toml tools/guards/Cargo.toml tools/guards/src/main.rs; do
        group_classes "$path"
        [[ $GS_GROUP_CRYPTO_UI -eq 0 ]] || fail "n10 $path: crypto-ui is selected"
    done
    group_classes crates/core/src/lib.rs crates/core/Cargo.toml
    [[ $GS_GROUP_CRYPTO_UI -eq 1 ]] || fail "n10: a core source beside the core manifest does not select crypto-ui"
    [[ $GS_GROUP_CRYPTO_UI_PATH == crates/core/Cargo.toml ]] || fail "n10: the first trigger is '$GS_GROUP_CRYPTO_UI_PATH'"
    group_classes crates/core/src/lib.rs
    [[ -z $GS_GROUP_CRYPTO_UI_PATH ]] || fail "n10: a diff with no trigger names '$GS_GROUP_CRYPTO_UI_PATH'"
    group_classes 'crates/crypto/a b'
    [[ $GS_GROUP_CRYPTO_UI_PATH == 'crates/crypto/a\ b' ]] || fail "n10: the trigger path is not printed with %q: '$GS_GROUP_CRYPTO_UI_PATH'"
    # The expression: the row is added to rdeps(<given>) with the review flags, and only for rdeps-crypto-ui.
    fake_cargo_tree "$tree"
    always_rows=$(just --justfile "$tree/justfile" --evaluate card_always_on_rows)
    always_on=$(just --justfile "$tree/justfile" --evaluate card_always_on)
    ui_row=$(just --justfile "$tree/justfile" --evaluate card_crypto_ui)
    [[ $ui_row == "(package(pigeon-crypto) & binary(secret_types_ui))" ]] || fail "n10: card_crypto_ui is '$ui_row'"
    run_fake_recipe "$tree" card-test rdeps-crypto-ui pigeon-core
    expect_rows_listed_then_run "n10: card-test rdeps-crypto-ui" "$tree" "$always_rows;$ui_row" "--workspace" \
        "rdeps(pigeon-core) | $always_on | $ui_row" "--test-threads 16 --workspace"
    runs=$(grep "^nextest"$'\x1f'"run"$'\x1f' "$tree/cargo.log" || true)
    [[ $runs == *$'\x1f'--no-fail-fast$'\x1f'--no-tests=fail$'\x1f'* ]] || fail "n10: rdeps-crypto-ui lacks the review flags: ${runs//$'\x1f'/ }"
    run_fake_recipe "$tree" card-test rdeps pigeon-core
    expect_rows_listed_then_run "n10: card-test rdeps" "$tree" "$always_rows" "--workspace" "rdeps(pigeon-core) | $always_on" "--test-threads 16 --workspace"
    grep -q secret_types_ui "$tree/cargo.log" && fail "n10: card-test rdeps pigeon-core names secret_types_ui"
    # A renamed binary lists no test: the added row is listed first, so the stage is red before the run.
    FAKE_CARGO_EMPTY_ROW=$ui_row run_fake_recipe "$tree" card-test rdeps-crypto-ui pigeon-core
    expect_red_before_the_run "n10: card-test rdeps-crypto-ui with the row $ui_row empty" "$tree"
    grep -qF "the row lists no test (renamed or moved?): $ui_row" <<<"$OUT" || fail "n10: the empty row $ui_row is not named: $OUT"
    return 0
}

# The e2e host step: the parse of the `cargo tree` text that gives the closure, the
# paths that select the host step (e2e=1) and the ones that do not, with the closure given, unknown and grown; the union,
# the first path printed with %q, the member count, and the rule that a select-everything path alone selects it.
e2e_tree_text() { # the lines `cargo tree --prefix none --format {p}` prints for the closure of the three drivers: a registry
    # line, a git line, a path dependency that is no member (vendor/yamux), a repeated member and a proc-macro line included
    printf '%s\n' \
        'pigeon-node v0.0.0 (/w/crates/node)' 'pigeon-proto v0.0.0 (/w/crates/proto)' 'pigeon-crypto v0.0.0 (/w/crates/crypto)' \
        'pigeon-crypto v0.0.0 (/w/crates/crypto) (*)' 'pigeon-store v0.0.0 (/w/crates/store)' 'pigeon-net v0.0.0 (/w/crates/net)' \
        'pigeon-core v0.0.0 (/w/crates/core)' 'pigeon-platform v0.0.0 (/w/crates/platform)' 'pigeon-image v0.0.0 (/w/crates/image)' \
        'pigeon-sdk v0.0.0 (/w/crates/sdk)' 'pigeon-libp2p-client v0.0.0 (/w/crates/libp2p-client)' 'pigeon-cli v0.0.0 (/w/crates/cli)' 'pigeon-win32 v0.0.0 (/w/crates/win32)' \
        'yamux v0.14.1 (/w/vendor/yamux)' 'serde v1.0.228 (*)' 'serde_derive v1.0.228 (proc-macro)' \
        'libsignal-core v0.1.0 (https://github.com/signalapp/libsignal?rev=b2a5c30f#b2a5c30f)' 'pigeon-sdk-node v1.0.0' 'pigeon-client v1.0.0 (*)'
}
e2e_closure_from() { gs_e2e_parse_tree <<<"$1"; }
e2e_client_from() { gs_e2e_parse_client_tree <<<"$1"; }
e2e_closure_text() { # the shipped closure and the closure of `pigeon-client`, which holds apps/client and shares the rest with the shipped one
    e2e_closure_from "$(e2e_tree_text)"
    e2e_client_from $'pigeon-client v1.0.0 (/w/apps/client)\npigeon-sdk v0.0.0 (/w/crates/sdk)\npigeon-core v0.0.0 (/w/crates/core)\nserde v1.0.228 (*)'
}
expect_e2e() { # <expected 0|1> <path>...: the union over the given paths, through gs_group_path_class and gs_group_select
    local expected=$1
    shift
    group_classes "$@"
    [[ $GS_GROUP_E2E -eq $expected ]] || fail "n11 $(printf '%q ' "$@"): e2e=$GS_GROUP_E2E, expected $expected"
}
expect_e2e_pure() { # <expected 0|1> <path>: gs_e2e_for_path alone
    local expected=$1 outside=0
    gs_e2e_for_path "$2" || outside=1
    [[ $outside -ne $expected ]] || fail "n11 pure $(printf '%q' "$2"): e2e=$((1 - outside)), expected $expected"
}
case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local path members text
    # The parse: members are the lines with a workspace path, nothing else, and the closure is known only with node and cli.
    e2e_closure_text
    members="${GS_E2E_CLOSURE[*]}"
    [[ $members == "crates/node crates/proto crates/crypto crates/store crates/net crates/core crates/platform crates/image crates/sdk crates/libp2p-client crates/cli crates/win32" ]] \
        || fail "n11 parse: the members are '$members'"
    [[ $GS_E2E_CLOSURE_KNOWN -eq 1 ]] || fail "n11 parse: the closure with node and cli is not known"
    for path in crates/sdk-node crates/client apps/client vendor/yamux yamux serde pigeon-sdk-node pigeon-client; do
        [[ " $members " != *" $path "* ]] || fail "n11 parse: $path is a member (a registry, git or vendor line)"
    done
    e2e_closure_from $'pigeon-node v0.0.0 (/w/crates/node)\npigeon-cli v0.0.0 (/w/crates/cli)\npigeon-sdk-node v0.0.0 (/w/crates/sdk-node)\npigeon-client v0.0.0 (/w/apps/client) (proc-macro)'
    [[ ${GS_E2E_CLOSURE[*]} == "crates/node crates/cli crates/sdk-node apps/client" && $GS_E2E_CLOSURE_KNOWN -eq 1 ]] || fail "n11 parse: a path-qualified pigeon line is a member: '${GS_E2E_CLOSURE[*]}'"
    e2e_closure_from $'pigeon-node v0.0.0 (/w/crates/node)\npigeon-cli v0.0.0 (/w/crates/cli)\npigeon-yam v0.1.0 (/w/vendor/yam)'
    [[ ${GS_E2E_CLOSURE[*]} == "crates/node crates/cli" && $GS_E2E_CLOSURE_KNOWN -eq 1 ]] || fail "n11 parse: a vendor path is a member: '${GS_E2E_CLOSURE[*]}'"
    # A workspace path whose name is not pigeon-<dir>, or whose dir is outside [a-z0-9-], is malformed: the closure is unknown.
    for text in 'pigeon-evil v0.0.0 (/w/crates/core)' 'app-gui v0.0.0 (/w/apps/client)' 'pigeon-Bad v0.0.0 (/w/crates/Bad)' \
        'pigeon-a_b v0.0.0 (/w/crates/a_b)' 'pigeon-core v0.0.0 (/w/crates/core) (proc-macro)'$'\n''pigeon-x.y v0.0.0 (/w/crates/x.y)'; do
        e2e_closure_from $'pigeon-node v0.0.0 (/w/crates/node)\npigeon-cli v0.0.0 (/w/crates/cli)\n'"$text"
        [[ $GS_E2E_CLOSURE_KNOWN -eq 0 ]] || fail "n11 parse: the malformed line $(printf '%q' "$text") leaves the closure known"
        expect_e2e_pure 1 crates/sdk-node/src/lib.rs
    done
    for text in '' $'error: could not find `Cargo.toml`' $'pigeon-node v0.0.0 (/w/crates/node)\npigeon-core v0.0.0 (/w/crates/core)' \
        $'pigeon-cli v0.0.0 (/w/crates/cli)\npigeon-core v0.0.0 (/w/crates/core)' $'pigeon-node v0.0.0\npigeon-cli v0.0.0' \
        $'pigeon-node v0.0.0 (/w/vendor/node)\npigeon-cli v0.0.0 (/w/vendor/cli)'; do
        e2e_closure_from "$text"
        [[ $GS_E2E_CLOSURE_KNOWN -eq 0 ]] || fail "n11 parse: the text $(printf '%q' "$text") gives a known closure"
    done
    # The closure of `pigeon-client` is known only with apps/client and no malformed line; unknown, a member the shipped closure does not hold is in.
    e2e_closure_from "$(e2e_tree_text)"
    for text in '' $'pigeon-core v0.0.0 (/w/crates/core)' $'pigeon-client v1.0.0 (/w/apps/client)\npigeon-evil v0.0.0 (/w/crates/core)'; do
        e2e_client_from "$text"
        [[ ${#GS_E2E_CLIENT[@]} -eq 0 ]] || fail "n11 client parse: the text $(printf '%q' "$text") gives a known closure"
        expect_e2e_pure 1 apps/client/src/main.rs
    done
    # The paths of the holder, with the closure known: every one selects the host step.
    e2e_closure_text
    for path in crates/node/src/main.rs crates/cli/src/create.rs crates/libp2p-client/examples/f09_conflicting_identity.rs crates/libp2p-client/tests/f06_link_device.rs \
        crates/core/src/padding.rs crates/store/src/key_files.rs crates/crypto/tests/vectors/ml_dsa_87/openssl_frozen.txt crates/image/src/lib.rs \
        crates/net/src/lib.rs crates/proto/src/lib.rs crates/platform/src/keystore.rs crates/win32/src/lib.rs crates/sdk-node/Cargo.toml \
        crates/sdk-node/build.rs apps/client/Cargo.toml Cargo.lock Cargo.toml rust-toolchain.toml clippy.toml .cargo/config.toml Dockerfile \
        .dockerignore vendor/yamux/src/lib.rs "${OTHER_E2E[@]}" \
        "${LIGHT_E2E[@]}" tools/dev/secret-service/control.py tools/dev/product-artifact-check.sh tools/dev/guards-select.sh justfile \
        .config/nextest.toml .github/workflows/other.yml deny.toml.bak foo/bar a//b crates/ghost/src/lib.rs crates/sdk-node README.md.d/x docs/x/Cargo.toml \
        .gitignore crates/core/.cargo/config.toml; do
        expect_e2e 1 "$path"
        expect_e2e_pure 1 "$path"
        [[ $GS_GROUP_E2E_PATH == "$(printf '%q' "$path")" ]] || fail "n11 $path: the first trigger is '$GS_GROUP_E2E_PATH'"
    done
    # An unreadable path is in whatever its first component says (the dot components must not be read as a document or a workspace).
    for path in docs/../crates/node/src/main.rs tools/../crates/node/src/main.rs fuzz/../crates/node/src/main.rs docs/./a.md /docs/a.md docs/a.md/; do
        expect_e2e_pure 1 "$path"
    done
    # Out: workspaces of their own, documents, and a workspace member that the closure does not hold (a source file of it only).
    for path in crates/sdk-node/src/lib.rs apps/client/src/main.rs docs/guide/cli.md docs/adr/0004-crate-graph.md docs/adr/vectors/x.json \
        internal/gates/M1.3.md design/tokens.json planning/tasks.yaml LICENSES/AGPL-3.0-only.txt CONTRIBUTING.md README.md \
        deny.toml .github/workflows/pages.yml .github/workflows/probe.yml tools/guards/src/main.rs tools/guards/Cargo.toml tools/flows/check_flows.py tools/refactor/loc.py fuzz/src/lib.rs fuzz/Cargo.toml; do
        expect_e2e 0 "$path"
        expect_e2e_pure 0 "$path"
        [[ -z $GS_GROUP_E2E_PATH ]] || fail "n11 $path: a diff with no trigger names '$GS_GROUP_E2E_PATH'"
    done
    # A union takes any one trigger; the first one is printed, with %q.
    expect_e2e 1 crates/sdk-node/src/lib.rs crates/core/src/lib.rs
    [[ $GS_GROUP_E2E_PATH == crates/core/src/lib.rs ]] || fail "n11: the first trigger is '$GS_GROUP_E2E_PATH'"
    expect_e2e 1 docs/guide/cli.md 'crates/core/a b'
    [[ $GS_GROUP_E2E_PATH == 'crates/core/a\ b' ]] || fail "n11: the trigger path is not printed with %q: '$GS_GROUP_E2E_PATH'"
    [[ $GS_GROUP_E2E_MEMBERS -eq 12 ]] || fail "n11: the member count is '$GS_GROUP_E2E_MEMBERS', want 12"
    # The closure is read on each run: a member that joins it (here sdk-node) selects its own sources, with no list to edit.
    e2e_closure_from "$(e2e_tree_text)"$'\npigeon-sdk-node v0.0.0 (/w/crates/sdk-node)'
    expect_e2e 1 crates/sdk-node/src/lib.rs
    # Unknown closure: a crate source, a document and an empty set all select the host step, with a fixed reason.
    e2e_closure_from ''
    expect_e2e_pure 1 crates/sdk-node/src/lib.rs
    expect_e2e 1 crates/sdk-node/src/lib.rs
    expect_e2e 1 docs/guide/cli.md
    [[ $GS_GROUP_E2E_PATH == 'closure unknown' ]] || fail "n11: an unknown closure names '$GS_GROUP_E2E_PATH'"
    e2e_closure_text
    expect_e2e 1
    [[ $GS_GROUP_E2E_PATH == 'empty changed set' ]] || fail "n11: an empty set names '$GS_GROUP_E2E_PATH'"
    GS_E2E_CLOSURE_KNOWN=
    expect_e2e 1 docs/guide/cli.md
    # A path that selects everything selects the host step even when the row of its own says out.
    e2e_closure_text
    # shellcheck disable=SC2329 # the stub replaces the function that gs_group_select calls
    text=$(gs_e2e_for_path() { return 1; }; group_classes tools/dev/a.sh; echo "$GS_GROUP_E2E")
    [[ $text == 1 ]] || fail "n11: a select-everything path alone does not select the host step ($text)"
    return 0
}

# The verdict of the gate run: green only with no red stage and no pending host step; every pending
# flag alone, a red stage alone, an empty or unknown flag and a wrong argument count are not green.
case_n12_the_group_verdict_is_green_only_with_no_red_stage_and_no_pending_host_step() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    gs_group_verdict '' 0 0 0 || fail "n12: no red stage and no pending host step is not green"
    gs_group_verdict 'sweep' 0 0 0 && fail "n12: a red stage is green"
    gs_group_verdict '' 1 0 0 && fail "n12: a pending cross-ns host step alone is green"
    gs_group_verdict '' 0 1 0 && fail "n12: the Dockerfile card alone is green"
    gs_group_verdict '' 0 0 1 && fail "n12: a pending e2e host step alone is green"
    gs_group_verdict '' 1 1 1 && fail "n12: every pending host step is green"
    gs_group_verdict '' '' 0 0 && fail "n12: an empty cross-ns flag is green"
    gs_group_verdict '' 0 '' 0 && fail "n12: an empty Dockerfile flag is green"
    gs_group_verdict '' 0 0 '' && fail "n12: an empty e2e flag is green"
    gs_group_verdict '' 0 0 2 && fail "n12: an unknown e2e flag is green"
    gs_group_verdict '' 0 0 && fail "n12: three arguments are green"
    gs_group_verdict '' 0 0 0 0 && fail "n12: five arguments are green"
    return 0
}

# The client-only branch (gs_e2e_client_only): only a member of the client closure outside the shipped closure runs F34 alone; the planted node path, any other trigger and every unknown closure run every runner.
expect_runners() { # <client|all|none> <path>...
    local mode=$1
    shift
    group_classes "$@"
    gs_e2e_client_only
    [[ $mode == none && $GS_GROUP_E2E -eq 0 || $mode != none && $GS_GROUP_E2E -eq 1 && $GS_GROUP_E2E_RUNNERS == "$mode" ]] \
        || fail "n13 $(printf '%q ' "$@"): e2e=$GS_GROUP_E2E runners=$GS_GROUP_E2E_RUNNERS, want $mode"
}
case_n13_a_diff_that_reaches_only_the_client_closure_runs_only_the_client_flow() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local path
    e2e_closure_text
    expect_runners client apps/client/src/main.rs
    [[ $GS_GROUP_E2E_PATH == apps/client/src/main.rs ]] || fail "n13: the client trigger is '$GS_GROUP_E2E_PATH'"
    expect_runners client docs/guide/cli.md apps/client/tests/chat_backend.rs apps/client/assets/main.css
    expect_runners none docs/guide/cli.md crates/sdk-node/src/lib.rs
    # The planted node path, alone and beside a client path, and every other trigger: every runner.
    for path in crates/node/src/main.rs crates/core/src/lib.rs apps/client/Cargo.toml Cargo.lock justfile tools/dev/a.sh e2e/flows/f34_client_chat_backend/run.sh crates/ghost/src/lib.rs; do
        expect_runners all "$path"
        expect_runners all apps/client/src/main.rs "$path"
    done
    e2e_client_from '' # an unknown closure, shipped or client, runs every runner, for a document and for the empty set too
    expect_runners all docs/guide/cli.md
    [[ $GS_GROUP_E2E_PATH == 'closure unknown' ]] || fail "n13: an unknown client closure names '$GS_GROUP_E2E_PATH'"
    e2e_closure_text
    e2e_closure_from ''
    expect_runners all apps/client/src/main.rs
    e2e_closure_text
    expect_runners all
}

# --- cases ev1, ev2, gr1: the run evidence, the run name and the refusals of the gate run (docs/dev.md "Group run") ---------
# The recipe cannot run here (container, volume, advisory database); the names and rules of a run are pure functions of the
# selector that the recipe sources, and the refusals before the first stage are read by calling the real recipe.

# ev_dir <runs folder> <name> <summary text>: a run directory with a ledger.tsv (that reached its closing sweep) and, when the text is not `-`, a summary.txt.
ev_dir() {
    mkdir -p "$1/$2"
    printf 'end\tclosing-sweep\t0\t1\n' >"$1/$2/ledger.tsv"
    if [[ $3 != - ]]; then printf '%s\n' "$3" >"$1/$2/summary.txt"; fi
}
# ev_evidence <dir>: status of gs_group_run_is_evidence on the directory made read-only for the call (a finished run is).
ev_evidence() {
    local status=0
    [[ -d $1 ]] || return 1
    chmod a-w "$1"
    gs_group_run_is_evidence "$1" || status=$?
    chmod u+w "$1"
    return "$status"
}

# A run is approve evidence only when finished (read-only) and green: the negative control of the evidence test.
case_ev1_a_run_directory_is_evidence_only_when_finished_read_only_and_green() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local runs=$work/ev1 green
    rm -rf "$runs"
    green=$'tree hash at start: x\ngroup-run: GREEN'
    ev_dir "$runs" PS-1-20261119T100000Z "$green"
    ev_evidence "$runs/PS-1-20261119T100000Z" || fail "ev1: a finished green run is no evidence"
    # A writable directory, a missing or red summary, a doctored line, a missing directory: never evidence.
    gs_group_run_is_evidence "$runs/PS-1-20261119T100000Z" && fail "ev1: a writable run directory is evidence"
    ev_dir "$runs" PS-1-20261119T100300Z -
    ev_evidence "$runs/PS-1-20261119T100300Z" && fail "ev1: a run without a summary is evidence"
    ev_dir "$runs" PS-1-20261119T100400Z $'group-run: RED: sweep'
    ev_evidence "$runs/PS-1-20261119T100400Z" && fail "ev1: a red run is evidence"
    ev_dir "$runs" PS-1-20261119T100500Z $'group-run: GREEN (almost)'
    ev_evidence "$runs/PS-1-20261119T100500Z" && fail "ev1: a line that only starts with the green line is evidence"
    ev_evidence "$runs/PS-1-20261119T0000" && fail "ev1: a missing directory is evidence"
    return 0
}

# The name of the run directory is the cards and the stamp, and nothing else names a run.
case_ev2_the_run_directory_name_is_the_cards_and_the_stamp() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local name
    name=$(gs_group_run_name PS-1_PS-2 20261119T101500Z)
    [[ $name == PS-1_PS-2-20261119T101500Z ]] || fail "ev2: the run name is $name"
    # `set +u` in the subshell: the self-test runs with -u, which would end the planted copy (no arity check) before the case could fail.
    (set +u; gs_group_run_name PS-1) >/dev/null && fail "ev2: a name without a stamp names a run"
    gs_group_run_name PS-1 20261119T101500Z full >/dev/null && fail "ev2: a name with three words names a run"
    return 0
}

# Every refusal before the first stage of the gate run: the real recipe, called with one bad input at a time.
# shellcheck disable=SC2016 # the recipe text is searched for, not expanded
case_gr1_the_group_run_refuses_every_bad_call_before_a_stage() {
    local status out env_base
    env_base=(PATH="$PATH" HOME="$work" CARGO_TARGET_DIR=/target DEV_MIN_FREE_GB=1)
    refused() { # <label> <expected word in the refusal> <NAME=value>... -- <recipe words>
        local label=$1 word=$2; shift 2
        local vars=(); while [[ $1 != -- ]]; do vars+=("$1"); shift; done; shift
        status=0
        out=$(env -i "${env_base[@]}" "${vars[@]}" just --justfile "$JUSTFILE_UNDER_TEST" --working-directory "$root" group-run "$@" 2>&1) || status=$?
        [[ $status -eq 2 && $out == *"$word"* && $out == *"no stage started"* ]] || fail "gr1: $label: exit $status, output: $out"
    }
    refused "a card word that is not PS-<number>" "distinct PS-<number>" -- PS-x
    refused "a repeated card" "distinct PS-<number>" -- PS-1 PS-1
    refused "a target that is not /target" "CARGO_TARGET_DIR" CARGO_TARGET_DIR=/other -- PS-1
    refused "no disk floor" "DEV_MIN_FREE_GB" DEV_MIN_FREE_GB= -- PS-1
    refused "a compiler wrapper" "compiler wrapper" RUSTC_WRAPPER=sccache -- PS-1
    refused "a build wrapper" "compiler wrapper" CARGO_BUILD_RUSTC_WRAPPER=sccache -- PS-1
    return 0
}

# --- case hs1: the e2e host step ---------------------------------------------------------------
# hs1 (N8): the host-step command of ci-job.sh (`run_e2e_host_step`), run on a temp tree with stub runners: a green step runs each globbed runner once, F06 last, in one lock hold,
# none on the volume of the gate run; a red runner or a tree that changed exits non-zero.
# n8_run <scenario ok|red|void>: builds a tree, runs the command, leaves its status in N8_STATUS, its output in N8_OUT, the tree in N8_DIR.
n8_run() { # <ok|red|void|nof34> [client]
    local dir=$work/n8 wt flow stub
    rm -rf "$dir"
    wt=$dir/wt
    mkdir -p "$wt/tools/dev" "$wt/e2e/harness" "$dir/scratch/group-runs"
    cp "$here/tree-hash.py" "$wt/tools/dev/"
    install_selector "$wt/tools/dev" "$here/guards-select.sh"
    # shellcheck disable=SC2016 # the stub runner prints its own variable: nothing may expand here
    stub='echo "volume=$DEV_VOL_TARGET"'
    printf '%s\n' "$stub" >"$wt/e2e/harness/run.sh"
    for flow in f01_x f06_link_device f10_planted f34_client_chat_backend; do
        mkdir -p "$wt/e2e/flows/$flow"
        printf '%s\n' "$stub" >"$wt/e2e/flows/$flow/run.sh"
    done
    case $1 in
        red) printf '%s\nexit 1\n' "$stub" >"$wt/e2e/flows/f10_planted/run.sh" ;;
        void) printf '%s\necho changed >>e2e/harness/run.sh\n' "$stub" >"$wt/e2e/flows/f10_planted/run.sh" ;;
        nof34) rm -r "$wt/e2e/flows/f34_client_chat_backend" ;;
    esac
    git -C "$wt" init -q -b main
    git -C "$wt" add -A
    git -C "$wt" -c user.name=t -c user.email=t@t commit -q -m base
    N8_DIR=$dir
    N8_HASH=$(python3 -I "$wt/tools/dev/tree-hash.py" "$wt" "$dir/snapshot.txt")
    # The function is read from ci-job.sh, never retyped.
    sed -n '/^run_e2e_host_step() {/,/^}/p' "$CIJOB_UNDER_TEST" >"$dir/command.txt"
    N8_STATUS=0
    # shellcheck disable=SC2016 # the function and its arguments expand in the inner bash
    N8_OUT=$(cd "$wt" && env -i PATH="$PATH" HOME="$HOME" bash -c 'host_env=(); source "$1"; run_e2e_host_step "$2" "$3" $4' _ "$dir/command.txt" ps1398 "$N8_HASH" "${2:-}" 2>&1) || N8_STATUS=$?
}
case_hs1_the_host_step_fails_on_a_red_runner_or_a_changed_tree_and_gives_no_runner_the_group_volume() {
    local log name
    n8_run ok
    [[ $N8_STATUS -eq 0 ]] || fail "hs1: a green step exits $N8_STATUS: $N8_OUT"
    [[ $N8_OUT == *"e2e host step: scope all, runners 5: harness f01_x f10_planted f34_client_chat_backend f06_link_device"* ]] || fail "hs1: the runner line is wrong: $N8_OUT"
    [[ $(grep -oE 'e2e host step: [a-z0-9_]+ exit' <<<"$N8_OUT" | awk '{ printf "%s ", $4 }') == "harness f01_x f10_planted f34_client_chat_backend f06_link_device " ]] || fail "hs1: the runners do not run once each in the order of the glob with F06 last: $N8_OUT"
    # shellcheck disable=SC2016 # the text of the script
    [[ $(grep -c 'flock "$lock"' "$N8_DIR/command.txt") -eq 1 && $(grep -c 'docker ' "$N8_DIR/command.txt") -eq 0 ]] || fail "hs1: the step takes the lock more than once or waits for a container"
    for name in harness f01_x f10_planted f34_client_chat_backend f06_link_device; do
        [[ $(grep -c "e2e host step: $name exit" <<<"$N8_OUT") -eq 1 ]] || fail "hs1: $name does not run exactly once: $N8_OUT"
        log=$N8_DIR/scratch/e2e-ps1398/$name.log
        [[ $(cat "$log" 2>/dev/null) == "volume=pigeon-ps1398-e2e-other" ]] || fail "hs1 F1: $name does not get the throwaway volume: $(cat "$log" 2>/dev/null)"
    done
    n8_run ok client # the client runner alone
    [[ $N8_STATUS -eq 0 && $N8_OUT == *"scope client, runners 1: f34_client_chat_backend"* && $N8_OUT != *f06_link_device* ]] || fail "hs1: the client scope is not the client runner alone: $N8_OUT"
    n8_run nof34 client
    [[ $N8_STATUS -ne 0 && $N8_OUT == *"selects no runner"* ]] || fail "hs1: the client scope without a client runner is not refused: $N8_OUT"
    # The scope comes from the exact word of the select line of the summary; anything else is every runner.
    sed -n '/^e2e_scope_of() {/,/^}/p' "$CIJOB_UNDER_TEST" >"$N8_DIR/scope.txt"
    printf 'select: the e2e host step is required (%s): x\n' runners=client >"$N8_DIR/s1"
    printf 'select: the e2e host step is required (%s): x\n' runners=clientx >"$N8_DIR/s2"
    : >"$N8_DIR/s3"
    cat "$N8_DIR/s1" "$N8_DIR/s2" >"$N8_DIR/s4" # a second select line: every runner
    for name in client:s1 all:s2 all:s3 all:s4; do
        [[ $(bash -c 'source "$1"; e2e_scope_of "$2"' _ "$N8_DIR/scope.txt" "$N8_DIR/${name#*:}") == "${name%%:*}" ]] || fail "hs1: the scope of the summary ${name#*:} is not ${name%%:*}"
    done
    n8_run red
    [[ $N8_STATUS -ne 0 ]] || fail "hs1 N8: a red runner exits 0"
    n8_run void
    [[ $N8_STATUS -ne 0 && $N8_OUT == *"VOID, the tree changed during the step"* ]] || fail "hs1 N8: a tree that changed during the step exits 0 or is not named: $N8_OUT"
}

# The e2e host step order: the pure function that puts F06 last, the command of ci-job.sh that
# sources it, and the place of the scope check in the group-run recipe (O1 to O3). The group-run controls G3 and G4
# (a red scope check on the final tree, the host step on its tree hash) are checked on the final tree only.
# go_tree <folder> [flow folder]...: a tree with the harness runner and one runner per flow folder named.
go_tree() {
    local tree=$1 flow; shift
    rm -rf "$tree"
    mkdir -p "$tree/e2e/harness"
    : >"$tree/e2e/harness/run.sh"
    for flow in "$@"; do
        mkdir -p "$tree/e2e/flows/$flow"
        : >"$tree/e2e/flows/$flow/run.sh"
    done
}
go_check() { # <scope> <want: folder names> <flow folder>...: the runners that the scope keeps, in order, for a tree with those flows
    local scope=$1 names=$2 order
    shift 2
    go_tree "$work/go" "$@"
    # shellcheck disable=SC2030 # the variable is for the one call in the subshell
    order=$(cd "$work/go" && { [[ $scope == - ]] || GS_E2E_SCOPE=$scope; } && gs_e2e_runner_order e2e/harness/run.sh e2e/flows/*/run.sh | sed 's|/run.sh$||; s|.*/||' | tr '\n' ' ') || fail "go1: the function failed"
    [[ ${order% } == "$names" ]] || fail "go1: scope $scope of $*: the order is '$order', want '$names'"
}
case_go1_the_e2e_runner_order_keeps_every_globbed_runner_once_and_puts_f06_last() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    go_check all "harness f01_x f10_planted f34_client_chat_backend skeleton_x f06_link_device" f01_x f06_link_device f10_planted skeleton_x f34_client_chat_backend
    go_check all "harness f01_x f10_planted skeleton_x" f01_x f10_planted skeleton_x # no F06 folder: not an error
    go_check - "harness f01_x f10_planted f34_client_chat_backend skeleton_x f06_link_device" f01_x f06_link_device f10_planted skeleton_x f34_client_chat_backend # the call shape of the base: runners only
    go_check clientx "harness f01_x f10_planted f34_client_chat_backend skeleton_x f06_link_device" f01_x f06_link_device f10_planted skeleton_x f34_client_chat_backend
    go_check client "f34_client_chat_backend" f01_x f06_link_device f34_client_chat_backend
    go_check client "" f01_x f06_link_device # the client runner is not there: no runner
}
# The group-run recipe (O1 to O3): one scope-check stage line, a gate in a loop of the recipe's own level (outside `if packages`), after the
# card-review line with nothing but the wait for the background stages between them, before the mutant decision, and no `halted` from it.
case_go4_the_scope_check_runs_once_after_card_review_and_before_the_mutant_decision() {
    local recipe=$work/go4.recipe
    just --justfile "$JUSTFILE_UNDER_TEST" --working-directory "$root" --show _group-body >"$recipe" || { fail "go4: cannot read the recipe"; return 0; }
    python3 -I - "$recipe" <<'PY' || fail "go4: the scope check is misplaced"
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
stage = 'run_stage gate "scope-check-$package"'
review = 'run_stage gate card-review -- '
decision = 'if [[ -z $halted ]] && gate_red; then mutants_blocked="a gate is red"'
problems = []
if text.count(stage) != 1:
    problems.append("%d scope-check stage lines, want one" % text.count(stage))
if text.count(review) != 1 or text.count(decision) != 1:
    problems.append("the card-review line or the mutant decision is not found once")
if not problems:
    at, review_at, decision_at = text.index(stage), text.index(review), text.index(decision)
    if not review_at < at < decision_at:
        problems.append("the scope check is not after card-review and before the mutant decision")
    between = text[text.index("\n", review_at):at]
    if "run_stage" in between.replace('run_stage gate "scope-check', ""):
        problems.append("a stage runs between card-review and the scope check")
    if not re.search(r'\n    for scope in "\$\{plan_scopes\[@\]\}"; do\n(?:        [^\n]*\n)*?        run_stage gate "scope-check-\$package" ', text):
        problems.append("the scope check is not in a loop of the recipe's own level")
    loop_at = text.rfind('\n    for scope in "${plan_scopes[@]}"; do', 0, at)
    if not text[:loop_at].rstrip().endswith("wc -l <<<\"$tests\"'"):
        problems.append("the scope-check loop does not follow its script directly (it may sit in a branch that never runs)")
    if "a scope check is not green" in text:
        problems.append("a red scope check halts the run again (it must only be a red gate)")
for problem in problems:
    print("go4:", problem, file=sys.stderr)
sys.exit(1 if problems else 0)
PY
}

# The per-card lines of a gate run of several cards: pure functions of the selector fed with fake ledgers, nextest logs and closures.
# cv_ledger <file> <stage:code>...: a ledger of gate stages. cv_log <file> <summary failed count> <log line>...: a nextest log whose lines are
# the ones given, with the Summary line last.
cv_ledger() { local file=$1 row; shift; : >"$file"; for row in "$@"; do printf 'gate\t%s\t%s\t1\n' "${row%%:*}" "${row##*:}" >>"$file"; done; }
cv_log() { local file=$1 failed=$2; shift 2; { printf '%s\n' "$@"; printf '     Summary [ 276.378s] 3320 tests run: %d passed, %d failed, 2486 skipped\n' $((3320 - failed)) "$failed"; } >"$file"; }
cv_fail='        FAIL [   0.009s] ( 661/3321) '
case_cv1_a_red_stage_belongs_to_the_card_it_names_the_test_pass_to_the_cards_it_implicates_and_any_other_stage_to_all() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local stage want got
    for want in 'accept-PS-1541-daemon||PS-1541' 'sweep-PS-1542-x||PS-1542' 'accept-PS-1543-x||PS-1543' 'accept-PS-15440-y||PS-15440' \
        'card-review|PS-1541 PS-1542|PS-1541 PS-1542' 'guards||all' 'sweep|PS-1541|all' 'card-tier||all' \
        'mutants-pigeon-core||all' 'pass-pigeon-core-daemon|PS-1541|all' 'scope-check-pigeon-core-daemon||all' 'pigeon-core:skip-attribute||all' 'tar-pigeon-core||all'; do
        stage=${want%%|*}
        got=$(gs_group_verdict_card_owners "$stage" "$(cut -d'|' -f2 <<<"$want")")
        [[ $got == "${want##*|}" ]] || fail "cv1: the owners of '$stage' are '$got', want '${want##*|}'"
    done
}
case_cv2_the_card_lines_name_the_red_stages_of_each_card_and_say_green_only_for_a_card_with_none() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local ledger=$work/cv2.tsv got
    cv_ledger "$ledger" sweep:0 guards:0 card-review:100 mutants-PS-1541-a:2 mutants-PS-1543-b:SKIPPED
    got=$(gs_group_verdict_cards "$ledger" PS-1542 0 PS-1541 PS-1542 PS-1543)
    [[ $got == $'card PS-1541: RED: mutants-PS-1541-a\ncard PS-1542: RED: card-review\ncard PS-1543: RED: mutants-PS-1543-b' ]] || fail "cv2: a red card-review and two red mutant stages: $got"
    cv_ledger "$ledger" sweep:0 guards:1 mutants-PS-1542-a:0
    got=$(gs_group_verdict_cards "$ledger" all 0 PS-1541 PS-1542)
    [[ $got == $'card PS-1541: RED: guards\ncard PS-1542: RED: guards' ]] || fail "cv2: a red stage that names no card belongs to every card: $got"
    cv_ledger "$ledger" sweep:0 guards:0
    got=$(gs_group_verdict_cards "$ledger" all 0 PS-1541 PS-1542)
    [[ $got == $'card PS-1541: GREEN in every stage\ncard PS-1542: GREEN in every stage' ]] || fail "cv2: a green ledger: $got"
    got=$(gs_group_verdict_cards "$ledger" all 1 PS-1541)
    [[ $got == *'a host step is pending'* ]] || fail "cv2: a pending host step is not said on a green card line: $got"
}
case_cv3_the_closure_of_a_card_with_no_package_or_no_plan_is_star_so_that_it_is_implicated_by_any_failure() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    [[ $(gs_group_verdict_closure 0 'pigeon-sdk') == '*' ]] || fail "cv3: a card whose paths select no package is not '*'"
    [[ $(gs_group_verdict_closure 0 '') == '*' ]] || fail "cv3: no package and no plan is not '*'"
    [[ $(gs_group_verdict_closure 2 '') == '*' ]] || fail "cv3: an empty plan of a card with packages is not '*'"
    [[ $(gs_group_verdict_closure 2 'pigeon-sdk pigeon-cli') == ' pigeon-sdk pigeon-cli ' ]] || fail "cv3: the crates of the plan are not framed by spaces"
}
case_cv4_a_failing_test_implicates_the_cards_whose_closure_holds_its_package_and_any_doubt_implicates_all() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local log=$work/cv4.log always=$work/cv4.always closures=$work/cv4.tsv got
    printf 'PS-1541\t pigeon-cli \nPS-1542\t pigeon-sdk pigeon-cli \nPS-1543\t pigeon-store \n' >"$closures"
    printf 'pigeon-sdk always::on_test\n' >"$always"
    cv4_want() { # <label> <want> <summary failed count> <log line>...
        local label=$1 want=$2 count=$3
        shift 3
        cv_log "$log" "$count" "$@"
        got=$(gs_group_verdict_review "$log" "$always" "$closures" PS-1541 PS-1542 PS-1543)
        [[ $got == "$want" ]] || fail "cv4: $label: '$got', want '$want'"
    }
    cv4_want "a failing sdk test spares the cli and store cards" PS-1542 1 "${cv_fail}pigeon-sdk profile::tests::a" "${cv_fail}pigeon-sdk profile::tests::a"
    cv4_want "a failing cli integration test (the binary id is not the package)" 'PS-1541 PS-1542' 1 "${cv_fail}pigeon-cli::it profile::x"
    cv4_want "failures in two packages" 'PS-1541 PS-1542 PS-1543' 2 "${cv_fail}pigeon-cli profile::a" "${cv_fail}pigeon-store s::b"
    cv4_want "an always-on test" all 1 "${cv_fail}pigeon-sdk always::on_test"
    cv4_want "a test in no closure" all 1 "${cv_fail}pigeon-net n::t"
    cv4_want "a line that is not a failure (SLOW) beside the failure: the count differs" all 1 "${cv_fail}pigeon-cli profile::a" '        SLOW [  61.000s] ( 662/3321) pigeon-sdk s::slow'
    cv4_want "a Summary that counts a failure the log does not show" all 2 "${cv_fail}pigeon-sdk profile::tests::a"
    cv4_want "a Summary failure and no failure line" all 1 '        PASS [   0.009s] ( 661/3321) pigeon-sdk profile::tests::a'
    printf '        PASS [   0.009s] ( 661/3321) pigeon-sdk profile::tests::a\n' >"$log"
    got=$(gs_group_verdict_review "$log" "$always" "$closures" PS-1541 PS-1542)
    [[ $got == all ]] || fail "cv4: a log with no Summary and no failure: '$got'"
    printf 'PS-1541\t pigeon-cli \n' >"$closures"
    cv_log "$log" 1 "${cv_fail}pigeon-sdk profile::tests::a"
    got=$(gs_group_verdict_review "$log" "$always" "$closures" PS-1541 PS-1542)
    [[ $got == PS-1542 ]] || fail "cv4: a card that has no closure line is implicated: '$got'"
}
# The CI-CARD lines of .forgejo/scripts/ci-job.sh: the one line that greps the summary, run on fake summaries.
CIJOB_UNDER_TEST=$root/.forgejo/scripts/ci-job.sh
case_cv5_the_job_prints_one_ci_card_line_per_card_line_of_the_summary_and_none_without() {
    local line summary=$work/cv5.summary got
    line=$(grep -F 'CI-CARD' "$CIJOB_UNDER_TEST" | grep -F 'grep -E' || true)
    [[ -n $line ]] || { fail "cv5: ci-job.sh has no line that greps the card lines of the summary"; return 0; }
    printf 'card PS-1541: GREEN in every stage\ncard PS-1542: RED: guards\ncard x: RED: y\ngroup-run: RED: guards\n' >"$summary"
    # shellcheck disable=SC2034,SC2329 # summary is read, and say is called, by the eval'd line
    got=$(say() { echo "ci-job: $*"; }; eval "$line" || true)
    [[ $got == $'ci-job: CI-CARD PS-1541: GREEN in every stage\nci-job: CI-CARD PS-1542: RED: guards' ]] || fail "cv5: the lines for a summary with two card lines: $got"
    printf 'group-run: GREEN\n' >"$summary"
    # shellcheck disable=SC2329 # say is called by the eval'd line
    got=$(say() { echo "ci-job: $*"; }; eval "$line" || true)
    [[ -z $got ]] || fail "cv5: a summary without card lines prints: $got"
}
# A host-check wiring of ci-job.sh on a fake script (<function> <script array> <mode 1> <mode 2>): no trigger runs nothing, a due error is red, a trigger or no base runs both modes in order, a red mode is red and stops the next.
cv6_wiring() {
    local fn=$1 arr=$2 fake=$work/cv6.recipe calls=$work/cv6.calls got want env base a="wait $3" b="wait $4" vol=${5:-} vol_var=${6:-}; eval "$(sed -n "/^run_host_check() {/,/^}/p;/^$fn() {/,/^}/p" "$CIJOB_UNDER_TEST")"; : >"$calls.vol"
    printf "#!/usr/bin/env bash\necho \"\$1\" >>%q\n[ \"\$1\" = due ] && exit \"\${FAKE_DUE:-0}\"\necho \"\${%s-}\" >>%q.vol\n[ \"\$1\" != \"\${FAKE_RED:-}\" ]\n" "$calls" "$vol_var" "$calls" >"$fake"
    # shellcheck disable=SC2034,SC2329 # read by the eval'd function
    while IFS='|' read -r env base want; do
        got=$( : >"$calls"; declare -x "$env"; host_env=(); declare -n wired=$arr; wired=(bash "$fake"); say() { :; }; wait_for_memory() { echo wait >>"$calls"; }; "$fn" "$base" ps "$work/cv6" vol; echo "$? $(paste -sd' ' "$calls")"); [[ $got == "$want" ]] || fail "cv6 $fn: $env, base $base: '$got'"
    done < <(printf '%s\n' "FAKE_DUE=1|base|0 due" "FAKE_DUE=2|base|1 due" "X=|base|0 due $a $b" "X=|-|0 $a $b" "FAKE_RED=$4|base|1 due $a $b" "FAKE_RED=$3|base|1 due $a")
    [[ $(sort -u "$calls.vol") == "$vol" ]] || fail "cv6 $fn: the check runs on the volume '$(sort -u "$calls.vol")', not '$vol'"
}
case_cv6_the_census_step_runs_on_a_trigger_and_is_red_with_a_red_mode() { cv6_wiring run_census census run selftest pigeon-target-ps-census CENSUS_VOL_TARGET; }
case_cv6_the_key_adapter_rows_run_on_a_trigger_and_are_red_with_a_red_mode() { cv6_wiring run_public_api_keys public_api_keys rows plants pigeon-target-ps-public-api-keys REFACTOR_VOL_TARGET; }
# The recipe calls the per-card functions: a function that no line calls verifies nothing.
case_go6_the_recipe_calls_the_closure_the_review_attribution_and_the_card_lines() {
    local recipe=$work/go6.recipe
    just --justfile "$JUSTFILE_UNDER_TEST" --working-directory "$root" --show _group-body >"$recipe" || { fail "go6: cannot read the recipe"; return 0; }
    python3 -I - "$recipe" <<'PY' || fail "go6: the recipe does not call the per-card functions"
import sys
text = open(sys.argv[1], encoding="utf-8").read()
problems = []
for call in ('$(gs_group_verdict_closure "${#GS_GROUP_PACKAGES[@]}" "$plan_out")',
             '$(gs_group_verdict_review "$run/logs/card-review.log" "$run/always-on.list" "$run/closure.tsv" "${cards[@]}")',
             '< <(gs_group_verdict_cards "$run/ledger.tsv" "$review_implicated" "$pending" "${cards[@]}")'):
    if text.count(call) != 1:
        problems.append("%d times, want once: %s" % (text.count(call), call))
for problem in problems:
    print("go6:", problem, file=sys.stderr)
sys.exit(1 if problems else 0)
PY
}
# The hand mutant inputs of a card folder are refused with a message, never run (`gs_group_hand_inputs`), and the recipe calls the refusal and has no hand stage.
hi_folder() { # <name>...: a fresh card folder holding a card.list and the named entries (a name ending in / is a folder)
    local folder name
    mkdir -p "$work/hi"
    folder=$(mktemp -d "$work/hi/folder.XXXXXX")
    printf 'none\n' >"$folder/card.list"
    for name in "$@"; do
        if [[ $name == */ ]]; then mkdir "$folder/$name"; else : >"$folder/$name"; fi
    done
    echo "$folder"
}
case_hi1_a_hand_list_a_daemon_hand_list_and_a_patches_folder_are_each_refused_with_the_message_and_a_clean_folder_is_not() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local folder got status entry
    folder=$(hi_folder)
    got=$(gs_group_hand_inputs PS-1 "$folder") && status=0 || status=$?
    [[ $status -eq 0 && -z $got ]] || fail "hi1: a clean folder is refused or prints text (status $status): $got"
    for entry in hand.list hand-daemon.list patches/; do
        folder=$(hi_folder "$entry")
        got=$(gs_group_hand_inputs PS-1 "$folder") && status=0 || status=$?
        [[ $status -eq 1 && $got == "PS-1/${entry%/}: hand mutant rows are not run: the gate run has no hand stage"* ]] || fail "hi1: $entry is not refused with the message (status $status): $got"
        [[ $got == *'mutation-controls.md)' ]] || fail "hi1: the message of $entry does not name the guide: $got"
    done
    folder=$(hi_folder hand.list hand-daemon.list patches/)
    got=$(gs_group_hand_inputs PS-1 "$folder") && status=0 || status=$?
    [[ $status -eq 1 ]] || fail "hi1: the three hand inputs are not refused with status 1 (status $status)"
    [[ $(wc -l <<<"$got") -eq 3 ]] || fail "hi1: the three hand inputs are not three refusal lines: $got"
    folder=$(hi_folder)
    ln -s /nonexistent "$folder/patches"
    got=$(gs_group_hand_inputs PS-1 "$folder") && status=0 || status=$?
    [[ $status -eq 1 ]] || fail "hi1: a dangling link named patches is not refused (status $status)"
}
case_hi2_the_recipe_refuses_a_hand_input_through_bad_once_and_holds_no_hand_stage() {
    local recipe=$work/hi2.recipe
    just --justfile "$JUSTFILE_UNDER_TEST" --working-directory "$root" --show _group-body >"$recipe" || { fail "hi2: cannot read the recipe"; return 0; }
    python3 -I - "$recipe" <<'PY' || fail "hi2: the recipe does not refuse a hand input or still holds a hand stage"
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
live = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
problems = []
call = 'hand_refusal=$(gs_group_hand_inputs "$card" "$run/input/$card") || bad "$hand_refusal"'
if live.count(call) != 1:
    problems.append("%d times, want once: %s" % (live.count(call), call))
elif live.index(call) > live.index("record gate preflight"):
    problems.append("the refusal call comes after `record gate preflight`: a refusal would not halt the run")
for needle in ("mutants-hand", "plan_hands", "hand.list", "hand-daemon"):
    if needle in live:
        problems.append("the live recipe text holds %s" % needle)
if re.search(r'"hand-\$', live):
    problems.append("the live recipe text names a hand stage")
for problem in problems:
    print("hi2:", problem, file=sys.stderr)
sys.exit(1 if problems else 0)
PY
}

# The lanes of the group-run recipe: the guards lane writes a target folder of its own (the guard tool's `cargo clean -p pigeon-guards` deletes
# by target name, and in the folder of the chain it could reach a test binary), the test pass waits for the groups check, and the recipe waits
# for every lane (a lane that is never waited for would be a green run with a stage missing) before the scope check ends and before the mutant
# decision. That each stage but `reuse` and `flows` is started is not pinned: a dropped stage line is a visible hunk of a gate file, and the reviewer's approve table
# lists the stage rows that the final run must show.
case_go5_every_lane_is_started_named_waited_for_and_the_guards_lane_has_its_own_target_folder() {
    local recipe=$work/go5.recipe
    just --justfile "$JUSTFILE_UNDER_TEST" --working-directory "$root" --show _group-body >"$recipe" || { fail "go5: cannot read the recipe"; return 0; }
    python3 -I - "$recipe" <<'PY' || fail "go5: the lanes are not as the gate run needs them"
import sys
text = open(sys.argv[1], encoding="utf-8").read()
problems = []
def once(snippet, why):
    if text.count(snippet) != 1:
        problems.append("%d times, want once: %s (%s)" % (text.count(snippet), snippet, why))
for lane in ("reuse", "flows"):
    once("lane %s -- " % lane, "the lane %s is not started" % lane)
for stage in ("sweep-guards-lane", "guards", "guards-card"):
    once("run_stage gate %s CARGO_TARGET_DIR=$guards_target -- " % stage, "the %s stage has no target folder of its own" % stage)
once("guards_target=/target/guards-lane", "the guards lane folder")
once('lane() { local name=$1; shift; run_stage gate "$name" "$@" & wave+=($!) wave_names+=("$name"); }', "the body of lane() does not register the lane for the wait")
once('guards_lane &\n        wave+=($!) wave_names+=("sweep-guards-lane $([[ $guards_full -eq 1 ]] && echo guards || echo guards-card)")', "the guards lane is not registered for the wait")
once("    wait\n    # --- the mutants:", "no bare wait after the wave loop")
once('wait "${wave[$index]}" || record gate "${wave_names[$index]%% *}:process" 1 0', "a lane is not waited for")
once('if [[ -n $groups_pid ]]; then wait "$groups_pid" || record gate "groups-check:process" 1 0; fi', "the groups check is not waited for")
if not problems:
    wait_at, decision_at = text.index('wait "${wave[$index]}"'), text.index('if [[ -z $halted ]] && gate_red; then mutants_blocked="a gate is red"')
    review_at, test_at = text.index("run_stage gate card-review -- "), text.index('wait "$groups_pid"')
    bare_at = text.index("    wait\n    # --- the mutants:")
    if not wait_at < bare_at < decision_at:
        problems.append("the bare wait is not between the wave loop and the mutant decision")
    if not wait_at < decision_at:
        problems.append("the lanes are not waited for before the mutant decision")
    if not test_at < review_at:
        problems.append("the test pass does not wait for the groups check")
for problem in problems:
    print("go5:", problem, file=sys.stderr)
sys.exit(1 if problems else 0)
PY
}

# f1 (docs/dev.md "Order, gates and the mutants" item 2): a red `deny`, the cheap step after the sweep, stops the run: the STOPPED line names it, every later
# stage is a SKIPPED ledger line, and the verdict of that ledger is red. The stage runner, `fast_stop` and the step are read from the recipe text and run
# against a stand-in `just` that fails it.
case_f1_a_red_deny_stops_the_run_and_every_later_stage_is_skipped_and_red() {
    local recipe=$work/f1.recipe out red
    just --justfile "$JUSTFILE_UNDER_TEST" --working-directory "$root" --show _group-body >"$recipe" || { fail "f1: cannot read the recipe"; return 0; }
    # shellcheck disable=SC2016 # the text is for the child bash: nothing may expand here
    rm -rf "$work/f1run" && printf '#!%s\n[[ $1 != deny ]]\n' "$BASH" >"$work/f1just" && chmod +x "$work/f1just"
    # shellcheck disable=SC2016 # the text is for the child bash: nothing may expand here
    {
        printf 'run=%s; mkdir -p "$run/logs"; : >"$run/ledger.tsv"; started_total=$SECONDS; just_cmd=(%s); clean() { "$@"; }\n' "$work/f1run" "$work/f1just"
        printf 'say() { printf "%%s\\n" "$*" | tee -a "$run/summary.txt"; }\n'
        sed -n '/^    halted="" mutants_blocked=/,/^    gate_red()/p; /^    fast_stop() {/,/^    }/p; /^    run_stage gate deny -- /p; /^    fast_stop deny$/p' "$recipe"
        echo 'run_stage gate fast-fmt -- true'
    } >"$work/f1.sh"
    out=$(bash "$work/f1.sh" 2>&1) || { fail "f1: the stand-in run failed: $out"; return 0; }
    red=$(awk -F'\t' '$3 != 0 { print $2 }' "$work/f1run/ledger.tsv" | paste -sd' ' -)
    [[ $out == *"group-run: STOPPED at deny after "*' s: no later stage starts'* ]] || fail "f1: no STOPPED line naming deny: $out"
    [[ $red == "deny fast-fmt" && $(grep -c '^SKIP ' <<<"$out") -eq 1 ]] || fail "f1: after a red deny the red stages are '$red', want 'deny fast-fmt'"
    ! gs_group_verdict "$red" 0 0 0 || fail "f1: the verdict of a run stopped at deny is green"
}

# cj1 (ci-job.sh, on fake summaries): one check, summary_is_pending_only, ends the run and stops the e2e loop. Only a summary with a pending host step, no
# `group-run: RED` line and a green line per card is valid; red plus pending, fast-stopped, died after the pending lines, crashed with no verdict
# lines, missing and empty are not.
case_cj1_a_run_is_valid_only_when_pending_only_with_every_card_line_and_no_red_line() {
    local f=$work/cj1 p='HOST-STEP-PENDING: e2e' g=$'card PS-1: GREEN\ncard PS-2: GREEN' s
    eval "$(sed -n '/^summary_is_pending_only() {/,/^}/p' "$CIJOB_UNDER_TEST")"
    printf '%s\n%s\n' "$p" "$g" >"$f.pend"; printf '%s\n%s\ngroup-run: RED: x\n' "$p" "$g" >"$f.red"; printf '%s\ntotal: 5 s\n' "$p" >"$f.dead"
    printf 'group-run: STOPPED at deny\n%s\ncard PS-1: RED: deny\ngroup-run: RED: deny\n' "$p" >"$f.stop"
    printf 'PASS    card-tier 10s\n' >"$f.crash"; : >"$f.empty"
    summary_is_pending_only "$f.pend" PS-1 PS-2 || fail "cj1: a pending-only run with a green line per card is not valid"
    for s in red stop dead crash empty missing; do ! summary_is_pending_only "$f.$s" PS-1 PS-2 || fail "cj1: the $s summary is a valid pending-only run"; done
    ! summary_is_pending_only "$f.pend" PS-1 PS-2 PS-3 || fail "cj1: a card without a line is a valid pending-only run"
    [[ $(grep -cF $'&& ! summary_is_pending_only "${summary:-}" "${cards[@]}"; then' "$CIJOB_UNDER_TEST") -eq 1 && $(grep -cF $'! summary_is_pending_only "$summary" "${cards[@]}"; then verdict RED' "$CIJOB_UNDER_TEST") -eq 1 ]] \
        || fail "cj1: ci-job.sh does not stop the e2e loop and end the run through the one check"
}

# ch_run <ci-job.sh> <stage> <pending|red|red-late: once the checks are over> <census command> <keys command>: the live text of the gate job from the variables of its background parts to the verdict, with a stub gate run that shows
# the green stage, ends (exit 1) once the census and the e2e step have started, and leaves a pending-only or a red summary. CH_OUT: the output and the steps in order, each `beside` the gate run or `after` it.
ch_run() {
    local dir=$work/ch1
    rm -rf "$dir"; mkdir -p "$dir/group-runs/r1"
    {
        printf 'scratch=%q stage=%q gate=%q census=%q keys=%q h=%q\n' "$dir" "$2" "$3" "$4" "$5" "$(printf 'a%.0s' {1..64})"
        cat <<'SH'
say() { echo "$*"; }; verdict() { echo "verdict $1"; exit 0; }; sleep() { command sleep 0.05; }; docker() { echo "$*" >>"$scratch/docker"; }
mkdir "$scratch/bin"; printf '#!%s\n%s\n' "$BASH" 'if [[ -e $scratch/edited ]]; then echo other; else echo "$h"; fi' >"$scratch/bin/python3"
chmod +x "$scratch/bin/python3"; export scratch h PATH=$scratch/bin:$PATH
step() { if [[ -e $scratch/ended ]]; then echo "$1 after"; else echo "$1 beside"; fi >>"$scratch/order"; }
run_census() { step census; eval "$census"; }; run_public_api_keys() { step keys; eval "$keys"; }; run_e2e_host_step() { step e2e; }
ps=ps1 merge_base=base gate_change="" cards=(PS-1) log=$scratch/log run_dir="" summary=$scratch/group-runs/r1/summary.txt hash=""
echo 'run directory /runs/r1;' >"$log"; : >"$scratch/order"
printf '%s\n' "tree hash at start: $h" 'select: the e2e host step is required (runners=all): x' "PASS    $stage 10s" >"$summary"
{ for ((n = 0; n < 100; n++)); do [[ $stage == fast-clippy && $(grep -c '^[ce]' "$scratch/order") -lt 2 ]] || break; command sleep 0.05; done
  [[ $gate != red-late ]] || { for ((n = 0; n < 100; n++)); do ! grep -q keys "$scratch/order" || break; command sleep 0.05; done; command sleep 0.5; }
  if [[ $gate == red* ]]; then echo 'group-run: RED: x'; else printf '%s\n' 'HOST-STEP-PENDING: e2e' 'card PS-1: GREEN in every stage'; fi >>"$summary"; : >"$scratch/ended"; exit 1; } &
run_pid=$!
SH
        sed -n '/^\(summary_is_pending_only\|e2e_scope_of\|host_checks\|remove_check_containers\|process_tree\)() {/,/^}/p' "$1"
        echo 'job() {'; sed -n '/^    local e2e_pid=/,/^}/p' "$1"; echo job
    } >"$dir/script"
    CH_OUT=$(timeout 60 bash "$dir/script" 2>&1; paste -sd' ' "$dir/order")
}
# shellcheck disable=SC2016 # the commands and the pattern expand in the script under test
case_ch1_the_host_checks_run_beside_the_gate_run_and_a_red_lost_late_killed_or_void_one_is_a_red_verdict() {
    local stage gate census keys want label late='until [[ -e $scratch/ended ]]; do command sleep 0.05; done'
    while IFS='|' read -r label stage gate census keys want; do
        ch_run "$CIJOB_UNDER_TEST" "$stage" "$gate" "$census" "$keys"
        # shellcheck disable=SC2053 # the wanted text is a pattern
        [[ $CH_OUT == $want ]] || fail "ch1: $label: $CH_OUT"
    done < <(printf '%s\n' 'both green|fast-clippy|pending|:|:|*verdict GREEN*census beside*' 'the census red|fast-clippy|pending|false|:|*verdict RED*keys*' 'the keys red|fast-clippy|pending|:|false|*verdict RED*' \
        "late and green|fast-clippy|pending|$late|:|*verdict GREEN*keys after*" "late and red|fast-clippy|pending|$late; false|:|*verdict RED*keys after*" 'killed|fast-clippy|pending|kill -KILL $BASHPID|:|*verdict RED*' \
        'the tree changes during the last check|fast-clippy|pending|:|: >"$scratch/edited"|*public-api-keys: VOID, the tree changed*verdict RED*' 'no fast-clippy stage|deny|pending|:|:|*verdict GREEN*e2e after census after keys after' \
        'no fast-clippy stage and a red census|deny|pending|false|:|*verdict RED*census after*' 'both parts start together|fast-clippy|pending|:|:|*e2e beside*' 'a red gate run after the checks have ended|fast-clippy|red-late|:|:|!(*are stopped*)' \
        'a red gate run stops the census|fast-clippy|red|command sleep 5|:|*host checks are stopped*verdict RED*')
    [[ $CH_OUT != *keys* && $(grep -c '^rm -f -v pigeon-ps1-census-run pigeon-ps1-census-selftest pigeon-ps1-public-api-keys-rows pigeon-ps1-public-api-keys-plants$' "$work/ch1/docker") -eq 3 ]] \
        || fail "ch1: after a red gate run the next check starts, or the containers are not removed at the start, at the stop and after the wait: $CH_OUT"
    sed '/^ *wait "\$checks_pid"; checks_rc=\$?$/d' "$CIJOB_UNDER_TEST" >"$work/ch1.lost"
    ch_run "$work/ch1.lost" fast-clippy pending : :
    [[ $CH_OUT == *"verdict RED"* ]] || fail "ch1: a job that lost the wait for the host checks is not red: $CH_OUT"
    [[ $(grep -cF "grep -qE '^PASS +fast-clippy '" "$CIJOB_UNDER_TEST") -eq 1 ]] || fail "ch1: the poll loop does not hold the start stage exactly once"
}
# ch2 (ci-job.sh): a host-check container waits while less than 4 GB is available and the gate run goes on; the cross-namespace step uses no compiler cache.
case_ch2_a_host_check_waits_for_memory_until_the_gate_run_ends_and_the_cross_ns_step_has_no_cache() {
    local memory pid want got
    eval "$(sed -n '/^wait_for_memory() {/,/^}/p;/^run_cross_ns() {/,/^}/p' "$CIJOB_UNDER_TEST")"
    while IFS='|' read -r memory pid want; do
        # shellcheck disable=SC2034,SC2329 # read and called by the eval'd function
        got=$(n=0 run_pid=$pid; awk() { echo "$memory"; }; sleep() { n=$((n + 1)); [[ $n -lt 9 ]] || exit 0; }; kill() { [[ $n -lt 2 ]]; }; wait_for_memory; echo "$n")
        [[ $got == "$want" ]] || fail "ch2: $memory kB available, gate run '$pid': ${got:-no end of the} waits, want $want"
    done < <(printf '%s\n' '4194303|7|2' '4194304|7|0' '|7|2' '1||0')
    mkdir -p "$work/ch2/tools/dev/secret-service"
    # shellcheck disable=SC2016 # the text of a script
    echo 'echo "cache $DEV_SCCACHE volume $DEV_VOL_TARGET"' >"$work/ch2/tools/dev/secret-service/cross-ns.sh"
    # shellcheck disable=SC2034,SC2329 # read and called by the eval'd function
    (cd "$work/ch2" && export DEV_SCCACHE=1 && host_env=() && say() { :; } && run_cross_ns ps vol "$work/ch2/log")
    [[ $(<"$work/ch2/log") == "cache 0 volume vol" ]] || fail "ch2: the cross-namespace step runs with '$(<"$work/ch2/log")'"
}

# fake_plan_tree <tree>: a copy of the justfile under test (JUSTFILE_UNDER_TEST) whose `cargo` answers `_card-tier`:
# `cargo tree --depth 0` lists the members; a tree with `-i pigeon-store` prints pigeon-store and, for each flag of the
# call, the dependent that only that flag reaches: pigeon-sdk (a normal dependent, always), pigeon-core (a dev-dependency,
# `-e` with dev), pigeon-node (a build-dependency, `-e` with build), pigeon-win32 (a dependency for windows only,
# `--target all`), pigeon-cli (an optional dependency, `--all-features`). A tree without `-i` names pigeon-store alone
# (its own dependencies are no members here). Every call is logged into <tree>/cargo.log (unit separator).
fake_plan_tree() {
    local tree=$1
    rm -rf "$tree"
    mkdir -p "$tree/bin" "$tree/target"
    cp "$JUSTFILE_UNDER_TEST" "$tree/justfile"
    printf '#!%s\n' "$BASH" >"$tree/bin/cargo"
    cat >>"$tree/bin/cargo" <<'SH'
(IFS=$'\x1f'; printf '%s\n' "$*") >>"$FAKE_CARGO_LOG"
[[ $1 == tree ]] || { echo "fake cargo: only cargo tree is answered here" >&2; exit 99; }
member() { printf '%s v0.0.0 (/w/crates/%s)\n' "$1" "${1#pigeon-}"; }
arguments=" $* " edges= previous=
for argument in "$@"; do
    if [[ $previous == -e ]]; then edges=$argument; fi
    previous=$argument
done
if [[ $arguments == *" --depth 0 "* ]]; then
    for name in pigeon-store pigeon-sdk pigeon-core pigeon-node pigeon-win32 pigeon-cli pigeon-net; do member "$name"; done
    exit 0
fi
member pigeon-store
[[ $arguments == *" -i pigeon-store "* ]] || exit 0
member pigeon-sdk
[[ ,$edges, != *,dev,* ]] || member pigeon-core
[[ ,$edges, != *,build,* ]] || member pigeon-node
[[ $arguments != *" --target all "* ]] || member pigeon-win32
[[ $arguments != *" --all-features "* ]] || member pigeon-cli
echo 'serde v1.0.228'
exit 0
SH
    chmod +x "$tree/bin/cargo"
}

# p2: the plan of `ci-crate-plan` (the justfile, `_card-tier`): the closure follows the reverse edges of every kind, on every target,
# with every feature, and lists each member it reaches.
case_p2_the_crate_plan_is_the_reverse_closure_over_every_edge_target_and_feature() {
    local tree=$work/fake-plan
    fake_plan_tree "$tree"
    run_fake_recipe "$tree" ci-crate-plan pigeon-store
    grep -qxF 'crates: pigeon-cli pigeon-core pigeon-node pigeon-sdk pigeon-store pigeon-win32' <<<"$OUT" ||
        fail "p2: the plan of pigeon-store is not its reverse closure over every edge, target and feature: $OUT"
    [[ $RC -eq 0 ]] || fail "p2: ci-crate-plan pigeon-store: exit $RC: $OUT"
    return 0
}

# sp1: the selector is one entry file and the
# parts its source lines name. The parts on disk are the parts sourced, none is named twice or empty, every source line ends in the
# fail-closed tail, no gs_* function and no GS_* constant is defined twice at the left margin, the recipe refuses a selector it cannot read
# whole, and a copy with one part removed fails closed, sourced (the recipes and this self-test) and run directly (`just guards-card`).
# What a part holds besides definitions is not read here: tools/ is a gate path, so every hunk of a part gets a gate review.
case_sp1_the_selector_parts_are_the_sourced_parts_hold_definitions_only_and_a_missing_part_fails_closed() {
    local files file part dir dups line
    local -a file_list
    files=$(selector_files "$SELECTOR") && dir=$(dirname "$SELECTOR")
    mapfile -t file_list <<<"$files"
    [[ $(sort -u <<<"$files" | grep -c .) -eq $(grep -c . <<<"$files") ]] || fail "sp1: a file is named twice by the source lines of the entry"
    for file in "${file_list[@]}"; do [[ -s $dir/$file ]] || fail "sp1: the source line names $file, which is missing or empty"; done
    for part in "$dir"/guards-select/*.sh; do
        grep -qxF "guards-select/$(basename "$part")" <<<"$files" || fail "sp1: $(basename "$part") is on disk but no source line of the entry names it"
    done
    # shellcheck disable=SC2016 # the pattern is the text of the source lines: nothing may expand here
    while IFS= read -r line; do
        [[ $line == *' || return 1 2>/dev/null || exit 1' ]] || fail "sp1: a source line of the entry lacks the fail-closed tail: $line"
    done < <(grep -F 'source "$(dirname "${BASH_SOURCE[0]}")/' "$SELECTOR")
    dups=$(cd "$dir" && grep -hoE '^(declare -[-a]+ )?GS_[A-Z0-9_]+=|^(function )?gs_[a-z0-9_]+ ?\(\)' "${file_list[@]}" \
        | sed -E 's/^declare -[-a]+ //; s/^function //; s/ ?\(\)$//; s/=$//' | sort | uniq -d)
    [[ -z $dups ]] || fail "sp1: a name is defined twice by the files of the selector: ${dups%%$'\n'*}"
    [[ $(grep -cF 'source tools/dev/guards-select.sh || refuse "cannot read tools/dev/guards-select.sh"' "$JUSTFILE_UNDER_TEST") -eq 1 ]] \
        || fail "sp1: the group-run recipe does not refuse an unreadable selector"
    for file in "${file_list[@]:1}"; do
        new_repo
        rm "$REPO/tools/dev/$file"
        (cd "$REPO" && PATH="$fakebin:$PATH" bash -c 'source tools/dev/guards-select.sh 2>/dev/null') && fail "sp1: sourcing the selector without $file succeeded"
        run_selector
        [[ $RC -ne 0 && $OUT != *'guards-card:'* ]] || fail "sp1: the selector without $file ran or exited 0: $OUT"
    done
}

run_case() {
    local name=$1 before=$failures
    "$name"
    if [[ $failures -eq $before ]]; then pass "$name"; fi
}

# Every case function of this file, in the order of the file: a case cannot be written and left out of a list.
mapfile -t cases < <(sed -n 's/^\(case_[a-z0-9_]*\)() {.*/\1/p' "${BASH_SOURCE[0]}")
[[ ${#cases[@]} -gt 0 ]] || fail "no case was found in this file"
for name in "${cases[@]}"; do
    run_case "$name"
done

# --- planted-bug control: the cases can fail ----------------------------------------------------------------
# One planted copy of the selector at a time; the named case must fail for it.
plant_copy() { # <source> <target> <old text> <new text>: the copy, with the old text (which occurs once) replaced
    mkdir -p "$work/planted"
    python3 -I - "$@" <<'PY'
import sys
source, target, old, new = sys.argv[1:5]
text = open(source, encoding="utf-8", newline="").read()
if text.count(old) != 1:
    sys.exit("planted bug %r: the text to replace occurs %d times" % (old, text.count(old)))
open(target, "w", encoding="utf-8", newline="").write(text.replace(old, new))
PY
}
# plant_judged <label> <case>: the named case, run on the planted copy that the caller has put in place, must fail.
plant_judged() {
    local before=$failures
    "$2" >/dev/null 2>&1
    if [[ $failures -eq $before ]]; then
        fail "the planted bug '$1' was NOT caught by $2 (the case is vacuous)"
    else
        failures=$before
        pass "planted bug caught: $1"
    fi
}
planted() { # <label> <case> <old text> <new text>
    local label=$1 old=$3 new=$4
    # A copy of the selector (selector_files: the entry and its parts) in $work/planted/<label>/, with the old text replaced in the one file that holds it (exactly once over all the files).
    mkdir -p "$work/planted/$label"
    python3 -I - "$here" "$work/planted/$label" "$old" "$new" "$(selector_files "$here/guards-select.sh")" <<'PY'
import os, sys
source, target, old, new, listing = sys.argv[1:6]
new = new.replace("@NUL@", "\0")  # a NUL cannot travel in an argument
names = listing.split("\n")
texts = {name: open(os.path.join(source, name), encoding="utf-8", newline="").read() for name in names}
counts = {name: texts[name].count(old) for name in names}
if sum(counts.values()) != 1:
    sys.exit("planted bug %r: the text to replace occurs %r times" % (old, counts))
for name in names:
    path = os.path.join(target, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "w", encoding="utf-8", newline="").write(texts[name].replace(old, new))
PY
    SELECTOR=$work/planted/$label/guards-select.sh
    plant_judged "$1" "$2"
    SELECTOR=$here/guards-select.sh
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
}
# planted_justfile <label> <case> <old text> <new text>: the same control for a planted copy of the justfile, which the
# fake-cargo cases copy (JUSTFILE_UNDER_TEST).
planted_justfile() {
    plant_copy "$root/justfile" "$work/planted/$1.justfile" "$3" "$4"
    JUSTFILE_UNDER_TEST=$work/planted/$1.justfile
    plant_judged "$1" "$2"
    JUSTFILE_UNDER_TEST=$root/justfile
}
# planted_cijob <label> <case> <old text> <new text>: the same control for a planted copy of ci-job.sh, read by the case.
planted_cijob() {
    plant_copy "$root/.forgejo/scripts/ci-job.sh" "$work/planted/$1.ci-job.sh" "$3" "$4"
    CIJOB_UNDER_TEST=$work/planted/$1.ci-job.sh
    plant_judged "$1" "$2"
    CIJOB_UNDER_TEST=$root/.forgejo/scripts/ci-job.sh
}
planted empty-set-skips case_34_an_empty_changed_set_selects_every_family \
    'gs_fail_closed "the changed set is empty"' ':'
planted rename-dropped case_19_a_rename_lists_both_paths \
    '--no-renames' '--find-renames'
planted untracked-hidden-by-exclude-files case_17_info_exclude_and_the_global_excludes_file_cannot_hide_an_untracked_file \
    'ls-files -z --others --exclude-per-directory=.gitignore >' 'ls-files -z --others --exclude-per-directory=.gitignore --exclude-standard >'
planted git-failure-is-empty case_28_a_failing_git_call_selects_every_family_at_each_call \
    'gs_fail_closed "git diff failed"' 'GS_PATHS=()'
# The mutation controls of the cross-ns table: each row, the odd-shape row and the always-on shortcut are changed in turn; case 51 (which runs the planted copy) must fail.
c51=case_51_the_cross_ns_table_lists_the_manifests_the_lock_and_the_bus_adapter
for pair in bus:'crates/secret-bus/*' cross-namespace-test:'crates/platform/*/cross_namespace.rs' runner:tools/dev/secret-service/cross-ns.sh \
    daemons:tools/dev/secret-service/cross-ns-daemons.sh count-check:tools/dev/secret-service/count-check.sh lock:Cargo.lock \
    root-manifest:Cargo.toml member-manifest:'crates/*/Cargo.toml' app-manifest:'apps/*/Cargo.toml'; do
    planted "cross-ns-${pair%%:*}-row-dropped" "$c51" $'        '"${pair#*:}"$')\n            return 0\n        ;;' $'        '"${pair#*:}"$')\n            return 1\n        ;;'
done
planted cross-ns-odd-shape-row-dropped "$c51" \
    $'    case $1 in \n        \'\' | / | /* | ./* | ../* | */ | */./* | */../* | */. | */.. | . | .. | *//*)\n            return 0\n        ;;\n        Cargo.lock)' $'    case $1 in \n        \'\' | / | /* | ./* | ../* | */ | */./* | */../* | */. | */.. | . | .. | *//*)\n            return 1\n        ;;\n        Cargo.lock)'
planted cross-ns-always-on "$c51" \
    $'gs_cross_ns_for_path () \n{ \n    case $1 in \n        \'\' | / | /* | ./* | ../* | */ | */./* | */../* | */. | */.. | . | .. | *//*)' $'gs_cross_ns_for_path () \n{ \n    return 0;\n    case $1 in \n        \'\' | / | /* | ./* | ../* | */ | */./* | */../* | */. | */.. | . | .. | *//*)'

# The mutation controls of the group-run selection and the card base: each rule is
# dropped or loosened in turn; its case (which runs the planted copy) must fail.
# The planted texts are the selector's own source, so their `$` must not expand.
# shellcheck disable=SC2016
planted_group_run_controls() {
    local n2=case_n2_a_paths_list_outside_its_grammar_is_refused
    local n6=case_n6_the_group_run_table_classes_each_path
    local n9=case_n9_the_fuzz_stage_follows_the_harness_the_platform_the_manifests_and_every_unknown_path
    local n10=case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path
    local n11=case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path
    local n12=case_n12_the_group_verdict_is_green_only_with_no_red_stage_and_no_pending_host_step
    local n13=case_n13_a_diff_that_reaches_only_the_client_closure_runs_only_the_client_flow
    planted foreign-path-admitted case_n1_a_changed_path_outside_the_card_paths_refuses_the_tree \
        $'        if [[ $admitted -eq 0 ]]; then\n            GS_FOREIGN+=("$path");\n        fi;' $'        :;'
    planted folder-entry-without-a-component-boundary case_n1_a_changed_path_outside_the_card_paths_refuses_the_tree \
        $'                    [[ $path != "$entry"* ]] || admitted=1' $'                    [[ $path != "${entry%/}"* ]] || admitted=1'
    planted exact-entry-read-as-a-prefix case_n1_a_changed_path_outside_the_card_paths_refuses_the_tree \
        $'                    [[ $path != "$entry" ]] || admitted=1' $'                    [[ $path != "$entry"* ]] || admitted=1'
    planted paths-list-duplicate-accepted "$n2" $'        if [[ -z $GS_ENTRY_PROBLEM && -n ${seen[$line]:-} ]]; then\n            GS_ENTRY_PROBLEM="a duplicate";\n        fi;' $'        :;'
    planted paths-list-dot-component-accepted "$n2" $'            GS_ENTRY_PROBLEM="a . or .. component"' $''
    planted paths-list-nul-accepted "$n2" $'    if [[ $(tr -d \'\\000\' < "$file" | wc -c) -ne $(wc -c < "$file") ]]; then' $'    if false; then'
    planted paths-list-glob-accepted "$n2" $'            GS_ENTRY_PROBLEM="a glob character"' $''
    planted paths-list-absolute-accepted "$n2" $'            GS_ENTRY_PROBLEM="an absolute path"' $''
    planted paths-list-charset-open "$n2" $'            GS_ENTRY_PROBLEM="a character outside [A-Za-z0-9._/-]"' $''
    planted paths-list-without-entry-accepted "$n2" 'if [[ $number -eq 0 ]]; then' 'if false; then'
    planted gitlink-in-the-index-accepted case_n4_an_index_flag_a_gitlink_or_an_ignored_source_file_refuses_the_tree \
        '        if [[ $record == 160000\ * ]]; then' '        if false; then'
    planted card-base-falls-back-to-main case_n3_a_card_base_that_is_unset_malformed_or_not_an_ancestor_refuses_the_tree \
        $'        gs_fail_closed "the pigeonBase of the current branch is unset";\n        return 1;' \
        $'        gs_git rev-parse refs/heads/main > "$GS_WORK/card-base" || return 1;'
    planted card-base-not-checked-as-a-commit case_n3_a_card_base_that_is_unset_malformed_or_not_an_ancestor_refuses_the_tree \
        $'    if ! gs_git rev-parse --verify --quiet "$base^{commit}" > "$GS_WORK/base"; then' $'    if false; then'
    planted card-base-ancestry-unchecked case_n3_a_card_base_that_is_unset_malformed_or_not_an_ancestor_refuses_the_tree \
        '    if ! gs_git merge-base --is-ancestor "$base" HEAD; then' '    if false; then'
    planted untrusted-set-not-refused case_n5_an_empty_diff_refuses_the_tree \
        '        GS_REFUSAL="the changed set cannot be trusted: $GS_FAIL_REASON"' '        :'
    planted untrusted-index-not-refused case_n4_an_index_flag_a_gitlink_or_an_ignored_source_file_refuses_the_tree \
        '        GS_REFUSAL="the changed set cannot be trusted: $GS_FAIL_REASON"' '        :'
    planted shape-list-without-clippy "$n6" $'        Cargo.toml | build.rs | .gitignore | rust-toolchain* | clippy.toml | .clippy.toml)' $'        Cargo.toml | build.rs | .gitignore | rust-toolchain*)'
    planted build-shape-list-holds-deny-toml "$n6" $'        Cargo.toml | build.rs | .gitignore | rust-toolchain* | clippy.toml | .clippy.toml)' $'        Cargo.toml | build.rs | .gitignore | rust-toolchain* | clippy.toml | .clippy.toml | deny.toml)'
    planted document-shape-unchecked "$n6" $'{ \n    if gs_is_build_shape "$1"; then\n        GS_CLASS_EVERY=1;' $'{ \n    if false; then\n        GS_CLASS_EVERY=1;'
    planted guard-input-read-as-a-document "$n6" $'    gs_families_for_path "$1";' $'    GS_ROW=every;'
    planted vectors-read-as-documents "$n6" '    if [[ $1 == docs/adr/vectors/* ]]; then' '    if false; then'
    planted planted-txt-row-without-the-package "$n6" $'                GS_CLASS_PACKAGE=pigeon-crypto\n' $'                GS_CLASS_PACKAGE=\n'
    planted planted-txt-row-with-the-full-guards "$n6" $'                GS_CLASS_PACKAGE=pigeon-crypto\n' $'                GS_CLASS_PACKAGE=pigeon-crypto GS_CLASS_GUARDS=1\n'
    planted deny-toml-row-dropped "$n6" $'            deny.toml)\n' $'            __none__)\n'
    planted deny-toml-without-the-product-stage "$n6" 'GS_CLASS_PACKAGE=pigeon-cli GS_CLASS_GUARDS=1' 'GS_CLASS_GUARDS=1'
    planted deny-toml-without-the-guards "$n6" 'GS_CLASS_PACKAGE=pigeon-cli GS_CLASS_GUARDS=1' 'GS_CLASS_PACKAGE=pigeon-cli'
    planted workflow-pages-row-dropped "$n6" '            .github/workflows/pages.yml | .github/workflows/probe.yml)' '            __none__ | .github/workflows/probe.yml)'
    planted workflow-probe-row-dropped "$n6" '            .github/workflows/pages.yml | .github/workflows/probe.yml)' '            .github/workflows/pages.yml | __none__)'
    planted markdown-anywhere-is-a-document "$n6" $'            */*)\n                GS_CLASS_EVERY=1' $'            */*.md)\n                gs_group_document_row "$path"'
    # The light kinds of e2e/: each taken out of the list, then the list, the oracle's crate and the folder rule loosened, in both tables.
    local kind kinds='        e2e/README.md | e2e/flows.yaml | e2e/flows/*/*.sh | e2e/harness/*.sh | e2e/harness/derive_oracle.py)'
    for kind in e2e/README.md e2e/flows.yaml 'e2e/flows/*/*.sh' 'e2e/harness/*.sh'; do
        planted "light-${kind//[^a-zA-Z]/-}-read-as-everything" "$n6" "$kinds" "${kinds/"$kind"/__none__}"
    done
    planted light-oracle-read-as-every-family "$n6" "$kinds" "${kinds/ | e2e\/harness\/derive_oracle.py/}"
    planted light-oracle-without-its-crate "$n6" $'                GS_CLASS_PACKAGE=pigeon-libp2p-client\n' $'                GS_CLASS_PACKAGE=\n'
    planted light-list-open "$n6" "$kinds" '        e2e/*)'
    planted light-folder-rule-dropped "$n6" '        e2e/flows/*/*/* | e2e/harness/*/*)' '        __none__)'
    planted light-build-shape-unchecked "$n6" $'{ \n    if gs_is_build_shape "$1"; then\n        return 1;' $'{ \n    if false; then\n        return 1;'
    planted light-kind-runs-every-family "$n6" '            if gs_e2e_light_path "$path"; then' '            if false; then'
    planted other-e2e-path-runs-the-scan-only "$n6" '            if gs_e2e_light_path "$path"; then' '            if true; then'
    planted empty-set-read-as-documents-only "$n6" $'    if [[ ${#GS_PATHS[@]} -gt 0 ]]; then\n        GS_GROUP_DOCS_ONLY=1;\n    fi;' $'    GS_GROUP_DOCS_ONLY=1;'
    planted a-crate-beside-documents-read-as-documents-only "$n6" $'        if [[ $GS_CLASS_DOC -eq 0 ]]; then\n            GS_GROUP_DOCS_ONLY=0;\n        fi;' $'        :;'
    # The rows of gs_fuzz_for_path, each dropped in turn, and the select-every rows the other triggers rest on (case n9).
    planted fuzz-row-dropped "$n9" $'        fuzz/* | crates/platform/* | crates/secret-bus/*)' $'        crates/platform/* | crates/secret-bus/*)'
    planted platform-row-dropped "$n9" $'        fuzz/* | crates/platform/* | crates/secret-bus/*)' $'        fuzz/* | crates/secret-bus/*)'
    planted secret-bus-row-dropped "$n9" $'        fuzz/* | crates/platform/* | crates/secret-bus/*)' $'        fuzz/* | crates/platform/*)'
    planted build-shape-row-dropped "$n9" $'{ \n    if gs_is_build_shape "$1"; then\n        return 0;\n    fi;\n    case $1 in ' $'{ \n    case $1 in '
    planted fuzz-trigger-unread "$n9" $'    if gs_fuzz_for_path "$path"; then\n        GS_CLASS_FUZZ=1;\n    fi;' $'    :;'
    planted every-no-longer-selects-fuzz "$n9" \
        $'        GS_CLASS_GUARDS=1 GS_CLASS_SHELL=1 GS_CLASS_FUZZ=1 GS_CLASS_CROSS_NS=1;' \
        $'        GS_CLASS_GUARDS=1 GS_CLASS_SHELL=1 GS_CLASS_CROSS_NS=1;'
    planted unknown-path-selects-nothing "$n9" $'            */*)\n                GS_CLASS_EVERY=1\n            ;;' $'            */*)\n\n            ;;'
    planted tools-dev-row-dropped "$n9" $'            tools/dev/*)\n                GS_CLASS_EVERY=1\n            ;;' $'            tools/dev/*)\n                GS_CLASS_GUARDS=1\n            ;;'
    planted root-lock-row-dropped "$n9" $'            *)\n                GS_CLASS_EVERY=1\n            ;;' $'            *)\n\n            ;;'
    planted fuzz-trigger-path-dropped "$n9" $'        if [[ $GS_CLASS_FUZZ -eq 1 && -z $GS_GROUP_FUZZ_PATH ]]; then\n            printf -v GS_GROUP_FUZZ_PATH \'%q\' "$path";\n        fi;' $'        :;'
    # The rows of gs_crypto_ui_for_path, each dropped in turn, the reader, the union, the first path, and the select-every rows
    # the other triggers rest on (case n10).
    planted crypto-ui-crate-row-dropped "$n10" 'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/keys crates/crypto-base crates/crypto-primitives crates/platform crates/proto crates/win32 crates/macos crates/node-charter crates/store-charter crates/key-protection-charter crates/directory-charter crates/fsio crates/secret-bus"' 'GS_CRYPTO_CLOSURE_DIRS="crates/keys crates/crypto-base crates/crypto-primitives crates/platform crates/proto crates/win32 crates/macos crates/node-charter crates/store-charter crates/key-protection-charter crates/directory-charter crates/fsio crates/secret-bus"'
    planted crypto-ui-keys-row-dropped "$n10" 'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/keys crates/crypto-base crates/crypto-primitives crates/platform crates/proto crates/win32 crates/macos crates/node-charter crates/store-charter crates/key-protection-charter crates/directory-charter crates/fsio crates/secret-bus"' 'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/crypto-base crates/crypto-primitives crates/platform crates/proto crates/win32 crates/macos crates/node-charter crates/store-charter crates/key-protection-charter crates/directory-charter crates/fsio crates/secret-bus"'
    planted crypto-ui-crypto-base-row-dropped "$n10" 'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/keys crates/crypto-base crates/crypto-primitives crates/platform crates/proto crates/win32 crates/macos crates/node-charter crates/store-charter crates/key-protection-charter crates/directory-charter crates/fsio crates/secret-bus"' 'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/keys crates/crypto-primitives crates/platform crates/proto crates/win32 crates/macos crates/node-charter crates/store-charter crates/key-protection-charter crates/directory-charter crates/fsio crates/secret-bus"'
    planted crypto-ui-crypto-primitives-row-dropped "$n10" 'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/keys crates/crypto-base crates/crypto-primitives crates/platform crates/proto crates/win32 crates/macos crates/node-charter crates/store-charter crates/key-protection-charter crates/directory-charter crates/fsio crates/secret-bus"' 'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/keys crates/crypto-base crates/platform crates/proto crates/win32 crates/macos crates/node-charter crates/store-charter crates/key-protection-charter crates/directory-charter crates/fsio crates/secret-bus"'
    planted crypto-ui-platform-row-dropped "$n10" 'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/keys crates/crypto-base crates/crypto-primitives crates/platform crates/proto crates/win32 crates/macos crates/node-charter crates/store-charter crates/key-protection-charter crates/directory-charter crates/fsio crates/secret-bus"' 'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/keys crates/crypto-base crates/crypto-primitives crates/proto crates/win32 crates/macos crates/node-charter crates/store-charter crates/key-protection-charter crates/directory-charter crates/fsio crates/secret-bus"'
    planted crypto-ui-proto-row-dropped "$n10" 'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/keys crates/crypto-base crates/crypto-primitives crates/platform crates/proto crates/win32 crates/macos crates/node-charter crates/store-charter crates/key-protection-charter crates/directory-charter crates/fsio crates/secret-bus"' 'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/keys crates/crypto-base crates/crypto-primitives crates/platform crates/win32 crates/macos crates/node-charter crates/store-charter crates/key-protection-charter crates/directory-charter crates/fsio crates/secret-bus"'
    planted crypto-ui-win32-row-dropped "$n10" 'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/keys crates/crypto-base crates/crypto-primitives crates/platform crates/proto crates/win32 crates/macos crates/node-charter crates/store-charter crates/key-protection-charter crates/directory-charter crates/fsio crates/secret-bus"' 'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/keys crates/crypto-base crates/crypto-primitives crates/platform crates/proto crates/macos crates/node-charter crates/store-charter crates/key-protection-charter crates/directory-charter crates/fsio crates/secret-bus"'
    planted crypto-ui-vectors-row-dropped "$n10" $'        docs/adr/vectors/*)' $'        __none__)'
    planted crypto-ui-closure-predicate-unread "$n10" $'    if gs_crypto_closure_path "$1"; then\n        return 0;\n    fi;' $'    :;'
    planted crypto-ui-build-shape-row-dropped "$n10" $'    esac;\n    if gs_is_build_shape "$1"; then\n        return 0;\n    fi;\n    if gs_crypto_closure_path "$1"; then' $'    esac;\n    if gs_crypto_closure_path "$1"; then'
    planted crypto-ui-guard-workspace-row-dropped "$n10" $'        tools/* | fuzz/*)' $'        fuzz/*)'
    planted crypto-ui-fuzz-workspace-row-dropped "$n10" $'        tools/* | fuzz/*)' $'        tools/*)'
    planted crypto-ui-other-workspaces-widened "$n10" $'        tools/* | fuzz/*)' $'        tools/* | fuzz/* | crates/*/Cargo.toml)'
    planted crypto-ui-trigger-unread "$n10" $'    if gs_crypto_ui_for_path "$path"; then\n        GS_CLASS_CRYPTO_UI=1;\n    fi;' $'    :;'
    planted every-no-longer-selects-crypto-ui "$n10" $'    if [[ $GS_CLASS_EVERY -eq 1 ]]; then\n        GS_CLASS_CRYPTO_UI=1;\n    fi;' $'    :;'
    planted crypto-ui-union-dropped "$n10" '        GS_GROUP_CRYPTO_UI=$((GS_GROUP_CRYPTO_UI | GS_CLASS_CRYPTO_UI))' '        :'
    planted crypto-ui-trigger-path-dropped "$n10" $'        if [[ $GS_CLASS_CRYPTO_UI -eq 1 && -z $GS_GROUP_CRYPTO_UI_PATH ]]; then\n            printf -v GS_GROUP_CRYPTO_UI_PATH \'%q\' "$path";\n        fi;' $'        :;'
    planted crypto-ui-unknown-path-selects-nothing "$n10" $'            */*)\n                GS_CLASS_EVERY=1\n            ;;' $'            */*)\n\n            ;;'
    planted crypto-ui-tools-dev-row-dropped "$n10" $'            tools/dev/*)\n                GS_CLASS_EVERY=1\n            ;;' $'            tools/dev/*)\n                GS_CLASS_GUARDS=1\n            ;;'
    planted crypto-ui-root-lock-row-dropped "$n10" $'            *)\n                GS_CLASS_EVERY=1\n            ;;' $'            *)\n\n            ;;'
    # The expression of card-test (case n10, fake cargo): the row, the kind it rides on and the review flags.
    planted_justfile crypto-ui-row-not-added "$n10" 'if kind == "rdeps-crypto-ui" { " | " + card_crypto_ui } else { "" }' 'if kind == "rdeps-crypto-ui" { "" } else { "" }'
    planted_justfile crypto-ui-row-renamed "$n10" 'card_crypto_ui := "(package(pigeon-crypto) & binary(secret_types_ui))"' 'card_crypto_ui := "(package(pigeon-crypto) & binary(secret_types))"'
    planted_justfile crypto-ui-kind-read-as-a-filter "$n10" 'trim_end_match(kind, "-crypto-ui") + "($1)"' 'kind + "($1)"'
    planted_justfile crypto-ui-row-not-listed "$n10" \
        '(_filter-rows-check (card_always_on_rows + if kind == "rdeps-crypto-ui" { ";" + card_crypto_ui } else { "" }) "--workspace")' \
        '(_filter-rows-check card_always_on_rows "--workspace")'
    planted_justfile crypto-ui-review-flags-lost "$n10" \
        '{{ if kind == "package" { "--no-tests=pass" } else { "--no-fail-fast --no-tests=fail" } }}' '{{ if kind == "rdeps" { "--no-fail-fast --no-tests=fail" } else { "--no-tests=pass" } }}'
    # The rows, the parse, the union and the unknown cases of the e2e host step (case n11): each dropped or loosened in turn.
    planted e2e-parse-fixed-set "$n11" \
        $'    if [[ $found_node -eq 1 && $found_cli -eq 1 && $GS_TREE_MALFORMED -eq 0 ]]; then\n        GS_E2E_CLOSURE_KNOWN=1;\n    fi' $'    GS_E2E_CLOSURE=(crates/node crates/cli) GS_E2E_CLOSURE_KNOWN=1'
    planted e2e-parse-known-without-cli "$n11" $'    if [[ $found_node -eq 1 && $found_cli -eq 1 && $GS_TREE_MALFORMED -eq 0 ]]; then' $'    if [[ $found_node -eq 1 && $GS_TREE_MALFORMED -eq 0 ]]; then'
    planted e2e-parse-known-without-node "$n11" $'    if [[ $found_node -eq 1 && $found_cli -eq 1 && $GS_TREE_MALFORMED -eq 0 ]]; then' $'    if [[ $found_cli -eq 1 && $GS_TREE_MALFORMED -eq 0 ]]; then'
    planted e2e-parse-by-name-only "$n11" \
        $'        [[ $line =~ $line_re ]] || continue' $'        if [[ $line =~ ^(pigeon-[a-z0-9-]+)\\ v ]]; then GS_TREE_MEMBERS+=("crates/${BASH_REMATCH[1]#pigeon-}"); continue; fi\n        [[ $line =~ $line_re ]] || continue'
    planted e2e-parse-name-not-compared-to-folder "$n11" $'        if [[ $name != "pigeon-$folder" || ! $folder =~ ^[a-z0-9-]+$ ]]; then' $'        if [[ ! $folder =~ ^[a-z0-9-]+$ ]]; then'
    planted e2e-parse-folder-charset-unchecked "$n11" $'        if [[ $name != "pigeon-$folder" || ! $folder =~ ^[a-z0-9-]+$ ]]; then' $'        if [[ $name != "pigeon-$folder" ]]; then'
    planted e2e-parse-malformed-line-ignored "$n11" $'            GS_TREE_MALFORMED=1;' $''
    planted e2e-parse-malformed-leaves-closure-known "$n11" $'$found_cli -eq 1 && $GS_TREE_MALFORMED -eq 0 ]]' $'$found_cli -eq 1 ]]'
    planted e2e-parse-vendor-read-as-a-member "$n11" $'(crates|apps)/([^/ ()]+)\\)' $'(crates|apps|vendor)/([^/ ()]+)\\)'
    planted e2e-parse-repeat-not-merged "$n11" $'        if [[ -z ${seen[$dir]:-} ]]; then' $'        if true; then'
    planted e2e-unreadable-row-dropped "$n11" $'    local path=$1 rest dir member;\n    if gs_path_is_unreadable "$path"; then\n        return 0;\n    fi;\n    case $path in ' $'    local path=$1 rest dir member;\n    case $path in '
    planted e2e-tools-dev-row-dropped "$n11" $'        tools/dev/*)\n            return 0\n        ;;' $''
    planted e2e-tools-workspaces-row-dropped "$n11" $'        ;;\n        tools/*)\n            return 1\n        ;;\n        fuzz/*)\n            return 1' $''
    planted e2e-fuzz-workspace-row-dropped "$n11" $'            return 1\n        ;;\n        fuzz/*)' $''
    planted e2e-guard-workspace-row-dropped "$n11" $'        ;;\n        tools/*)\n            return 1' $''
    planted e2e-build-shape-row-dropped "$n11" $'    if gs_is_build_shape "$path"; then\n        return 0;\n    fi;' $''
    planted e2e-deny-row-dropped "$n11" '        deny.toml | .github/workflows/pages.yml | .github/workflows/probe.yml)' '        __none__ | .github/workflows/pages.yml | .github/workflows/probe.yml)'
    planted e2e-workflow-pages-row-dropped "$n11" '        deny.toml | .github/workflows/pages.yml | .github/workflows/probe.yml)' '        deny.toml | __none__ | .github/workflows/probe.yml)'
    planted e2e-workflow-probe-row-dropped "$n11" '        deny.toml | .github/workflows/pages.yml | .github/workflows/probe.yml)' '        deny.toml | .github/workflows/pages.yml | __none__)'
    planted e2e-documents-row-dropped "$n11" $'        docs/* | internal/* | design/* | planning/* | LICENSES/*)\n            return 1' $'        __none__)\n            return 1'
    planted e2e-docs-row-dropped "$n11" $'        docs/* | internal/* | design/* | planning/* | LICENSES/*)\n            return 1' $'        internal/* | design/* | planning/* | LICENSES/*)\n            return 1'
    planted e2e-internal-row-dropped "$n11" $'        docs/* | internal/* | design/* | planning/* | LICENSES/*)\n            return 1' $'        docs/* | design/* | planning/* | LICENSES/*)\n            return 1'
    planted e2e-design-row-dropped "$n11" $'        docs/* | internal/* | design/* | planning/* | LICENSES/*)\n            return 1' $'        docs/* | internal/* | planning/* | LICENSES/*)\n            return 1'
    planted e2e-planning-row-dropped "$n11" $'        docs/* | internal/* | design/* | planning/* | LICENSES/*)\n            return 1' $'        docs/* | internal/* | design/* | LICENSES/*)\n            return 1'
    planted e2e-licenses-row-dropped "$n11" $'        docs/* | internal/* | design/* | planning/* | LICENSES/*)\n            return 1' $'        docs/* | internal/* | design/* | planning/*)\n            return 1'
    planted e2e-crate-row-dropped "$n11" $'        ;;\n        crates/*/* | apps/*/*)\n' $'        ;;\n        __none__)\n'
    planted e2e-apps-row-dropped "$n11" $'        ;;\n        crates/*/* | apps/*/*)\n' $'        ;;\n        crates/*/*)\n'
    planted e2e-nested-row-dropped "$n11" $'        ;;\n        */*)\n            return 0' $'        ;;\n        __none__)\n            return 0'
    planted e2e-root-markdown-row-dropped "$n11" $'        ;;\n        *.md)\n            return 1' $'        ;;\n        __none__)\n            return 1'
    planted e2e-unknown-closure-read-as-known "$n11" $'    if [[ ${GS_E2E_CLOSURE_KNOWN:-0} -ne 1 ]]; then\n        return 0;\n    fi;' $'    :;'
    planted e2e-closure-member-not-matched "$n11" $'    do\n        if [[ $member == "$dir" ]]; then\n            return 0;' $'    do\n        if false; then\n            return 0;'
    planted e2e-outside-member-not-matched "$n11" $'    do\n        if [[ $member == "$dir" ]]; then\n            return 1;' $'    do\n        if false; then\n            return 1;'
    planted e2e-non-member-crate-is-out "$n11" \
$'    for member in $GS_MEMBER_DIRS;\n    do\n        if [[ $member == "$dir" ]]; then\n            return 1;\n        fi;\n    done;\n    return 0' $'    for member in $GS_MEMBER_DIRS;\n    do\n        if [[ $member == "$dir" ]]; then\n            return 1;\n        fi;\n    done;\n    return 1'
    planted e2e-trigger-unread "$n11" $'    if gs_e2e_for_path "$path"; then\n        GS_CLASS_E2E=1;\n    fi;' $'    :;'
    planted e2e-every-no-longer-selects-it "$n11" $'    if [[ $GS_CLASS_EVERY -eq 1 ]]; then\n        GS_CLASS_E2E=1;\n    fi' $'    :'
    planted e2e-union-dropped "$n11" $'        GS_GROUP_E2E=$((GS_GROUP_E2E | GS_CLASS_E2E))' $'        :'
    planted e2e-trigger-path-dropped "$n11" $'        if [[ $GS_CLASS_E2E -eq 1 && -z $GS_GROUP_E2E_PATH ]]; then\n            printf -v GS_GROUP_E2E_PATH \'%q\' "$path";\n        fi;' $'        :;'
    planted e2e-unknown-closure-not-selected "$n11" $'    if [[ ${GS_E2E_CLOSURE_KNOWN:-0} -ne 1 ]]; then\n        GS_GROUP_E2E=1' $'    if false; then\n        GS_GROUP_E2E=1'
    planted e2e-empty-set-not-selected "$n11" $'        GS_GROUP_E2E=1 GS_GROUP_E2E_PATH=\'empty changed set\'' $'        :'
    planted e2e-member-count-dropped "$n11" $'GS_GROUP_E2E_MEMBERS=${#GS_E2E_CLOSURE[@]}' $'GS_GROUP_E2E_MEMBERS=0'
    # The client-only branch (cases n11, n13): forced on, and each guard and result dropped in turn.
    planted e2e-client-unknown-member-is-out "$n11" $'    if [[ ${#GS_E2E_CLIENT[@]} -eq 0 ]]; then\n        return 0;\n    fi;\n' ''
    planted e2e-client-parse-known-without-apps-client "$n11" $' && " ${GS_TREE_MEMBERS[*]-} " == *" apps/client "*' ''
    planted e2e-client-parse-malformed-ignored "$n11" $'$GS_TREE_MALFORMED -eq 0 && " ${GS_TREE_MEMBERS[*]-}' $'" ${GS_TREE_MEMBERS[*]-}'
    planted e2e-client-branch-forced-on "$n13" $'    GS_GROUP_E2E_RUNNERS=all;\n    if [[ $GS_GROUP_E2E -ne 0 ]]; then\n        return 0;\n    fi;' $'    GS_GROUP_E2E_RUNNERS=client;\n    return 0;'
    planted e2e-client-shipped-trigger-ignored "$n13" $'    if [[ $GS_GROUP_E2E -ne 0 ]]; then\n        return 0;\n    fi;\n' ''
    planted e2e-client-unknown-runs-client-only "$n13" $'        GS_GROUP_E2E=1 GS_GROUP_E2E_PATH=\'closure unknown\';\n        return 0;' $'        return 0;'
    planted e2e-client-member-not-matched "$n13" $'        if [[ " ${GS_E2E_CLIENT[*]} " == *" ${path%%/*}/${rest%%/*} "* ]]; then' $'        if false; then'
    planted e2e-client-path-not-named "$n13" $'            printf -v GS_GROUP_E2E_PATH \'%q\' "$path";\n            return 0;' $'            return 0;'
    planted e2e-client-runners-not-narrowed "$n13" $'GS_GROUP_E2E=1 GS_GROUP_E2E_RUNNERS=client;' $'GS_GROUP_E2E=1;'
    # The terms of gs_group_verdict (case n12): each dropped in turn.
    planted e2e-verdict-e2e-dropped "$n12" $'    [[ $# -eq 4 && -z $1 && $2 == 0 && $3 == 0 && $4 == 0 ]]' $'    [[ $# -eq 4 && -z $1 && $2 == 0 && $3 == 0 ]]'
    planted e2e-verdict-dockerfile-dropped "$n12" $'    [[ $# -eq 4 && -z $1 && $2 == 0 && $3 == 0 && $4 == 0 ]]' $'    [[ $# -eq 4 && -z $1 && $2 == 0 && $4 == 0 ]]'
    planted e2e-verdict-cross-ns-dropped "$n12" $'    [[ $# -eq 4 && -z $1 && $2 == 0 && $3 == 0 && $4 == 0 ]]' $'    [[ $# -eq 4 && -z $1 && $3 == 0 && $4 == 0 ]]'
    planted e2e-verdict-red-dropped "$n12" $'    [[ $# -eq 4 && -z $1 && $2 == 0 && $3 == 0 && $4 == 0 ]]' $'    [[ $# -eq 4 && $2 == 0 && $3 == 0 && $4 == 0 ]]'
    planted e2e-verdict-flag-read-as-not-one "$n12" $'    [[ $# -eq 4 && -z $1 && $2 == 0 && $3 == 0 && $4 == 0 ]]' $'    [[ $# -eq 4 && -z $1 && $2 != 1 && $3 != 1 && $4 != 1 ]]'
    planted guards-card-base-from-main case_n8_guards_card_reads_the_card_base_never_main \
        $'    if gs_card_base; then gs_changed_paths "$GS_CARD_BASE"; fi\n    gs_select' \
        $'    gs_card_base; gs_git merge-base HEAD refs/heads/main >"$GS_WORK/merge-base"; gs_changed_paths "$(<"$GS_WORK/merge-base")"\n    gs_select'
}
planted_group_run_controls

# The mutation controls of the run evidence, the run name and the refusals of the gate run:
# each rule is dropped or loosened in turn; its case (which runs the planted copy of the selector or of the justfile) must fail.
# The planted texts are the sources' own text, so their `$` must not expand.
# shellcheck disable=SC2016
planted_run_evidence_controls() {
    local ev1=case_ev1_a_run_directory_is_evidence_only_when_finished_read_only_and_green
    local ev2=case_ev2_the_run_directory_name_is_the_cards_and_the_stamp
    local gr1=case_gr1_the_group_run_refuses_every_bad_call_before_a_stage
    planted run-evidence-accepts-a-writable-directory "$ev1" \
        $'    local dir=${1%/};\n    [[ -d $dir && ! -w $dir ]] || return 1;' $'    local dir=${1%/};\n    [[ -d $dir ]] || return 1;'
    planted run-evidence-needs-no-green-line "$ev1" \
        $'    grep -qFx -- "$GS_GREEN_LINE" "$dir/summary.txt"\n}' $'    :\n}'
    planted run-evidence-green-line-by-prefix "$ev1" \
        $'    grep -qFx -- "$GS_GREEN_LINE" "$dir/summary.txt"\n}' $'    grep -qF -- "$GS_GREEN_LINE" "$dir/summary.txt"\n}'
    planted run-name-without-the-stamp "$ev2" \
        $'    printf \'%s-%s\' "$1" "$2"' $'    printf \'%s\' "$1"'
    planted run-name-takes-any-arguments "$ev2" \
        $'    [[ $# -eq 2 ]] || return 1;\n' ''
    # Every refusal before the first stage stays: each is skipped in turn.
    planted_justfile group-run-skips-the-card-words "$gr1" \
        $'[[ $card =~ ^PS-[0-9]+$ && -z ${card_seen[$card]:-} ]] || refuse' $'[[ $card =~ ^PS-[0-9]+$ && -z ${card_seen[$card]:-} ]] || true || refuse'
    planted_justfile group-run-skips-the-target-refusal "$gr1" \
        $'[[ $target == /target ]] || refuse' $'[[ $target == /target ]] || true || refuse'
    planted_justfile group-run-skips-the-wrapper-refusal "$gr1" \
        $'[[ -z ${RUSTC_WRAPPER:-} && -z ${CARGO_BUILD_RUSTC_WRAPPER:-} ]] || refuse' $'[[ -z ${RUSTC_WRAPPER:-} && -z ${CARGO_BUILD_RUSTC_WRAPPER:-} ]] || true || refuse'
    planted_justfile group-run-skips-the-disk-floor-refusal "$gr1" \
        $'[[ ${DEV_MIN_FREE_GB:-} =~ ^[0-9]+$ ]] || refuse' $'[[ ${DEV_MIN_FREE_GB:-} =~ ^[0-9]+$ ]] || true || refuse'
}
planted_run_evidence_controls

# The mutation controls of the e2e host step command: each is broken in turn in a copy of ci-job.sh; case hs1 must fail.
# shellcheck disable=SC2016
planted_host_step_controls() {
    local hs1=case_hs1_the_host_step_fails_on_a_red_runner_or_a_changed_tree_and_gives_no_runner_the_group_volume
    planted_cijob red-runner-ignored "$hs1" '  [ "$code" -eq 0 ] || rc=1' '  :'
    planted_cijob void-tree-end-ignored "$hs1" 'tree end || { echo "e2e host step: VOID, the tree changed during the step"; rc=1; }' 'tree end || echo void'
    planted_cijob every-runner-gets-the-group-volume "$hs1" '  vol=pigeon-$ps-e2e-other' '  vol=pigeon-target-$ps'
    planted_cijob host-step-runner-list-typed "$hs1" 'gs_e2e_runner_order e2e/harness/run.sh e2e/flows/*/run.sh)' 'gs_e2e_runner_order e2e/harness/run.sh e2e/flows/f01_x/run.sh e2e/flows/f06_link_device/run.sh e2e/flows/skeleton_x/run.sh)'
    planted_cijob lock-taken-a-second-time "$hs1" '    "${host_env[@]}" flock "$lock" bash -c' $'    flock "$lock" true\n    "${host_env[@]}" flock "$lock" bash -c'
    planted_cijob scope-not-passed-to-the-order "$hs1" 'GS_E2E_SCOPE=$scope gs_e2e_runner_order' 'gs_e2e_runner_order'
    planted_cijob scope-defaults-to-client "$hs1" 'scope=${3:-all}' 'scope=${3:-client}'
    planted_cijob step-without-runners-passes "$hs1" $'[ "${#runners[@]}" -gt 0 ] || { echo "e2e host step: refused, scope $scope selects no runner"; exit 1; }\n' ''
    planted_cijob scope-word-read-loosely "$hs1" "grep -qE '^select: the e2e host step is required \\(runners=client\\)'" "grep -q 'runners=client'"
    planted_cijob scope-count-dropped "$hs1" $'[[ $(grep -c \'^select: the e2e host step is required\' "$1") -eq 1 ]] && ' ''
    planted_cijob scope-default-is-client "$hs1" 'then echo client; else echo all; fi' 'then echo all; else echo client; fi'
}
planted_host_step_controls

# The mutation controls of the e2e runner order and of the scope-check place: the function, the
# command and the recipe are broken in turn; the named case must fail.
# shellcheck disable=SC2016
planted_go_controls() {
    local go1=case_go1_the_e2e_runner_order_keeps_every_globbed_runner_once_and_puts_f06_last
    local go4=case_go4_the_scope_check_runs_once_after_card_review_and_before_the_mutant_decision
    planted e2e-scope-as-first-argument "$go1" $'    local run;\n    local -a first' $'    local scope=$1 run;\n    shift;\n    local -a first'
    planted e2e-scope-client-keeps-every-runner "$go1" $'        if [[ ${GS_E2E_SCOPE:-} == client && $run != "$GS_E2E_CLIENT_RUNNER" ]]; then\n            continue;\n        fi;\n' ''
    planted f06-filtered-out "$go1" $'            last+=("$run")' $'            :'
    planted f06-run-twice "$go1" $'            last+=("$run")' $'            last+=("$run"); first+=("$run")'
    planted runner-list-typed "$go1" $'    for run in "$@";' $'    for run in e2e/harness/run.sh e2e/flows/f01_x/run.sh e2e/flows/f06_link_device/run.sh e2e/flows/skeleton_x/run.sh;'
    planted glob-order-changed "$go1" $'        printf \'%s\\n\' "${first[@]}";' $'        printf \'%s\\n\' "${first[@]}" | LC_ALL=C sort -r;'
    planted missing-f06-aborts "$go1" $'    first+=("${last[@]}")' $'    [[ ${#last[@]} -gt 0 ]] || return 1\n    first+=("${last[@]}")'
    local cv1=case_cv1_a_red_stage_belongs_to_the_card_it_names_the_test_pass_to_the_cards_it_implicates_and_any_other_stage_to_all
    local cv2=case_cv2_the_card_lines_name_the_red_stages_of_each_card_and_say_green_only_for_a_card_with_none
    local cv3=case_cv3_the_closure_of_a_card_with_no_package_or_no_plan_is_star_so_that_it_is_implicated_by_any_failure
    local cv4=case_cv4_a_failing_test_implicates_the_cards_whose_closure_holds_its_package_and_any_doubt_implicates_all
    local n7=case_n7_a_reader_row_that_lists_no_test_turns_its_stage_red go6=case_go6_the_recipe_calls_the_closure_the_review_attribution_and_the_card_lines
    planted card-id-of-a-stage-ignored "$cv1" $'        echo "${BASH_REMATCH[2]}";' $'        echo all;'
    planted red-test-pass-owned-by-nobody "$cv1" $'            echo "$implicated";' $'            echo all;'
    planted skipped-stage-is-not-red "$cv2" $'        [[ $code != 0 ]] || continue;' $'        [[ $code != 0 && $code != SKIPPED ]] || continue;'
    planted pending-host-step-not-said "$cv2" $'            if [[ $pending == 1 ]]; then' $'            if false; then'
    planted closure-of-a-card-with-no-package-is-empty "$cv3" $'    if [[ $count -eq 0 || -z $crates ]]; then' $'    if [[ -z $crates ]]; then'
    planted closure-of-an-empty-plan-is-empty "$cv3" $'    if [[ $count -eq 0 || -z $crates ]]; then' $'    if [[ $count -eq 0 ]]; then'
    planted always-on-failure-spares-cards "$cv4" $'        if grep -qxF -- "$failed" "$always_on"; then' $'        if false; then'
    planted test-in-no-closure-spares-cards "$cv4" $'        if [[ $hit -eq 0 ]]; then' $'        if false; then'
    planted failure-count-not-compared-with-the-summary "$cv4" $'    if [[ ${#tests[@]} -eq 0 || ${#tests[@]} -ne $counted ]]; then' $'    if [[ ${#tests[@]} -eq 0 ]]; then'
    planted failure-lines-counted-twice "$cv4" $'"$log" | LC_ALL=C sort -u)' $'"$log")'
    planted_justfile closure-call-dropped "$go6" $'$(gs_group_verdict_closure "${#GS_GROUP_PACKAGES[@]}" "$plan_out")' $'*'
    planted_justfile review-attribution-call-dropped "$go6" $'$(gs_group_verdict_review "$run/logs/card-review.log"' $'$(: gs_group_verdict_review "$run/logs/card-review.log"'
    planted_justfile card-lines-call-dropped "$go6" $'< <(gs_group_verdict_cards "$run/ledger.tsv"' $'< <(: gs_group_verdict_cards "$run/ledger.tsv"'
    local hi1=case_hi1_a_hand_list_a_daemon_hand_list_and_a_patches_folder_are_each_refused_with_the_message_and_a_clean_folder_is_not
    local hi2=case_hi2_the_recipe_refuses_a_hand_input_through_bad_once_and_holds_no_hand_stage
    planted hand-input-refusal-returns-clean "$hi1" $'            refused=1' $'            refused=0'
    planted hand-list-not-refused "$hi1" $'    for name in hand.list hand-daemon.list patches;' $'    for name in hand-daemon.list patches;'
    planted daemon-hand-list-not-refused "$hi1" $'    for name in hand.list hand-daemon.list patches;' $'    for name in hand.list patches;'
    planted patches-folder-not-refused "$hi1" $'    for name in hand.list hand-daemon.list patches;' $'    for name in hand.list hand-daemon.list;'
    planted dangling-link-not-refused "$hi1" $'-e $folder/$name || -L $folder/$name' $'-e $folder/$name'
    planted hand-refusal-message-lost "$hi1" $'the gate run has no hand stage, so remove' $'so remove'
    planted_justfile hand-input-refusal-call-dropped "$hi2" $'hand_refusal=$(gs_group_hand_inputs "$card" "$run/input/$card") || bad "$hand_refusal"' $':'
    planted_justfile hand-input-refusal-not-sent-to-bad "$hi2" $'|| bad "$hand_refusal"' $'|| true'
    planted_justfile hand-input-refusal-after-the-preflight-record "$hi2" $'    # Hand mutant inputs are refused, never run:' $'    record gate preflight 0 0\n    # Hand mutant inputs are refused, never run:'
    planted_justfile hand-stage-back-in-the-recipe "$hi2" $'    # Hand mutant inputs are refused, never run:' $'    run_stage mutant "hand-$card" -- bash tools/dev/mutants-hand.sh "$run/input/$card/hand.list" # Hand mutant inputs are refused, never run:'
    planted_cijob ci-card-grep-matches-nothing case_cv5_the_job_prints_one_ci_card_line_per_card_line_of_the_summary_and_none_without $'(GREEN|RED)' $'(NOPE)'
    planted_cijob census-red-mode-is-green case_cv6_the_census_step_runs_on_a_trigger_and_is_red_with_a_red_mode 'last line: $(tail -n 1 "$log")"; return 1; }' 'last line: $(tail -n 1 "$log")"; }'
    planted_cijob census-due-error-is-skip case_cv6_the_census_step_runs_on_a_trigger_and_is_red_with_a_red_mode '$label: the due check exited $due, which is no answer"; return 1 ;;' '$label: the due check exited $due, which is no answer"; return 0 ;;'
    planted_cijob census-volume-dropped case_cv6_the_census_step_runs_on_a_trigger_and_is_red_with_a_red_mode ' ${vol:+"$vol_var=$vol"}' ''
    planted_cijob census-trigger-ignored case_cv6_the_census_step_runs_on_a_trigger_and_is_red_with_a_red_mode '"${check[@]}" due "$base" || due=$?' 'true || due=$?'
    planted_cijob keys-red-mode-is-green case_cv6_the_key_adapter_rows_run_on_a_trigger_and_are_red_with_a_red_mode 'last line: $(tail -n 1 "$log")"; return 1; }' 'last line: $(tail -n 1 "$log")"; }'
    planted_cijob keys-due-error-is-skip case_cv6_the_key_adapter_rows_run_on_a_trigger_and_are_red_with_a_red_mode '$label: the due check exited $due, which is no answer"; return 1 ;;' '$label: the due check exited $due, which is no answer"; return 0 ;;'
    planted_cijob keys-volume-dropped case_cv6_the_key_adapter_rows_run_on_a_trigger_and_are_red_with_a_red_mode '"$3" REFACTOR_VOL_TARGET rows plants' '"$3" "" rows plants'
    planted_cijob keys-trigger-ignored case_cv6_the_key_adapter_rows_run_on_a_trigger_and_are_red_with_a_red_mode '"${check[@]}" due "$base" || due=$?' 'true || due=$?'
    local go5=case_go5_every_lane_is_started_named_waited_for_and_the_guards_lane_has_its_own_target_folder
    planted_justfile reuse-lane-dropped "$go5" 'lane reuse -- "${just_cmd[@]}" reuse' ':'
    planted_justfile flows-lane-dropped "$go5" 'lane flows -- "${just_cmd[@]}" flows' ':'
    planted_justfile guards-lane-sweep-in-the-chain-folder "$go5" 'run_stage gate sweep-guards-lane CARGO_TARGET_DIR=$guards_target -- ' 'run_stage gate sweep-guards-lane -- '
    planted_justfile guards-card-in-the-chain-folder "$go5" 'run_stage gate guards-card CARGO_TARGET_DIR=$guards_target -- ' 'run_stage gate guards-card -- '
    planted_justfile lane-registration-dropped "$go5" '& wave+=($!) wave_names+=("$name"); }' '& wave_names+=("$name"); }'
    planted_justfile guards-lane-registration-dropped "$go5" $'\n        wave+=($!) wave_names+=("sweep-guards-lane $([[ $guards_full -eq 1 ]] && echo guards || echo guards-card)")' ''
    planted_justfile bare-wait-dropped "$go5" $'    done\n    # A bare wait: whatever the registration above, no background stage is still running when the mutant decision reads the ledger.\n    wait\n' $'    done\n'
    planted_justfile lane-not-waited-for "$go5" $'        wait "${wave[$index]}" || record gate "${wave_names[$index]%% *}:process" 1 0' $'        wait "${wave[$index]}" || true'
    planted_justfile guards-lane-in-the-chain-folder "$go5" $'        run_stage gate guards CARGO_TARGET_DIR=$guards_target -- ' $'        run_stage gate guards -- '
    planted_justfile groups-check-not-waited-for "$go5" $'    if [[ -n $groups_pid ]]; then wait "$groups_pid" || record gate "groups-check:process" 1 0; fi' $'    :'
    planted_justfile copy-tests-dropped "$n7" ' -p dioxus-desktop --lib ||' ' --workspace ||'
    planted_justfile copy-red-dropped "$n7" '--lib || code=$?' '--lib || true'
    planted_justfile copy-build-red-goes-on "$n7" '[[ $code -eq 0 || $code -eq 100 ]] || exit "$code"' ':'
    planted_justfile deny-not-followed-by-fast-stop case_f1_a_red_deny_stops_the_run_and_every_later_stage_is_skipped_and_red $'    fast_stop deny\n' ''
    local cj1=case_cj1_a_run_is_valid_only_when_pending_only_with_every_card_line_and_no_red_line
    planted_cijob e2e-stop-on-absent-pending "$cj1" '! summary_is_pending_only "${summary:-}" "${cards[@]}"; then' '! grep -q "^HOST-STEP-PENDING" "${summary:-}"; then'
    planted_cijob pending-with-a-red-line-is-valid "$cj1" $' && ! grep -q \'^group-run: RED\' "$file"' ''
    planted_cijob verdict-on-absent-pending "$cj1" '! summary_is_pending_only "$summary" "${cards[@]}"; then verdict RED' '! grep -q "^HOST-STEP-PENDING" "$summary"; then verdict RED'
    planted_cijob pending-without-card-lines-is-valid "$cj1" 'for card; do grep -q "^card $card: GREEN" "$file" || return 1; done' ':'
    local ch1=case_ch1_the_host_checks_run_beside_the_gate_run_and_a_red_lost_late_killed_or_void_one_is_a_red_verdict ch2=case_ch2_a_host_check_waits_for_memory_until_the_gate_run_ends_and_the_cross_ns_step_has_no_cache
    planted_cijob host-check-red-ignored "$ch1" '"$scratch/ci-$1-$check" || rc=1' '"$scratch/ci-$1-$check"'
    planted_cijob host-check-end-hash-dropped "$ch1" '[[ $now == "$2" ]] || { say "$check: VOID, the tree changed during the step"; rc=1; }' ':'
    planted_cijob host-check-result-ignored "$ch1" '[[ $checks_rc -eq 0 && $start_hash == "$hash" ]] || host_rc=1' ':'
    planted_cijob host-check-wait-dropped "$ch1" 'wait "$checks_pid"; checks_rc=$?' ':'
    planted_cijob host-check-result-starts-green "$ch1" 'checks_rc=1' 'checks_rc=0'
    planted_cijob host-check-starts-late "$ch1" "'^PASS +fast-clippy '" "'^PASS +card-tier '"
    planted_cijob host-check-not-run-after-the-gate-run "$ch1" 'else host_checks "$ps" "$hash" "$merge_base" || host_rc=1' 'else :'
    planted_cijob host-check-not-stopped "$ch1" 'kill -TERM "${checks_tree[@]}" 2>/dev/null' ':'
    planted_cijob ended-host-checks-get-a-signal "$ch1" 'if kill -0 "$checks_pid" 2>/dev/null; then' 'if :; then'
    planted_cijob host-check-second-removal-dropped "$ch1" '[[ $red -eq 0 ]] || remove_check_containers "$ps"' ':'
    planted_cijob memory-wait-dropped case_cv6_the_census_step_runs_on_a_trigger_and_is_red_with_a_red_mode $'        wait_for_memory\n' ''
    planted_cijob memory-wait-outlives-the-gate-run "$ch2" ' ]] && kill -0 "$run_pid" 2>/dev/null; do sleep 10' ' ]]; do sleep 10'
    planted_cijob memory-floor-lowered "$ch2" '$((4 * 1024 * 1024))' '$((2 * 1024 * 1024))'
    planted_cijob cross-ns-with-the-cache "$ch2" '"DEV_VOL_TARGET=$2" DEV_SCCACHE=0 bash' '"DEV_VOL_TARGET=$2" bash'
    planted_justfile scope-check-dropped "$go4" 'run_stage gate "scope-check-$package" HOST_ONLY=' 'run_stage gate "scope-chk-$package" HOST_ONLY='
    planted_justfile scope-check-before-card-review "$go4" $'            run_stage gate card-review -- "${just_cmd[@]}" _card-test-run' $'            run_stage gate "scope-check-$package" -- true\n            run_stage gate card-review -- "${just_cmd[@]}" _card-test-run'
    planted_justfile scope-check-after-the-mutant-decision "$go4" $'    if [[ -n $mutants_blocked ]]; then say "mutants: skipped (red): $mutants_blocked"; fi' $'    if [[ -n $mutants_blocked ]]; then say "mutants: skipped (red): $mutants_blocked"; fi\n    run_stage gate "scope-check-$package" -- true'
    planted_justfile scope-check-loop-in-a-dead-branch "$go4" $'    for scope in "${plan_scopes[@]}"; do\n        read -r package testpkgs <<<"$scope"\n        names=()' $'    if false; then\n    for scope in "${plan_scopes[@]}"; do\n        read -r package testpkgs <<<"$scope"\n        names=()'
    planted_justfile scope-check-halts-the-run-again "$go4" $'    # --- the mutants: only after a green gate and with room on the disk (the `./dev` guard checks at start only) ---' $'    gate_red && [[ -z $halted ]] && halted="a scope check is not green"\n    # --- the mutants: only after a green gate and with room on the disk (the `./dev` guard checks at start only) ---'
}
planted_go_controls

# The mutation controls of the crate plan: each flag of the closure in the justfile, dropped or loosened in turn.
# shellcheck disable=SC2016
planted_plan_controls() {
    local p2=case_p2_the_crate_plan_is_the_reverse_closure_over_every_edge_target_and_feature
    planted_justfile plan-closure-without-reverse-edges "$p2" \
        'roots+=(-i "$name")' 'roots+=(-p "$name")'
    planted_justfile plan-closure-without-dev-edges "$p2" \
        $'"${roots[@]}" -e normal,build,dev --target all --all-features --prefix none' $'"${roots[@]}" -e normal,build --target all --all-features --prefix none'
    planted_justfile plan-closure-without-build-edges "$p2" \
        $'"${roots[@]}" -e normal,build,dev --target all --all-features --prefix none' $'"${roots[@]}" -e normal,dev --target all --all-features --prefix none'
    planted_justfile plan-closure-on-the-host-target-only "$p2" \
        $'"${roots[@]}" -e normal,build,dev --target all --all-features --prefix none' $'"${roots[@]}" -e normal,build,dev --all-features --prefix none'
    planted_justfile plan-closure-with-default-features "$p2" \
        $'"${roots[@]}" -e normal,build,dev --target all --all-features --prefix none' $'"${roots[@]}" -e normal,build,dev --target all --prefix none'
}
planted_plan_controls

# The controls of the split: each rule of case sp1 broken in turn in a copy of the selector.
# shellcheck disable=SC2016
planted_split_controls() {
    local case_sp1=case_sp1_the_selector_parts_are_the_sourced_parts_hold_definitions_only_and_a_missing_part_fails_closed
    planted split-part-source-unchecked "$case_sp1" \
        'guards-select/paths.sh" || return 1 2>/dev/null || exit 1' 'guards-select/paths.sh"'
    planted split-direct-run-continues-without-a-part "$case_sp1" \
        'guards-select/group.sh" || return 1 2>/dev/null || exit 1' 'guards-select/group.sh" || return 1 2>/dev/null'
    planted split-part-not-sourced "$case_sp1" \
        $'# shellcheck source=tools/dev/guards-select/run-evidence.sh\nsource "$(dirname "${BASH_SOURCE[0]}")/guards-select/run-evidence.sh" || return 1 2>/dev/null || exit 1\n' ''
    planted_justfile split-recipe-ignores-an-unreadable-selector "$case_sp1" \
        'source tools/dev/guards-select.sh || refuse "cannot read tools/dev/guards-select.sh"' 'source tools/dev/guards-select.sh'
    planted split-constant-defined-twice "$case_sp1" \
        'declare -- GS_GREEN_LINE="group-run: GREEN"' $'declare -- GS_GREEN_LINE="group-run: GREEN"\ndeclare -- GS_GREEN_LINE="x"'
    planted split-function-defined-in-two-parts "$case_sp1" \
        'gs_foreign_paths () ' 'gs_e2e_for_path () '
}
planted_split_controls

if [[ $failures -ne 0 ]]; then
    echo "guards-select selftest: $failures FAILED" >&2
    exit 1
fi
echo "guards-select selftest: all cases passed"
