#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the card-tier guard selector tools/dev/guards-select.sh (card PS-917, the
# numbered cases of SL-HOLD-PS917). First step of `just guards-card`, and a step of `just ci-selftest`.
# Run: bash tools/dev/guards-select-selftest.sh   (needs bash, git and just; exit 0 = every case holds)
#
# The selector runs against real git repositories built in a temporary folder (a copy of the selector
# sits at tools/dev/guards-select.sh in each one, because the selector finds its root from its own
# path) with a fake `just` that only logs the recipe it was asked to run. Case numbers are the ones
# of the note CASES on the card; case 14 (option B) was dropped, case 45 went with the card-tier script it
# controlled (PS-1188), 46 lives in keylint-image-selftest.sh and 47 in dev-worktree-selftest.sh. Case 55 is
# the control of the clean-first guard recipes, moved here from the deleted card-tier self-test (PS-1188).
# Cases n1 to n8 are the negative controls of the group-run selection and of the card base (card PS-1228,
# SL-HOLD-PS1228 D3); cases 15, 24, 30, 31 and 54 were moved off refs/heads/main onto pigeonBase there.
# Cases k1 to k11 are the negative controls of the key-type lint stages on the card tier (card PS-1395,
# SL-HOLD-SPEED2 item 4): the fake just ends guards-keylint like run.sh and the fake cargo answers the closure check.
# Cases p2 and p3 are the controls of the packages of the workspace stage (card PS-1396, SL-HOLD-SPEED2 item 7).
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
# literal source lines names (the parts under guards-select/ and the keylint stages). One list for the copies, the planted bugs and
# the split case, read from the entry itself so that a part that is not sourced is not part of the selector (card PS-1406).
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
# install_keylint_lib <existing folder>: lib.sh and every part its literal source lines name (keylint_copy_files), from the real tree. The
# selector and the fake `just` source lib.sh, and a lib.sh without its parts makes that source fail.
install_keylint_lib() {
    # shellcheck source=/dev/null # lib.sh is sourced in a subshell for keylint_copy_files alone: shellcheck must not read its variables into this script
    (source "$root/tools/guards/keylint/lib.sh" && keylint_copy_files "$root/tools/guards/keylint" "$1" lib) || fail "cannot copy lib.sh and its parts into $1"
}
# The justfile that fake_cargo_tree copies: the real one, or a planted copy (planted_justfile).
JUSTFILE_UNDER_TEST=$root/justfile
# The developer guide whose host-step command the go cases read: the real one, or a planted copy (planted_doc).
DEVDOC_UNDER_TEST=$root/docs/dev.md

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

# --- fake just and fake cargo ----------------------------------------------------------------------
# Both run only shell builtins (case 27 runs the selector with a PATH of four tools) and start the bash of this
# test by its absolute path.
fakebin=$work/fakebin
mkdir -p "$fakebin"
printf '#!%s\n' "$BASH" >"$fakebin/just"
cat >>"$fakebin/just" <<'SH'
# Fake just: logs the recipe, fails for the recipes named in FAKE_JUST_RED (space separated) with exit 3 and
# no result line. For guards-keylint it also logs `<KEYLINT_STAGES>|<KEYLINT_RESULT>` as it received them
# (`<unset>` for an unset one) into FAKE_JUST_LOG.keylint, and ends like tools/guards/keylint/run.sh: the
# keylint_finish of the tree's own lib.sh writes `ran <stages>` into KEYLINT_RESULT and exits 3 for a subset,
# 0 for every stage. FAKE_KEYLINT=<exit>:<file> replaces that end for the result-contract cases (case k10):
# the file gets no line (none), the lines of the run asked for (right), another set (other), or the right
# lines twice (twice), and the run exits <exit>. The log line is `<KEYLINT_STAGES>|<KEYLINT_RESULT>|<KEYLINT_PACKAGES>`.
# `ci-crate-plan <packages>` (the reverse closure of the workspace stage, card PS-1396) is logged apart, into
# FAKE_JUST_LOG.plan, so the family recipes stay alone in FAKE_JUST_LOG; it prints FAKE_PLAN when that is set (the
# text as it is, `\n` for a new line) and exits FAKE_PLAN_RC, else the line `crates: <the given packages>`.
if [[ $1 == ci-crate-plan ]]; then
    shift
    [[ -z ${FAKE_JUST_LOG:-} ]] || echo "$*" >>"$FAKE_JUST_LOG.plan"
    if [[ -n ${FAKE_PLAN+set} ]]; then printf '%b\n' "$FAKE_PLAN"; else echo "crates: $*"; fi
    exit "${FAKE_PLAN_RC:-0}"
fi
if [[ -n ${FAKE_JUST_LOG:-} ]]; then
    echo "$*" >>"$FAKE_JUST_LOG"
    if [[ $1 == guards-keylint ]]; then
        printf '%s|%s|%s\n' "${KEYLINT_STAGES-<unset>}" "${KEYLINT_RESULT-<unset>}" "${KEYLINT_PACKAGES-<unset>}" >>"$FAKE_JUST_LOG.keylint"
    fi
fi
case " ${FAKE_JUST_RED:-} " in *" $1 "*) echo "fake just: $1 is red" >&2; exit 3 ;; esac
[[ $1 == guards-keylint ]] || exit 0
# shellcheck source=tools/guards/keylint/lib.sh
source "$PWD/tools/guards/keylint/lib.sh" || exit 97
requested=${KEYLINT_STAGES:-$KEYLINT_ALL_STAGES}
keylint_stages_valid "$requested" || exit 2
skipped=$(keylint_skipped_stages "$requested")
packages=
if [[ -n ${KEYLINT_PACKAGES+set} ]]; then packages=$(keylint_packages_normalised "$KEYLINT_PACKAGES") || exit 2; fi
if [[ ${FAKE_KEYLINT:-finish} == finish ]]; then
    keylint_finish "$skipped" "$packages"
    exit
fi
ran=
for name in $KEYLINT_ALL_STAGES; do
    case " $skipped " in *" $name "*) ;; *) ran="${ran:+$ran }$name" ;; esac
done
lines="ran $ran"$'\n'
[[ -z $packages ]] || lines+="packages $packages"$'\n'
case ${FAKE_KEYLINT#*:} in
    none) ;;
    right) printf '%s' "$lines" >"$KEYLINT_RESULT" ;;
    other) printf 'ran toolchain\n' >"$KEYLINT_RESULT" ;;
    twice) printf '%s%s' "$lines" "$lines" >"$KEYLINT_RESULT" ;;
    *) echo "fake just: unknown FAKE_KEYLINT $FAKE_KEYLINT" >&2; exit 98 ;;
esac
exit "${FAKE_KEYLINT%%:*}"
SH
chmod +x "$fakebin/just"
export FAKE_JUST_LOG=$work/just.log
KL_LOG=$work/just.log.keylint
PLAN_LOG=$work/just.log.plan

# The fake cargo answers `cargo tree` only (the closure check of the key-type lint stages, gs_keylint_closure_check):
# it logs its arguments (unit separator, one call per line) into FAKE_CARGO_TREE_LOG and prints the closure that
# FAKE_CARGO_TREE names: `good` (the default: crypto, platform, proto and win32, a repeat, a registry, a git and a
# proc-macro line), `extra` (good plus a member without a row), `malformed` (good plus a member line whose name is not
# its folder), `nocrypto` (good without crates/crypto), `empty`, and `fail` (good, then exit 101).
printf '#!%s\n' "$BASH" >"$fakebin/cargo"
cat >>"$fakebin/cargo" <<'SH'
if [[ -n ${FAKE_CARGO_TREE_LOG:-} ]]; then (IFS=$'\x1f'; printf '%s\n' "$*") >>"$FAKE_CARGO_TREE_LOG"; fi
if [[ $1 != tree ]]; then
    echo "fake cargo: only cargo tree is answered here" >&2
    exit 99
fi
good() {
    [[ ${FAKE_CARGO_TREE:-good} == nocrypto ]] || printf '%s\n' 'pigeon-crypto v0.1.0 (/w/crates/crypto)'
    printf '%s\n' 'pigeon-platform v0.1.0 (/w/crates/platform)' 'pigeon-proto v0.1.0 (/w/crates/proto)' \
        'pigeon-win32 v0.1.0 (/w/crates/win32)' 'pigeon-proto v0.1.0 (/w/crates/proto) (*)' 'serde_derive v1.0.228 (proc-macro)' \
        'libsignal-core v0.1.0 (https://github.com/signalapp/libsignal?rev=b2a5c30f#b2a5c30f)' 'zeroize v1.8.1'
}
case ${FAKE_CARGO_TREE:-good} in
    good | nocrypto) good ;;
    extra) good; printf '%s\n' 'pigeon-newdep v0.1.0 (/w/crates/newdep)' ;;
    malformed) good; printf '%s\n' 'pigeon-renamed v0.1.0 (/w/crates/other)' ;;
    empty) ;;
    fail) good; echo "error: the lock file needs to be updated" >&2; exit 101 ;;
    *) echo "fake cargo: unknown FAKE_CARGO_TREE $FAKE_CARGO_TREE" >&2; exit 98 ;;
esac
exit 0
SH
chmod +x "$fakebin/cargo"
export FAKE_CARGO_TREE_LOG=$work/cargo-tree.log

# --- repositories ----------------------------------------------------------------------------------
repo_count=0
REPO=
g() { git -C "$REPO" -c user.name=selftest -c user.email=selftest@example.invalid -c commit.gpgsign=false "$@"; }

# new_repo [real]: a repository on branch `card`, cut from `main`, with the selector installed and
# `branch.card.pigeonBase` set to the cut, as the producer sets it. With `real` its .gitignore is the
# root .gitignore of this repository (case 50).
new_repo() {
    repo_count=$((repo_count + 1))
    REPO=$work/repos/$repo_count
    mkdir -p "$REPO/tools/dev" "$REPO/tools/guards/src" "$REPO/crates/net/src" "$REPO/crates/crypto/src" "$REPO/docs" \
        "$REPO/crates/sdk/src" "$REPO/crates/sdk-node/src" "$REPO/tools/guards/keylint"
    printf 'fn guards() {}\n' >"$REPO/tools/guards/src/lib.rs"
    install_selector "$REPO/tools/dev"
    # The selector reads the stage list of the key-type lint from the tree (KEYLINT_ALL_STAGES).
    install_keylint_lib "$REPO/tools/guards/keylint"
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
    : >"$KL_LOG"
    : >"$PLAN_LOG"
    : >"$FAKE_CARGO_TREE_LOG"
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
    expect_row crates/net/src/a.rs "scan keylint"
    expect_row crates/net/tests/a.rs "scan keylint"
    expect_row crates/net/benches/a.rs "scan keylint"
    expect_row crates/net/examples/a.rs "scan keylint"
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
    # A build shape of the shared pre-check (gs_is_build_shape, SL-HOLD-PS1228 D2), wherever it sits.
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
    expect_row 'crates/net/src/a b.rs' "scan keylint"
    expect_row $'crates/net/src/a\nb.rs' "scan keylint"
    expect_row $'crates/net/src/\xc3\xa9.rs' "scan keylint"
    expect_row 'crates/net/src/-x.rs' "scan keylint"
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
case_48_every_crate_a_clippy_toml_names_selects_self_tests_and_a_crate_none_names_does_not() {
    # The rule (CORRECTION F5): a crate is an owner crate when a member clippy.toml names a
    # `pigeon_<crate>::` path, because its source can invalidate that ban row; its source then
    # selects every family. A crate that no file names selects scan and keylint only. case_49 holds
    # the list against the files, so this case names the crates of today: core, crypto, platform and
    # store, and sdk since PS-959 (crates/sdk/clippy.toml names pigeon_sdk::). It once listed sdk as
    # the example of a crate that is not an owner, which was true only until that file existed
    # (card PS-977: an sdk card stopped guards-card before any guard ran).
    expect_row crates/core/src/a.rs "self-tests scan keylint"
    expect_row crates/platform/src/a.rs "self-tests scan keylint"
    expect_row crates/core/tests/a.rs "self-tests scan keylint"
    expect_row crates/sdk/src/a.rs "self-tests scan keylint"
    expect_row crates/sdk/tests/a.rs "self-tests scan keylint"
    expect_row crates/sdk/examples/a.rs "self-tests scan keylint"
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
    printf 'disallowed-methods = [{ path = "pigeon_crypto::a::b" }, { path = "pigeon_platform::c" }, { path = "pigeon_store::d" }, { path = "pigeon_sdk::e" }]\n' >"$tree/crates/core/clippy.toml"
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
    printf 'more\n' >>"$REPO/crates/net/src/a.rs"
    run_selector
    expect_families "15 unstaged" "scan keylint"
    new_repo
    printf 'more\n' >>"$REPO/crates/net/src/a.rs"
    g add crates/net/src/a.rs
    run_selector
    expect_families "15 staged" "scan keylint"
    new_repo
    printf 'more\n' >>"$REPO/crates/crypto/src/a.rs"
    g commit -q -am "crypto on the branch"
    run_selector
    expect_families "15 committed" "self-tests scan keylint"
    grep -q "^guards-card: base $(card_base), changed 1$" <<<"$OUT" || fail "15: the report does not carry the pigeonBase sha and the count: $OUT"
}
case_16_an_untracked_file_is_listed() {
    new_repo
    printf 'fn new() {}\n' >"$REPO/crates/net/src/new.rs"
    run_selector
    expect_families "16 untracked" "scan keylint"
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
    expect_families "17 excluded by both files" "scan keylint"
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
    expect_families "19 rename crypto to net" "self-tests scan keylint"
    grep -q '^guards-card: base [0-9a-f]*, changed 2$' <<<"$OUT" || fail "19: a rename is not two changed paths (old and new): $OUT"
    new_repo
    g mv crates/net/src/a.rs crates/crypto/src/b.rs
    run_selector
    expect_families "19 rename net to crypto" "self-tests scan keylint"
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
case_24_neither_the_main_branch_nor_a_tag_named_main_replaces_the_card_base() {
    # Moved onto pigeonBase (SL-HOLD-PS1228 N8). The base is the commit that pigeonBase names, never a name: main
    # advances with a crypto edit after the cut (as base it would select keylint), a tag main points at HEAD (as base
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
    # The tools the selector needs besides git: cat reads the result line of the key-type lint (gs_keylint_verdict).
    for tool in dirname mktemp rm env cat; do ln -sf "$(command -v "$tool")" "$nogit/$tool"; done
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
case_30_the_card_base_needs_no_main_branch() {
    # Moved onto pigeonBase (SL-HOLD-PS1228 N8): without refs/heads/main the card base still holds.
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    g branch -q -D main
    run_selector
    expect_families "30 no refs/heads/main" "scan"
}
case_31_a_card_base_of_an_unrelated_history_selects_every_family() {
    # Moved onto pigeonBase (SL-HOLD-PS1228 N8): the base of the orphan branch is the main commit, no ancestor of HEAD.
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
    mkdir -p "$inner/tools/dev" "$inner/docs" "$inner/tools/guards/keylint"
    install_selector "$inner/tools/dev"
    install_keylint_lib "$inner/tools/guards/keylint"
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
        KEYLINT_STAGES KEYLINT_RESULT DEV_KEYLINT GIT_CONFIG_PARAMETERS GIT_CEILING_DIRECTORIES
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
case_40_the_guards_recipe_is_the_clean_line_then_the_six_command_lines_in_order_without_a_selector() {
    local dry
    dry=$(just --justfile "$root/justfile" --working-directory "$root" --dry-run guards 2>&1) || fail "40: just --dry-run guards failed: $dry"
    local want=(
        'bash tools/dev/guards-clean.sh'
        'cargo fmt --manifest-path tools/guards/Cargo.toml --check'
        'cargo clippy --manifest-path tools/guards/Cargo.toml --all-targets --locked -- -D warnings'
        'cargo nextest run --manifest-path tools/guards/Cargo.toml --locked'
        'cargo run --quiet --locked --manifest-path tools/guards/Cargo.toml -- --manifest-path Cargo.toml --require-all-members'
        'python3 -B tools/refactor/loc.py --strict --limit 400 crates apps'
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

# --- cases 51-54: the cross-namespace reminder (card PS-988) ----------------------------------------------
# remind_lines: how many REMIND lines of the cross-ns host step the last run printed.
remind_lines() { grep -c '^guards-card: REMIND cross-ns ' <<<"$OUT" || true; }

expect_cross_ns() { # <path> <yes|no>
    local got=no
    if gs_cross_ns_for_path "$1"; then got=yes; fi
    [[ $got == "$2" ]] || fail "reminder table: $(printf '%q' "$1") answers $got, want $2"
}
case_51_the_reminder_table_lists_the_manifests_the_lock_and_the_bus_adapter() {
    # The table of the selector under test (a planted copy during the controls), not of the sourced one.
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    expect_cross_ns Cargo.lock yes
    expect_cross_ns Cargo.toml yes
    expect_cross_ns crates/platform/Cargo.toml yes
    expect_cross_ns crates/sdk/Cargo.toml yes
    expect_cross_ns apps/client/Cargo.toml yes
    expect_cross_ns crates/platform/src/keystore/secret_service/bus.rs yes
    expect_cross_ns crates/platform/src/bus.rs yes
    expect_cross_ns crates/platform/src/keystore/secret_service/daemon_tests/cross_namespace.rs yes
    expect_cross_ns tools/dev/secret-service/cross-ns.sh yes
    expect_cross_ns tools/dev/secret-service/cross-ns-daemons.sh yes
    expect_cross_ns tools/dev/secret-service/count-check.sh yes
    expect_cross_ns tools/dev/secret-service/run.sh no
    expect_cross_ns crates/net/src/cross_namespace.rs no
    expect_cross_ns docs/dev.md no
    expect_cross_ns docs/adr/0008-factor-port.md no
    expect_cross_ns crates/platform/src/keystore/secret_service/other.rs no
    expect_cross_ns crates/net/src/bus.rs no
    expect_cross_ns crates/platform/src/keystore/secret_service/bus.rs.orig no
    expect_cross_ns tools/guards/Cargo.toml no
    expect_cross_ns tools/dev/guards-select.sh no
    # A shape the table cannot read asks for the host step, as the family table selects every family for it.
    expect_cross_ns '' yes
    expect_cross_ns /abs/path yes
    expect_cross_ns ../up/path yes
    expect_cross_ns 'a//b' yes
    expect_cross_ns 'crates/' yes
    expect_cross_ns ./a yes
    expect_cross_ns a/./b yes
    expect_cross_ns a/../b yes
    expect_cross_ns a/. yes
    expect_cross_ns a/.. yes
    expect_cross_ns . yes
    expect_cross_ns .. yes
    expect_cross_ns / yes
}
case_52_a_listed_path_prints_the_reminder_twice_and_changes_nothing_else() {
    local path
    for path in crates/platform/src/keystore/secret_service/bus.rs \
        crates/platform/src/keystore/secret_service/daemon_tests/cross_namespace.rs \
        tools/dev/secret-service/cross-ns.sh tools/dev/secret-service/cross-ns-daemons.sh \
        tools/dev/secret-service/count-check.sh Cargo.lock Cargo.toml crates/net/Cargo.toml apps/client/Cargo.toml; do
        new_repo
        mkdir -p "$REPO/$(dirname "$path")"
        printf 'more\n' >>"$REPO/$path"
        run_selector
        [[ $RC -eq 0 ]] || fail "52 $path: exit $RC, want 0: $OUT"
        [[ $(remind_lines) -eq 2 ]] || fail "52 $path: want the reminder at the start and at the end, got $(remind_lines): $OUT"
        grep -q "^guards-card: REMIND cross-ns ($(printf '%q' "$path")): host step, run by hand: " <<<"$OUT" || fail "52 $path: the reminder does not name the path: $OUT"
        grep -q 'cross-ns.sh --prefix pigeon-<card>' <<<"$OUT" || fail "52 $path: the reminder does not carry the host command: $OUT"
        [[ $(tail -n 1 <<<"$OUT") == "guards-card: REMIND cross-ns "* ]] || fail "52 $path: the last line is not the reminder: $OUT"
    done
    # The selection is the one of the path table, with or without the reminder.
    new_repo
    mkdir -p "$REPO/crates/platform/src/keystore/secret_service"
    printf 'fn bus() {}\n' >"$REPO/crates/platform/src/keystore/secret_service/bus.rs"
    run_selector
    expect_families "52 bus.rs" "self-tests scan keylint"
    # A red family stops the later ones and the exit code stays the family's: one reminder, at the start.
    FAKE_JUST_RED=guards-scan run_selector
    [[ $RC -eq 1 && $(ran_recipes) == "guards-self-tests guards-scan" ]] || fail "52: red scan: exit $RC, recipes '$(ran_recipes)'"
    [[ $(remind_lines) -eq 1 ]] || fail "52: red scan: want one reminder (the start), got $(remind_lines): $OUT"
}
case_53_an_unlisted_path_prints_no_reminder() {
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    printf 'more\n' >>"$REPO/crates/net/src/a.rs"
    run_selector
    [[ $(remind_lines) -eq 0 ]] || fail "53: a docs and a net source change printed the reminder: $OUT"
    [[ $RC -eq 0 ]] || fail "53: exit $RC, want 0: $OUT"
}
case_54_an_unknown_changed_set_prints_the_reminder_with_its_reason() {
    # Moved onto pigeonBase (SL-HOLD-PS1228 N8): the unknown set is an unset card base.
    new_repo
    printf 'more\n' >>"$REPO/docs/a.md"
    g config --unset branch.card.pigeonBase
    run_selector
    expect_every "54 pigeonBase unset"
    [[ $(remind_lines) -eq 2 ]] || fail "54: want the reminder twice, got $(remind_lines): $OUT"
    grep -q '^guards-card: REMIND cross-ns (changed set unknown, the pigeonBase of the current branch is unset): ' <<<"$OUT" || fail "54: the reminder does not carry the reason: $OUT"
}

# --- case 55: the guard recipes clean first (PS-953, SL-HOLD-PS953 A2; moved here by PS-1188) ----------------
# The recipes that build the guard tool depend on a private recipe that runs tools/dev/guards-clean.sh
# (one variable-free line, so the dry-run pin of case 40 holds), and the script tags the target root and
# then cleans the guard tool package. The texts are the contract (the guard tool is one package, no nested build).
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
case_55_the_recipes_that_build_the_guard_tool_depend_on_the_clean_recipe() {
    local justfile_text guard_clean_text guard_planted
    justfile_text=$(<"$root/justfile")
    guard_clean_text=$(<"$root/tools/dev/guards-clean.sh")
    guard_recipes_clean_first "$justfile_text" "$guard_clean_text" 2>"$work/guard-recipes.err" \
        || fail "55: the guard recipes do not clean the guard tool first: $(<"$work/guard-recipes.err")"
    for guard_planted in \
        "${justfile_text//guards-self-tests: _guards-clean/guards-self-tests:}" \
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

# --- cases n1-n8: the group-run selection and the card base (card PS-1228, SL-HOLD-PS1228 D3) ----------------------
# The group run (`just group-run`) cannot run here: it needs the container, a volume and the advisory database. Its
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

# The same selection, with the variables that the recipe sets for a rerun set in the calling scope (GS_TEST_MODE=1) or unset (0): the
# sourced functions read the caller's variables by dynamic scope, so a read of the mode inside them is only seen this way (case rr3).
cat >"$work/group-select-modes.sh" <<'SH'
set -uo pipefail
# shellcheck source=tools/dev/guards-select.sh
source tools/dev/guards-select.sh
if [[ ${GS_TEST_MODE:-0} == 1 ]]; then
    rerun=1 run_mode=rerun run=/runs/PS-1-rerun-20261119T000000Z GS_RERUN_SOURCE=PS-1-20261119T000000Z GS_RERUN_REASON=x
else
    rerun=0 run_mode=full run=/runs/PS-1-20261119T000000Z GS_RERUN_SOURCE='' GS_RERUN_REASON=''
fi
GS_ROOT=$(pwd -P)
GS_WORK=$(mktemp -d)
trap 'rm -rf "$GS_WORK"' EXIT
gs_group_changed_set "$@"
printf 'changed-set status=%s refusal=%s\n' "$?" "$GS_REFUSAL"
printf 'foreign=%q\n' "${GS_FOREIGN[@]+"${GS_FOREIGN[@]}"}"
printf 'paths=%q\n' "${GS_PATHS[@]+"${GS_PATHS[@]}"}"
GS_E2E_CLOSURE=() GS_E2E_CLOSURE_KNOWN=0
gs_group_select
printf 'select status=%s\n' "$?"
for name in "${!GS_GROUP_@}"; do declare -p "$name"; done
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
    # Shared files taken from main after the cut (PS-1097): foreign until pigeonBase names the new main commit.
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
case_n6_the_group_run_table_classes_each_path() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local path document="packages= docs-only=1 every=0 guards=0 shell=0 fuzz=0 cross-ns=0"
    local everything="packages= docs-only=0 every=1 guards=1 shell=1 fuzz=1 cross-ns=1"
    for path in docs/a.md README.md internal/a.md design/a.html site/index.html planning/a.yaml LICENSES/MIT.txt \
        docs/adr/0008-keystore-second-factor.md docs/architecture/v1-design.md; do
        expect_classes "$document" "$path"
    done
    expect_classes "$document" docs/a.md docs/guide/cli.md README.md
    expect_classes "packages= docs-only=1 every=0 guards=0 shell=1 fuzz=0 cross-ns=0" docs/a.sh
    # A build shape in a doc folder selects everything (finding F3).
    for path in docs/x/Cargo.toml docs/x/build.rs docs/x/.gitignore docs/x/clippy.toml docs/x/.clippy.toml \
        docs/.cargo/config.toml docs/rust-toolchain.toml internal/x/Cargo.toml site/.cargo/a; do
        expect_classes "$everything" "$path"
    done
    # The frozen vectors are test inputs of pigeon-crypto (finding F1).
    expect_classes "packages=pigeon-crypto docs-only=0 every=0 guards=0 shell=0 fuzz=0 cross-ns=0" docs/adr/vectors/x.json
    expect_classes "packages=pigeon-crypto docs-only=0 every=0 guards=0 shell=0 fuzz=0 cross-ns=0" docs/adr/vectors/x.json docs/a.md
    # The guard files that pigeon-crypto tests read (finding F2), and the rest of tools/guards.
    for path in tools/guards/keylint/suppression-sites.txt tools/guards/fixtures/clippy-bans/planted.txt; do
        expect_classes "packages=pigeon-crypto docs-only=0 every=0 guards=1 shell=1 fuzz=0 cross-ns=0" "$path"
    done
    expect_classes "packages= docs-only=0 every=0 guards=1 shell=1 fuzz=0 cross-ns=0" tools/guards/src/lib.rs
    # A *.md is a document only at the root and in the doc folders (finding F5).
    expect_classes "packages=pigeon-sdk docs-only=0 every=0 guards=0 shell=0 fuzz=0 cross-ns=0" crates/sdk/README.md
    expect_classes "packages= docs-only=0 every=0 guards=1 shell=1 fuzz=0 cross-ns=0" tools/guards/keylint/fixtures/a/README.md
    expect_classes "packages= docs-only=0 every=0 guards=1 shell=1 fuzz=0 cross-ns=0" tools/flows/fixtures/a.md
    expect_classes "$everything" e2e/README.md
    expect_classes "$everything" .github/a.md
    # A guard input in a doc folder is no document (SL-BR-PS1228 finding 1): ADR 0004 is read by the guard tool's own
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

# The stage fuzz-check (docs/security/fuzzing.md; SL-HOLD-M14-A, card PS-1283): one union trigger for the three targets. Each path
# of the first list must select it, each of the second must not, a mixed set must, and the first trigger is named.
case_n9_the_fuzz_stage_follows_the_harness_the_platform_the_manifests_and_every_unknown_path() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local path
    for path in fuzz/fuzz_targets/canary.rs fuzz/src/frame.rs fuzz/tests/reply.rs fuzz/Cargo.lock fuzz/deny.toml \
        crates/platform/src/keystore.rs crates/platform/src/lib.rs crates/platform/Cargo.toml crates/platform/build.rs \
        crates/platform/src/keystore/secret_service/bus.rs crates/sdk/Cargo.toml apps/client/Cargo.toml \
        crates/sdk/build.rs crates/sdk/rust-toolchain.toml crates/sdk/clippy.toml crates/sdk/.cargo/config.toml \
        Cargo.lock Cargo.toml rust-toolchain.toml .cargo/config.toml tools/dev/fuzz/check.sh tools/dev/Dockerfile foo/bar a//b; do
        group_classes "$path"
        [[ $GS_GROUP_FUZZ -eq 1 ]] || fail "n9 $path: fuzz-check is not selected"
    done
    for path in crates/crypto/src/lib.rs crates/core/src/lib.rs crates/node/src/main.rs docs/security/fuzzing.md \
        tools/guards/src/main.rs; do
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
    # The thread table and its script are the real ones: card-test passes --test-threads from them (card PS-1436).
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
# cargo_calls <tree> <first argument>: the logged calls that start with that argument, one per line.
cargo_calls() { grep "^$2"$'\x1f' "$1/cargo.log" || true; }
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
    local tree=$work/fake-cargo doc_rows always_rows always_on packages row flags
    local -a list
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
    grep -q -- '--workspace' "$tree/cargo.log" && fail "n7: card-doc-readers called cargo with --workspace"
    [[ -z $(cargo_calls "$tree" build) ]] || fail "n7: card-doc-readers built the node"
    for row in "${list[@]}"; do
        FAKE_CARGO_EMPTY_ROW=$row run_fake_recipe "$tree" card-doc-readers
        expect_red_before_the_run "n7: card-doc-readers with the row $row empty" "$tree"
        grep -qF "the row lists no test (renamed or moved?): $row" <<<"$OUT" || fail "n7: the empty row $row is not named: $OUT"
    done
    # card-always-on and card-test: the same per-row check over the always-on rows, under --workspace.
    run_fake_recipe "$tree" card-always-on
    expect_rows_listed_then_run "n7 control: card-always-on" "$tree" "$always_rows" "--workspace" "$always_on"
    run_fake_recipe "$tree" card-test package pigeon-sdk
    expect_rows_listed_then_run "n7 control: card-test" "$tree" "$always_rows" "--workspace" "package(pigeon-sdk) | $always_on" "--test-threads 8 --workspace"
    # The thread count is the table's lowest value over every crate the run can test (card PS-1436): the always-on rows name
    # pigeon-cli and pigeon-proto, which are not adopted, so every card-test runs at 8 today, an adopted given crate included.
    run_fake_recipe "$tree" card-test package pigeon-sdk pigeon-cli
    expect_rows_listed_then_run "n7: card-test with an unprobed crate" "$tree" "$always_rows" "--workspace" "package(pigeon-sdk) | package(pigeon-cli) | $always_on" "--test-threads 8 --workspace"
    # The same lowest-value rule with the always-on rows cut to one adopted crate (a planted copy of the justfile): only then do the
    # given crates and, for the rdeps kinds, their dependents decide, and each is held by a case.
    planted_tree=$work/fake-cargo-threads
    fake_cargo_tree "$planted_tree"
    python3 -I - "$planted_tree/justfile" <<'PY'
import re
import sys

text = open(sys.argv[1], encoding="utf-8").read()
planted = re.sub(r"^card_always_on_rows := .*$", 'card_always_on_rows := "(package(pigeon-sdk) & binary(node_wire))"', text, flags=re.M)
if planted == text:
    sys.exit("selftest: card_always_on_rows was not found in the justfile")
open(sys.argv[1], "w", encoding="utf-8").write(planted)
PY
    run_fake_recipe "$planted_tree" card-test package pigeon-sdk
    expect_rows_listed_then_run "n7: card-test of an adopted crate, adopted always-on rows" "$planted_tree" "(package(pigeon-sdk) & binary(node_wire))" "--workspace" \
        "package(pigeon-sdk) | (package(pigeon-sdk) & binary(node_wire))" "--test-threads 16 --workspace"
    run_fake_recipe "$planted_tree" card-test package pigeon-sdk pigeon-cli
    expect_rows_listed_then_run "n7: card-test of an adopted and an unprobed crate" "$planted_tree" "(package(pigeon-sdk) & binary(node_wire))" "--workspace" \
        "package(pigeon-sdk) | package(pigeon-cli) | (package(pigeon-sdk) & binary(node_wire))" "--test-threads 8 --workspace"
    FAKE_CARGO_TREE=$'pigeon-sdk v0.0.0 (/w/crates/sdk)\npigeon-cli v0.0.0 (/w/crates/cli)\nserde v1.0.0' run_fake_recipe "$planted_tree" card-test rdeps pigeon-sdk
    expect_rows_listed_then_run "n7: card-test rdeps with an unprobed dependent" "$planted_tree" "(package(pigeon-sdk) & binary(node_wire))" "--workspace" \
        "rdeps(pigeon-sdk) | (package(pigeon-sdk) & binary(node_wire))" "--test-threads 8 --workspace"
    FAKE_CARGO_TREE=$'pigeon-sdk v0.0.0 (/w/crates/sdk)\npigeon-core v0.0.0 (/w/crates/core)' run_fake_recipe "$planted_tree" card-test rdeps pigeon-sdk
    expect_rows_listed_then_run "n7: card-test rdeps with adopted dependents" "$planted_tree" "(package(pigeon-sdk) & binary(node_wire))" "--workspace" \
        "rdeps(pigeon-sdk) | (package(pigeon-sdk) & binary(node_wire))" "--test-threads 16 --workspace"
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

# The secret-type compile-fail run (`pigeon-crypto` binary `secret_types_ui`; SL-HOLD-M14-A, card PS-1280): the paths that
# make `ci-crate-review` add it (crypto-ui=1) and the ones that do not, a mixed set, the first trigger printed with %q, then
# the expression of `card-test` under the fake cargo: `rdeps-crypto-ui` adds the row to `rdeps()`, `rdeps` does not.
case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local path tree=$work/fake-cargo-ui always_rows always_on ui_row runs
    for path in crates/crypto/src/factor.rs crates/crypto/tests/ui/fail/seed_debug.stderr \
        crates/crypto/tests/ui/fail/seed_debug.stderr.license crates/crypto/tests/secret_types_ui.rs crates/crypto/Cargo.toml \
        crates/crypto/build.rs crates/crypto/clippy.toml crates/crypto/examples/a.rs crates/platform/src/keystore.rs \
        crates/proto/src/lib.rs crates/win32/src/lib.rs crates/core/Cargo.toml apps/client/Cargo.toml crates/sdk/build.rs \
        crates/core/.cargo/config.toml docs/adr/vectors/x.json docs/x/Cargo.toml Cargo.lock Cargo.toml rust-toolchain.toml \
        clippy.toml .cargo/config.toml .gitignore .config/nextest.toml justfile tools/dev/Dockerfile tools/dev/a.sh foo/bar a//b; do
        group_classes "$path"
        [[ $GS_GROUP_CRYPTO_UI -eq 1 ]] || fail "n10 $path: crypto-ui is not selected"
    done
    for path in crates/core/src/lib.rs crates/net/src/lib.rs crates/image/src/lib.rs crates/node/tests/ui/x.rs \
        crates/sdk/src/lib.rs crates/store/src/lib.rs docs/guide/cli.md docs/adr/0008-keystore-second-factor.md \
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
        "rdeps(pigeon-core) | $always_on | $ui_row" "--test-threads 8 --workspace"
    runs=$(grep "^nextest"$'\x1f'"run"$'\x1f' "$tree/cargo.log" || true)
    [[ $runs == *$'\x1f'--no-fail-fast$'\x1f'--no-tests=fail$'\x1f'* ]] || fail "n10: rdeps-crypto-ui lacks the review flags: ${runs//$'\x1f'/ }"
    run_fake_recipe "$tree" card-test rdeps pigeon-core
    expect_rows_listed_then_run "n10: card-test rdeps" "$tree" "$always_rows" "--workspace" "rdeps(pigeon-core) | $always_on" "--test-threads 8 --workspace"
    grep -q secret_types_ui "$tree/cargo.log" && fail "n10: card-test rdeps pigeon-core names secret_types_ui"
    # A renamed binary lists no test: the added row is listed first, so the stage is red before the run.
    FAKE_CARGO_EMPTY_ROW=$ui_row run_fake_recipe "$tree" card-test rdeps-crypto-ui pigeon-core
    expect_red_before_the_run "n10: card-test rdeps-crypto-ui with the row $ui_row empty" "$tree"
    grep -qF "the row lists no test (renamed or moved?): $ui_row" <<<"$OUT" || fail "n10: the empty row $ui_row is not named: $OUT"
    return 0
}

# The e2e host step (card PS-1282, SL-HOLD-PS1282 item 3): the parse of the `cargo tree` text that gives the closure, the
# paths that select the host step (e2e=1) and the ones that do not, with the closure given, unknown and grown; the union,
# the first path printed with %q, the member count, and the rule that a select-everything path alone selects it.
e2e_tree_text() { # the lines `cargo tree --prefix none --format {p}` prints for the closure of the three drivers: a registry
    # line, a git line, a path dependency that is no member (vendor/yamux), a repeated member and a proc-macro line included
    printf '%s\n' \
        'pigeon-node v0.0.0 (/w/crates/node)' 'pigeon-proto v0.0.0 (/w/crates/proto)' 'pigeon-crypto v0.0.0 (/w/crates/crypto)' \
        'pigeon-crypto v0.0.0 (/w/crates/crypto) (*)' 'pigeon-store v0.0.0 (/w/crates/store)' 'pigeon-net v0.0.0 (/w/crates/net)' \
        'pigeon-core v0.0.0 (/w/crates/core)' 'pigeon-platform v0.0.0 (/w/crates/platform)' 'pigeon-image v0.0.0 (/w/crates/image)' \
        'pigeon-sdk v0.0.0 (/w/crates/sdk)' 'pigeon-cli v0.0.0 (/w/crates/cli)' 'pigeon-win32 v0.0.0 (/w/crates/win32)' \
        'yamux v0.14.1 (/w/vendor/yamux)' 'serde v1.0.228 (*)' 'serde_derive v1.0.228 (proc-macro)' \
        'libsignal-core v0.1.0 (https://github.com/signalapp/libsignal?rev=b2a5c30f#b2a5c30f)' 'pigeon-sdk-node v1.0.0' 'pigeon-client v1.0.0 (*)'
}
e2e_closure_from() { gs_e2e_parse_tree <<<"$1"; }
e2e_closure_text() { e2e_closure_from "$(e2e_tree_text)"; }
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
    [[ $members == "crates/node crates/proto crates/crypto crates/store crates/net crates/core crates/platform crates/image crates/sdk crates/cli crates/win32" ]] \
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
    # The paths of the holder, with the closure known: every one selects the host step.
    e2e_closure_text
    for path in crates/node/src/main.rs crates/cli/src/create.rs crates/sdk/examples/f09_conflicting_identity.rs crates/sdk/tests/f06_link_device.rs \
        crates/core/src/padding.rs crates/store/src/key_files.rs crates/crypto/tests/vectors/ml_dsa_87/openssl_frozen.txt crates/image/src/lib.rs \
        crates/net/src/lib.rs crates/proto/src/lib.rs crates/platform/src/keystore.rs crates/win32/src/lib.rs crates/sdk-node/Cargo.toml \
        crates/sdk-node/build.rs apps/client/Cargo.toml Cargo.lock Cargo.toml rust-toolchain.toml clippy.toml .cargo/config.toml Dockerfile \
        .dockerignore vendor/yamux/src/lib.rs e2e/harness/run.sh e2e/flows/f04_unlock_with_factor/flow.sh e2e/cli/Dockerfile e2e/compose.yml \
        e2e/README.md docs/flows.yaml tools/dev/secret-service/control.py tools/dev/product-artifact-check.sh tools/dev/guards-select.sh justfile \
        .config/nextest.toml .github/workflows/probe.yml foo/bar a//b crates/ghost/src/lib.rs crates/sdk-node README.md.d/x docs/x/Cargo.toml \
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
        internal/gates/M1.3.md design/tokens.json site/index.html planning/tasks.yaml LICENSES/AGPL-3.0-only.txt CONTRIBUTING.md README.md \
        tools/guards/src/main.rs tools/guards/Cargo.toml tools/flows/check_flows.py tools/refactor/loc.py fuzz/src/lib.rs fuzz/Cargo.toml; do
        expect_e2e 0 "$path"
        expect_e2e_pure 0 "$path"
        [[ -z $GS_GROUP_E2E_PATH ]] || fail "n11 $path: a diff with no trigger names '$GS_GROUP_E2E_PATH'"
    done
    # A union takes any one trigger; the first one is printed, with %q.
    expect_e2e 1 crates/sdk-node/src/lib.rs crates/core/src/lib.rs
    [[ $GS_GROUP_E2E_PATH == crates/core/src/lib.rs ]] || fail "n11: the first trigger is '$GS_GROUP_E2E_PATH'"
    expect_e2e 1 docs/guide/cli.md 'crates/core/a b'
    [[ $GS_GROUP_E2E_PATH == 'crates/core/a\ b' ]] || fail "n11: the trigger path is not printed with %q: '$GS_GROUP_E2E_PATH'"
    [[ $GS_GROUP_E2E_MEMBERS -eq 11 ]] || fail "n11: the member count is '$GS_GROUP_E2E_MEMBERS', want 11"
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

# The verdict of the group run (SL-PS1282-SIGN item 2): green only with no red stage and no pending host step; every pending
# flag alone, a red stage alone, an empty or unknown flag and a wrong argument count are not green.
case_n12_the_group_verdict_is_green_only_with_no_red_stage_and_no_pending_host_step() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    gs_group_verdict '' 0 0 0 0 || fail "n12: no red stage and no pending host step is not green"
    gs_group_verdict 'sweep' 0 0 0 0 && fail "n12: a red stage is green"
    gs_group_verdict '' 1 0 0 0 && fail "n12: a pending cross-ns host step alone is green"
    gs_group_verdict '' 0 1 0 0 && fail "n12: the Dockerfile card alone is green"
    gs_group_verdict '' 0 0 1 0 && fail "n12: a pending e2e host step alone is green"
    gs_group_verdict '' 1 1 1 0 && fail "n12: every pending host step is green"
    gs_group_verdict '' '' 0 0 0 && fail "n12: an empty cross-ns flag is green"
    gs_group_verdict '' 0 '' 0 0 && fail "n12: an empty Dockerfile flag is green"
    gs_group_verdict '' 0 0 '' 0 && fail "n12: an empty e2e flag is green"
    gs_group_verdict '' 0 0 2 0 && fail "n12: an unknown e2e flag is green"
    gs_group_verdict '' 0 0 0 && fail "n12: four arguments are green"
    gs_group_verdict '' 0 0 0 0 0 && fail "n12: six arguments are green"
    return 0
}

# --- cases rr1-rr6: the rerun mode of the group run (card PS-1381, SL-P1-PS1381 I9; docs/dev.md "Rerun mode") --------
# The recipe cannot run here (container, volume, advisory database); the names and rules of a rerun are pure functions of the
# selector that the recipe sources, and the refusals that a rerun keeps are read from the recipe text and, for the ones before
# the first stage, from the real recipe.

# rr_dir <runs folder> <name> <summary text>: a run directory with a ledger.tsv (that reached its closing sweep) and, when the text is not `-`, a summary.txt.
rr_dir() {
    mkdir -p "$1/$2"
    printf 'end\tclosing-sweep\t0\t1\n' >"$1/$2/ledger.tsv"
    if [[ $3 != - ]]; then printf '%s\n' "$3" >"$1/$2/summary.txt"; fi
}
# rr_evidence <dir>: status of gs_group_run_is_evidence on the directory made read-only for the call (a finished run is).
rr_evidence() {
    local status=0
    [[ -d $1 ]] || return 1
    chmod a-w "$1"
    gs_group_run_is_evidence "$1" || status=$?
    chmod u+w "$1"
    return "$status"
}

# A rerun is never green and never approve evidence (crit 3, the negative control): the verdict, the name and the summary line.
case_rr1_a_rerun_run_is_never_green() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local runs=$work/rr1 green
    gs_group_verdict '' 0 0 0 0 || fail "rr1: a clean full run is not green"
    gs_group_verdict '' 0 0 0 1 && fail "rr1: a clean rerun is green"
    gs_group_verdict '' 0 0 0 '' && fail "rr1: an empty rerun flag is green"
    gs_group_verdict '' 0 0 0 2 && fail "rr1: an unknown rerun flag is green"
    gs_group_verdict '' 0 0 0 1 && fail "rr1: the rerun flag is not read"
    rm -rf "$runs"
    green=$'tree hash at start: x\ngroup-run: GREEN'
    rr_dir "$runs" PS-1-20261119T100000Z "$green"
    rr_evidence "$runs/PS-1-20261119T100000Z" || fail "rr1: a finished green full run is no evidence"
    # The same summary under a rerun name, a doctored summary, a writable directory, a missing or red summary: never evidence.
    rr_dir "$runs" PS-1-rerun-20261119T100100Z "$green"
    rr_evidence "$runs/PS-1-rerun-20261119T100100Z" && fail "rr1: a run directory named -rerun- is evidence"
    rr_dir "$runs" PS-1-20261119T100200Z "$GS_RERUN_LINE"$'\n'"$green"
    rr_evidence "$runs/PS-1-20261119T100200Z" && fail "rr1: a summary with the rerun line is evidence"
    gs_group_run_is_evidence "$runs/PS-1-20261119T100000Z" && fail "rr1: a writable run directory is evidence"
    rr_dir "$runs" PS-1-20261119T100300Z -
    rr_evidence "$runs/PS-1-20261119T100300Z" && fail "rr1: a run without a summary is evidence"
    rr_dir "$runs" PS-1-20261119T100400Z $'group-run: RED: sweep'
    rr_evidence "$runs/PS-1-20261119T100400Z" && fail "rr1: a red run is evidence"
    rr_dir "$runs" PS-1-20261119T100500Z $'group-run: GREEN (almost)'
    rr_evidence "$runs/PS-1-20261119T100500Z" && fail "rr1: a line that only starts with the green line is evidence"
    rr_evidence "$runs/PS-1-20261119T0000" && fail "rr1: a missing directory is evidence"
    return 0
}

# The name of a rerun run directory is marked, a full run's is not, and an unmarked or green-looking rerun is never a base (crit 3).
case_rr2_a_rerun_run_dir_is_named_rerun_and_writes_no_base_record() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local name
    name=$(gs_group_run_name PS-1_PS-2 full 20261119T101500Z)
    [[ $name == PS-1_PS-2-20261119T101500Z ]] || fail "rr2: the full run name is $name"
    name=$(gs_group_run_name PS-1_PS-2 rerun 20261119T101500Z)
    [[ $name == PS-1_PS-2-rerun-20261119T101500Z ]] || fail "rr2: the rerun name is not marked: $name"
    gs_group_run_name PS-1 other 20261119T101500Z >/dev/null && fail "rr2: an unknown mode names a run"
    # A rerun that ended with the green line still is no base: the name alone refuses it, as the summary line alone does.
    rm -rf "$work/rr2"
    rr_dir "$work/rr2" "$(gs_group_run_name PS-1 rerun 20261119T101500Z)" 'group-run: GREEN'
    rr_evidence "$work/rr2/PS-1-rerun-20261119T101500Z" && fail "rr2: a rerun directory is a base"
    rr_dir "$work/rr2" "$(gs_group_run_name PS-1 full 20261119T101600Z)" "$GS_RERUN_LINE"$'\n''group-run: GREEN'
    rr_evidence "$work/rr2/PS-1-20261119T101600Z" && fail "rr2: a directory with the rerun line is a base"
    return 0
}

# select_in_mode <0|1> <paths.list>: the selection of group-select-modes.sh in $REPO with the rerun variables unset (0) or set (1).
select_in_mode() {
    (cd "$REPO" && GS_TEST_MODE=$1 bash "$work/group-select-modes.sh" "$2" 2>&1)
}

# recipe_live <recipe text>: the live lines of a recipe: no blank line and no line that is only a comment.
recipe_live() { grep -vE '^[[:space:]]*(#|$)' <<<"$1" || true; }
# live_once <recipe text> <fixed text> <what>: fails unless exactly one live line of the recipe holds the text in its code (a comment
# never counts, a full-line one or a trailing ` # ...` one; a repeated or missing line is not a pass: guards-and-source-rules.md).
live_once() {
    local count
    count=$(recipe_live "$1" | NEEDLE=$2 awk 'BEGIN { needle = ENVIRON["NEEDLE"] } { at = index($0, needle); if (at > 0 && substr($0, 1, at - 1) !~ / # /) count++ } END { print count + 0 }')
    [[ $count -eq 1 ]] || fail "$3: $count live lines hold '$2', want exactly 1"
}
# The one place a rerun may be read before the first stage (the sweep marker): every live line of the recipe before it that names the
# mode or the rerun, byte for byte and in order. Anything else that reads the mode there could skip a refusal (a derived name such as
# `$run_mode` or `$GS_RERUN_SOURCE` included), so a new line is a reviewed edit of this list, never a pass.
RERUN_BEFORE_THE_SWEEP=$(
    cat <<'EOF'
_group-body rerun +cards:
    rerun={{ quote(rerun) }}
    for function in gs_group_changed_set gs_group_select gs_e2e_parse_tree gs_group_verdict gs_group_run_name gs_rerun_pick_source gs_rerun_failed_keys gs_rerun_keep_rows gs_rerun_gates gs_carry_pick_base; do
    joined=$(IFS=_; echo "${cards[*]}") run_mode=full
    if [[ $rerun -eq 1 ]]; then run_mode=rerun; fi
    if [[ $rerun -eq 1 ]] && ! gs_rerun_pick_source "$runs" "$joined"; then refuse "rerun: $GS_RERUN_REASON"; fi
    GS_CARRY_BASE="" GS_CARRY_REASON="a rerun carries nothing"
    if [[ $rerun -eq 0 ]]; then gs_carry_pick_base "$runs" "$joined" || :; fi
    run=$runs/$(gs_group_run_name "$joined" "$run_mode" "$(date -u +%Y%m%dT%H%M%SZ)")
    if [[ $rerun -eq 1 ]]; then
        say "$GS_RERUN_LINE"
        say "rerun: reads the ledger of $GS_RERUN_SOURCE; runs the tests of the touched crates, ci-selftest when the guards are selected, the acceptance rows and the mutant rows that run did not pass; never GREEN, exit status 3 when no stage is red"
    if [[ $rerun -eq 0 ]]; then
    if [[ $e2e -eq 1 && $rerun -eq 0 ]]; then say "select: the e2e host step is required: start it now, beside this run, on the tree of hash $hash_start (docs/dev.md \"Group run\", host steps)"; fi
EOF
)

# Every refusal of the group run stays in the rerun (crit 2): the ones before the first stage are run for both recipes, the rest
# is read from the recipe: the live lines before the sweep marker that name the rerun are a closed list (RERUN_BEFORE_THE_SWEEP),
# the source of a rerun is refused when there is none, and the verdict reads the flag.
# shellcheck disable=SC2016 # the recipe text is searched for, not expanded
case_rr3_a_rerun_run_keeps_every_refusal() {
    local recipe name status out env_base before flagged
    recipe=$(just --justfile "$JUSTFILE_UNDER_TEST" --working-directory "$root" --show _group-body) || { fail "rr3: cannot read the recipe"; return 0; }
    env_base=(PATH="$PATH" HOME="$work" CARGO_TARGET_DIR=/target DEV_MIN_FREE_GB=1)
    for name in group-run group-rerun; do
        refused() { # <label> <expected word in the refusal> <NAME=value>... -- <recipe words>
            local label=$1 word=$2; shift 2
            local vars=(); while [[ $1 != -- ]]; do vars+=("$1"); shift; done; shift
            status=0
            out=$(env -i "${env_base[@]}" "${vars[@]}" just --justfile "$JUSTFILE_UNDER_TEST" --working-directory "$root" "$name" "$@" 2>&1) || status=$?
            [[ $status -eq 2 && $out == *"$word"* && $out == *"no stage started"* ]] || fail "rr3: $name $label: exit $status, output: $out"
        }
        refused "a card word that is not PS-<number>" "distinct PS-<number>" -- PS-x
        refused "a repeated card" "distinct PS-<number>" -- PS-1 PS-1
        refused "a target that is not /target" "CARGO_TARGET_DIR" CARGO_TARGET_DIR=/other -- PS-1
        refused "no disk floor" "DEV_MIN_FREE_GB" DEV_MIN_FREE_GB= -- PS-1
        refused "a compiler wrapper" "compiler wrapper" RUSTC_WRAPPER=sccache -- PS-1
        refused "a build wrapper" "compiler wrapper" CARGO_BUILD_RUSTC_WRAPPER=sccache -- PS-1
        refused "nine mutant jobs" "MUTANTS_JOBS" MUTANTS_JOBS=9 -- PS-1
    done
    # The closed list: the marker once, then the live lines before it that name the mode or the rerun.
    [[ $(grep -c '^    # --- the sweep: a forced rebuild' <<<"$recipe") -eq 1 ]] || fail "rr3: the sweep marker is not in the recipe exactly once"
    before=$(sed '/^    # --- the sweep: a forced rebuild/,$d' <<<"$recipe")
    flagged=$(recipe_live "$before" | grep -iE 'rerun|run_mode' || true)
    [[ $flagged == "$RERUN_BEFORE_THE_SWEEP" ]] || fail "rr3: the live lines that name the rerun before the first stage are not the reviewed list: $(diff <(printf '%s\n' "$RERUN_BEFORE_THE_SWEEP") <(printf '%s\n' "$flagged") | head -6)"
    live_once "$recipe" 'if [[ $rerun -eq 1 ]] && ! gs_rerun_pick_source "$runs" "$joined"; then refuse "rerun: $GS_RERUN_REASON"; fi' "rr3: a rerun with no source run is not refused"
    # The refusal of the selection is decided in sourced code that runs in the recipe's own scope and sees its variables: it is read by
    # behaviour. gs_group_changed_set and gs_group_select on one refused and one admitted tree, with the rerun variables unset and set:
    # the status, the refusal, the foreign and changed paths and every GS_GROUP_* result are identical.
    local list refused_unset refused_set admitted_unset admitted_set
    write_list sdk crates/sdk/
    list=$LIST
    new_repo
    printf 'more\n' >>"$REPO/crates/sdk/src/a.rs"
    printf 'more\n' >>"$REPO/docs/a.md"
    refused_unset=$(select_in_mode 0 "$list")
    refused_set=$(select_in_mode 1 "$list")
    [[ $refused_unset == *"outside the card paths"* && $refused_unset == *"foreign=docs/a.md"* ]] || fail "rr3: the refused fixture is not refused: $refused_unset"
    [[ $refused_unset == "$refused_set" ]] || fail "rr3: a rerun changes the refusal of a tree outside the card paths: $(diff <(printf '%s\n' "$refused_unset") <(printf '%s\n' "$refused_set") | head -6)"
    new_repo
    printf 'more\n' >>"$REPO/crates/sdk/src/a.rs"
    admitted_unset=$(select_in_mode 0 "$list")
    admitted_set=$(select_in_mode 1 "$list")
    [[ $admitted_unset == *"refusal="$'\n'* && $admitted_unset == *'GS_GROUP_PACKAGES=([0]="pigeon-sdk")'* ]] || fail "rr3: the admitted fixture does not select its crate: $admitted_unset"
    [[ $admitted_unset == "$admitted_set" ]] || fail "rr3: a rerun changes the selection of an admitted tree: $(diff <(printf '%s\n' "$admitted_unset") <(printf '%s\n' "$admitted_set") | head -6)"
    live_once "$recipe" 'gs_group_verdict "$red" "$cross_ns" "$dockerfile_card" "$e2e" "$rerun"' "rr3: the verdict does not read the rerun flag"
    return 0
}

# A rerun selects the touched crates' tests, the failed mutant rows, the self-test cases and the acceptance rows (crit 2), by behaviour
# (gs_rerun_keep_rows, gs_rerun_gates, the packages of the selection), and the recipe calls each of them exactly once.
# shellcheck disable=SC2016 # the recipe text is searched for, not expanded
case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local ledger=$work/rr4-ledger.tsv keys recipe stages
    printf '%s\t%s\t%s\t%s\n' \
        gate preflight 0 0 gate sweep 0 5 gate select 1 0 \
        mutant sweep-PS-1-a 0 3 mutant diff-PS-1-a 0 1 mutant mutants-PS-1-a 2 100 mutant tar-PS-1-a 1 1 mutant tar-PS-1-b 0 1 mutant mutants-PS-1-b 0 90 \
        mutant tar-PS-1-g 1 1 mutant diff-PS-1-h 1 1 mutant sweep-PS-1-i 1 1 \
        mutant PS-1-b:evidence 1 0 mutant mutants-PS-1-c SKIPPED 0 mutant hand-PS-1-hand 3 40 mutant hand-PS-1-hand-daemon 0 40 \
        mutant PS-1-d:disk-full 28 0 mutant mutants-PS-1-e 0 80 mutant sweep-PS-1-e 0 3 mutant PS-1-f:environment 1 0 \
        mutant carry-PS-1-j 1 1 mutant sweep-PS-1-k-again 1 1 end closing-sweep 0 2 >"$ledger"
    keys=$(gs_rerun_failed_keys "$ledger" | paste -sd' ' -)
    [[ $keys == 'PS-1-a PS-1-b PS-1-c PS-1-d PS-1-f PS-1-g PS-1-h PS-1-hand PS-1-i PS-1-j PS-1-k' ]] || fail "rr4: the failed rows are '$keys'"
    : >"$ledger"
    [[ -z $(gs_rerun_failed_keys "$ledger") ]] || fail "rr4: an empty ledger has failed rows"
    # The rows to rerun: a failed scope kept, a passed one dropped, the two hand lists told apart, a failed key without a row named.
    local plan_scopes=("PS-1 a crates/ pigeon-core pigeon-core all() default" "PS-1 b crates/ pigeon-core pigeon-core all() default" "PS-2 a crates/ pigeon-net pigeon-net all() daemon")
    local plan_hands=("PS-1 hand.list default" "PS-1 hand-daemon.list daemon" "PS-2 hand.list default")
    gs_rerun_keep_rows $'PS-1-a\nPS-1-hand-daemon\nPS-2-a\nPS-3-z\nPS-1-gone\n'
    [[ ${#GS_RERUN_SCOPES[@]} -eq 2 && ${GS_RERUN_SCOPES[0]} == "PS-1 a "* && ${GS_RERUN_SCOPES[1]} == "PS-2 a "* ]] || fail "rr4: the failed scopes kept are: ${GS_RERUN_SCOPES[*]}"
    [[ ${#GS_RERUN_HANDS[@]} -eq 1 && ${GS_RERUN_HANDS[0]} == "PS-1 hand-daemon.list daemon" ]] || fail "rr4: the failed hand lists kept are: ${GS_RERUN_HANDS[*]}"
    [[ ${GS_RERUN_UNMATCHED[*]} == "PS-1-gone PS-3-z" ]] || fail "rr4: the failed keys with no row are: ${GS_RERUN_UNMATCHED[*]}"
    gs_rerun_keep_rows ''
    [[ ${#GS_RERUN_SCOPES[@]} -eq 0 && ${#GS_RERUN_HANDS[@]} -eq 0 && ${#GS_RERUN_UNMATCHED[@]} -eq 0 ]] || fail "rr4: no failed key keeps a row"
    gs_rerun_keep_rows $'PS-1-hand\n'
    [[ ${#GS_RERUN_HANDS[@]} -eq 1 && ${GS_RERUN_HANDS[0]} == "PS-1 hand.list default" && ${#GS_RERUN_SCOPES[@]} -eq 0 ]] || fail "rr4: the hand list key keeps ${GS_RERUN_HANDS[*]} and scopes ${GS_RERUN_SCOPES[*]}"
    # The test stages: the touched crates, the self-tests when the guards are selected, every acceptance row; none for a diff with none.
    stages=$(gs_rerun_gates 3 0 0 | paste -sd' ' -)
    [[ $stages == tests ]] || fail "rr4: a crate alone gives '$stages'"
    stages=$(gs_rerun_gates 0 1 0 | paste -sd' ' -)
    [[ $stages == selftest ]] || fail "rr4: a tools-only diff gives '$stages', not its self-tests"
    stages=$(gs_rerun_gates 0 0 2 | paste -sd' ' -)
    [[ $stages == accepts ]] || fail "rr4: acceptance rows alone give '$stages'"
    stages=$(gs_rerun_gates 2 1 1 | paste -sd' ' -)
    [[ $stages == 'tests selftest accepts' ]] || fail "rr4: everything gives '$stages'"
    [[ -z $(gs_rerun_gates 0 0 0) ]] || fail "rr4: a diff with no crate, no guards and no row has a test stage"
    gs_rerun_gates 1 2 0 >/dev/null && fail "rr4: an unknown guards flag is accepted"
    gs_rerun_gates 1 1 >/dev/null && fail "rr4: two arguments are accepted"
    # The touched crates, a new test file or module of a crate included, are the packages of the tests.
    group_classes crates/foo/tests/new_case.rs
    [[ $GCLASS == "packages=pigeon-foo "* ]] || fail "rr4: a new test file does not select its crate: $GCLASS"
    group_classes crates/foo/src/a.rs crates/bar/src/tests/b.rs apps/baz/src/c.rs
    [[ $GCLASS == "packages=pigeon-bar pigeon-baz pigeon-foo "* ]] || fail "rr4: the touched crates are not selected: $GCLASS"
    # The recipe wires each of them, once, in live text (a commented copy of a line is no wiring).
    recipe=$(just --justfile "$JUSTFILE_UNDER_TEST" --working-directory "$root" --show _group-body) || { fail "rr4: cannot read the recipe"; return 0; }
    live_once "$recipe" 'gs_rerun_failed_keys "$runs/$GS_RERUN_SOURCE/ledger.tsv"' "rr4: the failed rows are not read from the source ledger"
    live_once "$recipe" 'gs_rerun_keep_rows "$failed_text"' "rr4: the failed rows are not turned into rows to rerun"
    live_once "$recipe" 'plan_scopes=("${GS_RERUN_SCOPES[@]+"${GS_RERUN_SCOPES[@]}"}") plan_hands=("${GS_RERUN_HANDS[@]+"${GS_RERUN_HANDS[@]}"}")' "rr4: the plan is not the kept rows"
    live_once "$recipe" 'rerun_gates=$(gs_rerun_gates "${#packages[@]}" "$guards_full" "${#plan_accepts[@]}")' "rr4: the test stages are not those of gs_rerun_gates"
    live_once "$recipe" "tests) run_stage gate rerun-tests -- \"\${just_cmd[@]}\" _group-accept \"\$(IFS=,; echo \"\${packages[*]}\")\" 'all()' default ;;" "rr4: the tests stage is not nextest of the touched crates"
    live_once "$recipe" 'selftest) run_stage gate rerun-ci-selftest -- "${just_cmd[@]}" ci-selftest ;;' "rr4: the selftest stage is not ci-selftest"
    live_once "$recipe" 'accepts) run_accept_rows ;;' "rr4: the acceptance rows are not run"
    live_once "$recipe" 'run_stage gate "accept-$card-$id" -- "${just_cmd[@]}" _group-accept "$pkgs" "$filter" "$mode"' "rr4: an acceptance row is not run as nextest"
    return 0
}

# The run a rerun reads: the newest run of exactly these cards (full or rerun), finished and with a ledger; else a refusal.
case_rr5_a_rerun_reads_the_newest_finished_run_of_its_cards_and_is_refused_without_one() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local runs=$work/rr5 status
    rm -rf "$runs"
    mkdir -p "$runs"
    gs_rerun_pick_source "$runs" PS-1 && fail "rr5: an empty runs folder gives a source"
    [[ $GS_RERUN_REASON == "no earlier run"* ]] || fail "rr5: the reason for no run is '$GS_RERUN_REASON'"
    rr_dir "$runs" PS-1-20261119T100000Z -
    rr_dir "$runs" PS-1-rerun-20261119T110000Z -
    rr_dir "$runs" PS-1_PS-2-20261119T120000Z -
    rr_dir "$runs" PS-12-20261119T130000Z -
    : >"$runs/PS-1-20261119T150000Z"
    chmod -R a-w "$runs"
    gs_rerun_pick_source "$runs" PS-1 || fail "rr5: no source: $GS_RERUN_REASON"
    [[ $GS_RERUN_SOURCE == PS-1-rerun-20261119T110000Z ]] || fail "rr5: the source is $GS_RERUN_SOURCE (another card set or a plain file was read, or a name beat the stamp)"
    chmod -R u+w "$runs"
    rr_dir "$runs" PS-1-20261119T140000Z -
    chmod -R a-w "$runs"
    gs_rerun_pick_source "$runs" PS-1 || fail "rr5: no source (the full run is newer): $GS_RERUN_REASON"
    [[ $GS_RERUN_SOURCE == PS-1-20261119T140000Z ]] || fail "rr5: a rerun by name beat the newer full run: $GS_RERUN_SOURCE"
    # A writable newest run (running, or killed) and one without a ledger are refused, never skipped for an older one.
    chmod -R u+w "$runs"
    status=0
    gs_rerun_pick_source "$runs" PS-1 || status=$?
    [[ $status -ne 0 && $GS_RERUN_REASON == *"still writable"* && -z $GS_RERUN_SOURCE ]] || fail "rr5: a writable newest run is read (status $status, '$GS_RERUN_REASON')"
    rm "$runs/PS-1-20261119T140000Z/ledger.tsv"
    chmod -R a-w "$runs"
    status=0
    gs_rerun_pick_source "$runs" PS-1 || status=$?
    [[ $status -ne 0 && $GS_RERUN_REASON == *"no readable ledger.tsv"* ]] || fail "rr5: a run without a ledger is read (status $status, '$GS_RERUN_REASON')"
    # A run that died before its end (a ledger with no closing-sweep line) is refused, never read as "none failed".
    chmod -R u+w "$runs"
    printf 'gate\tpreflight\t0\t0\n' >"$runs/PS-1-20261119T140000Z/ledger.tsv"
    chmod -R a-w "$runs"
    status=0
    gs_rerun_pick_source "$runs" PS-1 || status=$?
    [[ $status -ne 0 && $GS_RERUN_REASON == *"closing-sweep"* && -z $GS_RERUN_SOURCE ]] || fail "rr5: a run that died before its end is read (status $status, '$GS_RERUN_REASON')"
    chmod -R u+w "$runs"
    : >"$runs/PS-1-20261119T140000Z/ledger.tsv"
    chmod -R a-w "$runs"
    status=0
    gs_rerun_pick_source "$runs" PS-1 || status=$?
    [[ $status -ne 0 && $GS_RERUN_REASON == *"closing-sweep"* ]] || fail "rr5: a run with an empty ledger is read (status $status, '$GS_RERUN_REASON')"
    chmod -R u+w "$runs"
    return 0
}

# --- cases cb2 to cb4: a run with only the e2e host step open is a carry base when that step passed on its tree hash (card PS-1399,
# SL-PS1398 decision (b), B1 to B4, N1 to N8; docs/dev.md "Carry and narrow", "The base").
CB_HASH=$(printf 'ab%.0s' {1..32})
CB_OTHER=$(printf 'cd%.0s' {1..32})
# cb_run <runs> <name> <start hash> <end hash> <pending hash or -> [extra summary line]...: a finished run folder whose summary ends
# with the one e2e HOST-STEP-PENDING line (HASH= the pending hash), read-only; `-` as the pending hash writes no such line.
cb_run() {
    local runs=$1 name=$2 start=$3 end=$4 pending=$5 line
    shift 5
    rr_dir "$runs" "$name" -
    {
        echo "tree hash at start: $start"
        echo "tree hash at end:   $end"
        for line in "$@"; do echo "$line"; done
        if [[ $pending != - ]]; then echo "HOST-STEP-PENDING: e2e, every runner of e2e/harness/run.sh and e2e/flows/*/run.sh, on the tree of hash $pending: the e2e host step of docs/dev.md (HASH=$pending); this run is not green until it has exited 0"; fi
    } >"$runs/$name/summary.txt"
    chmod -R a-w "$runs/$name"
}
# cb_stamp <runs> <hash> <content>: the stamp file of the host step, written as the command writes it.
cb_stamp() {
    mkdir -p "$1/e2e-passed"
    printf '%s' "$3" >"$1/e2e-passed/$2"
}
# cb_base <runs> <name>: status of gs_group_run_is_carry_base.
cb_base() { gs_group_run_is_carry_base "$1/$2" "$1"; }
cb_clean() { chmod -R u+w "$1" 2>/dev/null || true; rm -rf "$1"; mkdir -p "$1"; }
case_cb2_a_pending_e2e_run_is_a_carry_base_only_with_its_stamp() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local runs=$work/cb2 name=PS-1-20261119T100000Z h=$CB_HASH
    cb_clean "$runs"
    # N1: pending e2e + a valid stamp is a base; the picker takes it; N7: it is still no approve evidence.
    cb_run "$runs" $name "$h" "$h" "$h"
    cb_stamp "$runs" "$h" "$h"$'\n'
    cb_base "$runs" $name || fail "cb2 N1: a pending-e2e run with its stamp is no base"
    gs_carry_pick_base "$runs" PS-1 || fail "cb2 N1: the picker finds no base: $GS_CARRY_REASON"
    [[ $GS_CARRY_BASE == "$name" ]] || fail "cb2 N1: the picker took '$GS_CARRY_BASE'"
    # shellcheck disable=SC2310
    if gs_group_run_is_evidence "$runs/$name"; then fail "cb2 N7: a pending-e2e run with a stamp is approve evidence"; fi
    # N2: no stamp.
    cb_clean "$runs"; cb_run "$runs" $name "$h" "$h" "$h"
    # shellcheck disable=SC2310
    if cb_base "$runs" $name; then fail "cb2 N2: a pending-e2e run with no stamp is a base"; fi
    # N3: the stamp of another hash, a stamp whose content is not its name, a link, no newline, a second line, a linked folder.
    cb_stamp "$runs" "$CB_OTHER" "$CB_OTHER"$'\n'
    # shellcheck disable=SC2310
    if cb_base "$runs" $name; then fail "cb2 N3: the stamp of another hash makes a base"; fi
    cb_stamp "$runs" "$h" "$CB_OTHER"$'\n'
    # shellcheck disable=SC2310
    if cb_base "$runs" $name; then fail "cb2 N3: a stamp with other content makes a base"; fi
    printf '%s' "$h" >"$runs/e2e-passed/$h"
    # shellcheck disable=SC2310
    if cb_base "$runs" $name; then fail "cb2 N3: a stamp with no newline makes a base"; fi
    printf '%s\n%s\n' "$h" "$h" >"$runs/e2e-passed/$h"
    # shellcheck disable=SC2310
    if cb_base "$runs" $name; then fail "cb2 N3: a stamp with a second line makes a base"; fi
    rm -f "$runs/e2e-passed/$h"; printf '%s\n' "$h" >"$runs/e2e-passed/real"; ln -s real "$runs/e2e-passed/$h"
    # shellcheck disable=SC2310
    if cb_base "$runs" $name; then fail "cb2 N3: a stamp that is a link makes a base"; fi
    rm -rf "$runs/e2e-passed"; mkdir "$runs/real-stamps"; printf '%s\n' "$h" >"$runs/real-stamps/$h"; ln -s real-stamps "$runs/e2e-passed"
    # shellcheck disable=SC2310
    if cb_base "$runs" $name; then fail "cb2 N3: a stamp folder that is a link makes a base"; fi
    # N4: the stamp is valid but the run is red, a Dockerfile card, or has the cross-namespace host step open too.
    local extra
    for extra in 'group-run: RED: card-review' 'DOCKERFILE-CARD: tools/dev/Dockerfile changed: x' 'HOST-STEP-PENDING: the cross-namespace Secret Service test runs on the host'; do
        cb_clean "$runs"; cb_run "$runs" $name "$h" "$h" "$h" "$extra"; cb_stamp "$runs" "$h" "$h"$'\n'
        # shellcheck disable=SC2310
        if cb_base "$runs" $name; then fail "cb2 N4: a run with '$extra' and a stamp is a base"; fi
    done
    cb_clean "$runs"; cb_run "$runs" $name "$h" "$h" - 'HOST-STEP-PENDING: the cross-namespace Secret Service test runs on the host'; cb_stamp "$runs" "$h" "$h"$'\n'
    # shellcheck disable=SC2310
    if cb_base "$runs" $name; then fail "cb2 N4: a run with only the cross-namespace step open is a base"; fi
    # N5: HASH= differs from the start hash, or the start and end hashes differ.
    cb_clean "$runs"; cb_run "$runs" $name "$CB_OTHER" "$CB_OTHER" "$h"; cb_stamp "$runs" "$h" "$h"$'\n'
    # shellcheck disable=SC2310
    if cb_base "$runs" $name; then fail "cb2 N5: HASH= differs from the tree hash at start and end, and the run is a base"; fi
    cb_clean "$runs"; cb_run "$runs" $name "$h" "$CB_OTHER" "$h"; cb_stamp "$runs" "$h" "$h"$'\n'
    # shellcheck disable=SC2310
    if cb_base "$runs" $name; then fail "cb2 N5: a run whose tree hash changed between start and end is a base"; fi
    cb_clean "$runs"; cb_run "$runs" $name "$CB_OTHER" "$h" "$h"; cb_stamp "$runs" "$h" "$h"$'\n'
    # shellcheck disable=SC2310
    if cb_base "$runs" $name; then fail "cb2 N5: a run whose HASH= differs from its start hash is a base"; fi
    # N6: a writable run, a rerun name or a rerun line, with a valid stamp.
    cb_clean "$runs"; cb_run "$runs" $name "$h" "$h" "$h"; cb_stamp "$runs" "$h" "$h"$'\n'; chmod u+w "$runs/$name"
    # shellcheck disable=SC2310
    if cb_base "$runs" $name; then fail "cb2 N6: a writable run with a stamp is a base"; fi
    cb_clean "$runs"; cb_run "$runs" PS-1-rerun-20261119T100000Z "$h" "$h" "$h"; cb_stamp "$runs" "$h" "$h"$'\n'
    # shellcheck disable=SC2310
    if cb_base "$runs" PS-1-rerun-20261119T100000Z; then fail "cb2 N6: a rerun name with a stamp is a base"; fi
    cb_clean "$runs"; cb_run "$runs" $name "$h" "$h" "$h" "$GS_RERUN_LINE"; cb_stamp "$runs" "$h" "$h"$'\n'
    # shellcheck disable=SC2310
    if cb_base "$runs" $name; then fail "cb2 N6: a run with the rerun line and a stamp is a base"; fi
    # A green run stays a base with no stamp at all, and an unfinished ledger (no closing sweep) is no base.
    cb_clean "$runs"; cb_run "$runs" $name "$h" "$h" - "$GS_GREEN_LINE"
    cb_base "$runs" $name || fail "cb2: a green run is no base"
    cb_clean "$runs"; cb_run "$runs" $name "$h" "$h" "$h"; chmod -R u+w "$runs/$name"; : >"$runs/$name/ledger.tsv"; chmod -R a-w "$runs/$name"; cb_stamp "$runs" "$h" "$h"$'\n'
    # shellcheck disable=SC2310
    if cb_base "$runs" $name; then fail "cb2: a run with no closing-sweep line is a base"; fi
    cb_clean "$runs"
}
# cb3 (B4): no line of the recipe writes under /runs/e2e-passed: the stamp is the host step's alone.
case_cb3_no_recipe_line_writes_the_host_step_stamp() {
    local live
    live=$(grep -vE '^[[:space:]]*(#|$)' "$JUSTFILE_UNDER_TEST" || true)
    ! grep -q -- 'e2e-passed' <<<"$live" || fail "cb3: a live line of the justfile names e2e-passed"
}
# cb4 (N8): the host-step command of docs/dev.md, run on a temp tree with stub runners: exit 0 writes exactly the stamp, a red runner or a
# tree that changed writes none and removes an old one; only F06 gets the group volume (F1 of the review of PS-1398).
# n8_run <scenario ok|red|void>: builds a tree, runs the command, leaves its status in N8_STATUS, its output in N8_OUT, the tree in N8_DIR.
n8_run() {
    local dir=$work/n8 wt flow stub
    rm -rf "$dir"
    wt=$dir/wt
    mkdir -p "$wt/tools/dev" "$wt/e2e/harness" "$dir/scratch/group-runs" "$dir/bin"
    cp "$here/tree-hash.py" "$wt/tools/dev/"
    install_selector "$wt/tools/dev" "$here/guards-select.sh"
    mkdir -p "$wt/tools/guards/keylint" && install_keylint_lib "$wt/tools/guards/keylint"
    printf '#!/bin/sh\nexit 0\n' >"$dir/bin/docker"; chmod +x "$dir/bin/docker"
    # shellcheck disable=SC2016 # the stub runner prints its own variable: nothing may expand here
    stub='echo "volume=$DEV_VOL_TARGET"'
    printf '%s\n' "$stub" >"$wt/e2e/harness/run.sh"
    for flow in f01_x f06_link_device f10_planted; do
        mkdir -p "$wt/e2e/flows/$flow"
        printf '%s\n' "$stub" >"$wt/e2e/flows/$flow/run.sh"
    done
    case $1 in
        red) printf '%s\nexit 1\n' "$stub" >"$wt/e2e/flows/f10_planted/run.sh" ;;
        void) printf '%s\necho changed >>e2e/harness/run.sh\n' "$stub" >"$wt/e2e/flows/f10_planted/run.sh" ;;
    esac
    git -C "$wt" init -q -b main
    git -C "$wt" add -A
    git -C "$wt" -c user.name=t -c user.email=t@t commit -q -m base
    N8_DIR=$dir
    N8_HASH=$(python3 -I "$wt/tools/dev/tree-hash.py" "$wt" "$dir/snapshot.txt")
    mkdir -p "$dir/scratch/group-runs/e2e-passed"
    printf 'old\n' >"$dir/scratch/group-runs/e2e-passed/$N8_HASH"
    # The command is the text of `bash -c '...' _ psNNN "$HASH"` in the guide; the script is read from there, never retyped.
    awk '/^LOCK=/ { on = 1; next } on { print } /^echo "e2e host step: exit/ { exit }' "$DEVDOC_UNDER_TEST" >"$dir/command.txt"
    sed -i "\$s/' _ psNNN \"\\\$HASH\"\$//" "$dir/command.txt"
    N8_STATUS=0
    N8_OUT=$(cd "$wt" && env -i PATH="$dir/bin:$PATH" HOME="$HOME" bash "$dir/command.txt" ps1398 "$N8_HASH" 2>&1) || N8_STATUS=$?
}
case_cb4_the_host_step_writes_its_stamp_only_after_exit_0_and_gives_only_f06_the_group_volume() {
    local stamp log name
    n8_run ok
    stamp=$N8_DIR/scratch/group-runs/e2e-passed/$N8_HASH
    [[ $N8_STATUS -eq 0 ]] || fail "cb4: a green step exits $N8_STATUS: $N8_OUT"
    [[ -f $stamp && $(cat -- "$stamp"; echo x) == "$N8_HASH"$'\nx' ]] || fail "cb4 N8: a green step does not write exactly the stamp"
    [[ $N8_OUT == *"e2e host step: runners 4: harness f01_x f10_planted f06_link_device"* ]] || fail "cb4: the runner line is wrong: $N8_OUT"
    for name in harness f01_x f10_planted f06_link_device; do
        log=$N8_DIR/scratch/e2e-ps1398/$name.log
        if [[ $name == f06_link_device ]]; then
            [[ $(cat "$log" 2>/dev/null) == "volume=pigeon-target-ps1398" ]] || fail "cb4 F1: F06 does not get the group volume: $(cat "$log" 2>/dev/null)"
        else
            [[ $(cat "$log" 2>/dev/null) == "volume=pigeon-ps1398-e2e-other" ]] || fail "cb4 F1: $name does not get the throwaway volume: $(cat "$log" 2>/dev/null)"
        fi
    done
    n8_run red
    [[ $N8_STATUS -ne 0 && ! -e $N8_DIR/scratch/group-runs/e2e-passed/$N8_HASH ]] || fail "cb4 N8: a red runner leaves a stamp or exits 0 (status $N8_STATUS)"
    n8_run void
    [[ $N8_STATUS -ne 0 && ! -e $N8_DIR/scratch/group-runs/e2e-passed/$N8_HASH ]] || fail "cb4 N8: a tree that changed during the step leaves a stamp or exits 0 (status $N8_STATUS)"
}

# The e2e host step order (card PS-1398, SL-HOLD-SPEED1 O5 and O6): the pure function that puts F06 last, the command of docs/dev.md that
# sources it, and the place of the scope check in the group-run recipe (O1 to O3). The group-run controls G3 and G4 of the holder note
# (a red scope check on the final tree, the host step on its tree hash) are the producer's, on the final tree.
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
case_go1_the_e2e_runner_order_keeps_every_globbed_runner_once_and_puts_f06_last() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local tree=$work/go1 got want
    go_tree "$tree" f01_x f06_link_device f10_planted skeleton_x
    got=$(cd "$tree" && gs_e2e_runner_order e2e/harness/run.sh e2e/flows/*/run.sh | tr '\n' ' ') || fail "go1: the function failed"
    want="e2e/harness/run.sh e2e/flows/f01_x/run.sh e2e/flows/f10_planted/run.sh e2e/flows/skeleton_x/run.sh e2e/flows/f06_link_device/run.sh "
    [[ $got == "$want" ]] || fail "go1: the order is '$got', want '$want'"
}
case_go2_without_f06_every_runner_still_runs_in_glob_order() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local tree=$work/go2 got want status=0
    go_tree "$tree" f01_x f10_planted skeleton_x
    got=$(cd "$tree" && gs_e2e_runner_order e2e/harness/run.sh e2e/flows/*/run.sh | tr '\n' ' ') || status=$?
    want="e2e/harness/run.sh e2e/flows/f01_x/run.sh e2e/flows/f10_planted/run.sh e2e/flows/skeleton_x/run.sh "
    [[ $status -eq 0 ]] || fail "go2: a tree with no F06 folder is an error (status $status)"
    [[ $got == "$want" ]] || fail "go2: the order is '$got', want '$want'"
}
# The host-step command of the developer guide (the lines from the `mapfile` of the runner list to the `echo` that names them) runs on a
# tree and prints the runners in the order of the function; the loop that follows runs that list, the wait for the group volume stays
# right before F06 inside it, and the list is the glob (no typed name).
case_go3_the_host_step_command_runs_the_ordered_glob_and_waits_before_f06() {
    local tree=$work/go3 snippet=$work/go3.snippet got want text
    go_tree "$tree" f01_x f06_link_device f10_planted skeleton_x
    text=$(<"$DEVDOC_UNDER_TEST")
    awk '/^mapfile -t runners/ { on = 1 } on { print } /^echo "e2e host step: runners/ { exit }' "$DEVDOC_UNDER_TEST" >"$snippet"
    [[ -s $snippet ]] || { fail "go3: the host-step command has no runner list"; return 0; }
    got=$(cd "$tree" && bash -c 'source "$1" && source "$2"' _ "$SELECTOR" "$snippet" 2>&1) || fail "go3: the runner list of the command failed: $got"
    want="e2e host step: runners 5: harness f01_x f10_planted skeleton_x f06_link_device"
    [[ $got == "$want" ]] || fail "go3: the command prints '$got', want '$want'"
    [[ $text == *'gs_e2e_runner_order e2e/harness/run.sh e2e/flows/*/run.sh)'* ]] || fail "go3: the runner list is not the glob"
    [[ $text == *$'source tools/dev/guards-select.sh ||'*$'mapfile -t runners'*$'echo "e2e host step: runners'*$'for run in "${runners[@]}"; do\n  name=$(basename "$(dirname "$run")")\n'*$'  if [ "$name" = f06_link_device ]; then\n    vol=pigeon-target-$ps\n    for c in $(docker ps -q --filter volume=pigeon-target-$ps); do docker wait "$c" >/dev/null; done\n  fi\n  env -i'* ]] \
        || fail "go3: the command does not source the function, print the list and then run it with the wait before F06"
    [[ $text != *'for run in e2e/harness/run.sh e2e/flows/*/run.sh; do'* ]] || fail "go3: a loop over the glob (not the ordered list) is left"
}
# The group-run recipe (O1 to O3): one scope-check stage line, a gate in a loop of the recipe's own level (outside `if packages`), after the
# card-review line with nothing but the wait for the background stages between them, before the mutant decision, and no `halted` from it.
case_go4_the_scope_check_runs_once_after_card_review_and_before_the_mutant_decision() {
    local recipe=$work/go4.recipe
    just --justfile "$JUSTFILE_UNDER_TEST" --working-directory "$root" --show _group-body >"$recipe" || { fail "go4: cannot read the recipe"; return 0; }
    python3 -I - "$recipe" <<'PY' || fail "go4: the scope check is misplaced"
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
stage = 'run_stage gate "scope-check-$card-$id"'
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
    if not re.search(r'\n    for scope in "\$\{plan_scopes\[@\]\}"; do\n(?:        [^\n]*\n)*?        run_stage gate "scope-check-\$card-\$id" ', text):
        problems.append("the scope check is not in a loop of the recipe's own level")
    if "a scope check is not green" in text:
        problems.append("a red scope check halts the run again (it must only be a red gate)")
for problem in problems:
    print("go4:", problem, file=sys.stderr)
sys.exit(1 if problems else 0)
PY
}

# --- case cb1: the base of the mutant verdicts a full run may carry (card PS-1399, SL-P1-PS1381 I2; docs/dev.md "Carry and narrow") ----
# A full run carries only from the newest finished, read-only, green full run of exactly its cards (gs_group_run_is_carry_base: a green run, or one whose e2e host step passed on its tree hash); a newer
# red, rerun, writable or unfinished run is skipped, never a base, and the recipe asks for it before the run directory is made.
# shellcheck disable=SC2016 # the recipe text is searched for, not expanded
case_cb1_a_full_run_carries_only_from_the_newest_green_evidence_run_of_its_cards() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local runs=$work/cb1 status recipe green='group-run: GREEN'
    rm -rf "$runs"
    mkdir -p "$runs"
    status=0
    gs_carry_pick_base "$runs" PS-1 || status=$?
    [[ $status -ne 0 && -z $GS_CARRY_BASE && $GS_CARRY_REASON == "no earlier full run"* ]] || fail "cb1: an empty runs folder gives a base (status $status, '$GS_CARRY_BASE', '$GS_CARRY_REASON')"
    rr_dir "$runs" PS-1-20261119T100000Z "$green"
    rr_dir "$runs" PS-1-20261119T110000Z 'group-run: RED: card-review'
    rr_dir "$runs" PS-1-rerun-20261119T120000Z "$green"
    rr_dir "$runs" PS-1_PS-2-20261119T130000Z "$green"
    rr_dir "$runs" PS-12-20261119T140000Z "$green"
    rr_dir "$runs" PS-1-20261119T150000Z "$green"
    : >"$runs/PS-1-20261119T160000Z"
    chmod -R a-w "$runs/PS-1-20261119T100000Z" "$runs/PS-1-20261119T110000Z" "$runs/PS-1-rerun-20261119T120000Z" "$runs/PS-1_PS-2-20261119T130000Z" "$runs/PS-12-20261119T140000Z"
    # The newest run (150000) is still writable (running, or killed): never a base; the red, the rerun and the other card sets are skipped too.
    gs_carry_pick_base "$runs" PS-1 || fail "cb1: no base: $GS_CARRY_REASON"
    [[ $GS_CARRY_BASE == PS-1-20261119T100000Z ]] || fail "cb1: the base is '$GS_CARRY_BASE', want the green read-only run PS-1-20261119T100000Z"
    chmod -R a-w "$runs/PS-1-20261119T150000Z"
    gs_carry_pick_base "$runs" PS-1 || fail "cb1: no base (the newer run is finished): $GS_CARRY_REASON"
    [[ $GS_CARRY_BASE == PS-1-20261119T150000Z ]] || fail "cb1: the base is '$GS_CARRY_BASE', want the newest green run PS-1-20261119T150000Z"
    gs_carry_pick_base "$runs" PS-1_PS-2 || fail "cb1: no base for two cards: $GS_CARRY_REASON"
    [[ $GS_CARRY_BASE == PS-1_PS-2-20261119T130000Z ]] || fail "cb1: the base of two cards is '$GS_CARRY_BASE'"
    status=0
    gs_carry_pick_base "$runs" PS-3 || status=$?
    [[ $status -ne 0 && -z $GS_CARRY_BASE ]] || fail "cb1: a card with no run has a base: '$GS_CARRY_BASE'"
    # Runs of the card, none of them evidence: the reason says so and no base is set.
    chmod -R u+w "$runs"
    rm -rf "$runs"/PS-1-20261119T100000Z "$runs"/PS-1-20261119T150000Z
    status=0
    gs_carry_pick_base "$runs" PS-1 || status=$?
    [[ $status -ne 0 && -z $GS_CARRY_BASE && $GS_CARRY_REASON == *"is a finished, read-only, green full run"* ]] || fail "cb1: no run of the card is evidence, yet status $status, base '$GS_CARRY_BASE', reason '$GS_CARRY_REASON'"
    recipe=$(just --justfile "$JUSTFILE_UNDER_TEST" --working-directory "$root" --show _group-body) || { fail "cb1: cannot read the recipe"; return 0; }
    live_once "$recipe" 'if [[ $rerun -eq 0 ]]; then gs_carry_pick_base "$runs" "$joined" || :; fi' "cb1: a full run does not pick its base"
    chmod -R u+w "$runs"
    return 0
}

# --- cases k1-k11: the stages of the key-type lint on the card tier (card PS-1395, SL-HOLD-SPEED2 item 4) ------------
# The selectable stages are selftest, audit and currency; every other stage of KEYLINT_ALL_STAGES runs on every card.
# KL_ALL is the stage list of the real lib.sh, read here on its own (never through the selector).
KL_ALL=$(source "$root/tools/guards/keylint/lib.sh" && printf '%s' "$KEYLINT_ALL_STAGES")
KL_SELECTABLE="selftest audit currency"

# kl_without <stages>: KL_ALL, in run order, without the named stages.
kl_without() {
    local stage out=""
    for stage in $KL_ALL; do
        case " $1 " in *" $stage "*) ;; *) out="${out:+$out }$stage" ;; esac
    done
    printf '%s' "$out"
}

# expect_kl_row <closure 0|1> <path> <row>: the pure stage table, with the closure of pigeon-crypto known (1) or unknown (0).
expect_kl_row() {
    GS_KL_CLOSURE_OK=$1
    gs_keylint_stages_for_path "$2"
    [[ $GS_KL_ROW == "$3" ]] || fail "keylint table (closure $1): $(printf '%q' "$2") selects '$GS_KL_ROW', want '$3'"
}

# kl_card <path>...: a new card whose tree changes each path (a line appended; a new file stays untracked), then the selector.
kl_card() {
    local path
    new_repo
    for path in "$@"; do
        mkdir -p "$(dirname "$REPO/$path")"
        printf 'changed\n' >>"$REPO/$path"
    done
    run_selector
}

# kl_base_commit: the tree of $REPO as it is becomes the base of the card (main and the branch card move to one new commit,
# pigeonBase follows), so the card itself changes nothing yet.
kl_base_commit() {
    g checkout -q main
    g add -A
    g commit -q -m "base of the case"
    g branch -f card
    g checkout -q card
    g config branch.card.pigeonBase "$(g rev-parse HEAD)"
}

# expect_kl <label> <stages>: the selector called guards-keylint once, with KEYLINT_STAGES set to <stages> (`<unset>`: a run
# of every stage) and KEYLINT_RESULT a fresh file of its own (not KL_INHERITED_RESULT), printed one RAN or SKIP line per stage
# of KL_ALL (the always-run ones `(every card)`, a skipped one with the card base), and exited 0.
expect_kl() {
    local label=$1 want=$2 calls stages result effective stage lines
    calls=$(grep -c '' "$KL_LOG" || true)
    if [[ $calls -ne 1 ]]; then
        fail "$label: guards-keylint ran $calls times, want 1: $OUT"
        return 0
    fi
    IFS='|' read -r stages result KL_SEEN_PACKAGES <"$KL_LOG"
    [[ $stages == "$want" ]] || fail "$label: KEYLINT_STAGES '$stages', want '$want': $OUT"
    [[ $result == /*/keylint-result.* && $result != "${KL_INHERITED_RESULT:-<none>}" ]] || fail "$label: KEYLINT_RESULT '$result' is not a fresh file of the selector"
    [[ $RC -eq 0 ]] || fail "$label: exit $RC, want 0: $OUT"
    effective=$want
    [[ $want != '<unset>' ]] || effective=$KL_ALL
    for stage in $KL_ALL; do
        case " $KL_SELECTABLE " in
            *" $stage "*)
                case " $effective " in
                    *" $stage "*)
                        grep -q "^guards-card: RAN  keylint/$stage (.\+)\$" <<<"$OUT" || fail "$label: no RAN line for keylint/$stage: $OUT"
                        ;;
                    *)
                        grep -qxF "guards-card: SKIP keylint/$stage (inputs unchanged since $(card_base); deferred to the gate: just guards)" <<<"$OUT" ||
                            fail "$label: no SKIP line with the card base for keylint/$stage: $OUT"
                        ;;
                esac
                ;;
            *) grep -qxF "guards-card: RAN  keylint/$stage (every card)" <<<"$OUT" || fail "$label: no every-card RAN line for keylint/$stage: $OUT" ;;
        esac
    done
    lines=$(grep -c '^guards-card: \(RAN  \|SKIP \)keylint/' <<<"$OUT" || true)
    [[ $lines -ge $(wc -w <<<"$KL_ALL") ]] || fail "$label: $lines stage lines, want one per stage: $OUT"
}

case_k1_a_crypto_keys_path_selects_audit_only() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local path
    for path in crates/crypto/src/keys/mod.rs crates/crypto/src/keys/identity/x.rs crates/crypto/src/lib.rs crates/crypto/src/a.rs \
        crates/crypto/tests/a.rs crates/crypto/tests/ui/fail/x.stderr crates/crypto/benches/a.rs crates/crypto/examples/a.rs \
        crates/crypto/fixtures/x.bin crates/crypto/README.md; do
        expect_kl_row 1 "$path" audit
        expect_kl_row 0 "$path" every
    done
    kl_card crates/crypto/src/keys/mod.rs
    expect_kl "k1 a keys path" "$(kl_without "selftest currency")"
    grep -qxF 'guards-card: RAN  keylint/audit (crates/crypto/src/keys/mod.rs)' <<<"$OUT" || fail "k1: the audit line does not name the path: $OUT"
    grep -q '^guards-card: keylint closure unknown' <<<"$OUT" && fail "k1: the closure of the fake cargo tree reads as unknown: $OUT"
    # Any crypto source beside a member source and a docs path is still the audit stage alone.
    kl_card crates/crypto/src/lib.rs crates/sdk/src/a.rs docs/a.md
    expect_kl "k1 a crypto source beside sdk and docs" "$(kl_without "selftest currency")"
    return 0
}
case_k2_the_crypto_closure_paths_select_audit() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local path
    for path in crates/platform/src/keystore.rs crates/platform/src/linux/bus.rs crates/platform/tests/a.rs crates/proto/src/lib.rs \
        crates/proto/proto/a.proto crates/win32/src/lib.rs crates/win32/README.md; do
        expect_kl_row 1 "$path" audit
        expect_kl_row 0 "$path" every
    done
    for path in crates/platform/src/a.rs crates/proto/src/a.rs crates/win32/src/a.rs; do
        kl_card "$path"
        expect_kl "k2 $path" "$(kl_without "selftest currency")"
        grep -qxF "guards-card: RAN  keylint/audit ($path)" <<<"$OUT" || fail "k2 $path: the audit line does not name the path: $OUT"
    done
    # The reason is the path printed with %q.
    kl_card 'crates/platform/src/a b.rs'
    grep -qxF 'guards-card: RAN  keylint/audit (crates/platform/src/a\ b.rs)' <<<"$OUT" || fail "k2: the audit reason is not the path printed with %q: $OUT"
    return 0
}
case_k3_a_closure_member_without_a_row_selects_every_stage() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local mode call want_call
    kl_card crates/crypto/src/a.rs
    expect_kl "k3 control: the good closure" "$(kl_without "selftest currency")"
    # The closure check asks for the build and dev edges on every target, offline and from the lock.
    want_call=tree$'\x1f'--locked$'\x1f'--offline$'\x1f'-p$'\x1f'pigeon-crypto$'\x1f'-e$'\x1f'normal,build,dev$'\x1f'--target$'\x1f'all
    want_call+=$'\x1f'--prefix$'\x1f'none$'\x1f'--format$'\x1f''{p}'
    call=$(<"$FAKE_CARGO_TREE_LOG")
    [[ $call == "$want_call" ]] || fail "k3: the closure call is '${call//$'\x1f'/ }'"
    for mode in extra malformed nocrypto empty fail; do
        FAKE_CARGO_TREE=$mode kl_card crates/crypto/src/a.rs
        expect_kl "k3 closure $mode: a crypto source" '<unset>'
        grep -q '^guards-card: keylint closure unknown (.\+): the crypto rows select every stage$' <<<"$OUT" || fail "k3 closure $mode: no closure-unknown line: $OUT"
        FAKE_CARGO_TREE=$mode kl_card crates/sdk/src/a.rs
        expect_kl "k3 closure $mode: a member source" '<unset>'
    done
    # A failed closure call prints what cargo said (F1 of FIX BEFORE DONE); a call that worked prints nothing of it.
    FAKE_CARGO_TREE=fail kl_card crates/crypto/src/a.rs
    grep -qxF 'error: the lock file needs to be updated' <<<"$OUT" || fail "k3: the standard error of the failed cargo tree is not shown: $OUT"
    FAKE_CARGO_TREE=good kl_card crates/crypto/src/a.rs
    grep -q 'the lock file needs' <<<"$OUT" && fail "k3: a working cargo tree printed the text of a failure: $OUT"
    FAKE_CARGO_TREE=extra kl_card crates/crypto/src/a.rs
    grep -qxF 'guards-card: keylint closure unknown (the pigeon-crypto closure holds crates/newdep, which has no row): the crypto rows select every stage' <<<"$OUT" ||
        fail "k3: the note does not name the member without a row: $OUT"
    # A machine without cargo: the closure is unknown too.
    expect_kl_row 0 crates/sdk/src/a.rs every
    expect_kl_row 1 crates/sdk/src/a.rs none
    expect_kl_row 0 docs/a.md none
    return 0
}
case_k4_a_rename_a_deletion_and_an_untracked_file_in_crypto_select_audit() {
    local scenario
    for scenario in rename deletion untracked; do
        new_repo
        mkdir -p "$REPO/crates/crypto/src/keys"
        printf 'fn key_%s() {}\n' 1 2 3 4 5 6 7 8 >"$REPO/crates/crypto/src/keys/a.rs"
        kl_base_commit
        case $scenario in
            rename) g mv crates/crypto/src/keys/a.rs crates/sdk/src/moved.rs && g commit -q -m rename ;;
            deletion) g rm -q crates/crypto/src/keys/a.rs && g commit -q -m deletion ;;
            untracked)
                # A tracked member source beside it: a selector that drops the untracked file sees that one alone.
                printf 'fn new() {}\n' >"$REPO/crates/crypto/src/keys/new.rs"
                printf 'more\n' >>"$REPO/crates/sdk/src/a.rs"
                ;;
        esac
        run_selector
        expect_kl "k4 $scenario" "$(kl_without "selftest currency")"
        grep -q '^guards-card: RAN  keylint/audit (crates/crypto/src/keys/' <<<"$OUT" || fail "k4 $scenario: the audit line names no crypto path: $OUT"
    done
}
case_k5_the_lock_build_shapes_tools_and_justfile_select_every_stage() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local path
    for path in Cargo.lock Cargo.toml crates/sdk/Cargo.toml crates/sdk/build.rs crates/crypto/clippy.toml crates/crypto/Cargo.toml \
        crates/crypto/build.rs crates/platform/Cargo.toml crates/sdk/src/clippy.toml crates/sdk/src/.cargo/config.toml crates/sdk/tests/Cargo.toml \
        .cargo/config.toml rust-toolchain.toml rust-toolchain .gitignore crates/crypto/src/.gitignore tools/guards/keylint/pin.env \
        tools/guards/keylint/key-type-exclusions.toml tools/guards/keylint/Dockerfile tools/guards/keylint/image.sh \
        tools/guards/keylint/driver/src/lib.rs tools/guards/keylint/support/src/currency.rs tools/dev/disk-guard.sh \
        tools/dev/wasm/wasm-test.sh tools/refactor/Dockerfile justfile; do
        expect_kl_row 1 "$path" every
        expect_kl_row 0 "$path" every
    done
    for path in Cargo.lock crates/sdk/build.rs crates/crypto/clippy.toml crates/sdk/src/.cargo/config.toml \
        tools/guards/keylint/key-type-exclusions.toml justfile; do
        kl_card "$path"
        expect_kl "k5 $path" '<unset>'
        grep -qxF "guards-card: RAN  keylint/currency ($path)" <<<"$OUT" || fail "k5 $path: the currency line does not name the path: $OUT"
    done
}
case_k6_an_unknown_path_selects_every_stage() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local path
    for path in README.md crates/sdk/fixtures/x.bin crates/sdk/README.md crates/sdk/src crates/newcrate/src/a.rs crates/Crypto/src/a.rs \
        apps/newapp/src/a.rs fuzz/src/a.rs internal/x.md planning/tasks.yaml LICENSES/x.txt newdir/a .config/nextest.toml \
        crates/crypto//src/a.rs crates/crypto/../sdk/src/a.rs docs/../crates/crypto/src/a.rs ./crates/crypto/src/a.rs \
        /crates/crypto/src/a.rs crates/sdk/src/ docs/ ''; do
        expect_kl_row 1 "$path" every
    done
    for path in README.md crates/sdk/fixtures/x.bin crates/newcrate/src/a.rs; do
        kl_card "$path"
        expect_kl "k6 $path" '<unset>'
    done
}
case_k7_an_unknown_changed_set_selects_every_stage() {
    new_repo
    printf 'more\n' >>"$REPO/crates/sdk/src/a.rs"
    g config --unset branch.card.pigeonBase
    KEYLINT_STAGES=workspace run_selector
    expect_kl "k7 pigeonBase unset" '<unset>'
    grep -qxF 'guards-card: RAN  keylint/audit (the pigeonBase of the current branch is unset)' <<<"$OUT" || fail "k7: the audit line does not name the reason: $OUT"
    new_repo
    KEYLINT_STAGES=workspace run_selector
    expect_kl "k7 empty changed set" '<unset>'
    grep -qxF 'guards-card: RAN  keylint/selftest (the changed set is empty)' <<<"$OUT" || fail "k7: the selftest line does not name the reason: $OUT"
}
case_k8_a_card_with_no_stage_input_skips_three_and_runs_the_workspace_passes() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local want stage path
    want=$(kl_without "$KL_SELECTABLE")
    for stage in toolchain cargo-config build workspace release-clippy doctests; do
        case " $want " in *" $stage "*) ;; *) fail "k8: the always-run set '$want' lacks $stage" ;; esac
    done
    for path in docs/a.md docs/adr/0004-crate-graph.md design/a.html site/a.html crates/sdk/src/x.rs crates/sdk/tests/a.rs \
        crates/net/benches/a.rs apps/client/examples/a.rs crates/core/src/a.rs crates/store/src/a.rs; do
        expect_kl_row 1 "$path" none
    done
    kl_card crates/sdk/src/x.rs docs/a.md
    expect_kl "k8 an sdk source and a docs path" "$want"
    grep -qxF 'guards-card: keylint ran the subset it asked for: exit 3 is the PARTIAL line of a subset run, not a failure' <<<"$OUT" ||
        fail "k8: the subset run is not named: $OUT"
    grep -q '^guards-card: RAN  keylint (crates/sdk/src/x.rs)$' <<<"$OUT" || fail "k8: the keylint family line is gone: $OUT"
    return 0
}
case_k9_a_new_keylint_stage_runs_on_every_card() {
    local lib path
    for path in crates/sdk/src/x.rs Cargo.lock; do
        new_repo
        lib=$REPO/tools/guards/keylint/lib.sh
        sed -i 's/^\(KEYLINT_ALL_STAGES=".*\)"$/\1 newstage"/' "$lib"
        [[ $(grep -c '^KEYLINT_ALL_STAGES=".* currency newstage"$' "$lib") -eq 1 ]] || fail "k9: the planted stage is not in lib.sh"
        kl_base_commit
        printf 'changed\n' >>"$REPO/$path"
        run_selector
        if [[ $path == Cargo.lock ]]; then
            expect_kl "k9 $path" '<unset>'
        else
            expect_kl "k9 $path" "$(kl_without "$KL_SELECTABLE") newstage"
        fi
        grep -qxF 'guards-card: RAN  keylint/newstage (every card)' <<<"$OUT" || fail "k9 $path: the new stage has no every-card line: $OUT"
    done
    # A tree whose lib.sh cannot be read runs no family: the stage list is never guessed.
    new_repo
    rm "$REPO/tools/guards/keylint/lib.sh"
    kl_base_commit
    printf 'changed\n' >>"$REPO/crates/sdk/src/x.rs"
    run_selector
    [[ $RC -eq 1 && -z $(ran_recipes) ]] || fail "k9: a tree without lib.sh: exit $RC, recipes '$(ran_recipes)'"
    grep -qxF 'guards-card: FAILED keylint: tools/guards/keylint/lib.sh cannot be read; no family ran' <<<"$OUT" || fail "k9: no refusal line for a missing lib.sh: $OUT"
    return 0
}
case_k10_only_a_partial_run_with_the_selector_own_result_is_green() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local file=$work/k10-result mode
    printf 'ran a b\n' >"$file"
    gs_keylint_verdict 0 3 "$file" "a b" || fail "k10: a subset with exit 3 and its own line is red"
    gs_keylint_verdict 1 0 "$file" "a b" || fail "k10: every stage with exit 0 and its own line is red"
    gs_keylint_verdict 0 0 "$file" "a b" && fail "k10: a subset with exit 0 is green"
    gs_keylint_verdict 1 3 "$file" "a b" && fail "k10: every stage with exit 3 is green"
    gs_keylint_verdict 0 1 "$file" "a b" && fail "k10: a subset with exit 1 is green"
    gs_keylint_verdict 0 2 "$file" "a b" && fail "k10: a subset with exit 2 is green"
    gs_keylint_verdict 0 3 "$file" "a" && fail "k10: a line of another set is green"
    gs_keylint_verdict 0 3 "$file" "a b c" && fail "k10: a line of a smaller set is green"
    gs_keylint_verdict 2 0 "$file" "a b" && fail "k10: mode 2 is green"
    gs_keylint_verdict '' 0 "$file" "a b" && fail "k10: an empty mode is green"
    printf 'ran b a\n' >"$file"
    gs_keylint_verdict 0 3 "$file" "a b" && fail "k10: the set in another order is green"
    printf 'ran a b\nran a b\n' >"$file"
    gs_keylint_verdict 0 3 "$file" "a b" && fail "k10: the line twice is green"
    printf 'ran a b' >"$file"
    gs_keylint_verdict 0 3 "$file" "a b" && fail "k10: the line without its newline is green"
    : >"$file"
    gs_keylint_verdict 0 3 "$file" "a b" && fail "k10: an empty file with exit 3 is green"
    gs_keylint_verdict 1 0 "$file" "a b" && fail "k10: an empty file with exit 0 is green"
    gs_keylint_verdict 0 3 "$work/k10-missing" "a b" 2>/dev/null && fail "k10: a missing file is green"
    # Through the selector: a subset card, then a card of every stage. Only the shape keylint_finish ends with is green.
    for mode in 3:none 3:other 3:twice 0:right 0:none 1:right 2:right; do
        FAKE_KEYLINT=$mode kl_card crates/sdk/src/x.rs
        [[ $RC -eq 1 ]] || fail "k10 subset card, fake keylint $mode: exit $RC, want 1: $OUT"
        grep -q '^guards-card: FAILED keylint after ' <<<"$OUT" || fail "k10 subset card, fake keylint $mode: no FAILED line: $OUT"
    done
    FAKE_KEYLINT=3:right kl_card crates/sdk/src/x.rs
    expect_kl "k10 subset card, exit 3 and its own line" "$(kl_without "$KL_SELECTABLE")"
    for mode in 3:right 0:none 0:other 0:twice 1:right; do
        FAKE_KEYLINT=$mode kl_card Cargo.lock
        [[ $RC -eq 1 ]] || fail "k10 every-stage card, fake keylint $mode: exit $RC, want 1: $OUT"
    done
    FAKE_KEYLINT=0:right kl_card Cargo.lock
    expect_kl "k10 every-stage card, exit 0 and its own line" '<unset>'
    return 0
}
case_k11_inherited_keylint_variables_change_nothing() {
    local KL_INHERITED_RESULT=$work/k11-inherited clean path want right none
    for path in crates/sdk/src/x.rs Cargo.lock; do
        kl_card "$path"
        clean=$(grep -v '^guards-card: seconds ' <<<"$OUT")
        if [[ $path == Cargo.lock ]]; then
            want='<unset>' right=$KL_ALL none=0:none
        else
            want=$(kl_without "$KL_SELECTABLE") right=$want none=3:none
        fi
        printf 'ran workspace\n' >"$KL_INHERITED_RESULT"
        KEYLINT_STAGES=workspace KEYLINT_RESULT=$KL_INHERITED_RESULT run_selector
        expect_kl "k11 $path with KEYLINT_STAGES and KEYLINT_RESULT inherited" "$want"
        [[ $(grep -v '^guards-card: seconds ' <<<"$OUT") == "$clean" ]] || fail "k11 $path: the inherited variables changed the report: $OUT"
        [[ $(<"$KL_INHERITED_RESULT") == 'ran workspace' ]] || fail "k11 $path: the inherited result file was written"
        # The selector never reads an inherited file: a run that writes no line is red, whatever that file holds.
        printf 'ran %s\n' "$right" >"$KL_INHERITED_RESULT"
        FAKE_KEYLINT=$none KEYLINT_STAGES=workspace KEYLINT_RESULT=$KL_INHERITED_RESULT run_selector
        [[ $RC -eq 1 ]] || fail "k11 $path: a run with no line passed on the inherited file: $OUT"
    done
}

# --- cases p2 and p3: the packages of the keylint workspace stage on the card tier (card PS-1396, SL-HOLD-SPEED2 item 7) -------
# expect_kl_packages <label> <packages or <unset>> <reason>: after expect_kl, the run got KEYLINT_PACKAGES as given (the selector's
# own value: `<unset>` for the whole workspace), and the report names the packages, or the whole workspace with <reason>.
expect_kl_packages() {
    local label=$1 want=$2 reason=$3
    [[ ${KL_SEEN_PACKAGES-} == "$want" ]] || fail "$label: KEYLINT_PACKAGES '${KL_SEEN_PACKAGES-}', want '$want': $OUT"
    if [[ $want == '<unset>' ]]; then
        grep -qxF "guards-card: keylint workspace stage judges the whole workspace ($reason)" <<<"$OUT" ||
            fail "$label: no whole-workspace line with the reason '$reason': $OUT"
    else
        grep -qxF "guards-card: keylint workspace stage judges the packages $want (the changed members and their reverse dependencies; the rest is deferred to the gate: just guards)" <<<"$OUT" ||
            fail "$label: no line naming the packages $want: $OUT"
    fi
}

# expect_kl_scope <closure 0|1> <path> <scope> <member>: what the pure table says about the packages of the workspace stage.
expect_kl_scope() {
    GS_KL_CLOSURE_OK=$1
    gs_keylint_stages_for_path "$2"
    [[ $GS_KL_SCOPE == "$3" && $GS_KL_MEMBER == "$4" ]] ||
        fail "keylint scope (closure $1): $(printf '%q' "$2") gives '$GS_KL_SCOPE' '$GS_KL_MEMBER', want '$3' '$4'"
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

case_p2_the_keylint_set_is_the_reverse_closure_of_the_changed_members() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local subset reason plan tree=$work/fake-plan
    subset=$(kl_without "$KL_SELECTABLE")
    # The packages are the closure the plan prints, sorted, whatever its order; the plan gets the changed members.
    FAKE_PLAN='crates: pigeon-store pigeon-sdk pigeon-cli' kl_card crates/store/src/a.rs
    expect_kl "p2 a store source" "$subset"
    expect_kl_packages "p2 a store source" "pigeon-cli pigeon-sdk pigeon-store" ''
    [[ $(<"$PLAN_LOG") == pigeon-store ]] || fail "p2: the plan was asked for '$(<"$PLAN_LOG")', want pigeon-store"
    grep -qxF 'guards-card: keylint ran the subset it asked for: exit 3 is the PARTIAL line of a subset run, not a failure' <<<"$OUT" ||
        fail "p2: the package subset is not named as a subset run: $OUT"
    # Two members, two paths in one of them, and a docs path: the plan gets each member once, the docs path adds none.
    FAKE_PLAN='crates: pigeon-crypto pigeon-sdk pigeon-store' kl_card crates/crypto/src/a.rs crates/crypto/src/b.rs crates/sdk/src/a.rs docs/a.md
    expect_kl "p2 two members" "$(kl_without "selftest currency")"
    expect_kl_packages "p2 two members" "pigeon-crypto pigeon-sdk pigeon-store" ''
    [[ $(<"$PLAN_LOG") == 'pigeon-crypto pigeon-sdk' ]] || fail "p2: the plan was asked for '$(<"$PLAN_LOG")', want 'pigeon-crypto pigeon-sdk'"
    # Every stage over a package subset (the crypto closure unknown) is still a subset run: exit 3 and the packages line.
    FAKE_CARGO_TREE=fail FAKE_PLAN='crates: pigeon-crypto' kl_card crates/crypto/src/a.rs
    expect_kl "p2 every stage over a package subset" '<unset>'
    expect_kl_packages "p2 every stage over a package subset" pigeon-crypto ''
    # A plan the selector cannot trust gives the whole workspace, with its reason; FAKE_PLAN_RC is the plan's exit status.
    while IFS='|' read -r plan reason; do
        FAKE_PLAN_RC=${plan%%:*} FAKE_PLAN=${plan#*:} kl_card crates/store/src/a.rs
        expect_kl "p2 plan '${plan#*:}' (exit ${plan%%:*})" "$subset"
        expect_kl_packages "p2 plan '${plan#*:}' (exit ${plan%%:*})" '<unset>' "$reason"
    done <<'ROWS'
2:crates: pigeon-store|the reverse closure of the changed members could not be planned (just ci-crate-plan failed)
0:stages: fmt clippy|the reverse closure of the changed members is unknown (just ci-crate-plan printed no single crates line)
0:crates: pigeon-store\ncrates: pigeon-store|the reverse closure of the changed members is unknown (just ci-crate-plan printed no single crates line)
0:crates: |the reverse closure of the changed members is unknown (just ci-crate-plan printed no single crates line)
0:crates: pigeon-store --workspace|the reverse closure of the changed members holds a name that is no package name
0:crates: pigeon-store Pigeon-sdk|the reverse closure of the changed members holds a name that is no package name
0:crates: pigeon-sdk pigeon-cli|the reverse closure of the changed members lacks the changed member pigeon-store
ROWS
    # The plan itself (the justfile, `_card-tier`): the closure follows the reverse edges of every kind, on every target,
    # with every feature, and lists each member it reaches.
    fake_plan_tree "$tree"
    run_fake_recipe "$tree" ci-crate-plan pigeon-store
    grep -qxF 'crates: pigeon-cli pigeon-core pigeon-node pigeon-sdk pigeon-store pigeon-win32' <<<"$OUT" ||
        fail "p2: the plan of pigeon-store is not its reverse closure over every edge, target and feature: $OUT"
    [[ $RC -eq 0 ]] || fail "p2: ci-crate-plan pigeon-store: exit $RC: $OUT"
    return 0
}

case_p3_the_lock_a_build_shape_a_feature_or_an_alias_select_the_whole_workspace() {
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    local path closure
    for closure in 1 0; do
        for path in Cargo.lock Cargo.toml crates/sdk/Cargo.toml crates/crypto/Cargo.toml .cargo/config.toml crates/sdk/build.rs \
            crates/sdk/src/build.rs crates/sdk/src/.cargo/config.toml crates/sdk/src/clippy.toml crates/crypto/clippy.toml \
            rust-toolchain.toml justfile tools/dev/a.sh tools/guards/keylint/run.sh crates/sdk/fixtures/x.bin crates/sdk/README.md \
            crates/crypto/README.md crates/proto/proto/a.proto crates/newcrate/src/a.rs crates/Sdk/src/a.rs README.md internal/x.md \
            crates/sdk//src/a.rs crates/sdk/src/../../crypto/src/a.rs ''; do
            expect_kl_scope "$closure" "$path" whole ''
        done
        for path in crates/sdk/src/a.rs:crates/sdk crates/crypto/tests/a.rs:crates/crypto apps/client/examples/a.rs:apps/client \
            crates/platform/benches/a.rs:crates/platform crates/sdk/src/keys/deep/x.rs:crates/sdk; do
            expect_kl_scope "$closure" "${path%%:*}" member "${path#*:}"
        done
        for path in docs/a.md design/a.html site/a.html; do expect_kl_scope "$closure" "$path" none ''; done
    done
    # Beside a member source, a lock, a manifest (a feature, a [workspace.dependencies] row), a cargo configuration (an
    # alias) or a member file outside its sources gives the whole workspace, and no plan runs.
    for path in Cargo.lock Cargo.toml crates/sdk/Cargo.toml .cargo/config.toml crates/sdk/fixtures/x.bin; do
        kl_card crates/store/src/a.rs "$path"
        expect_kl "p3 $path" '<unset>'
        expect_kl_packages "p3 $path" '<unset>' "$path"
        [[ ! -s $PLAN_LOG ]] || fail "p3 $path: the plan ran for a whole-workspace card: $(<"$PLAN_LOG")"
    done
    # An unknown changed set: the whole workspace, with the reason.
    new_repo
    printf 'more\n' >>"$REPO/crates/sdk/src/a.rs"
    g config --unset branch.card.pigeonBase
    run_selector
    expect_kl "p3 pigeonBase unset" '<unset>'
    expect_kl_packages "p3 pigeonBase unset" '<unset>' 'the pigeonBase of the current branch is unset'
    # No member and no whole path (no such card runs the family today): the whole workspace, never an empty set.
    GS_WORK=$work/p3-work GS_ROOT=$root GS_FAIL_REASON='' GS_PATHS=(docs/a.md)
    mkdir -p "$GS_WORK"
    PATH="$fakebin:$PATH" gs_keylint_select || fail "p3: the selection of a docs-only set failed"
    [[ -z $GS_KL_PACKAGES && $GS_KL_WHOLE_REASON == 'no workspace member changed' ]] ||
        fail "p3: a docs-only set gives packages '$GS_KL_PACKAGES' and reason '$GS_KL_WHOLE_REASON'"
    # The caller's KEYLINT_PACKAGES never reaches the run: dropped on a whole-workspace card, replaced on a package subset.
    kl_card crates/store/src/a.rs Cargo.lock
    KEYLINT_PACKAGES=pigeon-sdk run_selector
    expect_kl "p3 an inherited KEYLINT_PACKAGES on a whole card" '<unset>'
    expect_kl_packages "p3 an inherited KEYLINT_PACKAGES on a whole card" '<unset>' Cargo.lock
    kl_card crates/store/src/a.rs
    KEYLINT_PACKAGES='pigeon-sdk pigeon-node' run_selector
    expect_kl "p3 an inherited KEYLINT_PACKAGES on a subset card" "$(kl_without "$KL_SELECTABLE")"
    expect_kl_packages "p3 an inherited KEYLINT_PACKAGES on a subset card" pigeon-store ''
    return 0
}

# sp1_static <file> <dir>: judges a part before anything of it runs. `bash --pretty-print` prints the parse of the file and executes nothing; the print
# is left in <dir>/static and classified by awk: at top level only empty lines, literal `declare -- GS_*="..."` and `declare -a GS_*=(...)` lines
# and plain `gs_* () ` headers with a `{ ` line; a body ends at the first column-0 line that starts with `}`, which must be exactly `}`; the print
# must end at top level. Status 6 for a NUL byte (bash drops it and runs what follows), 5 when bash does not print the file cleanly (a parse error,
# any message), 4 for a line outside the allowlist (the reason in <dir>/static.why). Only a part that passes may be sourced (sp1_reprint), so what
# runs there is literal declares and function definitions: nothing in the part can steer the shell that then measures it.
# shellcheck disable=SC2016 # the awk program holds dollar signs and backticks: nothing may expand here
sp1_static() {
    mkdir -p "$2"
    LC_ALL=C tr -d '\000' <"$1" >"$2/without-nul"
    cmp -s "$2/without-nul" "$1" || return 6
    (cd "$2" && env -i PATH="$PATH" LC_ALL=C bash --noprofile --norc --pretty-print "$1" >static 2>static.err) || return 5
    [[ ! -s $2/static.err ]] || return 5
    LC_ALL=C awk '
        BEGIN { state = 0 }
        state == 0 && /^$/ { next }
        state == 0 && /^declare -- GS_[A-Z0-9_]+="[^"$`\\]*"$/ { next }
        state == 0 && /^declare -a GS_[A-Z0-9_]+=\((\[[0-9]+\]="[^"$`\\]*"( \[[0-9]+\]="[^"$`\\]*")*)?\)$/ { next }
        state == 0 && /^gs_[a-z0-9_]+ \(\) $/ { state = 1; next }
        state == 0 { print "top level: " $0; bad = 1; exit }
        state == 1 && /^\{ $/ { state = 2; next }
        state == 1 { print "not a brace body: " $0; bad = 1; exit }
        state == 2 && /^\}/ { if ($0 == "}") { state = 0; next } print "body close with text: " $0; bad = 1; exit }
        END { if (!bad && state != 0) { print "unclosed body"; bad = 1 } exit bad }' "$2/static" >"$2/static.why" || return 4
}
# sp1_reprint <file> <dir>: the file sourced alone in `env -i bash --noprofile --norc` (LC_ALL=C, the throwaway folder <dir> as the working and
# temporary folder). Leaves in <dir>: `variables` (`declare -p` of every GS_* variable, sorted), `functions` (`declare -F` of every gs_* function),
# `bodies` (`declare -f` of them, sorted), `reprint` (variables, then bodies: the bash print of what the file defined), `names` and `source.out`
# (what sourcing printed). Status 9 when the file does not source, 8 when sourcing printed anything. Bash, not a text scanner, says what a file defined; the reprint of a part must be the part (case sp1).
# shellcheck disable=SC2016 # the script text is for the child bash: nothing may expand here
sp1_reprint() {
    mkdir -p "$2"
    (cd "$2" && env -i PATH="$PATH" LC_ALL=C TMPDIR="$2" bash --noprofile --norc -c '
        source "$1" >source.out 2>&1 || exit 9
        [ ! -s source.out ] || exit 8
        for name in $(compgen -v GS_ | LC_ALL=C sort); do declare -p "$name"; done >variables
        : >bodies
        for name in $(compgen -A function gs_ | LC_ALL=C sort); do declare -f "$name" >>bodies; done
        declare -F | grep -E "^declare -[a-zA-Z]+ gs_" >functions || true
        { compgen -v GS_; compgen -A function gs_; } >names
        cat variables bodies >reprint' _ "$1")
}
# sp1 (card PS-1406, SL-HOLD-1406 items 3, 4, 5 and 7): the selector is one entry file and the parts its source lines name. The parts on
# disk are the parts sourced; a part is judged statically first (sp1_static: nothing of it runs) and then must be in canonical form (its code lines are its own bash reprint: `declare --` or `declare -a` variables and
# plain functions, nothing else runs when it is sourced); every gs_* function and GS_* constant is defined once over all the files; the recipe refuses a selector it cannot read whole; and a copy with one part removed fails closed, sourced
# (the recipes and this self-test) and run directly (`just guards-card`): a non-zero status and no selector output.
case_sp1_the_selector_parts_are_the_sourced_parts_hold_definitions_only_and_a_missing_part_fails_closed() {
    local files file part count dups status copy selector_dir
    local -a file_list
    files=$(selector_files "$SELECTOR")
    selector_dir=$(dirname "$SELECTOR")
    mapfile -t file_list <<<"$files"
    count=$(grep -c . <<<"$files")
    [[ $(sort -u <<<"$files" | grep -c .) -eq $count ]] || fail "sp1: a file is named twice by the source lines of the entry"
    for file in "${file_list[@]}"; do
        [[ -s $selector_dir/$file ]] || fail "sp1: the source line names $file, which is missing or empty"
    done
    for part in "$selector_dir"/guards-select/*.sh; do
        grep -qxF "guards-select/$(basename "$part")" <<<"$files" || fail "sp1: $(basename "$part") is on disk but no source line of the entry names it"
    done
    # Bash says what each file defines (sp1_reprint). A part is canonical: its code lines are its own reprint, so no command, redirection, option
    # or second definition can hide in it whatever the shape of a `}`; every variable is `declare --` or `declare -a` and every function plain.
    # A name defined by two files fails; the entry's own names are those of the entry sourced with every other file replaced by an empty one.
    local idx=0 stub names='' variables
    for file in "${file_list[@]}"; do
        idx=$((idx + 1))
        if [[ $file == guards-select.sh ]]; then
            stub=$work/sp1stub
            rm -rf "$stub" && mkdir -p "$stub/guards-select"
            cp "$selector_dir/$file" "$stub/$file"
            for part in "${file_list[@]}"; do
                [[ $part == guards-select.sh ]] || : >"$stub/$part"
            done
            sp1_reprint "$stub/$file" "$work/sp1/$idx" || fail "sp1: the entry does not source quietly with empty parts: $(head -c 200 "$work/sp1/$idx/source.out")"
        else
            if [[ $file == guards-select/* ]]; then
                status=0
                sp1_static "$selector_dir/$file" "$work/sp1/$idx" || status=$?
                case $status in
                    0) ;;
                    6) fail "sp1: $file holds a NUL byte"; continue ;;
                    5) fail "sp1: bash does not print $file cleanly: $(head -c 200 "$work/sp1/$idx/static.err")"; continue ;;
                    *) fail "sp1: $file has a line outside the allowlist: $(head -c 200 "$work/sp1/$idx/static.why")"; continue ;;
                esac
            fi
            sp1_reprint "$selector_dir/$file" "$work/sp1/$idx" || { fail "sp1: $file does not source alone and quietly: $(head -c 200 "$work/sp1/$idx/source.out")"; continue; }
        fi
        names+=$(cat "$work/sp1/$idx/names")$'\n'
        [[ $file == guards-select/* ]] || continue
        diff <(LC_ALL=C grep -vE $'^[ \t]*(#.*)?$' "$selector_dir/$file") <(grep -v '^$' "$work/sp1/$idx/reprint") >/dev/null \
            || fail "sp1: $file is not its own bash reprint (declare -p of its GS_* variables, then declare -f of its gs_* functions, sorted; comments are whole lines)"
        variables=$(grep -vE '^declare -(-|a) GS_[A-Z0-9_]+=' "$work/sp1/$idx/variables" || true)
        [[ -z $variables ]] || fail "sp1: $file declares a variable with an attribute besides -- and -a: ${variables%%$'\n'*}"
        variables=$(grep -vE '^declare -f gs_[a-z0-9_]+$' "$work/sp1/$idx/functions" || true)
        [[ -z $variables ]] || fail "sp1: $file defines a function with an attribute: ${variables%%$'\n'*}"
    done
    dups=$(grep -v '^$' <<<"$names" | sort | uniq -d || true)
    [[ -z $dups ]] || fail "sp1: a name is defined by two files of the selector: ${dups%%$'\n'*}"
    # The recipe refuses a selector that cannot be read whole.
    [[ $(grep -cF 'source tools/dev/guards-select.sh || refuse "cannot read tools/dev/guards-select.sh"' "$JUSTFILE_UNDER_TEST") -eq 1 ]] \
        || fail "sp1: the group-run recipe does not refuse an unreadable selector"
    # One part removed at a time: sourced, the source fails (the recipe line `source ... || refuse` then refuses); run directly, nothing runs.
    for file in "${file_list[@]}"; do
        [[ $file == guards-select.sh ]] && continue
        new_repo
        rm "$REPO/tools/dev/$file"
        status=0
        (cd "$REPO" && PATH="$fakebin:$PATH" bash -c 'source tools/dev/guards-select.sh 2>/dev/null') || status=$?
        [[ $status -ne 0 ]] || fail "sp1: sourcing the selector without $file succeeded"
        copy=$(cd "$REPO" && PATH="$fakebin:$PATH" bash -c 'source tools/dev/guards-select.sh 2>/dev/null || echo REFUSED')
        [[ $copy == REFUSED ]] || fail "sp1: the recipe line did not refuse the selector without $file ($copy)"
        run_selector
        [[ $RC -ne 0 ]] || fail "sp1: the selector without $file exited 0"
        [[ $OUT != *'guards-card:'* ]] || fail "sp1: the selector without $file ran: $OUT"
    done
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
    case_48_every_crate_a_clippy_toml_names_selects_self_tests_and_a_crate_none_names_does_not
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
    case_24_neither_the_main_branch_nor_a_tag_named_main_replaces_the_card_base
    case_25_a_nested_repository_or_a_gitlink_selects_every_family
    case_extra_a_file_named_with_a_leading_colon_is_a_path_not_a_record_header
    case_26_a_tree_without_git_metadata_selects_every_family
    case_27_a_machine_without_git_selects_every_family
    case_28_a_failing_git_call_selects_every_family_at_each_call
    case_29_a_git_call_that_prints_a_list_and_then_fails_selects_every_family
    case_30_the_card_base_needs_no_main_branch
    case_31_a_card_base_of_an_unrelated_history_selects_every_family
    case_32_a_shallow_clone_selects_every_family
    case_33_an_unborn_head_selects_every_family
    case_34_an_empty_changed_set_selects_every_family
    case_35_a_tree_nested_in_another_repository_selects_every_family
    case_36_a_git_refusal_for_ownership_selects_every_family_and_prints_no_git_text
    case_37_each_git_location_variable_selects_every_family
    case_38_any_argument_is_a_usage_error
    case_39_planted_environment_names_change_nothing
    case_40_the_guards_recipe_is_the_clean_line_then_the_six_command_lines_in_order_without_a_selector
    case_41_the_ci_stage_list_keeps_guards_and_ci_reaches_it
    case_50_the_studio_links_are_not_listed_and_look_alikes_select_every_family
    case_42_a_docs_only_card_runs_only_scan_and_prints_the_skips
    case_43_a_red_family_stops_the_later_ones
    case_44_a_red_selector_self_test_turns_guards_card_red
    case_51_the_reminder_table_lists_the_manifests_the_lock_and_the_bus_adapter
    case_52_a_listed_path_prints_the_reminder_twice_and_changes_nothing_else
    case_53_an_unlisted_path_prints_no_reminder
    case_54_an_unknown_changed_set_prints_the_reminder_with_its_reason
    case_55_the_recipes_that_build_the_guard_tool_depend_on_the_clean_recipe
    case_n1_a_changed_path_outside_the_card_paths_refuses_the_tree
    case_n2_a_paths_list_outside_its_grammar_is_refused
    case_n3_a_card_base_that_is_unset_malformed_or_not_an_ancestor_refuses_the_tree
    case_n4_an_index_flag_a_gitlink_or_an_ignored_source_file_refuses_the_tree
    case_n5_an_empty_diff_refuses_the_tree
    case_n6_the_group_run_table_classes_each_path
    case_n7_a_reader_row_that_lists_no_test_turns_its_stage_red
    case_n8_guards_card_reads_the_card_base_never_main
    case_n9_the_fuzz_stage_follows_the_harness_the_platform_the_manifests_and_every_unknown_path
    case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path
    case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path
    case_n12_the_group_verdict_is_green_only_with_no_red_stage_and_no_pending_host_step
    case_rr1_a_rerun_run_is_never_green
    case_rr2_a_rerun_run_dir_is_named_rerun_and_writes_no_base_record
    case_rr3_a_rerun_run_keeps_every_refusal
    case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests
    case_rr5_a_rerun_reads_the_newest_finished_run_of_its_cards_and_is_refused_without_one
    case_cb1_a_full_run_carries_only_from_the_newest_green_evidence_run_of_its_cards
    case_cb2_a_pending_e2e_run_is_a_carry_base_only_with_its_stamp
    case_cb3_no_recipe_line_writes_the_host_step_stamp
    case_cb4_the_host_step_writes_its_stamp_only_after_exit_0_and_gives_only_f06_the_group_volume
    case_go1_the_e2e_runner_order_keeps_every_globbed_runner_once_and_puts_f06_last
    case_go2_without_f06_every_runner_still_runs_in_glob_order
    case_go3_the_host_step_command_runs_the_ordered_glob_and_waits_before_f06
    case_go4_the_scope_check_runs_once_after_card_review_and_before_the_mutant_decision
    case_k1_a_crypto_keys_path_selects_audit_only
    case_k2_the_crypto_closure_paths_select_audit
    case_k3_a_closure_member_without_a_row_selects_every_stage
    case_k4_a_rename_a_deletion_and_an_untracked_file_in_crypto_select_audit
    case_k5_the_lock_build_shapes_tools_and_justfile_select_every_stage
    case_k6_an_unknown_path_selects_every_stage
    case_k7_an_unknown_changed_set_selects_every_stage
    case_k8_a_card_with_no_stage_input_skips_three_and_runs_the_workspace_passes
    case_k9_a_new_keylint_stage_runs_on_every_card
    case_k10_only_a_partial_run_with_the_selector_own_result_is_green
    case_k11_inherited_keylint_variables_change_nothing
    case_p2_the_keylint_set_is_the_reverse_closure_of_the_changed_members
    case_p3_the_lock_a_build_shape_a_feature_or_an_alias_select_the_whole_workspace
    case_sp1_the_selector_parts_are_the_sourced_parts_hold_definitions_only_and_a_missing_part_fails_closed
)
for name in "${cases[@]}"; do
    run_case "$name"
done

# --- planted-bug control: the cases can fail ----------------------------------------------------------------
# One planted copy of the selector at a time; the named case must fail for it.
# plant_selector <label> <old text> <new text>: a copy of the selector (selector_files: the entry, its parts and the keylint stages) in
# $work/planted/<label>/, with the old text replaced in the one file that holds it (exactly once over all the files).
plant_selector() {
    mkdir -p "$work/planted/$1"
    python3 -I - "$here" "$work/planted/$1" "$2" "$3" "$(selector_files "$here/guards-select.sh")" <<'PY'
import os, sys
source, target, old, new, listing = sys.argv[1:6]
new = new.replace("@NUL@", "\0")  # a NUL cannot travel in an argument
names = listing.split("\n")
texts = {name: open(os.path.join(source, name), encoding="utf-8").read() for name in names}
counts = {name: texts[name].count(old) for name in names}
if sum(counts.values()) != 1:
    sys.exit("planted bug %r: the text to replace occurs %r times" % (old, counts))
for name in names:
    path = os.path.join(target, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "w", encoding="utf-8").write(texts[name].replace(old, new))
PY
}
plant_copy() { # <source> <target> <old text> <new text>: the copy, with the old text (which occurs once) replaced
    mkdir -p "$work/planted"
    python3 -I - "$@" <<'PY'
import sys
source, target, old, new = sys.argv[1:5]
text = open(source, encoding="utf-8").read()
if text.count(old) != 1:
    sys.exit("planted bug %r: the text to replace occurs %d times" % (old, text.count(old)))
open(target, "w", encoding="utf-8").write(text.replace(old, new))
PY
}
planted() { # <label> <case> <old text> <new text>
    local label=$1 case_name=$2 old=$3 new=$4 before
    plant_selector "$label" "$old" "$new"
    SELECTOR=$work/planted/$label/guards-select.sh
    before=$failures
    "$case_name" >/dev/null 2>&1
    SELECTOR=$here/guards-select.sh
    # shellcheck source=tools/dev/guards-select.sh
    source "$SELECTOR"
    if [[ $failures -eq $before ]]; then
        fail "the planted bug '$label' was NOT caught by $case_name (the case is vacuous)"
    else
        failures=$before
        pass "planted bug caught: $label"
    fi
}
# planted_justfile <label> <case> <old text> <new text>: the same control for a planted copy of the justfile, which the
# fake-cargo cases copy (JUSTFILE_UNDER_TEST).
planted_justfile() {
    local label=$1 case_name=$2 before
    plant_copy "$root/justfile" "$work/planted/$label.justfile" "$3" "$4"
    JUSTFILE_UNDER_TEST=$work/planted/$label.justfile
    before=$failures
    "$case_name" >/dev/null 2>&1
    JUSTFILE_UNDER_TEST=$root/justfile
    if [[ $failures -eq $before ]]; then
        fail "the planted bug '$label' was NOT caught by $case_name (the case is vacuous)"
    else
        failures=$before
        pass "planted bug caught: $label"
    fi
}
# planted_doc <label> <case> <old text> <new text>: the same control for a planted copy of docs/dev.md (DEVDOC_UNDER_TEST).
planted_doc() {
    local label=$1 case_name=$2 before
    plant_copy "$root/docs/dev.md" "$work/planted/$label.dev.md" "$3" "$4"
    DEVDOC_UNDER_TEST=$work/planted/$label.dev.md
    before=$failures
    "$case_name" >/dev/null 2>&1
    DEVDOC_UNDER_TEST=$root/docs/dev.md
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
# The mutation controls of the reminder (card PS-988): each row of the table, the end report and the
# unknown-set branch is dropped in turn; the cases (which run the planted copy) must fail.
planted reminder-bus-row-dropped case_52_a_listed_path_prints_the_reminder_twice_and_changes_nothing_else \
    $'        crates/platform/*/bus.rs)\n            return 0\n        ;;' $'        crates/platform/*/bus.rs)\n            return 1\n        ;;'
planted reminder-cross-namespace-test-row-dropped case_52_a_listed_path_prints_the_reminder_twice_and_changes_nothing_else \
    $'        crates/platform/*/cross_namespace.rs)\n            return 0\n        ;;' $'        crates/platform/*/cross_namespace.rs)\n            return 1\n        ;;'
planted reminder-runner-row-dropped case_52_a_listed_path_prints_the_reminder_twice_and_changes_nothing_else \
    $'        tools/dev/secret-service/cross-ns.sh)\n            return 0\n        ;;' $'        tools/dev/secret-service/cross-ns.sh)\n            return 1\n        ;;'
planted reminder-daemons-row-dropped case_52_a_listed_path_prints_the_reminder_twice_and_changes_nothing_else \
    $'        tools/dev/secret-service/cross-ns-daemons.sh)\n            return 0\n        ;;' $'        tools/dev/secret-service/cross-ns-daemons.sh)\n            return 1\n        ;;'
planted reminder-count-check-row-dropped case_52_a_listed_path_prints_the_reminder_twice_and_changes_nothing_else \
    $'        tools/dev/secret-service/count-check.sh)\n            return 0\n        ;;' $'        tools/dev/secret-service/count-check.sh)\n            return 1\n        ;;'
planted reminder-lock-row-dropped case_52_a_listed_path_prints_the_reminder_twice_and_changes_nothing_else \
    $'        Cargo.lock)\n            return 0\n        ;;' $'        Cargo.lock)\n            return 1\n        ;;'
planted reminder-root-manifest-row-dropped case_52_a_listed_path_prints_the_reminder_twice_and_changes_nothing_else \
    $'        Cargo.toml)\n            return 0\n        ;;' $'        Cargo.toml)\n            return 1\n        ;;'
planted reminder-member-manifest-row-dropped case_52_a_listed_path_prints_the_reminder_twice_and_changes_nothing_else \
    $'        crates/*/Cargo.toml)\n            return 0\n        ;;' $'        crates/*/Cargo.toml)\n            return 1\n        ;;'
planted reminder-app-manifest-row-dropped case_52_a_listed_path_prints_the_reminder_twice_and_changes_nothing_else \
    $'        apps/*/Cargo.toml)\n            return 0\n        ;;' $'        apps/*/Cargo.toml)\n            return 1\n        ;;'
planted reminder-odd-shape-row-dropped case_51_the_reminder_table_lists_the_manifests_the_lock_and_the_bus_adapter \
    $'    case $1 in \n        \'\' | / | /* | ./* | ../* | */ | */./* | */../* | */. | */.. | . | .. | *//*)\n            return 0\n        ;;\n        Cargo.lock)' $'    case $1 in \n        \'\' | / | /* | ./* | ../* | */ | */./* | */../* | */. | */.. | . | .. | *//*)\n            return 1\n        ;;\n        Cargo.lock)'
planted reminder-end-report-dropped case_52_a_listed_path_prints_the_reminder_twice_and_changes_nothing_else \
    $'gs_run_keylint || return 1\n    gs_cross_ns_report\n}' $'gs_run_keylint || return 1\n}'
planted reminder-unknown-set-dropped case_54_an_unknown_changed_set_prints_the_reminder_with_its_reason \
    "GS_CROSS_NS_REASON=\"changed set unknown, \$GS_FAIL_REASON\"" 'GS_CROSS_NS_REASON='
planted reminder-always-on case_53_an_unlisted_path_prints_no_reminder \
    $'gs_cross_ns_for_path () \n{ \n    case $1 in \n        \'\' | / | /* | ./* | ../* | */ | */./* | */../* | */. | */.. | . | .. | *//*)' $'gs_cross_ns_for_path () \n{ \n    return 0;\n    case $1 in \n        \'\' | / | /* | ./* | ../* | */ | */./* | */../* | */. | */.. | . | .. | *//*)'

# The mutation controls of the group-run selection and the card base (card PS-1228, SL-HOLD-PS1228 D3): each rule is
# dropped or loosened in turn; its case (which runs the planted copy) must fail.
# The planted texts are the selector's own source, so their `$` must not expand.
# shellcheck disable=SC2016
planted_group_run_controls() {
    planted foreign-path-admitted case_n1_a_changed_path_outside_the_card_paths_refuses_the_tree \
        $'        if [[ $admitted -eq 0 ]]; then\n            GS_FOREIGN+=("$path");\n        fi;' $'        :;'
    planted folder-entry-without-a-component-boundary case_n1_a_changed_path_outside_the_card_paths_refuses_the_tree \
        $'                    [[ $path != "$entry"* ]] || admitted=1' $'                    [[ $path != "${entry%/}"* ]] || admitted=1'
    planted exact-entry-read-as-a-prefix case_n1_a_changed_path_outside_the_card_paths_refuses_the_tree \
        $'                    [[ $path != "$entry" ]] || admitted=1' $'                    [[ $path != "$entry"* ]] || admitted=1'
    planted paths-list-duplicate-accepted case_n2_a_paths_list_outside_its_grammar_is_refused \
        $'        if [[ -z $GS_ENTRY_PROBLEM && -n ${seen[$line]:-} ]]; then\n            GS_ENTRY_PROBLEM="a duplicate";\n        fi;' $'        :;'
    planted paths-list-dot-component-accepted case_n2_a_paths_list_outside_its_grammar_is_refused \
        $'            GS_ENTRY_PROBLEM="a . or .. component"' $''
    planted paths-list-nul-accepted case_n2_a_paths_list_outside_its_grammar_is_refused \
        $'    if [[ $(tr -d \'\\000\' < "$file" | wc -c) -ne $(wc -c < "$file") ]]; then' $'    if false; then'
    planted paths-list-glob-accepted case_n2_a_paths_list_outside_its_grammar_is_refused \
        $'            GS_ENTRY_PROBLEM="a glob character"' $''
    planted paths-list-absolute-accepted case_n2_a_paths_list_outside_its_grammar_is_refused \
        $'            GS_ENTRY_PROBLEM="an absolute path"' $''
    planted paths-list-charset-open case_n2_a_paths_list_outside_its_grammar_is_refused \
        $'            GS_ENTRY_PROBLEM="a character outside [A-Za-z0-9._/-]"' $''
    planted paths-list-without-entry-accepted case_n2_a_paths_list_outside_its_grammar_is_refused \
        'if [[ $number -eq 0 ]]; then' 'if false; then'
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
    planted shape-list-without-clippy case_n6_the_group_run_table_classes_each_path \
        $'        Cargo.toml | build.rs | .gitignore | rust-toolchain* | clippy.toml | .clippy.toml)' $'        Cargo.toml | build.rs | .gitignore | rust-toolchain*)'
    planted document-shape-unchecked case_n6_the_group_run_table_classes_each_path \
        $'{ \n    if gs_is_build_shape "$1"; then\n        GS_CLASS_EVERY=1;' $'{ \n    if false; then\n        GS_CLASS_EVERY=1;'
    planted guard-input-read-as-a-document case_n6_the_group_run_table_classes_each_path \
        $'    gs_families_for_path "$1";' $'    GS_ROW=every;'
    planted vectors-read-as-documents case_n6_the_group_run_table_classes_each_path \
        '    if [[ $1 == docs/adr/vectors/* ]]; then' '    if false; then'
    planted guard-test-inputs-select-no-crate case_n6_the_group_run_table_classes_each_path \
        $'                GS_CLASS_PACKAGE=pigeon-crypto GS_CLASS_GUARDS=1' $'                GS_CLASS_GUARDS=1'
    planted markdown-anywhere-is-a-document case_n6_the_group_run_table_classes_each_path \
        $'            */*)\n                GS_CLASS_EVERY=1' $'            */*.md)\n                gs_group_document_row "$path"'
    planted empty-set-read-as-documents-only case_n6_the_group_run_table_classes_each_path \
        $'    if [[ ${#GS_PATHS[@]} -gt 0 ]]; then\n        GS_GROUP_DOCS_ONLY=1;\n    fi;' $'    GS_GROUP_DOCS_ONLY=1;'
    planted a-crate-beside-documents-read-as-documents-only case_n6_the_group_run_table_classes_each_path \
        $'        if [[ $GS_CLASS_DOC -eq 0 ]]; then\n            GS_GROUP_DOCS_ONLY=0;\n        fi;' $'        :;'
    # The rows of gs_fuzz_for_path, each dropped in turn, and the select-every rows the other triggers rest on (case n9).
    planted fuzz-row-dropped case_n9_the_fuzz_stage_follows_the_harness_the_platform_the_manifests_and_every_unknown_path \
        $'        fuzz/* | crates/platform/*)' $'        crates/platform/*)'
    planted platform-row-dropped case_n9_the_fuzz_stage_follows_the_harness_the_platform_the_manifests_and_every_unknown_path \
        $'        fuzz/* | crates/platform/*)' $'        fuzz/*)'
    planted build-shape-row-dropped case_n9_the_fuzz_stage_follows_the_harness_the_platform_the_manifests_and_every_unknown_path \
        $'{ \n    if gs_is_build_shape "$1"; then\n        return 0;\n    fi;\n    case $1 in ' $'{ \n    case $1 in '
    planted fuzz-trigger-unread case_n9_the_fuzz_stage_follows_the_harness_the_platform_the_manifests_and_every_unknown_path \
        $'    if gs_fuzz_for_path "$path"; then\n        GS_CLASS_FUZZ=1;\n    fi;' $'    :;'
    planted every-no-longer-selects-fuzz case_n9_the_fuzz_stage_follows_the_harness_the_platform_the_manifests_and_every_unknown_path \
        $'        GS_CLASS_GUARDS=1 GS_CLASS_SHELL=1 GS_CLASS_FUZZ=1 GS_CLASS_CROSS_NS=1;' \
        $'        GS_CLASS_GUARDS=1 GS_CLASS_SHELL=1 GS_CLASS_CROSS_NS=1;'
    planted unknown-path-selects-nothing case_n9_the_fuzz_stage_follows_the_harness_the_platform_the_manifests_and_every_unknown_path \
        $'            */*)\n                GS_CLASS_EVERY=1\n            ;;' $'            */*)\n\n            ;;'
    planted tools-dev-row-dropped case_n9_the_fuzz_stage_follows_the_harness_the_platform_the_manifests_and_every_unknown_path \
        $'            tools/dev/*)\n                GS_CLASS_EVERY=1\n            ;;' $'            tools/dev/*)\n                GS_CLASS_GUARDS=1\n            ;;'
    planted root-lock-row-dropped case_n9_the_fuzz_stage_follows_the_harness_the_platform_the_manifests_and_every_unknown_path \
        $'            *)\n                GS_CLASS_EVERY=1\n            ;;' $'            *)\n\n            ;;'
    planted fuzz-trigger-path-dropped case_n9_the_fuzz_stage_follows_the_harness_the_platform_the_manifests_and_every_unknown_path \
        $'        if [[ $GS_CLASS_FUZZ -eq 1 && -z $GS_GROUP_FUZZ_PATH ]]; then\n            printf -v GS_GROUP_FUZZ_PATH \'%q\' "$path";\n        fi;' $'        :;'
    # The rows of gs_crypto_ui_for_path, each dropped in turn, the reader, the union, the first path, and the select-every rows
    # the other triggers rest on (case n10).
    planted crypto-ui-crate-row-dropped case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/platform crates/proto crates/win32"' 'GS_CRYPTO_CLOSURE_DIRS="crates/platform crates/proto crates/win32"'
    planted crypto-ui-platform-row-dropped case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/platform crates/proto crates/win32"' 'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/proto crates/win32"'
    planted crypto-ui-proto-row-dropped case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/platform crates/proto crates/win32"' 'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/platform crates/win32"'
    planted crypto-ui-win32-row-dropped case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/platform crates/proto crates/win32"' 'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/platform crates/proto"'
    planted crypto-ui-vectors-row-dropped case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        $'        docs/adr/vectors/*)' $'        __none__)'
    planted crypto-ui-closure-predicate-unread case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        $'    if gs_crypto_closure_path "$1"; then\n        return 0;\n    fi;' $'    :;'
    planted crypto-ui-build-shape-row-dropped case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        $'    esac;\n    if gs_is_build_shape "$1"; then\n        return 0;\n    fi;\n    if gs_crypto_closure_path "$1"; then' $'    esac;\n    if gs_crypto_closure_path "$1"; then'
    planted crypto-ui-guard-workspace-row-dropped case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        $'        tools/* | fuzz/*)' $'        fuzz/*)'
    planted crypto-ui-fuzz-workspace-row-dropped case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        $'        tools/* | fuzz/*)' $'        tools/*)'
    planted crypto-ui-other-workspaces-widened case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        $'        tools/* | fuzz/*)' $'        tools/* | fuzz/* | crates/*/Cargo.toml)'
    planted crypto-ui-trigger-unread case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        $'    if gs_crypto_ui_for_path "$path"; then\n        GS_CLASS_CRYPTO_UI=1;\n    fi;' $'    :;'
    planted every-no-longer-selects-crypto-ui case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        $'    if [[ $GS_CLASS_EVERY -eq 1 ]]; then\n        GS_CLASS_CRYPTO_UI=1;\n    fi;' $'    :;'
    planted crypto-ui-union-dropped case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        '        GS_GROUP_CRYPTO_UI=$((GS_GROUP_CRYPTO_UI | GS_CLASS_CRYPTO_UI))' '        :'
    planted crypto-ui-trigger-path-dropped case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        $'        if [[ $GS_CLASS_CRYPTO_UI -eq 1 && -z $GS_GROUP_CRYPTO_UI_PATH ]]; then\n            printf -v GS_GROUP_CRYPTO_UI_PATH \'%q\' "$path";\n        fi;' $'        :;'
    planted crypto-ui-unknown-path-selects-nothing case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        $'            */*)\n                GS_CLASS_EVERY=1\n            ;;' $'            */*)\n\n            ;;'
    planted crypto-ui-tools-dev-row-dropped case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        $'            tools/dev/*)\n                GS_CLASS_EVERY=1\n            ;;' $'            tools/dev/*)\n                GS_CLASS_GUARDS=1\n            ;;'
    planted crypto-ui-root-lock-row-dropped case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        $'            *)\n                GS_CLASS_EVERY=1\n            ;;' $'            *)\n\n            ;;'
    # The expression of card-test (case n10, fake cargo): the row, the kind it rides on and the review flags.
    planted_justfile crypto-ui-row-not-added case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        'if kind == "rdeps-crypto-ui" { " | " + card_crypto_ui } else { "" }' 'if kind == "rdeps-crypto-ui" { "" } else { "" }'
    planted_justfile crypto-ui-row-renamed case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        'card_crypto_ui := "(package(pigeon-crypto) & binary(secret_types_ui))"' 'card_crypto_ui := "(package(pigeon-crypto) & binary(secret_types))"'
    planted_justfile crypto-ui-kind-read-as-a-filter case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        'trim_end_match(kind, "-crypto-ui") + "($1)"' 'kind + "($1)"'
    planted_justfile crypto-ui-row-not-listed case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        '(_filter-rows-check (card_always_on_rows + if kind == "rdeps-crypto-ui" { ";" + card_crypto_ui } else { "" }) "--workspace")' \
        '(_filter-rows-check card_always_on_rows "--workspace")'
    planted_justfile crypto-ui-review-flags-lost case_n10_the_crypto_ui_row_follows_the_crate_its_closure_the_manifests_and_every_unknown_path \
        '{{ if kind == "package" { "--no-tests=pass" } else { "--no-fail-fast --no-tests=fail" } }}' '{{ if kind == "rdeps" { "--no-fail-fast --no-tests=fail" } else { "--no-tests=pass" } }}'
    # The rows, the parse, the union and the unknown cases of the e2e host step (case n11, PS-1282): each dropped or loosened in turn.
    planted e2e-parse-fixed-set case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'    if [[ $found_node -eq 1 && $found_cli -eq 1 && $GS_TREE_MALFORMED -eq 0 ]]; then\n        GS_E2E_CLOSURE_KNOWN=1;\n    fi' $'    GS_E2E_CLOSURE=(crates/node crates/cli) GS_E2E_CLOSURE_KNOWN=1'
    planted e2e-parse-known-without-cli case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'    if [[ $found_node -eq 1 && $found_cli -eq 1 && $GS_TREE_MALFORMED -eq 0 ]]; then' $'    if [[ $found_node -eq 1 && $GS_TREE_MALFORMED -eq 0 ]]; then'
    planted e2e-parse-known-without-node case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'    if [[ $found_node -eq 1 && $found_cli -eq 1 && $GS_TREE_MALFORMED -eq 0 ]]; then' $'    if [[ $found_cli -eq 1 && $GS_TREE_MALFORMED -eq 0 ]]; then'
    planted e2e-parse-by-name-only case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        [[ $line =~ $line_re ]] || continue' $'        if [[ $line =~ ^(pigeon-[a-z0-9-]+)\\ v ]]; then GS_TREE_MEMBERS+=("crates/${BASH_REMATCH[1]#pigeon-}"); continue; fi\n        [[ $line =~ $line_re ]] || continue'
    planted e2e-parse-name-not-compared-to-folder case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        if [[ $name != "pigeon-$folder" || ! $folder =~ ^[a-z0-9-]+$ ]]; then' $'        if [[ ! $folder =~ ^[a-z0-9-]+$ ]]; then'
    planted e2e-parse-folder-charset-unchecked case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        if [[ $name != "pigeon-$folder" || ! $folder =~ ^[a-z0-9-]+$ ]]; then' $'        if [[ $name != "pigeon-$folder" ]]; then'
    planted e2e-parse-malformed-line-ignored case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'            GS_TREE_MALFORMED=1;' $''
    planted e2e-parse-malformed-leaves-closure-known case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'$found_cli -eq 1 && $GS_TREE_MALFORMED -eq 0 ]]' $'$found_cli -eq 1 ]]'
    planted e2e-parse-vendor-read-as-a-member case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'(crates|apps)/([^/ ()]+)\\)' $'(crates|apps|vendor)/([^/ ()]+)\\)'
    planted e2e-parse-repeat-not-merged case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        if [[ -z ${seen[$dir]:-} ]]; then' $'        if true; then'
    planted e2e-unreadable-row-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'    local path=$1 rest dir member;\n    if gs_path_is_unreadable "$path"; then\n        return 0;\n    fi;\n    case $path in ' $'    local path=$1 rest dir member;\n    case $path in '
    planted e2e-tools-dev-row-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        tools/dev/*)\n            return 0\n        ;;' $''
    planted e2e-tools-workspaces-row-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        ;;\n        tools/*)\n            return 1\n        ;;\n        fuzz/*)\n            return 1' $''
    planted e2e-fuzz-workspace-row-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'            return 1\n        ;;\n        fuzz/*)' $''
    planted e2e-guard-workspace-row-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        ;;\n        tools/*)\n            return 1' $''
    planted e2e-build-shape-row-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'    if gs_is_build_shape "$path"; then\n        return 0;\n    fi;' $''
    planted e2e-flows-registry-row-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        docs/flows.yaml)' $'        __none__)'
    planted e2e-documents-row-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        ;;\n        docs/* | internal/* | design/* | site/* | planning/* | LICENSES/*)\n            return 1' $'        ;;\n        __none__)\n            return 1'
    planted e2e-docs-row-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        ;;\n        docs/* | internal/* | design/* | site/* | planning/* | LICENSES/*)\n            return 1' $'        ;;\n        internal/* | design/* | site/* | planning/* | LICENSES/*)\n            return 1'
    planted e2e-internal-row-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        ;;\n        docs/* | internal/* | design/* | site/* | planning/* | LICENSES/*)\n            return 1' $'        ;;\n        docs/* | design/* | site/* | planning/* | LICENSES/*)\n            return 1'
    planted e2e-design-row-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        ;;\n        docs/* | internal/* | design/* | site/* | planning/* | LICENSES/*)\n            return 1' $'        ;;\n        docs/* | internal/* | site/* | planning/* | LICENSES/*)\n            return 1'
    planted e2e-site-row-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        ;;\n        docs/* | internal/* | design/* | site/* | planning/* | LICENSES/*)\n            return 1' $'        ;;\n        docs/* | internal/* | design/* | planning/* | LICENSES/*)\n            return 1'
    planted e2e-planning-row-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        ;;\n        docs/* | internal/* | design/* | site/* | planning/* | LICENSES/*)\n            return 1' $'        ;;\n        docs/* | internal/* | design/* | site/* | LICENSES/*)\n            return 1'
    planted e2e-licenses-row-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        ;;\n        docs/* | internal/* | design/* | site/* | planning/* | LICENSES/*)\n            return 1' $'        ;;\n        docs/* | internal/* | design/* | site/* | planning/*)\n            return 1'
    planted e2e-crate-row-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        ;;\n        crates/*/* | apps/*/*)\n' $'        ;;\n        __none__)\n'
    planted e2e-apps-row-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        ;;\n        crates/*/* | apps/*/*)\n' $'        ;;\n        crates/*/*)\n'
    planted e2e-nested-row-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        ;;\n        */*)\n            return 0' $'        ;;\n        __none__)\n            return 0'
    planted e2e-root-markdown-row-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        ;;\n        *.md)\n            return 1' $'        ;;\n        __none__)\n            return 1'
    planted e2e-unknown-closure-read-as-known case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'    if [[ ${GS_E2E_CLOSURE_KNOWN:-0} -ne 1 ]]; then\n        return 0;\n    fi;' $'    :;'
    planted e2e-closure-member-not-matched case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'    do\n        if [[ $member == "$dir" ]]; then\n            return 0;' $'    do\n        if false; then\n            return 0;'
    planted e2e-outside-member-not-matched case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'    do\n        if [[ $member == "$dir" ]]; then\n            return 1;' $'    do\n        if false; then\n            return 1;'
    planted e2e-non-member-crate-is-out case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
$'    done;\n    for member in $GS_MEMBER_DIRS;\n    do\n        if [[ $member == "$dir" ]]; then\n            return 1;\n        fi;\n    done;\n    return 0' $'    done;\n    for member in $GS_MEMBER_DIRS;\n    do\n        if [[ $member == "$dir" ]]; then\n            return 1;\n        fi;\n    done;\n    return 1'
    planted e2e-trigger-unread case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'    if gs_e2e_for_path "$path"; then\n        GS_CLASS_E2E=1;\n    fi;' $'    :;'
    planted e2e-every-no-longer-selects-it case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'    if [[ $GS_CLASS_EVERY -eq 1 ]]; then\n        GS_CLASS_E2E=1;\n    fi' $'    :'
    planted e2e-union-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        GS_GROUP_E2E=$((GS_GROUP_E2E | GS_CLASS_E2E))' $'        :'
    planted e2e-trigger-path-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        if [[ $GS_CLASS_E2E -eq 1 && -z $GS_GROUP_E2E_PATH ]]; then\n            printf -v GS_GROUP_E2E_PATH \'%q\' "$path";\n        fi;' $'        :;'
    planted e2e-unknown-closure-not-selected case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'    if [[ ${GS_E2E_CLOSURE_KNOWN:-0} -ne 1 ]]; then\n        GS_GROUP_E2E=1' $'    if false; then\n        GS_GROUP_E2E=1'
    planted e2e-empty-set-not-selected case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'        GS_GROUP_E2E=1 GS_GROUP_E2E_PATH=\'empty changed set\'' $'        :'
    planted e2e-member-count-dropped case_n11_the_e2e_host_step_follows_the_closure_the_image_inputs_the_runners_and_every_unknown_path \
        $'GS_GROUP_E2E_MEMBERS=${#GS_E2E_CLOSURE[@]}' $'GS_GROUP_E2E_MEMBERS=0'
    # The terms of gs_group_verdict (case n12): each dropped in turn.
    planted e2e-verdict-e2e-dropped case_n12_the_group_verdict_is_green_only_with_no_red_stage_and_no_pending_host_step \
        $'    [[ $# -eq 5 && -z $1 && $2 == 0 && $3 == 0 && $4 == 0 && $5 == 0 ]]' $'    [[ $# -eq 5 && -z $1 && $2 == 0 && $3 == 0 && $5 == 0 ]]'
    planted e2e-verdict-dockerfile-dropped case_n12_the_group_verdict_is_green_only_with_no_red_stage_and_no_pending_host_step \
        $'    [[ $# -eq 5 && -z $1 && $2 == 0 && $3 == 0 && $4 == 0 && $5 == 0 ]]' $'    [[ $# -eq 5 && -z $1 && $2 == 0 && $4 == 0 && $5 == 0 ]]'
    planted e2e-verdict-cross-ns-dropped case_n12_the_group_verdict_is_green_only_with_no_red_stage_and_no_pending_host_step \
        $'    [[ $# -eq 5 && -z $1 && $2 == 0 && $3 == 0 && $4 == 0 && $5 == 0 ]]' $'    [[ $# -eq 5 && -z $1 && $3 == 0 && $4 == 0 && $5 == 0 ]]'
    planted e2e-verdict-red-dropped case_n12_the_group_verdict_is_green_only_with_no_red_stage_and_no_pending_host_step \
        $'    [[ $# -eq 5 && -z $1 && $2 == 0 && $3 == 0 && $4 == 0 && $5 == 0 ]]' $'    [[ $# -eq 5 && $2 == 0 && $3 == 0 && $4 == 0 && $5 == 0 ]]'
    planted e2e-verdict-flag-read-as-not-one case_n12_the_group_verdict_is_green_only_with_no_red_stage_and_no_pending_host_step \
        $'    [[ $# -eq 5 && -z $1 && $2 == 0 && $3 == 0 && $4 == 0 && $5 == 0 ]]' $'    [[ $# -eq 5 && -z $1 && $2 != 1 && $3 != 1 && $4 != 1 && $5 != 1 ]]'
    planted guards-card-base-from-main case_n8_guards_card_reads_the_card_base_never_main \
        $'    if gs_card_base; then gs_changed_paths "$GS_CARD_BASE"; fi\n    gs_select' \
        $'    gs_card_base; gs_git merge-base HEAD refs/heads/main >"$GS_WORK/merge-base"; gs_changed_paths "$(<"$GS_WORK/merge-base")"\n    gs_select'
}
planted_group_run_controls

# The mutation controls of the rerun mode (card PS-1381, SL-P1-PS1381): each rule is dropped or loosened in turn; its case
# (which runs the planted copy of the selector or of the justfile) must fail.
# The planted texts are the sources' own text, so their `$` must not expand.
# shellcheck disable=SC2016
planted_rerun_controls() {
    local verdict=$'    [[ $# -eq 5 && -z $1 && $2 == 0 && $3 == 0 && $4 == 0 && $5 == 0 ]]'
    planted rerun-verdict-ignores-rerun case_rr1_a_rerun_run_is_never_green "$verdict" $'    [[ $# -eq 5 && -z $1 && $2 == 0 && $3 == 0 && $4 == 0 ]]'
    planted rerun-verdict-reads-rerun-as-not-one case_rr1_a_rerun_run_is_never_green "$verdict" $'    [[ $# -eq 5 && -z $1 && $2 == 0 && $3 == 0 && $4 == 0 && $5 != 1 ]]'
    planted rerun-evidence-ignores-the-rerun-line case_rr1_a_rerun_run_is_never_green \
        $'    if grep -qFx -- "$GS_RERUN_LINE" "$dir/summary.txt"; then\n        return 1;\n    fi;' $'    :;'
    planted rerun-evidence-ignores-the-name case_rr1_a_rerun_run_is_never_green \
        $'    [[ -d $dir && ! -w $dir ]] || return 1;\n    [[ $name != *-rerun-* ]] || return 1;\n    [[ -f $dir/summary.txt && -r $dir/summary.txt ]] || return 1;' $'    [[ -d $dir && ! -w $dir ]] || return 1;\n    [[ -f $dir/summary.txt && -r $dir/summary.txt ]] || return 1;'
    planted rerun-evidence-accepts-a-writable-directory case_rr1_a_rerun_run_is_never_green \
        $'    name=${dir##*/};\n    [[ -d $dir && ! -w $dir ]] || return 1;\n    [[ $name != *-rerun-* ]] || return 1;' $'    name=${dir##*/};\n    [[ -d $dir ]] || return 1;\n    [[ $name != *-rerun-* ]] || return 1;'
    planted rerun-evidence-needs-no-green-line case_rr1_a_rerun_run_is_never_green \
        $'    grep -qFx -- "$GS_GREEN_LINE" "$dir/summary.txt"\n}' $'    :\n}'
    planted rerun-evidence-green-line-by-prefix case_rr1_a_rerun_run_is_never_green \
        $'    grep -qFx -- "$GS_GREEN_LINE" "$dir/summary.txt"\n}' $'    grep -qF -- "$GS_GREEN_LINE" "$dir/summary.txt"\n}'
    planted rerun-name-unmarked case_rr2_a_rerun_run_dir_is_named_rerun_and_writes_no_base_record \
        $'            printf \'%s-rerun-%s\' "$1" "$3"' $'            printf \'%s-%s\' "$1" "$3"'
    planted rerun-name-ignored-by-the-base-check case_rr2_a_rerun_run_dir_is_named_rerun_and_writes_no_base_record \
        $'    [[ -d $dir && ! -w $dir ]] || return 1;\n    [[ $name != *-rerun-* ]] || return 1;\n    [[ -f $dir/summary.txt && -r $dir/summary.txt ]] || return 1;' $'    [[ -d $dir && ! -w $dir ]] || return 1;\n    [[ -f $dir/summary.txt && -r $dir/summary.txt ]] || return 1;'
    # Every refusal stays: each is skipped for a rerun in turn.
    planted_justfile rerun-skips-the-card-words case_rr3_a_rerun_run_keeps_every_refusal \
        $'[[ $card =~ ^PS-[0-9]+$ && -z ${card_seen[$card]:-} ]] || refuse' $'[[ $card =~ ^PS-[0-9]+$ && -z ${card_seen[$card]:-} ]] || [[ $rerun -eq 1 ]] || refuse'
    planted_justfile rerun-skips-the-target-refusal case_rr3_a_rerun_run_keeps_every_refusal \
        $'[[ $target == /target ]] || refuse' $'[[ $target == /target ]] || [[ $rerun -eq 1 ]] || refuse'
    planted_justfile rerun-skips-the-wrapper-refusal case_rr3_a_rerun_run_keeps_every_refusal \
        $'[[ -z ${RUSTC_WRAPPER:-} && -z ${CARGO_BUILD_RUSTC_WRAPPER:-} ]] || refuse' $'[[ -z ${RUSTC_WRAPPER:-} && -z ${CARGO_BUILD_RUSTC_WRAPPER:-} ]] || [[ $rerun -eq 1 ]] || refuse'
    planted_justfile rerun-skips-the-network-refusal case_rr3_a_rerun_run_keeps_every_refusal \
        $'== lo ]] || refuse "the container has a network' $'== lo ]] || [[ $rerun -eq 1 ]] || refuse "the container has a network'
    planted_justfile rerun-skips-the-tree-hash-refusal case_rr3_a_rerun_run_keeps_every_refusal \
        $'snapshot-start.txt") || die "the tree hash failed"' $'snapshot-start.txt") || [[ $rerun -eq 1 ]] || die "the tree hash failed"'
    planted_justfile rerun-skips-the-preflight-refusal case_rr3_a_rerun_run_keeps_every_refusal \
        $'if [[ $preflight_bad -ne 0 ]]; then record gate preflight 1 0;' $'if [[ $preflight_bad -ne 0 && $rerun -eq 0 ]]; then record gate preflight 1 0;'
    planted_justfile rerun-skips-the-select-refusal case_rr3_a_rerun_run_keeps_every_refusal \
        $'if [[ -n $select_failed ]]; then say' $'if [[ -n $select_failed && $rerun -eq 0 ]]; then say'
    planted_justfile rerun-accepts-a-missing-source case_rr3_a_rerun_run_keeps_every_refusal \
        $'then refuse "rerun: $GS_RERUN_REASON"; fi' $'then :; fi'
    planted_justfile rerun-verdict-without-the-rerun-flag case_rr3_a_rerun_run_keeps_every_refusal \
        $'"$e2e" "$rerun"; then say "$GS_GREEN_LINE"' $'"$e2e" 0; then say "$GS_GREEN_LINE"'
    # The selection: the touched crates, the failed rows, the new tests.
    planted rerun-new-test-file-not-selected case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'            crates/*/* | apps/*/*)' $'            crates/*/src/* | apps/*/src/*)'
    planted rerun-skipped-row-not-failed case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'$1 == "mutant" && $3 != 0 {' $'$1 == "mutant" && $3 != 0 && $3 != "SKIPPED" {'
    planted rerun-evidence-line-not-mapped-to-its-row case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'sub(/:.*/, "", name); ' ''
    planted rerun-mutants-stage-prefix-kept case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        'sub(/^(mutants|hand|tar|diff|sweep|carry)-/' 'sub(/^(hand|tar|diff|sweep|carry)-/'
    planted rerun-hand-stage-prefix-kept case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        'sub(/^(mutants|hand|tar|diff|sweep|carry)-/' 'sub(/^(mutants|tar|diff|sweep|carry)-/'
    planted rerun-tar-stage-prefix-kept case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        'sub(/^(mutants|hand|tar|diff|sweep|carry)-/' 'sub(/^(mutants|hand|diff|sweep|carry)-/'
    planted rerun-diff-stage-prefix-kept case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        'sub(/^(mutants|hand|tar|diff|sweep|carry)-/' 'sub(/^(mutants|hand|tar|sweep|carry)-/'
    planted rerun-sweep-stage-prefix-kept case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        'sub(/^(mutants|hand|tar|diff|sweep|carry)-/' 'sub(/^(mutants|hand|tar|diff|carry)-/'
    planted rerun-carry-stage-prefix-kept case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        'sub(/^(mutants|hand|tar|diff|sweep|carry)-/' 'sub(/^(mutants|hand|tar|diff|sweep)-/'
    planted rerun-again-suffix-kept case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        'sub(/-again$/, "", name); ' ''
    planted rerun-failed-rows-listed-twice case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'LC_ALL=C sort -u\n}' $'LC_ALL=C sort\n}'
    planted_justfile rerun-tests-of-another-crate case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'_group-accept "$(IFS=,; echo "${packages[*]}")" ' $'_group-accept pigeon-core '
    planted_justfile rerun-reads-no-failed-rows case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'gs_rerun_failed_keys "$runs/$GS_RERUN_SOURCE/ledger.tsv"' $'gs_rerun_failed_keys /dev/null'
    # The source run.
    planted rerun-source-by-name-not-stamp case_rr5_a_rerun_reads_the_newest_finished_run_of_its_cards_and_is_refused_without_one \
        $'${name##*-} > ${newest##*-}' $'$name > $newest'
    planted rerun-source-of-another-card-set case_rr5_a_rerun_reads_the_newest_finished_run_of_its_cards_and_is_refused_without_one \
        $'^${joined}-(rerun-)?[0-9]{8}T[0-9]{6}Z$' $'^${joined}.*Z$'
    planted rerun-source-writable-run-read case_rr5_a_rerun_reads_the_newest_finished_run_of_its_cards_and_is_refused_without_one \
        $'    if [[ -w $runs/$newest ]]; then' $'    if false; then'
    planted rerun-source-without-ledger-read case_rr5_a_rerun_reads_the_newest_finished_run_of_its_cards_and_is_refused_without_one \
        $'    if [[ ! -f $runs/$newest/ledger.tsv || ! -r $runs/$newest/ledger.tsv ]]; then' $'    if false; then'
    planted rerun-no-source-not-refused case_rr5_a_rerun_reads_the_newest_finished_run_of_its_cards_and_is_refused_without_one \
        $'    if [[ -z $newest ]]; then' $'    if false; then'
    planted_justfile rerun-tree-hash-refusal-skipped-by-run-mode case_rr3_a_rerun_run_keeps_every_refusal \
        $'snapshot-start.txt") || die "the tree hash failed"' $'snapshot-start.txt") || [[ $run_mode == rerun ]] || die "the tree hash failed"'
    planted_justfile rerun-select-refusal-skipped-by-the-source case_rr3_a_rerun_run_keeps_every_refusal \
        $'if [[ -n $select_failed ]]; then say' $'if [[ -n $select_failed && -z $GS_RERUN_SOURCE ]]; then say'
    planted_justfile rerun-preflight-refusal-skipped-by-run-mode case_rr3_a_rerun_run_keeps_every_refusal \
        $'if [[ $preflight_bad -ne 0 ]]; then record gate preflight 1 0;' $'if [[ $preflight_bad -ne 0 && $run_mode == full ]]; then record gate preflight 1 0;'
    planted_justfile rerun-refusal-skipped-by-the-run-path case_rr3_a_rerun_run_keeps_every_refusal \
        $'if [[ $preflight_bad -ne 0 ]]; then record gate preflight 1 0;' $'if [[ $preflight_bad -ne 0 && $run != *-rerun-* ]]; then record gate preflight 1 0;'
    planted_justfile rerun-new-line-naming-the-rerun-before-the-sweep case_rr3_a_rerun_run_keeps_every_refusal \
        $'    # --- the advisory database: the stamp' $'    skip_checks=$GS_RERUN_SOURCE\n    # --- the advisory database: the stamp'
    planted rerun-failed-scope-dropped case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'        if [[ -n ${failed[$card-$id]:-} ]]; then' $'        if [[ -z ${failed[$card-$id]:-} ]]; then'
    planted rerun-failed-hand-list-dropped case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'        if [[ -n ${failed[$card-${file%.list}]:-} ]]; then' $'        if [[ -z ${failed[$card-${file%.list}]:-} ]]; then'
    planted rerun-hand-key-keeps-the-suffix case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'        if [[ -n ${failed[$card-${file%.list}]:-} ]]; then' $'        if [[ -n ${failed[$card-$file]:-} ]]; then'
    planted rerun-unmatched-key-not-named case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'        if [[ -z ${used[$key]:-} ]]; then' $'        if false; then'
    planted rerun-failed-scope-of-another-card-kept case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'        if [[ -n ${failed[$card-$id]:-} ]]; then' $'        if [[ -n ${failed[$id]:-} ]]; then'
    planted rerun-gates-crate-always case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'    if [[ $1 -gt 0 ]]; then\n        echo tests;\n    fi;' $'    echo tests;'
    planted rerun-gates-no-tests case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'    if [[ $1 -gt 0 ]]; then\n        echo tests;\n    fi;' $'    :;'
    planted rerun-gates-no-selftest case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'    if [[ $2 -eq 1 ]]; then\n        echo selftest;\n    fi;' $'    :;'
    planted rerun-gates-selftest-always case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'    if [[ $2 -eq 1 ]]; then\n        echo selftest;\n    fi;' $'    echo selftest;'
    planted rerun-gates-no-accepts case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'    if [[ $3 -gt 0 ]]; then\n        echo accepts;\n    fi;' $'    :;'
    planted rerun-gates-accepts-always case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'    if [[ $3 -gt 0 ]]; then\n        echo accepts;\n    fi;' $'    echo accepts;'
    planted rerun-gates-unchecked-flag case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'[[ $1 =~ ^[0-9]+$ && $2 =~ ^[01]$ && $3 =~ ^[0-9]+$ ]] || return 1' $':'
    planted rerun-source-died-run-read case_rr5_a_rerun_reads_the_newest_finished_run_of_its_cards_and_is_refused_without_one \
        $'    if ! awk -F' $'    if false && ! awk -F'
    planted_justfile rerun-commented-copy-of-the-verdict-line case_rr3_a_rerun_run_keeps_every_refusal \
        $'if gs_group_verdict "$red" "$cross_ns" "$dockerfile_card" "$e2e" "$rerun"; then say "$GS_GREEN_LINE"' $'# if gs_group_verdict "$red" "$cross_ns" "$dockerfile_card" "$e2e" "$rerun"; then say "$GS_GREEN_LINE"\n    if gs_group_verdict "$red" "$cross_ns" "$dockerfile_card" "$e2e" 0; then say "$GS_GREEN_LINE"'
    planted_justfile rerun-commented-copy-of-the-source-refusal-line case_rr3_a_rerun_run_keeps_every_refusal \
        $'if [[ $rerun -eq 1 ]] && ! gs_rerun_pick_source "$runs" "$joined"; then refuse "rerun: $GS_RERUN_REASON"; fi' $'# if [[ $rerun -eq 1 ]] && ! gs_rerun_pick_source "$runs" "$joined"; then refuse "rerun: $GS_RERUN_REASON"; fi\n    if [[ $rerun -eq 1 ]] && ! gs_rerun_pick_source "$runs" "$joined"; then :; fi'
    planted_justfile rerun-commented-copy-of-the-ledger-read-line case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'failed_text=$(gs_rerun_failed_keys "$runs/$GS_RERUN_SOURCE/ledger.tsv")' $'# failed_text=$(gs_rerun_failed_keys "$runs/$GS_RERUN_SOURCE/ledger.tsv")\n    failed_text=$(gs_rerun_failed_keys /dev/null)'
    planted_justfile rerun-commented-copy-of-the-keep-rows-call-line case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'gs_rerun_keep_rows "$failed_text"' $'# gs_rerun_keep_rows "$failed_text"\n    gs_rerun_keep_rows ""'
    planted_justfile rerun-commented-copy-of-the-plan-assignment-line case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'plan_scopes=("${GS_RERUN_SCOPES[@]+"${GS_RERUN_SCOPES[@]}"}") plan_hands=("${GS_RERUN_HANDS[@]+"${GS_RERUN_HANDS[@]}"}")' $'# plan_scopes=("${GS_RERUN_SCOPES[@]+"${GS_RERUN_SCOPES[@]}"}") plan_hands=("${GS_RERUN_HANDS[@]+"${GS_RERUN_HANDS[@]}"}")\n    plan_scopes=("${plan_scopes[@]}") plan_hands=("${plan_hands[@]}")'
    planted_justfile rerun-commented-copy-of-the-gates-call-line case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'rerun_gates=$(gs_rerun_gates "${#packages[@]}" "$guards_full" "${#plan_accepts[@]}")' $'# rerun_gates=$(gs_rerun_gates "${#packages[@]}" "$guards_full" "${#plan_accepts[@]}")\n    rerun_gates=$(gs_rerun_gates "${#packages[@]}" 0 "${#plan_accepts[@]}")'
    planted_justfile rerun-commented-copy-of-the-tests-stage-line case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'tests) run_stage gate rerun-tests -- "${just_cmd[@]}" _group-accept "$(IFS=,; echo "${packages[*]}")" \'all()\' default ;;' $'# tests) run_stage gate rerun-tests -- "${just_cmd[@]}" _group-accept "$(IFS=,; echo "${packages[*]}")" \'all()\' default ;;\n    tests) run_stage gate rerun-tests -- "${just_cmd[@]}" _group-accept pigeon-core \'all()\' default ;;'
    planted_justfile rerun-commented-copy-of-the-selftest-stage-line case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'selftest) run_stage gate rerun-ci-selftest -- "${just_cmd[@]}" ci-selftest ;;' $'# selftest) run_stage gate rerun-ci-selftest -- "${just_cmd[@]}" ci-selftest ;;\n    selftest) : ;;'
    planted_justfile rerun-commented-copy-of-the-accepts-stage-line case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'accepts) run_accept_rows ;;' $'# accepts) run_accept_rows ;;\n    accepts) : ;;'
    planted_justfile rerun-commented-copy-of-the-accept-row-line case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'run_stage gate "accept-$card-$id" -- "${just_cmd[@]}" _group-accept "$pkgs" "$filter" "$mode"' $'# run_stage gate "accept-$card-$id" -- "${just_cmd[@]}" _group-accept "$pkgs" "$filter" "$mode"\n    run_stage gate "accept-$card-$id" -- "${just_cmd[@]}" _group-accept "$pkgs" "$filter" ignored'
    planted rerun-read-in-the-changed-set-clears-the-refusal case_rr3_a_rerun_run_keeps_every_refusal \
        $'    if [[ ${#GS_FOREIGN[@]} -gt 0 ]]; then' $'    if [[ ${#GS_FOREIGN[@]} -gt 0 && ${rerun:-0} -ne 1 ]]; then'
    planted rerun-name-read-in-the-changed-set-clears-the-refusal case_rr3_a_rerun_run_keeps_every_refusal \
        $'    if [[ ${#GS_FOREIGN[@]} -gt 0 ]]; then' $'    if [[ ${#GS_FOREIGN[@]} -gt 0 && ${run:-} != *-rerun-* ]]; then'
    planted rerun-read-in-the-selection-returns-early case_rr3_a_rerun_run_keeps_every_refusal \
        $'        GS_GROUP_DOCS_ONLY=1;\n    fi;\n    for path in "${GS_PATHS[@]+"${GS_PATHS[@]}"}";\n    do' $'        GS_GROUP_DOCS_ONLY=1;\n    fi;\n    if [[ ${run_mode:-full} == rerun ]]; then\n        return 0;\n    fi;\n    for path in "${GS_PATHS[@]+"${GS_PATHS[@]}"}";\n    do'
    planted_justfile rerun-trailing-comment-copy-of-the-accepts-line-counted case_rr4_a_rerun_selects_the_touched_crates_the_failed_rows_and_the_new_tests \
        $'accepts) run_accept_rows ;;' $'accepts) : ;; # accepts) run_accept_rows ;;'
}
planted_rerun_controls

# The mutation controls of the carry base (card PS-1399, SL-P1-PS1381 I2): the evidence check, the order, the card set and the recipe
# call are dropped in turn; case cb1 (which runs the planted copy of the selector or of the justfile) must fail.
# shellcheck disable=SC2016
planted_carry_controls() {
    planted carry-base-needs-no-evidence case_cb1_a_full_run_carries_only_from_the_newest_green_evidence_run_of_its_cards \
        $'        if gs_group_run_is_carry_base "$runs/$name" "$runs"; then' $'        if true; then'
    planted carry-base-oldest-first case_cb1_a_full_run_carries_only_from_the_newest_green_evidence_run_of_its_cards \
        $'done < <(printf \'%s\\n\' "${names[@]}" | LC_ALL=C sort -r)' $'done < <(printf \'%s\\n\' "${names[@]}" | LC_ALL=C sort)'
    planted carry-base-of-another-card-set case_cb1_a_full_run_carries_only_from_the_newest_green_evidence_run_of_its_cards \
        $'        suffix=${name#"$joined"-}' $'        suffix=${name##*-}'
    planted_justfile carry-base-never-picked case_cb1_a_full_run_carries_only_from_the_newest_green_evidence_run_of_its_cards \
        $'if [[ $rerun -eq 0 ]]; then gs_carry_pick_base "$runs" "$joined" || :; fi' $'if [[ $rerun -eq 0 ]]; then : ; fi'
    planted_justfile carry-base-commented-copy-of-the-pick case_cb1_a_full_run_carries_only_from_the_newest_green_evidence_run_of_its_cards \
        $'if [[ $rerun -eq 0 ]]; then gs_carry_pick_base "$runs" "$joined" || :; fi' $'if [[ $rerun -eq 0 ]]; then : ; fi # if [[ $rerun -eq 0 ]]; then gs_carry_pick_base "$runs" "$joined" || :; fi'
    local cb2=case_cb2_a_pending_e2e_run_is_a_carry_base_only_with_its_stamp
    local cb3=case_cb3_no_recipe_line_writes_the_host_step_stamp
    local cb4=case_cb4_the_host_step_writes_its_stamp_only_after_exit_0_and_gives_only_f06_the_group_volume
    planted carry-base-stamp-file-checks-dropped "$cb2" $'    [[ ! -L $runs/e2e-passed && -f $stamp && ! -L $stamp && -r $stamp ]] || return 1' $'    :'
    planted carry-base-stamp-content-not-compared "$cb2" $'    [[ $(cat -- "$stamp"; echo x) == "$hash"\'\n\'x ]]' $'    true'
    planted carry-base-end-hash-not-compared "$cb2" $'    grep -qFx -- "tree hash at end:   $hash" "$summary" || return 1' $'    :'
    planted carry-base-start-hash-not-compared "$cb2" $'    grep -qFx -- "tree hash at start: $hash" "$summary" || return 1' $'    :'
    planted carry-base-red-allowed "$cb2" $'    if grep -q -- \'^group-run: RED\' "$summary"; then\n        return 1;\n    fi;' $'    :;'
    planted carry-base-dockerfile-card-allowed "$cb2" $'    if grep -q -- \'^DOCKERFILE-CARD\' "$summary"; then\n        return 1;\n    fi;' $'    :;'
    planted carry-base-cross-ns-allowed "$cb2" $'    [[ $(grep -c -- \'^HOST-STEP-PENDING:\' "$summary") -eq 1 ]] || return 1' $'    :'
    planted carry-base-writable-run-allowed "$cb2" $'    summary=$dir/summary.txt;\n    [[ -d $dir && ! -w $dir ]] || return 1;\n    [[ $name != *-rerun-* ]] || return 1;' $'    summary=$dir/summary.txt;\n    [[ $name != *-rerun-* ]] || return 1;'
    planted carry-base-rerun-name-allowed "$cb2" $'    [[ -d $dir && ! -w $dir ]] || return 1;\n    [[ $name != *-rerun-* ]] || return 1;\n    [[ -f $summary && -r $summary && -f $dir/ledger.tsv && -r $dir/ledger.tsv ]] || return 1;' $'    [[ -d $dir && ! -w $dir ]] || return 1;\n    [[ -f $summary && -r $summary && -f $dir/ledger.tsv && -r $dir/ledger.tsv ]] || return 1;'
    planted carry-base-rerun-line-allowed "$cb2" $'    if grep -qFx -- "$GS_RERUN_LINE" "$summary"; then\n        return 1;\n    fi;' $'    :;'
    planted carry-base-unfinished-ledger-allowed "$cb2" $'    awk -F\'\\t\' \'$1 == "end" && $2 == "closing-sweep" { found = 1 } END { exit !found }\' "$dir/ledger.tsv" || return 1' $'    :'
    planted carry-evidence-accepts-a-pending-run "$cb2" $'    grep -qFx -- "$GS_GREEN_LINE" "$dir/summary.txt"\n}' $'    grep -qFx -- "$GS_GREEN_LINE" "$dir/summary.txt" || grep -q -- \'^HOST-STEP-PENDING: e2e\' "$dir/summary.txt"\n}'
    planted carry-picker-reads-evidence-only "$cb2" $'        if gs_group_run_is_carry_base "$runs/$name" "$runs"; then' $'        if gs_group_run_is_evidence "$runs/$name"; then'
    planted_justfile recipe-writes-the-stamp "$cb3" $'    # --- the end: the sweep that purges every mutant artifact, the tree hash, the summary ---' $'    echo x >/runs/e2e-passed/y\n    # --- the end: the sweep that purges every mutant artifact, the tree hash, the summary ---'
    planted_doc stamp-written-on-a-red-step "$cb4" $'if [ "$rc" -eq 0 ]; then\n  mkdir -p "$stamps"' $'if true; then\n  mkdir -p "$stamps"'
    planted_doc old-stamp-kept "$cb4" 'rm -f -- "$stamps/$hash"' ':'
    planted_doc stamp-content-wrong "$cb4" 'printf "%s\n" "$hash"' 'printf "%s" "$hash"'
    planted_doc void-tree-end-ignored "$cb4" 'tree end || { echo "e2e host step: VOID, the tree changed during the step"; rc=1; }' 'tree end || echo void'
    planted_doc every-runner-gets-the-group-volume "$cb4" '  vol=pigeon-$ps-e2e-other' '  vol=pigeon-target-$ps'
    planted_doc f06-gets-no-group-volume "$cb4" $'    vol=pigeon-target-$ps\n    for c in' $'    for c in'
}
planted_carry_controls

# The mutation controls of the e2e runner order and of the scope-check place (card PS-1398, SL-HOLD-SPEED1 G1 to G3 text controls): the function, the
# command and the recipe are broken in turn; the named case must fail.
# shellcheck disable=SC2016
planted_go_controls() {
    local go1=case_go1_the_e2e_runner_order_keeps_every_globbed_runner_once_and_puts_f06_last
    local go2=case_go2_without_f06_every_runner_still_runs_in_glob_order
    local go3=case_go3_the_host_step_command_runs_the_ordered_glob_and_waits_before_f06
    local go4=case_go4_the_scope_check_runs_once_after_card_review_and_before_the_mutant_decision
    planted f06-filtered-out "$go1" $'            last+=("$run")' $'            :'
    planted f06-run-twice "$go1" $'            last+=("$run")' $'            last+=("$run"); first+=("$run")'
    planted runner-list-typed "$go1" $'    for run in "$@";' $'    for run in e2e/harness/run.sh e2e/flows/f01_x/run.sh e2e/flows/f06_link_device/run.sh e2e/flows/skeleton_x/run.sh;'
    planted glob-order-changed "$go1" $'        printf \'%s\\n\' "${first[@]}";' $'        printf \'%s\\n\' "${first[@]}" | LC_ALL=C sort -r;'
    planted missing-f06-aborts "$go2" $'    first+=("${last[@]}")' $'    [[ ${#last[@]} -gt 0 ]] || return 1\n    first+=("${last[@]}")'
    planted_doc doc-runner-list-typed "$go3" 'gs_e2e_runner_order e2e/harness/run.sh e2e/flows/*/run.sh)' 'gs_e2e_runner_order e2e/harness/run.sh e2e/flows/f01_x/run.sh e2e/flows/f06_link_device/run.sh e2e/flows/skeleton_x/run.sh)'
    planted_doc doc-loop-over-the-glob "$go3" $'for run in "${runners[@]}"; do\n  name=$(basename' $'for run in e2e/harness/run.sh e2e/flows/*/run.sh; do\n  name=$(basename'
    planted_doc doc-wait-before-f06-dropped "$go3" '    for c in $(docker ps -q --filter volume=pigeon-target-$ps); do docker wait "$c" >/dev/null; done' '    :'
    planted_doc doc-order-function-not-sourced "$go3" 'source tools/dev/guards-select.sh ||' 'true ||'
    planted_justfile scope-check-dropped "$go4" 'run_stage gate "scope-check-$card-$id" HOST_ONLY=' 'run_stage gate "scope-chk-$card-$id" HOST_ONLY='
    planted_justfile scope-check-before-card-review "$go4" $'        if [[ ${#packages[@]} -gt 0 ]]; then run_stage gate card-review' $'        run_stage gate "scope-check-$card-$id" -- true\n        if [[ ${#packages[@]} -gt 0 ]]; then run_stage gate card-review'
    planted_justfile scope-check-after-the-mutant-decision "$go4" $'    if [[ -n $mutants_blocked ]]; then say "mutants: skipped (red): $mutants_blocked"; fi' $'    if [[ -n $mutants_blocked ]]; then say "mutants: skipped (red): $mutants_blocked"; fi\n    run_stage gate "scope-check-$card-$id" -- true'
    planted_justfile scope-check-halts-the-run-again "$go4" $'    # --- the mutants: only after a green gate and with room on the disk (the `./dev` guard checks at start only) ---' $'    gate_red && [[ -z $halted ]] && halted="a scope check is not green"\n    # --- the mutants: only after a green gate and with room on the disk (the `./dev` guard checks at start only) ---'
}
planted_go_controls

# The mutation controls of the key-type lint stages (card PS-1395, SL-HOLD-SPEED2 items 4 and 5): each row, the closure
# check, the run and the verdict are dropped or loosened in turn; the named case (which runs the planted copy) must fail.
# The planted texts are the selector's own source, so their `$` must not expand.
# shellcheck disable=SC2016
planted_keylint_stage_controls() {
    planted keylint-crypto-row-reads-none case_k1_a_crypto_keys_path_selects_audit_only \
        '        if [[ ${GS_KL_CLOSURE_OK:-0} -eq 1 ]]; then GS_KL_ROW=audit; fi' '        if [[ ${GS_KL_CLOSURE_OK:-0} -eq 1 ]]; then GS_KL_ROW=none; fi'
    planted keylint-audit-row-only-src-keys-and-clippy case_k1_a_crypto_keys_path_selects_audit_only \
        '    if gs_crypto_closure_path "$path"; then' '    if [[ $path == crates/crypto/src/keys/* || $path == crates/crypto/clippy.toml ]]; then'
    planted keylint-crypto-closure-row-dropped case_k1_a_crypto_keys_path_selects_audit_only \
        'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/platform crates/proto crates/win32"' 'GS_CRYPTO_CLOSURE_DIRS="crates/platform crates/proto crates/win32"'
    planted keylint-platform-closure-row-dropped case_k2_the_crypto_closure_paths_select_audit \
        'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/platform crates/proto crates/win32"' 'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/proto crates/win32"'
    planted keylint-proto-closure-row-dropped case_k2_the_crypto_closure_paths_select_audit \
        'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/platform crates/proto crates/win32"' 'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/platform crates/win32"'
    planted keylint-win32-closure-row-dropped case_k2_the_crypto_closure_paths_select_audit \
        'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/platform crates/proto crates/win32"' 'GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/platform crates/proto"'
    planted keylint-reason-not-quoted case_k2_the_crypto_closure_paths_select_audit \
        $'                    *) gs_keylint_mark "$word" "$(printf \'%q\' "$path")" ;;' '                    *) gs_keylint_mark "$word" "$path" ;;'
    planted keylint-closure-drift-unchecked case_k3_a_closure_member_without_a_row_selects_every_stage \
        $'                printf -v GS_KL_CLOSURE_NOTE \'the pigeon-crypto closure holds %q, which has no row\' "$member"\n                return 0' \
        '                :'
    planted keylint-closure-failure-ignored case_k3_a_closure_member_without_a_row_selects_every_stage \
        $'        GS_KL_CLOSURE_NOTE="cargo tree of the pigeon-crypto closure failed"\n        cat "$GS_WORK/closure-stderr" >&2\n        return 0' '        :'
    planted keylint-closure-stderr-hidden case_k3_a_closure_member_without_a_row_selects_every_stage \
        $'        cat "$GS_WORK/closure-stderr" >&2\n' ''
    planted keylint-closure-malformed-line-ignored case_k3_a_closure_member_without_a_row_selects_every_stage \
        '    if [[ $GS_TREE_MALFORMED -ne 0 ]]; then' '    if false; then'
    planted keylint-closure-without-crypto-accepted case_k3_a_closure_member_without_a_row_selects_every_stage \
        '    if [[ $listed -eq 0 ]]; then' '    if false; then'
    planted keylint-closure-assumed-known case_k3_a_closure_member_without_a_row_selects_every_stage \
        $'        gs_keylint_closure_check\n' $'        GS_KL_CLOSURE_OK=1\n'
    planted keylint-closure-call-without-build-and-dev-edges case_k3_a_closure_member_without_a_row_selects_every_stage \
        'if ! cargo tree --locked --offline -p pigeon-crypto -e normal,build,dev --target all' 'if ! cargo tree --locked --offline -p pigeon-crypto -e normal'
    planted keylint-unknown-closure-crypto-reads-audit case_k3_a_closure_member_without_a_row_selects_every_stage \
        '        if [[ ${GS_KL_CLOSURE_OK:-0} -eq 1 ]]; then GS_KL_ROW=audit; fi' '        GS_KL_ROW=audit'
    planted keylint-unknown-closure-member-reads-none case_k3_a_closure_member_without_a_row_selects_every_stage \
        '    if [[ -n $GS_KL_MEMBER && ${GS_KL_CLOSURE_OK:-0} -eq 1 ]]; then GS_KL_ROW=none; fi' '    if [[ -n $GS_KL_MEMBER ]]; then GS_KL_ROW=none; fi'
    planted keylint-rename-dropped case_k4_a_rename_a_deletion_and_an_untracked_file_in_crypto_select_audit \
        '--no-renames' '--find-renames'
    planted keylint-untracked-dropped case_k4_a_rename_a_deletion_and_an_untracked_file_in_crypto_select_audit \
        'ls-files -z --others --exclude-per-directory=.gitignore >' 'ls-files -z --others --exclude-per-directory=.gitignore --exclude=* >'
    planted keylint-build-shape-unchecked case_k5_the_lock_build_shapes_tools_and_justfile_select_every_stage \
        $'    if gs_is_build_shape "$path"; then return 0; fi\n    case $path in\n        Cargo.lock | justfile | tools/*) return 0 ;;' \
        $'    case $path in\n        Cargo.lock | justfile | tools/*) return 0 ;;'
    planted keylint-every-marks-one-stage case_k5_the_lock_build_shapes_tools_and_justfile_select_every_stage \
        '                    every) for stage in $GS_KEYLINT_SELECTABLE; do' '                    every) for stage in audit; do'
    planted keylint-default-none case_k6_an_unknown_path_selects_every_stage \
        $'    GS_KL_ROW=every GS_KL_SCOPE=whole GS_KL_MEMBER=\n    if gs_path_is_unreadable "$path"; then return 0; fi' \
        $'    GS_KL_ROW=none GS_KL_SCOPE=whole GS_KL_MEMBER=\n    if gs_path_is_unreadable "$path"; then return 0; fi'
    planted keylint-unreadable-row-dropped case_k6_an_unknown_path_selects_every_stage \
        $'    GS_KL_ROW=every GS_KL_SCOPE=whole GS_KL_MEMBER=\n    if gs_path_is_unreadable "$path"; then return 0; fi\n' $'    GS_KL_ROW=every GS_KL_SCOPE=whole GS_KL_MEMBER=\n'
    planted keylint-other-path-reads-none case_k6_an_unknown_path_selects_every_stage \
        $'        *) return 0 ;;\n    esac\n    rest=${path#*/}' $'        *) GS_KL_ROW=none; return 0 ;;\n    esac\n    rest=${path#*/}'
    planted keylint-other-member-folder-reads-none case_k6_an_unknown_path_selects_every_stage \
        $'    case ${rest%%/*} in\n        src | tests | benches | examples) ;;\n        *) return 0 ;;' \
        $'    case ${rest%%/*} in\n        src | tests | benches | examples) ;;\n        *) GS_KL_ROW=none; return 0 ;;'
    planted keylint-non-member-crate-reads-none case_k6_an_unknown_path_selects_every_stage \
        $'then GS_KL_MEMBER=$member; fi\n    done\n}' $'then GS_KL_MEMBER=$member; fi\n    done\n    GS_KL_MEMBER=$member\n}'
    planted keylint-fail-reason-marks-nothing case_k7_an_unknown_changed_set_selects_every_stage \
        '        for stage in $GS_KEYLINT_SELECTABLE; do gs_keylint_mark "$stage" "$GS_FAIL_REASON"; done' '        :'
    planted keylint-full-run-keeps-inherited-stages case_k7_an_unknown_changed_set_selects_every_stage \
        '        env -u KEYLINT_STAGES KEYLINT_RESULT="$result" just guards-keylint || status=$?' '        env KEYLINT_RESULT="$result" just guards-keylint || status=$?'
    planted keylint-docs-row-dropped case_k8_a_card_with_no_stage_input_skips_three_and_runs_the_workspace_passes \
        '        docs/* | design/* | site/*) GS_KL_ROW=none GS_KL_SCOPE=none; return 0 ;;' '        __none__) GS_KL_ROW=none GS_KL_SCOPE=none; return 0 ;;'
    planted keylint-member-row-reads-every case_k8_a_card_with_no_stage_input_skips_three_and_runs_the_workspace_passes \
        '    if [[ -n $GS_KL_MEMBER && ${GS_KL_CLOSURE_OK:-0} -eq 1 ]]; then GS_KL_ROW=none; fi' '    :'
    planted keylint-subset-sent-as-every case_k8_a_card_with_no_stage_input_skips_three_and_runs_the_workspace_passes \
        '        env KEYLINT_STAGES="$GS_KL_RUN_SET" KEYLINT_RESULT="$result" just guards-keylint || status=$?' \
        '        env -u KEYLINT_STAGES KEYLINT_RESULT="$result" just guards-keylint || status=$?'
    planted keylint-skip-leaves-the-run-full case_k8_a_card_with_no_stage_input_skips_three_and_runs_the_workspace_passes \
        '*" $stage "*) if [[ -z ${!variable} ]]; then GS_KL_FULL=0; continue; fi ;;' '*" $stage "*) if [[ -z ${!variable} ]]; then continue; fi ;;'
    planted keylint-skip-line-without-the-base case_k8_a_card_with_no_stage_input_skips_three_and_runs_the_workspace_passes \
        $'\'guards-card: SKIP keylint/%s (inputs unchanged since %s; deferred to the gate: just guards)\\n\' "$stage" "$GS_BASE"' \
        $'\'guards-card: SKIP keylint/%s (deferred to the gate: just guards)\\n\' "$stage"'
    planted keylint-run-set-hardcoded case_k9_a_new_keylint_stage_runs_on_every_card \
        $'    for stage in $KEYLINT_ALL_STAGES; do\n        variable=GS_KL_REASON_$stage\n        case " $GS_KEYLINT_SELECTABLE " in\n            *" $stage "*) if' \
        $'    for stage in selftest toolchain cargo-config build workspace release-clippy audit doctests currency; do\n        variable=GS_KL_REASON_$stage\n        case " $GS_KEYLINT_SELECTABLE " in\n            *" $stage "*) if'
    planted keylint-report-list-hardcoded case_k9_a_new_keylint_stage_runs_on_every_card \
        $'    for stage in $KEYLINT_ALL_STAGES; do\n        variable=GS_KL_REASON_$stage\n        case " $GS_KEYLINT_SELECTABLE " in\n            *" $stage "*)\n' \
        $'    for stage in selftest toolchain cargo-config build workspace release-clippy audit doctests currency; do\n        variable=GS_KL_REASON_$stage\n        case " $GS_KEYLINT_SELECTABLE " in\n            *" $stage "*)\n'
    planted keylint-stage-list-not-read-from-the-tree case_k9_a_new_keylint_stage_runs_on_every_card \
        '    source "$lib"' '    KEYLINT_ALL_STAGES="selftest toolchain cargo-config build workspace release-clippy audit doctests currency"'
    planted keylint-unreadable-lib-not-refused case_k9_a_new_keylint_stage_runs_on_every_card \
        '    if [[ ! -r $lib ]]; then' '    if false; then'
    planted keylint-any-exit-3-accepted case_k10_only_a_partial_run_with_the_selector_own_result_is_green \
        '    [[ $status == "$want" && ${content%x} == "$expected" ]]' '    [[ $status == "$want" || $status == 3 ]]'
    planted keylint-result-line-unread case_k10_only_a_partial_run_with_the_selector_own_result_is_green \
        '    [[ $status == "$want" && ${content%x} == "$expected" ]]' '    [[ $status == "$want" ]]'
    planted keylint-exit-status-unread case_k10_only_a_partial_run_with_the_selector_own_result_is_green \
        '    [[ $status == "$want" && ${content%x} == "$expected" ]]' '    [[ ${content%x} == "$expected" ]]'
    planted keylint-subset-wants-exit-0 case_k10_only_a_partial_run_with_the_selector_own_result_is_green \
        '        0) want=3 ;;' '        0) want=0 ;;'
    planted keylint-unknown-mode-accepted case_k10_only_a_partial_run_with_the_selector_own_result_is_green \
        $'        *) return 1 ;;\n    esac\n    expected=' $'        *) want=0 ;;\n    esac\n    expected='
    planted keylint-verdict-bypassed case_k10_only_a_partial_run_with_the_selector_own_result_is_green \
        '    if gs_keylint_verdict "$GS_KL_FULL" "$status" "$result" "$GS_KL_RUN_SET" "$GS_KL_PACKAGES"; then' '    if [[ $status -eq 0 || $status -eq 3 ]]; then'
    planted keylint-result-file-from-the-environment case_k11_inherited_keylint_variables_change_nothing \
        '    result=$(mktemp "$GS_WORK/keylint-result.XXXXXX") || return 1' '    result=${KEYLINT_RESULT:-$(mktemp "$GS_WORK/keylint-result.XXXXXX")} || return 1'
    planted keylint-full-run-keeps-inherited-stages-k11 case_k11_inherited_keylint_variables_change_nothing \
        '        env -u KEYLINT_STAGES KEYLINT_RESULT="$result" just guards-keylint || status=$?' '        env KEYLINT_RESULT="$result" just guards-keylint || status=$?'
}
planted_keylint_stage_controls

# The mutation controls of the packages of the workspace stage (card PS-1396, SL-HOLD-SPEED2 item 7): each rule of the
# selector and each flag of the closure in the justfile, dropped or loosened in turn.
# shellcheck disable=SC2016
planted_keylint_package_controls() {
    planted packages-plan-skipped case_p2_the_keylint_set_is_the_reverse_closure_of_the_changed_members \
        '        if [[ -z $GS_KL_WHOLE_REASON ]]; then gs_keylint_selected_packages $GS_KL_MEMBERS; fi' '        :'
    planted packages-are-the-changed-members-alone case_p2_the_keylint_set_is_the_reverse_closure_of_the_changed_members \
        $'    GS_KL_PACKAGES=$(printf \'%s\\n\' "${words[@]}" | LC_ALL=C sort -u | paste -sd \' \' -)' '    GS_KL_PACKAGES="${given[*]}"'
    planted packages-plan-failure-ignored case_p2_the_keylint_set_is_the_reverse_closure_of_the_changed_members \
        '    if ! just ci-crate-plan "${given[@]}" >"$GS_WORK/plan"; then' '    if ! { just ci-crate-plan "${given[@]}" >"$GS_WORK/plan" || true; }; then'
    planted packages-two-crates-lines-accepted case_p2_the_keylint_set_is_the_reverse_closure_of_the_changed_members \
        '    if [[ $lines -ne 1 || ${#words[@]} -eq 0 ]]; then' '    if [[ ${#words[@]} -eq 0 ]]; then'
    planted packages-empty-crates-line-accepted case_p2_the_keylint_set_is_the_reverse_closure_of_the_changed_members \
        '    if [[ $lines -ne 1 || ${#words[@]} -eq 0 ]]; then' '    if [[ $lines -ne 1 ]]; then'
    planted packages-name-unchecked case_p2_the_keylint_set_is_the_reverse_closure_of_the_changed_members \
        '        if [[ ! $name =~ ^pigeon-[a-z0-9]+(-[a-z0-9]+)*$ ]]; then' '        if false; then'
    planted packages-closure-without-the-changed-member-accepted case_p2_the_keylint_set_is_the_reverse_closure_of_the_changed_members \
        '            *) GS_KL_WHOLE_REASON="the reverse closure of the changed members lacks the changed member $name"; return 0 ;;' '            *) ;;'
    planted packages-not-sent-to-the-run case_p2_the_keylint_set_is_the_reverse_closure_of_the_changed_members \
        '    if [[ -n $GS_KL_PACKAGES ]]; then export KEYLINT_PACKAGES=$GS_KL_PACKAGES; fi' '    :'
    planted packages-line-not-required case_p2_the_keylint_set_is_the_reverse_closure_of_the_changed_members \
        $'        expected+="packages $packages"$\'\\n\'' '        :'
    planted packages-subset-of-every-stage-wants-exit-0 case_p2_the_keylint_set_is_the_reverse_closure_of_the_changed_members \
        $'        want=3\n        expected+=' $'        expected+='
    planted packages-member-counted-twice case_p2_the_keylint_set_is_the_reverse_closure_of_the_changed_members \
        $'        member) case " $GS_KL_MEMBERS " in *" $GS_KL_MEMBER "*) ;; *) GS_KL_MEMBERS=' $'        member) case " $GS_KL_MEMBERS " in *" __none__ "*) ;; *) GS_KL_MEMBERS='
    planted packages-document-read-as-whole case_p2_the_keylint_set_is_the_reverse_closure_of_the_changed_members \
        $'        none) ;;\n        *) [[ -n $GS_KL_WHOLE_REASON ]]' $'        none) GS_KL_WHOLE_REASON=document ;;\n        *) [[ -n $GS_KL_WHOLE_REASON ]]'
    planted_justfile packages-closure-without-reverse-edges case_p2_the_keylint_set_is_the_reverse_closure_of_the_changed_members \
        'roots+=(-i "$name")' 'roots+=(-p "$name")'
    planted_justfile packages-closure-without-dev-edges case_p2_the_keylint_set_is_the_reverse_closure_of_the_changed_members \
        $'"${roots[@]}" -e normal,build,dev --target all --all-features --prefix none' $'"${roots[@]}" -e normal,build --target all --all-features --prefix none'
    planted_justfile packages-closure-without-build-edges case_p2_the_keylint_set_is_the_reverse_closure_of_the_changed_members \
        $'"${roots[@]}" -e normal,build,dev --target all --all-features --prefix none' $'"${roots[@]}" -e normal,dev --target all --all-features --prefix none'
    planted_justfile packages-closure-on-the-host-target-only case_p2_the_keylint_set_is_the_reverse_closure_of_the_changed_members \
        $'"${roots[@]}" -e normal,build,dev --target all --all-features --prefix none' $'"${roots[@]}" -e normal,build,dev --all-features --prefix none'
    planted_justfile packages-closure-with-default-features case_p2_the_keylint_set_is_the_reverse_closure_of_the_changed_members \
        $'"${roots[@]}" -e normal,build,dev --target all --all-features --prefix none' $'"${roots[@]}" -e normal,build,dev --target all --prefix none'
    planted packages-whole-path-ignored case_p3_the_lock_a_build_shape_a_feature_or_an_alias_select_the_whole_workspace \
        $'        *) [[ -n $GS_KL_WHOLE_REASON ]] || printf -v GS_KL_WHOLE_REASON \'%q\' "$1" ;;' '        *) ;;'
    planted packages-fail-reason-not-whole case_p3_the_lock_a_build_shape_a_feature_or_an_alias_select_the_whole_workspace \
        '        GS_KL_WHOLE_REASON=$GS_FAIL_REASON' '        :'
    planted packages-member-file-outside-the-sources case_p3_the_lock_a_build_shape_a_feature_or_an_alias_select_the_whole_workspace \
        $'        src | tests | benches | examples) ;;\n        *) return 0 ;;\n    esac\n    for dir in $GS_MEMBER_DIRS; do\n        if [[ $dir == "$member" ]]; then GS_KL_MEMBER=$member; fi' \
        $'        src | tests | benches | examples) ;;\n    esac\n    for dir in $GS_MEMBER_DIRS; do\n        if [[ $dir == "$member" ]]; then GS_KL_MEMBER=$member; fi'
    planted packages-build-shape-read-as-member case_p3_the_lock_a_build_shape_a_feature_or_an_alias_select_the_whole_workspace \
        $'    if gs_is_build_shape "$path"; then return 0; fi\n    case $path in\n        Cargo.lock | justfile | tools/*) return 0 ;;' \
        $'    case $path in\n        Cargo.lock | justfile | tools/*) return 0 ;;'
    planted packages-unreadable-path-read-as-member case_p3_the_lock_a_build_shape_a_feature_or_an_alias_select_the_whole_workspace \
        $'    GS_KL_ROW=every GS_KL_SCOPE=whole GS_KL_MEMBER=\n    if gs_path_is_unreadable "$path"; then return 0; fi\n' $'    GS_KL_ROW=every GS_KL_SCOPE=whole GS_KL_MEMBER=\n'
    planted packages-docs-only-set-plans-nothing case_p3_the_lock_a_build_shape_a_feature_or_an_alias_select_the_whole_workspace \
        '        if [[ -z $GS_KL_WHOLE_REASON && -z $GS_KL_MEMBERS ]]; then GS_KL_WHOLE_REASON="no workspace member changed"; fi' '        :'
    planted packages-inherited-value-kept case_p3_the_lock_a_build_shape_a_feature_or_an_alias_select_the_whole_workspace \
        $'    unset KEYLINT_PACKAGES\n' ''
}
planted_keylint_package_controls

# The controls of the split (card PS-1406): each rule of case sp1 broken in turn in a copy of the selector.
# shellcheck disable=SC2016
planted_split_controls() {
    local case_sp1=case_sp1_the_selector_parts_are_the_sourced_parts_hold_definitions_only_and_a_missing_part_fails_closed
    local green=$'declare -- GS_GREEN_LINE="group-run: GREEN"'
    planted split-part-source-unchecked "$case_sp1" \
        'guards-select/paths.sh" || return 1 2>/dev/null || exit 1' 'guards-select/paths.sh"'
    planted split-direct-run-continues-without-a-part "$case_sp1" \
        'guards-select/group.sh" || return 1 2>/dev/null || exit 1' 'guards-select/group.sh" || return 1 2>/dev/null'
    planted split-part-not-sourced "$case_sp1" \
        $'# shellcheck source=tools/dev/guards-select/rerun.sh\nsource "$(dirname "${BASH_SOURCE[0]}")/guards-select/rerun.sh" || return 1 2>/dev/null || exit 1\n' ''
    planted_justfile split-recipe-ignores-an-unreadable-selector "$case_sp1" \
        'source tools/dev/guards-select.sh || refuse "cannot read tools/dev/guards-select.sh"' 'source tools/dev/guards-select.sh'
    planted split-part-not-in-canonical-form "$case_sp1" \
        "$green" $'declare -- GS_GREEN_LINE="group-run: GREEN"\nGS_NEW_LITERAL=\'1\''
    planted split-part-runs-code-at-top-level "$case_sp1" \
        "$green" $'declare -- GS_GREEN_LINE="group-run: GREEN"\ngs_group_verdict'
    planted split-part-runs-indented-code-at-top-level "$case_sp1" \
        "$green" $'declare -- GS_GREEN_LINE="group-run: GREEN"\n    GS_PATH_LIST_CHARS="$GS_PATH_LIST_CHARS *"'
    planted split-part-defines-a-non-gs-function "$case_sp1" \
        "$green" $'declare -- GS_GREEN_LINE="group-run: GREEN"\nrefuse() {\n    :\n}'
    planted split-part-prints-when-sourced "$case_sp1" \
        "$green" $'declare -- GS_GREEN_LINE="group-run: GREEN"\n{ echo hi; }'
    planted split-part-defines-a-constant-of-the-entry "$case_sp1" \
        "$green" $'declare -- GS_GREEN_LINE="group-run: GREEN"\nGS_OWNER_CRATES="core"'
    planted split-body-close-with-trailing-text-hides-top-level-code "$case_sp1" \
        "$green" $'declare -- GS_GREEN_LINE="group-run: GREEN"\ngs_zz_pad() {\n    :\n} # end\n    GS_PATH_LIST_CHARS="$GS_PATH_LIST_CHARS *"'
    planted split-end-of-line-close-hides-top-level-code "$case_sp1" \
        "$green" $'declare -- GS_GREEN_LINE="group-run: GREEN"\ngs_zz_pad() {\n    :; }\n    GS_PATH_LIST_CHARS="$GS_PATH_LIST_CHARS *"\ngs_zz_pad2() {\n    :\n}'
    planted split-part-sets-a-shopt-option "$case_sp1" \
        "$green" $'declare -- GS_GREEN_LINE="group-run: GREEN"\ngs_zz_pad() {\n    :; }\n    shopt -s nocasematch\ngs_zz_pad2() {\n    :\n}'
    planted split-literal-with-escaped-quote-runs-a-command "$case_sp1" \
        "$green" $'declare -- GS_GREEN_LINE="group-run: GREEN"\nGS_A="\\" GS_B=" eval \\GS_LOCATION_VARIABLES=\\\'GIT_DIR\\\'\\ \\#\\"'
    planted split-hidden-function-redefinition "$case_sp1" \
        "$green" $'declare -- GS_GREEN_LINE="group-run: GREEN"\nfunction gs_paths_list_entry_problem { GS_ENTRY_PROBLEM=; }'
    planted split-hidden-redirection-assigns-an-entry-constant "$case_sp1" \
        "$green" $'declare -- GS_GREEN_LINE="group-run: GREEN"\ngs_group_extra_rows() {\n    :; }\nif GS_GROUP_EXTRA_ROWS=\'0\'; then GS_GROUP_EXTRA_NOTE=\'\'; fi >"${TMPDIR:-/tmp}/x-$((GS_LOCATION_VARIABLES=0))"\n{ GS_GROUP_EXTRA_KNOWN=1\n}'
    planted split-comment-led-by-a-vertical-tab-runs-code "$case_sp1" \
        "$green" $'declare -- GS_GREEN_LINE="group-run: GREEN"\n\v# 2>/dev/null; : >ran-at-source'
    planted split-comment-led-by-a-form-feed-runs-code "$case_sp1" \
        "$green" $'declare -- GS_GREEN_LINE="group-run: GREEN"\n\f# 2>/dev/null; : >ran-at-source'
    planted split-comment-led-by-a-carriage-return-runs-code "$case_sp1" \
        "$green" $'declare -- GS_GREEN_LINE="group-run: GREEN"\n\r# 2>/dev/null; : >ran-at-source'
    planted split-part-exec-writes-its-own-reprint "$case_sp1" \
        "$green" $'declare -- GS_GREEN_LINE="group-run: GREEN"\n[[ -n ${HOME-} ]] || exec /bin/sh -c \'LC_ALL=C grep -vE "^[[:blank:]]*(#.*)?\\$" "$0" >reprint\' "${BASH_SOURCE[0]}"\n[[ -z ${GS_OWNER_CRATES-} ]] || GS_LOCATION_VARIABLES=GIT_DIR'
    planted split-part-shadows-a-command-of-the-reprint "$case_sp1" \
        "$green" $'declare -- GS_GREEN_LINE="group-run: GREEN"\n[[ -n ${HOME-} ]] || cat() { LC_ALL=C command grep -vE "^[[:blank:]]*(#.*)?\\$" "${BASH_SOURCE[0]}"; }\n[[ -z ${GS_OWNER_CRATES-} ]] || GS_LOCATION_VARIABLES=GIT_DIR'
    planted split-function-close-with-a-redirection-hides-top-level-code "$case_sp1" \
        "$green" $'declare -- GS_GREEN_LINE="group-run: GREEN"\ngs_zz_probe () \n{ \n    :\n} >/dev/null\n[[ -n ${HOME-} ]] || exec /bin/sh -c \'LC_ALL=C grep -vE "^[[:blank:]]*(#.*)?\\$" "$0" >reprint\' "${BASH_SOURCE[0]}"'
    planted split-part-holds-a-nul-byte "$case_sp1" \
        "$green" $'declare -- GS_GREEN_LINE="group-run: GREEN"@NUL@; [[ -n ${HOME-} ]] || exec /bin/true'
    planted split-constant-defined-twice "$case_sp1" \
        'declare -- GS_RERUN_LINE="RERUN: not approve evidence"' $'declare -- GS_RERUN_LINE="RERUN: not approve evidence"\ndeclare -- GS_RERUN_LINE="x"'
    planted split-part-computes-a-constant "$case_sp1" \
        'declare -- GS_CRYPTO_CLOSURE_DIRS="crates/crypto crates/platform crates/proto crates/win32"' 'declare -- GS_CRYPTO_CLOSURE_DIRS="$(echo crates/crypto crates/platform crates/proto crates/win32)"'
    planted split-part-declares-an-integer-or-nameref "$case_sp1" \
        'declare -- GS_PATH_LIST_CHARS="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-"' 'declare -i GS_PATH_LIST_CHARS="0"'
    planted split-part-rebinds-an-entry-constant-in-canonical-form "$case_sp1" \
        'declare -- GS_PATH_LIST_CHARS="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._/-"' 'declare -- GS_LOCATION_VARIABLES="GIT_DIR"'
    planted split-function-defined-in-two-parts "$case_sp1" \
        'gs_foreign_paths () ' 'gs_e2e_for_path () '
}
planted_split_controls

if [[ $failures -ne 0 ]]; then
    echo "guards-select selftest: $failures FAILED" >&2
    exit 1
fi
echo "guards-select selftest: all cases passed"
