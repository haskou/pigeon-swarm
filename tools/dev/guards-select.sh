#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Card-tier guard selector behind `just guards-card` (card PS-917, SL-HOLD-PS917 ACCEPTED-FORM and
# CORRECTION). Runs each family of `just guards` only when the files a card changed can turn it red.
#
# The three families, in the order `just guards` runs them (the recipes are in the justfile, every
# cargo line stays there):
#   self-tests  `just guards-self-tests`  the guard tool's own fmt, clippy and tests
#   scan        `just guards-scan`        the guard tool over the real workspace
#   keylint     `just guards-keylint`     the key-type lint (rustc driver, derived image)
#
# The gate is not here. `just guards` is an unconditional composition of the three recipes and
# `just ci` keeps it: no selector, variable or environment read sits on that path. Only the card
# tier (`just ci-crate`, stage `guards`, recipe `guards-card`) selects, and it selects by a CLOSED
# path table (`gs_families_for_path`): scan runs on every card, every other family runs for the paths
# of its row, and a path that matches no row selects every family. A row names what a file can
# change; it never names a shape to exclude, so a new kind of file costs time, never coverage.
#
# Inside the keylint family a second closed table (`gs_keylint_stages_for_path`, card PS-1395) selects the
# stages `selftest` and `audit` by the same changed set; every other stage of the lint runs on every
# card. The run passes `KEYLINT_STAGES` and `KEYLINT_RESULT` to `just guards-keylint` itself and is green only
# for the result that those two promise (`gs_run_keylint`); the gate never selects.
#
# Changed set (`gs_changed_paths <base>`): `git diff` against the card base plus the untracked files
# that `.gitignore` files do not hide (`--exclude-per-directory`, not `--exclude-standard`:
# `.git/info/exclude` and `core.excludesFile` are the contributor's own files and must not hide a
# change). The card base (`gs_card_base`) is `branch.<branch>.pigeonBase` of the branch HEAD is on: the
# main commit whose content the card tree carries, written by the producer at the cut and at each
# refresh (SL-HOLD-PS1228 D1). There is no refs/heads/main fallback: the milestone branch runs far
# ahead of main, and a merge base with main counts every commit since as the card's. Every family runs
# when the set cannot be trusted: no git, a git call that fails, not a repository, another repository
# around this tree, a detached HEAD, a pigeonBase that is unset, not a full commit id, not a commit or
# not an ancestor of HEAD, a shallow clone, an unborn HEAD, an empty set, an assume-unchanged or
# skip-worktree entry, a gitlink or a path ending in `/`, one of the GIT_* location variables, an
# ignored file in source. Nothing is cached between runs. No variable, argument or just variable
# changes the selection; an argument is exit 2.
#
# The group run (`just group-run`, docs/dev.md "What the diff selects") sources this file for the same
# changed set and refuses the tree instead of widening the run (`gs_group_changed_set`): every doubt
# about the set, a refused paths.list and a changed path outside the card paths. Its path table is
# `gs_group_path_class` below, so the recipe and the self-test read one table.
#
# Output: base sha, changed count, one RAN or SKIP line per family (paths only, never git
# configuration, remote URLs or git's own messages), then the seconds per family.
#
# The cross-namespace reminder (card PS-988, review SL-PS982 finding F-B). The test of the Secret Service
# adapter against a bus in another pid namespace (`tools/dev/secret-service/cross-ns.sh`, ADR 0008 section
# 2.7) needs CAP_SYS_ADMIN and the docker socket, so it is a host step and no recipe runs it. The selector
# is the one place of the card tier that sees the changed paths, so it prints a REMIND line (at the start,
# and again at the end of a green run) when a changed path is on the closed list `gs_cross_ns_for_path`, or
# when the changed set cannot be trusted. It never changes the selection, a recipe or the exit code. The
# list over-approximates on purpose: a path match cannot see which package of the `zbus`, `rustix` or `nix`
# closure a lock or manifest edit moved (a `zvariant` bump changes the bus without naming `zbus`), and a
# reminder that is too wide costs one host run, one that is too narrow hides a T1 regression. The gate
# (`just guards`, `just ci`) has no selector and prints no reminder: docs/dev.md lists the host step there.
#
# Use (from the repository root, through ./dev in the toolchain container): bash tools/dev/guards-select.sh
# Exit codes: 0 every selected family passed, 1 one failed (later families do not run), 2 usage error.
# Docker-free self-test: bash tools/dev/guards-select-selftest.sh (first step of `just guards-card`).

# Crates whose source can invalidate the ban rows that member clippy.toml files name
# (CORRECTION F5): the owner of every `pigeon_<x>::` path in a member clippy.toml. A self-test
# compares this list with the files in both directions (`gs_check_owner_list`).
GS_OWNER_CRATES="core crypto platform sdk store"

# Closed list of workspace members, compared with the root Cargo.toml by `gs_check_member_list`.
GS_MEMBER_DIRS="crates/proto crates/crypto crates/store crates/net crates/core crates/new-device crates/platform crates/win32 crates/image crates/sdk crates/sdk-node crates/libp2p-client crates/cli crates/node apps/client"

# The git location variables that could point the selector at another repository or index.
GS_LOCATION_VARIABLES="GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR"

# The parts of the selector (card PS-1406, SL-HOLD-1406), one literal source line each: tools/dev/guards-select/ holds the path tables,
# the e2e host step, the changed set, the group run and its run names; this file holds the family selection, the report, the self-check
# of the lists and `gs_main`. A part that cannot be read refuses the whole file (`return` when the recipes and the self-test source it,
# `exit` when it runs directly), never a selector with a function missing. Each part is in canonical form: its code lines are the bash reprint
# of the part itself (`declare -p` of its GS_* variables, then `declare -f` of its gs_* functions), which the self-test compares, so a part runs nothing
# when it is sourced. Source this file at top level only: inside a function the `declare` of a part makes its constants local.
# The self-test reads this list of source lines to know every file of the selector.
# shellcheck source=tools/dev/guards-select/paths.sh
source "$(dirname "${BASH_SOURCE[0]}")/guards-select/paths.sh" || return 1 2>/dev/null || exit 1
# shellcheck source=tools/dev/guards-select/e2e.sh
source "$(dirname "${BASH_SOURCE[0]}")/guards-select/e2e.sh" || return 1 2>/dev/null || exit 1
# shellcheck source=tools/dev/guards-select/changed.sh
source "$(dirname "${BASH_SOURCE[0]}")/guards-select/changed.sh" || return 1 2>/dev/null || exit 1
# shellcheck source=tools/dev/guards-select/group.sh
source "$(dirname "${BASH_SOURCE[0]}")/guards-select/group.sh" || return 1 2>/dev/null || exit 1
# shellcheck source=tools/dev/guards-select/run-evidence.sh
source "$(dirname "${BASH_SOURCE[0]}")/guards-select/run-evidence.sh" || return 1 2>/dev/null || exit 1
# The stages of the key-type lint inside the family `keylint` (card PS-1395, SL-HOLD-SPEED2): their own file, one source line.
# shellcheck source=tools/dev/guards-select-keylint.sh
source "$(dirname "${BASH_SOURCE[0]}")/guards-select-keylint.sh" || return 1 2>/dev/null || exit 1

# Sets GS_RUN_<family> for every family the changed set selects, and GS_REASON_<family> to the
# first path that selected it, from the table. Scan always runs.
gs_select() {
    local path word
    GS_RUN_self_tests=0
    GS_RUN_scan=1
    GS_RUN_keylint=0
    GS_REASON_self_tests=
    GS_REASON_scan="every card"
    GS_REASON_keylint=
    if [[ -n ${GS_FAIL_REASON:-} ]]; then
        GS_RUN_self_tests=1
        GS_RUN_keylint=1
        GS_REASON_self_tests=$GS_FAIL_REASON
        GS_REASON_keylint=$GS_FAIL_REASON
        return 0
    fi
    for path in "${GS_PATHS[@]+"${GS_PATHS[@]}"}"; do
        gs_families_for_path "$path"
        for word in $GS_ROW; do
            case $word in
                every | self-tests)
                    if [[ $GS_RUN_self_tests -eq 0 ]]; then GS_RUN_self_tests=1; printf -v GS_REASON_self_tests '%q' "$path"; fi
                    ;;
            esac
            case $word in
                every | keylint)
                    if [[ $GS_RUN_keylint -eq 0 ]]; then GS_RUN_keylint=1; printf -v GS_REASON_keylint '%q' "$path"; fi
                    ;;
            esac
        done
    done
}

# Prints one line per family: RAN with the first path that selected it, or SKIP.
gs_report() {
    local count=${#GS_PATHS[@]}
    if [[ -n ${GS_FAIL_REASON:-} ]]; then
        echo "guards-card: base unknown, changed unknown: every family runs ($GS_FAIL_REASON)"
    else
        echo "guards-card: base $GS_BASE, changed $count"
    fi
    if [[ $GS_RUN_self_tests -eq 1 ]]; then
        printf 'guards-card: RAN  self-tests (%s)\n' "$GS_REASON_self_tests"
    else
        echo "guards-card: SKIP self-tests (deferred to the gate: just guards)"
    fi
    printf 'guards-card: RAN  scan (%s)\n' "$GS_REASON_scan"
    if [[ $GS_RUN_keylint -eq 1 ]]; then
        printf 'guards-card: RAN  keylint (%s)\n' "$GS_REASON_keylint"
    else
        echo "guards-card: SKIP keylint (deferred to the gate: just guards)"
    fi
    if [[ $GS_RUN_keylint -eq 1 ]]; then gs_keylint_report; fi
}

# gs_run_family <family> <just recipe>: runs the recipe, prints its seconds, returns its status.
gs_run_family() {
    local family=$1 recipe=$2 started=$SECONDS rc=0
    just "$recipe" || rc=$?
    if [[ $rc -eq 0 ]]; then
        echo "guards-card: seconds $family $((SECONDS - started))"
    else
        echo "guards-card: FAILED $family after $((SECONDS - started)) s (exit $rc); later families did not run" >&2
    fi
    return "$rc"
}

# Compares the owner list with the member clippy.toml files of the tree $1, in both directions:
# every crate that a `pigeon_<x>::` path names has a row, and every row is named by a file.
# Prints what differs and returns 1.
gs_check_owner_list() {
    local root=$1 file named="" word owner found=0 bad=0
    for file in "$root"/clippy.toml "$root"/.clippy.toml "$root"/crates/*/clippy.toml "$root"/crates/*/.clippy.toml "$root"/apps/*/clippy.toml "$root"/apps/*/.clippy.toml; do
        [[ -f $file ]] || continue
        while IFS= read -r word; do
            word=${word%::}
            word=${word#pigeon_}
            word=${word//_/-}
            case " $named " in *" $word "*) ;; *) named="$named $word" ;; esac
        done < <(grep -oE 'pigeon_[a-z0-9_]+::' "$file" || true)
    done
    for word in $named; do
        case " $GS_OWNER_CRATES " in
            *" $word "*) ;;
            *) echo "guards-select: a clippy.toml names pigeon_${word}:: but the owner list has no row for crates/$word"; bad=1 ;;
        esac
    done
    for owner in $GS_OWNER_CRATES; do
        found=0
        for word in $named; do
            [[ $word == "$owner" ]] && found=1
        done
        if [[ $found -eq 0 ]]; then
            echo "guards-select: the owner list has a row for crates/$owner but no clippy.toml names pigeon_${owner}::"
            bad=1
        fi
    done
    [[ $bad -eq 0 ]]
}

# Compares the closed member list with the `members` of the root Cargo.toml of the tree $1.
gs_check_member_list() {
    local root=$1 line member listed="" dir bad=0 inside=0
    while IFS= read -r line; do
        case $line in
            'members = ['*) inside=1; continue ;;
        esac
        if [[ $inside -eq 1 ]]; then
            case $line in
                ']'*) break ;;
            esac
            member=${line#*\"}
            member=${member%%\"*}
            listed="$listed $member"
        fi
    done <"$root/Cargo.toml"
    for member in $listed; do
        case " $GS_MEMBER_DIRS " in
            *" $member "*) ;;
            *) echo "guards-select: Cargo.toml lists the member $member that the member list does not"; bad=1 ;;
        esac
    done
    for dir in $GS_MEMBER_DIRS; do
        case " $listed " in
            *" $dir "*) ;;
            *) echo "guards-select: the member list has $dir that Cargo.toml does not"; bad=1 ;;
        esac
    done
    [[ -n $listed ]] || { echo "guards-select: no members read from Cargo.toml"; bad=1; }
    [[ $bad -eq 0 ]]
}
gs_main() {
    if [[ $# -ne 0 ]]; then
        echo "usage: bash tools/dev/guards-select.sh   (no arguments: no argument, variable or recipe parameter changes the selection)" >&2
        return 2
    fi
    GS_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P) || return 1
    GS_WORK=$(mktemp -d) || return 1
    trap 'rm -rf "$GS_WORK"' EXIT
    GS_FAIL_REASON='' GS_BASE='' GS_PATHS=()
    cd "$GS_ROOT" || return 1
    if gs_card_base; then gs_changed_paths "$GS_CARD_BASE"; fi
    gs_select
    gs_cross_ns_select
    if [[ $GS_RUN_keylint -eq 1 ]] && ! gs_keylint_select; then
        echo "guards-card: FAILED keylint: $GS_KL_ERROR; no family ran" >&2
        return 1
    fi
    gs_report
    gs_cross_ns_report
    [[ $GS_RUN_self_tests -eq 0 ]] || gs_run_family self-tests guards-self-tests || return 1
    [[ $GS_RUN_scan -eq 0 ]] || gs_run_family scan guards-scan || return 1
    [[ $GS_RUN_keylint -eq 0 ]] || gs_run_keylint || return 1
    gs_cross_ns_report
}

# Executed directly (not sourced): select and run.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    set -uo pipefail
    gs_main "$@"
fi
