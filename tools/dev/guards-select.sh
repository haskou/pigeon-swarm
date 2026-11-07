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
# Changed set (`gs_changed_paths`): `git diff` against the merge base of HEAD and refs/heads/main
# plus the untracked files that `.gitignore` files do not hide (`--exclude-per-directory`, not
# `--exclude-standard`: `.git/info/exclude` and `core.excludesFile` are the contributor's own files
# and must not hide a change). Every family runs when the set cannot be trusted: no git, a git call
# that fails, not a repository, another repository around this tree, no refs/heads/main, no merge
# base, a shallow clone, an unborn HEAD, an empty set, an assume-unchanged or skip-worktree entry, a
# gitlink or a path ending in `/`, one of the GIT_* location variables, an ignored file in source.
# Nothing is cached between runs. No variable, argument or just variable changes the selection;
# an argument is exit 2.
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
GS_MEMBER_DIRS="crates/proto crates/crypto crates/store crates/net crates/core crates/platform crates/win32 crates/image crates/sdk crates/sdk-node crates/cli crates/node apps/client"

# The git location variables that could point the selector at another repository or index.
GS_LOCATION_VARIABLES="GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR"

# Sets GS_ROW to `every` or to the families of the first row that matches the path. First match wins;
# no match is `every`. Pure: no file is read.
gs_families_for_path() {
    local path=$1 base first rest member top owner dir
    GS_ROW=every
    case $path in
        '' | / | /* | ./* | ../* | */ | */./* | */../* | */. | */.. | . | .. | *//*) return 0 ;;
    esac
    # Checked before the rows (outside the guard tool): a manifest, a build script, an ignore file, a
    # toolchain file or a cargo configuration changes what every family reads.
    case $path in
        tools/guards/*) ;;
        *)
            base=${path##*/}
            case $base in
                Cargo.toml | build.rs | .gitignore | rust-toolchain*) return 0 ;;
            esac
            case /$path/ in
                */.cargo/*) return 0 ;;
            esac
            ;;
    esac
    case $path in
        tools/guards/keylint/*) GS_ROW="self-tests scan keylint"; return 0 ;;
        tools/guards/*) GS_ROW="self-tests scan"; return 0 ;;
        docs/adr/0004-crate-graph.md | deny.toml) GS_ROW="self-tests scan"; return 0 ;;
        Cargo.lock | clippy.toml | .clippy.toml | */clippy.toml | */.clippy.toml) GS_ROW="self-tests scan keylint"; return 0 ;;
        docs/* | design/* | site/* | .config/nextest.toml) GS_ROW=scan; return 0 ;;
    esac
    case $path in
        crates/*/*/* | apps/*/*/*) ;;
        *) return 0 ;;
    esac
    first=${path%%/*}
    rest=${path#*/}
    member=${rest%%/*}
    rest=${rest#*/}
    top=${rest%%/*}
    case $top in
        src | tests | benches | examples) ;;
        *) return 0 ;;
    esac
    if [[ $first == crates ]]; then
        for owner in $GS_OWNER_CRATES; do
            if [[ $member == "$owner" ]]; then
                GS_ROW="self-tests scan keylint"
                return 0
            fi
        done
    fi
    for dir in $GS_MEMBER_DIRS; do
        if [[ $dir == "$first/$member" ]]; then
            GS_ROW="scan keylint"
            return 0
        fi
    done
    return 0
}

# Status 0 when a change to the path asks for the host step cross-ns.sh (the closed list below), status 1
# otherwise. Pure: no file is read. A path of a shape the table cannot read (empty, absolute, `..`, a
# trailing slash, a double slash) asks for it too, as `gs_families_for_path` selects every family for it.
#   Cargo.lock, Cargo.toml     the root lock and manifest: every version, feature and source of the closure
#   crates/<x>/Cargo.toml      a member manifest: it can name `zbus`, `rustix` or `nix` or switch their features
#   apps/<x>/Cargo.toml        the same for the client
#   crates/platform/<dir>/bus.rs  the Secret Service bus adapter, wherever it sits below the platform crate
#   crates/platform/<dir>/cross_namespace.rs  the test that the host step runs
#   tools/dev/secret-service/cross-ns.sh, cross-ns-daemons.sh, count-check.sh  the runner, its bus side and the
#                              count check it ends with: an edit there can turn the host step green without a test
gs_cross_ns_for_path() {
    case $1 in
        '' | / | /* | ./* | ../* | */ | */./* | */../* | */. | */.. | . | .. | *//*) return 0 ;;
        Cargo.lock) return 0 ;;
        Cargo.toml) return 0 ;;
        crates/*/Cargo.toml) return 0 ;;
        apps/*/Cargo.toml) return 0 ;;
        crates/platform/*/bus.rs) return 0 ;;
        crates/platform/*/cross_namespace.rs) return 0 ;;
        tools/dev/secret-service/cross-ns.sh) return 0 ;;
        tools/dev/secret-service/cross-ns-daemons.sh) return 0 ;;
        tools/dev/secret-service/count-check.sh) return 0 ;;
    esac
    return 1
}

# Sets GS_CROSS_NS_REASON to the first changed path on the list, to a fixed text when the changed set is
# unknown, and to the empty text otherwise.
gs_cross_ns_select() {
    local path
    GS_CROSS_NS_REASON=
    if [[ -n ${GS_FAIL_REASON:-} ]]; then
        GS_CROSS_NS_REASON="changed set unknown, $GS_FAIL_REASON"
        return 0
    fi
    for path in "${GS_PATHS[@]+"${GS_PATHS[@]}"}"; do
        if gs_cross_ns_for_path "$path"; then
            printf -v GS_CROSS_NS_REASON '%q' "$path"
            return 0
        fi
    done
}

# Prints the REMIND line when gs_cross_ns_select found a reason. Fixed text plus the reason: never git output.
gs_cross_ns_report() {
    [[ -n $GS_CROSS_NS_REASON ]] || return 0
    printf 'guards-card: REMIND cross-ns (%s): host step, run by hand: DEV_VOL_TARGET=<card volume> bash tools/dev/secret-service/cross-ns.sh --prefix pigeon-<card> (docs/dev.md, "The cross-namespace test")\n' "$GS_CROSS_NS_REASON"
}

# Status 0 when an ignored path under crates, apps or tools/guards is build output or tool litter: a
# `target`, `node_modules` or `__pycache__` folder at any depth, or a `.DS_Store` file (the names of
# the card, criterion 5). Anything else that a .gitignore file hides in source is a changed input
# that git would not show.
gs_ignored_is_litter() {
    local path=${1%/}
    case /$path/ in
        */target/* | */node_modules/* | */__pycache__/*) return 0 ;;
    esac
    [[ ${path##*/} == .DS_Store ]]
}

# gs_git <arguments>: git in a closed environment (`env -i`: only PATH, to find git, and fixed values;
# no system or global configuration, no GIT_* variable from the caller), with the configuration the
# changed set depends on pinned off. Its standard error stays out of the report because it can carry
# configuration text; the caller treats any failure as "every family" and prints a fixed reason.
gs_git() {
    env -i PATH="$PATH" HOME=/nonexistent LC_ALL=C GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
        GIT_OPTIONAL_LOCKS=0 \
        git -c core.quotepath=off -c diff.relative=false -c core.fsmonitor=false \
        -c core.ignoreStat=false -c core.untrackedCache=false "$@" 2>"$GS_WORK/git-stderr"
}

# gs_fail_closed <reason>: every family runs. Prints the reason (a fixed text, never git output).
gs_fail_closed() {
    GS_FAIL_REASON=$1
}

# Reads the NUL-separated records of the file $1 into the array GS_RECORDS, one element each.
gs_read_nul() {
    local item
    GS_RECORDS=()
    while IFS= read -r -d '' item; do
        GS_RECORDS+=("$item")
    done <"$1"
}

# Fills GS_PATHS with the changed paths and GS_BASE with the base commit, or sets GS_FAIL_REASON.
# Every git call writes to a file, never to a pipe or `$(...)`: a NUL in a path would be dropped,
# and a call that fails after it printed part of a list must not leave a partial list in use.
gs_changed_paths() {
    local variable top head_text tag mode_old mode_new record i
    GS_PATHS=()
    GS_BASE=
    for variable in $GS_LOCATION_VARIABLES; do
        if [[ -n ${!variable+set} ]]; then
            gs_fail_closed "$variable is set"
            return 0
        fi
    done
    if ! command -v git >/dev/null 2>&1; then
        gs_fail_closed "git is not installed"
        return 0
    fi
    if ! gs_git rev-parse --show-toplevel >"$GS_WORK/toplevel"; then
        gs_fail_closed "not a git repository, or git refused it"
        return 0
    fi
    top=$(<"$GS_WORK/toplevel")
    if [[ ! $top -ef $GS_ROOT ]]; then
        gs_fail_closed "this tree is not the top of its repository"
        return 0
    fi
    if ! gs_git rev-parse --is-shallow-repository >"$GS_WORK/shallow" || [[ $(<"$GS_WORK/shallow") != false ]]; then
        gs_fail_closed "shallow clone, or its state cannot be read"
        return 0
    fi
    if ! gs_git rev-parse --verify --quiet 'HEAD^{commit}' >"$GS_WORK/head"; then
        gs_fail_closed "HEAD has no commit"
        return 0
    fi
    if ! gs_git rev-parse --verify --quiet 'refs/heads/main^{commit}' >"$GS_WORK/main"; then
        gs_fail_closed "refs/heads/main does not exist"
        return 0
    fi
    if ! gs_git merge-base HEAD refs/heads/main >"$GS_WORK/base"; then
        gs_fail_closed "HEAD and refs/heads/main have no merge base"
        return 0
    fi
    head_text=$(<"$GS_WORK/base")
    case $head_text in
        *[!0-9a-f]* | '') gs_fail_closed "the merge base is not a commit id"; return 0 ;;
    esac
    if [[ ${#head_text} -ne 40 && ${#head_text} -ne 64 ]]; then
        gs_fail_closed "the merge base is not a commit id"
        return 0
    fi
    GS_BASE=$head_text
    # Index flags: assume-unchanged and skip-worktree entries hide edits from git.
    if ! gs_git ls-files -v -z >"$GS_WORK/flags"; then
        gs_fail_closed "git ls-files -v failed"
        return 0
    fi
    gs_read_nul "$GS_WORK/flags"
    for record in "${GS_RECORDS[@]+"${GS_RECORDS[@]}"}"; do
        tag=${record%% *}
        if [[ $tag != H ]]; then
            gs_fail_closed "an index entry is assume-unchanged, skip-worktree or unmerged"
            return 0
        fi
    done
    # Tracked changes: staged, unstaged and committed on the branch, deletions and both sides of a rename.
    if ! gs_git diff -z --no-renames --no-ext-diff --ignore-submodules=none --raw "$GS_BASE" -- >"$GS_WORK/diff"; then
        gs_fail_closed "git diff failed"
        return 0
    fi
    gs_read_nul "$GS_WORK/diff"
    record=("${GS_RECORDS[@]+"${GS_RECORDS[@]}"}")
    # The records alternate: `:<old mode> <new mode> <old id> <new id> <status>`, then the path.
    # Positional, never by the first character: a file called `:x` is a path.
    if [[ $(( ${#record[@]} % 2 )) -ne 0 ]]; then
        gs_fail_closed "git diff printed an odd number of records"
        return 0
    fi
    for ((i = 0; i < ${#record[@]}; i += 2)); do
        mode_old=${record[i]#:}
        mode_new=${mode_old#* }
        mode_old=${mode_old%% *}
        mode_new=${mode_new%% *}
        if [[ ${record[i]} != :* ]]; then
            gs_fail_closed "git diff printed a record without a mode line"
            return 0
        fi
        if [[ $mode_old == 160000 || $mode_new == 160000 ]]; then
            gs_fail_closed "a gitlink changed"
            return 0
        fi
        GS_PATHS+=("${record[i + 1]}")
    done
    # Untracked files that no .gitignore file hides.
    if ! gs_git ls-files -z --others --exclude-per-directory=.gitignore >"$GS_WORK/others"; then
        gs_fail_closed "git ls-files --others failed"
        return 0
    fi
    gs_read_nul "$GS_WORK/others"
    for tag in "${GS_RECORDS[@]+"${GS_RECORDS[@]}"}"; do
        GS_PATHS+=("$tag")
    done
    # Ignored files in source folders: only build output and tool litter may be ignored there.
    if ! gs_git ls-files -z --others --ignored --directory --exclude-per-directory=.gitignore -- crates apps tools/guards >"$GS_WORK/ignored"; then
        gs_fail_closed "git ls-files --ignored failed"
        return 0
    fi
    gs_read_nul "$GS_WORK/ignored"
    for tag in "${GS_RECORDS[@]+"${GS_RECORDS[@]}"}"; do
        if ! gs_ignored_is_litter "$tag"; then
            gs_fail_closed "an ignored file or folder sits in crates, apps or tools/guards"
            return 0
        fi
    done
    if [[ ${#GS_PATHS[@]} -eq 0 ]]; then
        gs_fail_closed "the changed set is empty"
    fi
}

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
    GS_FAIL_REASON=
    cd "$GS_ROOT" || return 1
    gs_changed_paths
    gs_select
    gs_cross_ns_select
    gs_report
    gs_cross_ns_report
    [[ $GS_RUN_self_tests -eq 0 ]] || gs_run_family self-tests guards-self-tests || return 1
    [[ $GS_RUN_scan -eq 0 ]] || gs_run_family scan guards-scan || return 1
    [[ $GS_RUN_keylint -eq 0 ]] || gs_run_family keylint guards-keylint || return 1
    gs_cross_ns_report
}

# Executed directly (not sourced): select and run.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
    set -uo pipefail
    gs_main "$@"
fi
