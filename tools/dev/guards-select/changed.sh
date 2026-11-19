#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# The changed set of the card tier: the closed git calls, the card base and the paths a card changed,
# sourced by tools/dev/guards-select.sh (card PS-1406: split out of it by the size rule of code-style.md).
# Never run on its own. Its code lines are the bash reprint of the file itself, which the self-test compares: `declare -p` of each GS_*
# variable, then `declare -f` of each gs_* function, both sorted by name (hence the shape of the code); comments are whole lines. It runs
# nothing when sourced and reads at call time what the other files of the selector define.

# Sets GS_CARD_BASE to `branch.<branch>.pigeonBase` of the branch HEAD is on, or sets GS_FAIL_REASON
# and returns 1: HEAD detached, the key unset, set twice, or not a full commit id. The reasons are fixed
# texts: neither the branch name nor the value is printed. Never refs/heads/main (SL-HOLD-PS1228 D1).
gs_card_base () 
{ 
    local ref value;
    # shellcheck disable=SC2034 # GS_CARD_BASE is read by gs_main in guards-select.sh
    GS_CARD_BASE=;
    gs_repository_checks || return 1;
    if ! gs_git symbolic-ref --quiet HEAD > "$GS_WORK/head-ref"; then
        gs_fail_closed "HEAD is detached: no branch, no pigeonBase";
        return 1;
    fi;
    ref=$(< "$GS_WORK/head-ref");
    if [[ $ref != refs/heads/?* ]]; then
        gs_fail_closed "HEAD is not on a branch: no pigeonBase";
        return 1;
    fi;
    # --get-all: a key set twice prints two lines, which is no commit id.
    if ! gs_git config --get-all "branch.${ref#refs/heads/}.pigeonBase" > "$GS_WORK/card-base"; then
        gs_fail_closed "the pigeonBase of the current branch is unset";
        return 1;
    fi;
    value=$(< "$GS_WORK/card-base");
    if ! gs_is_commit_id "$value"; then
        gs_fail_closed "the pigeonBase of the current branch is not one full commit id";
        return 1;
    fi;
    # shellcheck disable=SC2034 # GS_CARD_BASE is read by gs_main in guards-select.sh
    GS_CARD_BASE=$value
}

# gs_changed_paths <base>: fills GS_PATHS with the paths that differ from the base commit and GS_BASE
# with it, or sets GS_FAIL_REASON. The base must be a full commit id of this repository and an ancestor
# of HEAD. Every git call writes to a file, never to a pipe or `$(...)`: a NUL in a path would be
# dropped, and a call that fails after it printed part of a list must not leave a partial list in use.
gs_changed_paths () 
{ 
    local base=$1 tag mode_old mode_new record i;
    GS_PATHS=();
    GS_BASE=;
    gs_repository_checks || return 0;
    if ! gs_is_commit_id "$base"; then
        gs_fail_closed "the base is not a full commit id";
        return 0;
    fi;
    if ! gs_git rev-parse --verify --quiet "$base^{commit}" > "$GS_WORK/base"; then
        gs_fail_closed "the base is not a commit of this repository";
        return 0;
    fi;
    if ! gs_git merge-base --is-ancestor "$base" HEAD; then
        gs_fail_closed "the base is not an ancestor of HEAD";
        return 0;
    fi;
    GS_BASE=$base;
    # Index flags: assume-unchanged and skip-worktree entries hide edits from git.
    if ! gs_git ls-files -v -z > "$GS_WORK/flags"; then
        gs_fail_closed "git ls-files -v failed";
        return 0;
    fi;
    gs_read_nul "$GS_WORK/flags";
    for record in "${GS_RECORDS[@]+"${GS_RECORDS[@]}"}";
    do
        tag=${record%% *};
        if [[ $tag != H ]]; then
            gs_fail_closed "an index entry is assume-unchanged, skip-worktree or unmerged";
            return 0;
        fi;
    done;
    # A gitlink in the index: `git diff <base>` does not list a committed gitlink whose folder is not
    # checked out, so the diff below cannot be trusted to show one (SL-HOLD-PS1228 N4). The tree has none.
    if ! gs_git ls-files --stage -z > "$GS_WORK/stage"; then
        gs_fail_closed "git ls-files --stage failed";
        return 0;
    fi;
    gs_read_nul "$GS_WORK/stage";
    for record in "${GS_RECORDS[@]+"${GS_RECORDS[@]}"}";
    do
        if [[ $record == 160000\ * ]]; then
            gs_fail_closed "a gitlink sits in the index";
            return 0;
        fi;
    done;
    # Tracked changes: staged, unstaged and committed on the branch, deletions and both sides of a rename.
    if ! gs_git diff -z --no-renames --no-ext-diff --ignore-submodules=none --raw "$GS_BASE" -- > "$GS_WORK/diff"; then
        gs_fail_closed "git diff failed";
        return 0;
    fi;
    gs_read_nul "$GS_WORK/diff";
    record=("${GS_RECORDS[@]+"${GS_RECORDS[@]}"}");
    # The records alternate: `:<old mode> <new mode> <old id> <new id> <status>`, then the path.
    # Positional, never by the first character: a file called `:x` is a path.
    if [[ $(( ${#record[@]} % 2 )) -ne 0 ]]; then
        gs_fail_closed "git diff printed an odd number of records";
        return 0;
    fi;
    for ((i = 0; i < ${#record[@]}; i += 2))
    do
        mode_old=${record[i]#:};
        mode_new=${mode_old#* };
        mode_old=${mode_old%% *};
        mode_new=${mode_new%% *};
        if [[ ${record[i]} != :* ]]; then
            gs_fail_closed "git diff printed a record without a mode line";
            return 0;
        fi;
        if [[ $mode_old == 160000 || $mode_new == 160000 ]]; then
            gs_fail_closed "a gitlink changed";
            return 0;
        fi;
        GS_PATHS+=("${record[i + 1]}");
    done;
    # Untracked files that no .gitignore file hides.
    if ! gs_git ls-files -z --others --exclude-per-directory=.gitignore > "$GS_WORK/others"; then
        gs_fail_closed "git ls-files --others failed";
        return 0;
    fi;
    gs_read_nul "$GS_WORK/others";
    for tag in "${GS_RECORDS[@]+"${GS_RECORDS[@]}"}";
    do
        GS_PATHS+=("$tag");
    done;
    # Ignored files in source folders: only build output and tool litter may be ignored there.
    if ! gs_git ls-files -z --others --ignored --directory --exclude-per-directory=.gitignore -- crates apps tools/guards > "$GS_WORK/ignored"; then
        gs_fail_closed "git ls-files --ignored failed";
        return 0;
    fi;
    gs_read_nul "$GS_WORK/ignored";
    for tag in "${GS_RECORDS[@]+"${GS_RECORDS[@]}"}";
    do
        if ! gs_ignored_is_litter "$tag"; then
            gs_fail_closed "an ignored file or folder sits in crates, apps or tools/guards";
            return 0;
        fi;
    done;
    if [[ ${#GS_PATHS[@]} -eq 0 ]]; then
        gs_fail_closed "the changed set is empty";
    fi
}

# gs_fail_closed <reason>: every family runs. Prints the reason (a fixed text, never git output).
# shellcheck disable=SC2034 # GS_FAIL_REASON is read by gs_select and gs_report in guards-select.sh
gs_fail_closed () 
{ 
    GS_FAIL_REASON=$1
}

# gs_git <arguments>: git in a closed environment (`env -i`: only PATH, to find git, and fixed values;
# no system or global configuration, no GIT_* variable from the caller), with the configuration the
# changed set depends on pinned off. Its standard error stays out of the report because it can carry
# configuration text; the caller treats any failure as "every family" and prints a fixed reason.
gs_git () 
{ 
    env -i PATH="$PATH" HOME=/nonexistent LC_ALL=C GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_OPTIONAL_LOCKS=0 git -c core.quotepath=off -c diff.relative=false -c core.fsmonitor=false -c core.ignoreStat=false -c core.untrackedCache=false "$@" 2> "$GS_WORK/git-stderr"
}

# Status 0 when an ignored path under crates, apps or tools/guards is build output or tool litter: a
# `target`, `node_modules` or `__pycache__` folder at any depth, or a `.DS_Store` file (the names of
# the card, criterion 5). Anything else that a .gitignore file hides in source is a changed input
# that git would not show.
gs_ignored_is_litter () 
{ 
    local path=${1%/};
    case /$path/ in 
        */target/* | */node_modules/* | */__pycache__/*)
            return 0
        ;;
    esac;
    [[ ${path##*/} == .DS_Store ]]
}

# Status 0 when the text is a full commit id: 40 (SHA-1) or 64 (SHA-256) lowercase hex digits. Pure.
gs_is_commit_id () 
{ 
    case $1 in 
        *[!0123456789abcdef]* | '')
            return 1
        ;;
    esac;
    [[ ${#1} -eq 40 || ${#1} -eq 64 ]]
}

# Reads the NUL-separated records of the file $1 into the array GS_RECORDS, one element each.
gs_read_nul () 
{ 
    local item;
    GS_RECORDS=();
    while IFS= read -r -d '' item; do
        GS_RECORDS+=("$item");
    done < "$1"
}

# The checks every read of the changed set starts with: no location variable, git present, this tree
# the top of its own repository, not shallow, HEAD a commit. Sets GS_FAIL_REASON and returns 1 when one
# fails.
gs_repository_checks () 
{ 
    local variable top;
    for variable in $GS_LOCATION_VARIABLES;
    do
        if [[ -n ${!variable+set} ]]; then
            gs_fail_closed "$variable is set";
            return 1;
        fi;
    done;
    if ! command -v git > /dev/null 2>&1; then
        gs_fail_closed "git is not installed";
        return 1;
    fi;
    if ! gs_git rev-parse --show-toplevel > "$GS_WORK/toplevel"; then
        gs_fail_closed "not a git repository, or git refused it";
        return 1;
    fi;
    top=$(< "$GS_WORK/toplevel");
    if [[ ! $top -ef $GS_ROOT ]]; then
        gs_fail_closed "this tree is not the top of its repository";
        return 1;
    fi;
    if ! gs_git rev-parse --is-shallow-repository > "$GS_WORK/shallow" || [[ $(< "$GS_WORK/shallow") != false ]]; then
        gs_fail_closed "shallow clone, or its state cannot be read";
        return 1;
    fi;
    if ! gs_git rev-parse --verify --quiet 'HEAD^{commit}' > "$GS_WORK/head"; then
        gs_fail_closed "HEAD has no commit";
        return 1;
    fi
}
