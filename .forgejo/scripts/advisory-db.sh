#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# The pinned RustSec advisory database of the gate runs (docs/dev.md, "Advisory database pin").
#
# A gate run does not fetch the advisory database: a new advisory would turn every run red at once, and a
# failed fetch would stop every run. It copies the pin instead. The pin is refreshed by a scheduled job
# that fetches the newest database, runs `cargo deny check advisories` over the tip of the milestone branch
# and replaces the pin only when that is green; a new advisory fails that job, not the card runs.
#
#   advisory-db.sh use <pin> <dest>      gate run: copies the pinned database into <dest> and writes the copy
#                                        stamp (`fetched-at`) and the verification time of the pin (`pin-verified-at`)
#                                        that `just group-run` reads. Exit 2 when the pin is missing, damaged, edited
#                                        after its fetch or last verified more than 7 days ago. When the last refresh
#                                        was red it prints `ADVISORY-REFRESH RED since <time>: <detail>` on stderr and
#                                        writes the same line into <dest>/refresh-red.
#   advisory-db.sh check <pin> <tree>    in the worktree <tree>: fetches the newest database, runs the advisory
#                                        check of every cargo-deny workspace, replaces the pin when all are green and
#                                        removes <pin>.red. Exit 1 on an advisory or a failed fetch: the pin stays as
#                                        it was and <pin>.red records the time, the candidate commit and the advisory
#                                        ids (or the end of the output). Exit 2 for a candidate older than the pin.
#   advisory-db.sh ensure <pin>          gate run, before `use`: runs `refresh` when the pin is missing or was verified
#                                        more than 24 h ago, and goes on whatever the result (the cron of the
#                                        repository runs only from its default branch, so a run cannot rely on it).
#   advisory-db.sh refresh <pin>         the scheduled job: checks the tip of the milestone branch out into the
#                                        worktree ci-advisory, then `check`. Reads CI_TOKEN, CI_SERVER, CI_REPO,
#                                        CI_WT_ROOT and CI_MAIN_REPO (the runner's), and ADVISORY_BRANCH
#                                        (default: git config studio.ciBaseBranch of the main checkout).
#   advisory-db.sh due <pin> <hours>     exit 0 when the pin is missing, damaged or verified at least <hours> ago.
#
# The pin is a folder: the one `advisory-db-<hash>` folder of cargo-deny, and `pin.txt` with the lines
# `commit=<40 hex>` (the commit of the database) and `verified=<seconds>` (when a check last passed over it).
# Two keys, read strictly; `use` holds a shared lock on <pin>.lock and the replacement an exclusive one.
# <pin>.red (beside the folder, written by a red `check`) holds `since=`, `candidate=` and `detail=`; it never decides anything.
set -euo pipefail

max_age_days=7
refresh_after_hours=24

say() { printf 'advisory-db: %s\n' "$*"; }
refuse() { say "$*" >&2; exit 2; }

# The one advisory-db-* folder of $1, or the empty string.
database_in() {
    local found=("$1"/advisory-db-*)
    [[ ${#found[@]} -eq 1 && -d ${found[0]} ]] && printf '%s' "${found[0]}"
    return 0
}

# pin_value <key> <pattern> <file>: the value of the one line `key=value` whose value matches the pattern; nothing when there are none or several.
pin_value() {
    local lines
    lines=$(grep -xE "$1=$2" "$3" || true)
    [[ $lines == *$'\n'* ]] || printf '%s' "${lines#*=}"
}

use() {
    local pin=$1 dest=$2 commit verified database now red_line
    exec 9>"$pin.lock" || refuse "cannot open $pin.lock"
    flock -s 9
    [[ -f $pin/pin.txt ]] || refuse "no pinned advisory database at $pin: run the advisory-refresh workflow once (docs/dev.md, \"Advisory database pin\")"
    commit=$(pin_value commit '[0-9a-f]{40}' "$pin/pin.txt")
    verified=$(pin_value verified '[0-9]{1,12}' "$pin/pin.txt")
    [[ -n $commit && -n $verified ]] || refuse "$pin/pin.txt does not hold exactly one commit= and one verified= line"
    now=$(date -u +%s)
    verified=$((10#$verified)) # decimal, a leading zero is not octal
    [[ $((now - verified)) -le $((max_age_days * 86400)) ]] \
        || refuse "the advisory pin was last verified $(((now - verified) / 86400)) days ago, more than $max_age_days: the advisory-refresh job is red or not running"
    [[ $((verified - now)) -le 300 ]] || refuse "the advisory pin was verified in the future"
    database=$(database_in "$pin")
    [[ -n $database && $(git -C "$database" rev-parse HEAD 2>/dev/null) == "$commit" ]] \
        || refuse "the database in $pin is not the commit $commit that pin.txt records"
    rm -rf "$dest"
    mkdir -p "$dest"
    cp -a "$database" "$dest/"
    # The copy is what cargo-deny reads: it must be the commit and nothing else, checked on the copy so the pin cannot change in between.
    if [[ $(git -C "$dest/${database##*/}" rev-parse HEAD 2>/dev/null) != "$commit" ]] || edited "$dest/${database##*/}"; then
        rm -rf "$dest"
        refuse "the database in $pin differs from its commit $commit (an advisory file was edited, added or removed): run the advisory-refresh workflow"
    fi
    printf '%s\n' "$now" >"$dest/fetched-at"
    printf '%s\n' "$verified" >"$dest/pin-verified-at"
    say "pinned database $commit, verified $(((now - verified) / 3600)) h ago"
    if [[ -f $pin.red ]]; then
        # Printed, never decided on: a red refresh leaves the old pin in use until it is 7 days old.
        red_line=$(red_text "$pin.red")
        printf '%s\n' "$red_line" | tee "$dest/refresh-red" >&2
    fi
}

# edited <database folder>: success when the working tree differs from HEAD in any way: a changed, deleted, untracked or ignored file. The index is
# built fresh from HEAD, with no size or time of any file, so every file is compared by its content.
edited() {
    local dir index status
    dir=$(mktemp -d) || return 0
    index=$dir/index
    GIT_INDEX_FILE=$index git -C "$1" read-tree HEAD || { rm -rf "$dir"; return 0; }
    status=$(GIT_INDEX_FILE=$index git -C "$1" status --porcelain --untracked-files=all --ignored) || status=unreadable
    rm -rf "$dir"
    [[ -n $status ]]
}

# red_text <pin>.red: the one line `ADVISORY-REFRESH RED since <time>: <detail>`, printable characters only and at most 400 of them.
red_text() {
    local since detail
    since=$(sed -n 's/^since=//p' "$1" | head -n 1 | tr -cd '[:print:]')
    detail=$(sed -n 's/^detail=//p' "$1" | head -n 1 | tr -cd '[:print:]')
    printf 'ADVISORY-REFRESH RED since %s: %s' "${since:-unknown}" "${detail:-no detail}" | cut -c1-400
}

# The advisory check of the four cargo-deny workspaces, in the toolchain container of the tree. The fetch comes first,
# into the candidate folder mounted as the advisory database; every workspace runs, so one red does not hide another.
# shellcheck disable=SC2016 # `$rc` expands in the container's shell, not here
check_script='
cargo deny --locked fetch db || exit 1
rc=0
cargo deny --locked --offline check advisories || rc=1
cargo deny --manifest-path tools/guards/Cargo.toml --config tools/guards/deny.toml --locked --offline check advisories || rc=1
cargo deny --manifest-path tools/guards/keylint/Cargo.toml --config tools/guards/deny.toml --locked --offline check advisories || rc=1
cargo deny --manifest-path fuzz/Cargo.toml --config fuzz/deny.toml --locked --offline check advisories || rc=1
exit $rc'

# mark_red <pin> <candidate folder> <detail or empty> [<log>]: writes <pin>.red: when the refresh turned red (kept while it stays red), the candidate commit and the
# advisory ids of the log, else the detail, else the last lines of the log.
mark_red() {
    local pin=$1 database commit=none since ids detail=$3
    database=$(database_in "$2")
    [[ -z $database ]] || commit=$(git -C "$database" rev-parse HEAD 2>/dev/null || echo none)
    since=$(sed -n 's/^since=\([0-9T:Z-]*\)$/\1/p' "$pin.red" 2>/dev/null | head -n 1) || true
    [[ -n $since ]] || since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    if [[ -z $detail && -n ${4:-} ]]; then
        ids=$(grep -oE 'RUSTSEC-[0-9]{4}-[0-9]{4}' "$4" | LC_ALL=C sort -u | tr '\n' ' ') || true
        if [[ -n $ids ]]; then detail="advisories ${ids% }"; else detail="no advisory id, the end of the output: $(tail -n 3 "$4" | tr -cd '[:print:]\n' | tr '\n' '|')"; fi
    fi
    printf 'since=%s\ncandidate=%s\ndetail=%s\n' "$since" "$commit" "$detail" >"$pin.red"
}

check() {
    local pin=$1 tree=$2 candidate=$1.candidate log=$1.check.log database commit old_database old_time="" new_time
    cd "$tree"
    rm -rf "$candidate"
    mkdir -p "$candidate"
    if ! DEV_VOL_TARGET=${DEV_VOL_TARGET:-pigeon-target-advisory} DEV_DOCKER_ARGS="-v $candidate:/usr/local/cargo/advisory-dbs" ./dev sh -c "$check_script" 2>&1 | tee "$log"; then
        mark_red "$pin" "$candidate" "" "$log"
        rm -f "$log"
        say "RED: an advisory, or no fetch: the pin stays where it was; $(red_text "$pin.red")" >&2
        exit 1
    fi
    database=$(database_in "$candidate")
    [[ -n $database ]] || refuse "the fetch left no advisory-db-* folder in $candidate"
    commit=$(git -C "$database" rev-parse HEAD)
    # The fetch is shallow, so "descends from the pinned commit" cannot be asked: a candidate with an older commit time than the pin is a roll back.
    old_database=$(database_in "$pin")
    [[ -z $old_database ]] || old_time=$(git -C "$old_database" log -1 --format=%ct 2>/dev/null || true)
    new_time=$(git -C "$database" log -1 --format=%ct)
    if [[ $old_time =~ ^[0-9]+$ && $new_time -lt $old_time ]]; then
        mark_red "$pin" "$candidate" "the candidate $commit is older than the pinned database: the pin does not roll back"
        refuse "the candidate $commit is older than the pinned database: the pin does not roll back"
    fi
    rm -rf "$pin.new" "$pin.old"
    mkdir "$pin.new"
    cp -a "$database" "$pin.new/"
    printf 'commit=%s\nverified=%s\n' "$commit" "$(date -u +%s)" >"$pin.new/pin.txt"
    exec 9>"$pin.lock"
    flock 9
    if [[ -d $pin ]]; then mv "$pin" "$pin.old"; fi
    mv "$pin.new" "$pin"
    rm -rf "$pin.old" "$candidate" "$log"
    rm -f "$pin.red"
    say "GREEN: the pin is now $commit"
}

# due <pin> <hours>: success when the pin has no usable verification time, or it is at least <hours> ago (or in the future).
due() {
    local verified age
    verified=$(pin_value verified '[0-9]{1,12}' "$1/pin.txt" 2>/dev/null) || true
    [[ -n $verified ]] || return 0
    age=$(($(date -u +%s) - 10#$verified))
    [[ $age -ge $(($2 * 3600)) || $age -lt 0 ]]
}

# ensure <pin>: the refresh a gate run does itself when the pin is due (best effort: the pin stays as it was when it fails).
ensure() {
    if due "$1" "$refresh_after_hours"; then
        say "the pin is missing or was verified more than $refresh_after_hours h ago: refreshing it first"
        (refresh "$1") || say "the refresh ended with exit $?: the pin stays as it was" >&2
    fi
}

refresh() {
    local pin=$1 main=$CI_MAIN_REPO tree=$CI_WT_ROOT/ci-advisory branch=${ADVISORY_BRANCH:-}
    [[ -n $branch ]] || branch=$(git -C "$main" config studio.ciBaseBranch) || refuse "no ADVISORY_BRANCH and no studio.ciBaseBranch"
    [[ $branch =~ ^[A-Za-z0-9._/-]+$ ]] || refuse "the branch name $branch has a character outside A-Z a-z 0-9 . _ / -"
    exec 8>"$pin.refresh.lock"
    flock 8
    GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.extraHeader GIT_CONFIG_VALUE_0="Authorization: token $CI_TOKEN" \
        git -C "$main" fetch -q "$CI_SERVER/$CI_REPO" "+refs/heads/$branch:refs/ci/advisory/head" || refuse "cannot fetch $branch"
    unset CI_TOKEN
    if [[ -e $tree ]]; then git -C "$main" worktree remove --force "$tree" 2>/dev/null || rm -rf -- "$tree"; fi
    git -C "$main" worktree prune
    git -C "$main" worktree add -q -f -B ci/advisory "$tree" refs/ci/advisory/head || refuse "cannot add the worktree $tree"
    say "checking $branch at $(git -C "$tree" rev-parse HEAD)"
    local rc=0
    (check "$pin" "$tree") || rc=$?
    cd "$CI_WT_ROOT"
    git -C "$main" worktree remove --force "$tree" || rm -rf -- "$tree"
    git -C "$main" worktree prune
    exit "$rc"
}

case ${1:-} in
use) [[ $# -eq 3 ]] || refuse "usage: use <pin> <dest>"; use "$2" "$3" ;;
check) [[ $# -eq 3 ]] || refuse "usage: check <pin> <tree>"; check "$2" "$3" ;;
ensure) [[ $# -eq 2 ]] || refuse "usage: ensure <pin>"; ensure "$2" ;;
due) [[ $# -eq 3 && $3 =~ ^[0-9]+$ ]] || refuse "usage: due <pin> <hours>"; due "$2" "$3" ;;
refresh) [[ $# -eq 2 ]] || refuse "usage: refresh <pin>"; refresh "$2" ;;
*) refuse "usage: advisory-db.sh use <pin> <dest> | check <pin> <tree> | ensure <pin> | due <pin> <hours> | refresh <pin>" ;;
esac
