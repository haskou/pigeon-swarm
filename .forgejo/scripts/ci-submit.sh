#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Send a group to the gate executor (local Forgejo, docs/dev.md "Done evidence and the Forgejo gate executor").
#
#   .forgejo/scripts/ci-submit.sh <group worktree> PS-NNN [PS-MMM ...]
#
# 1. Snapshots the group worktree as it is (tracked and untracked files, .gitignore honoured) into a commit
#    whose parent is the worktree HEAD, through a temporary index: the worktree, its index and its branch are
#    not changed.
# 2. Writes <worktree root>/scratch/mutants/<card>/paths.list of each card from the card's path record on the
#    board (`kw show <card> --json`, read-only; the record is the `./kw branch <card> --text nogit:<p1>,<p2>`
#    text). The record is the only source: a hand-written paths.list is overwritten. An entry ending in / becomes
#    the files under it that the snapshot changed; an exact entry stays. It refuses, before any push and before
#    any write, a card with no record or a record that names a path outside the worktree, and a changed or new
#    file that lies outside the union of the records. card.list is not touched.
#    Then it refuses, before the push, a worktree whose own tools/dev/product-artifact-check.sh is missing or whose
#    subcommand `sync` is red (a gated item that its marker list does not name).
# 3. Pushes the base branch (fast-forward only) and the snapshot as refs/heads/run/<group> to the Forgejo remote.
# 4. Opens the pull request `group-run <cards>` from run/<group> into the base branch, or reuses the open one
#    (a new push re-runs it). It prints the pull request URL.
#
# The API token never appears in the arguments of a git or curl process: git reads it from GIT_CONFIG_* in its
# environment, curl from a config on a pipe.
#
# The caller chooses the cards and the tree; the verdict is written only by the Forgejo job. Configuration:
# git config in the main checkout, studio.ciBaseBranch (default feat/linux-gate-m1); the API token file
# STUDIO_CI_TOKEN_FILE, else git config studio.ciTokenFile, no default; STUDIO_CI_KW (default the kw of
# this checkout); STUDIO_CI_SCRATCH (default <worktree root>/scratch); STUDIO_CI_PATHS_ONLY=1 stops after step 2
# (no token, no push), the way to write and read the paths.list files of a group by hand.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
repo_root=$(cd "$script_dir/../.." && pwd -P)
# The paths.list grammar and the folder/exact-entry rule are the ones the run applies (docs/dev.md "Per-card input").
# shellcheck source=tools/dev/guards-select/group.sh
source "$repo_root/tools/dev/guards-select/group.sh"

die() { echo "ci-submit: $*" >&2; exit 2; }

# board_record <card>: prints the path record of the card, or exits. The board is read, never written.
board_record() {
    local card=$1 json
    json=$("$kw" show "$card" --json) || die "the board refused 'kw show $card' (is the board server up?)"
    python3 -I -c '
import json, sys
card, doc = sys.argv[1], json.load(sys.stdin)
if doc.get("id") != card or not isinstance(doc.get("branch"), str):
    sys.exit(1)
sys.stdout.write(doc["branch"])' "$card" <<<"$json" || die "the board answer for $card has no path record field"
}

# expand_card <card> <record> <out file>: writes the paths.list of one card from its record into <out file> (sorted,
# exact files only) and appends its entries to GS_ADMITTED, or exits. Reads $wt and the array `changed` (the paths
# the snapshot changed against the base).
expand_card() {
    local card=$1 record=$2 out=$3 body entry path resolved found
    local -a entries=() found_paths=()
    [[ -n $record ]] || die "card $card has no path record on the board (./kw branch $card --text nogit:<p1>,<p2>)"
    [[ $record != *[[:cntrl:]]* ]] || die "card $card: the path record holds a control character or a newline: $(printf '%q' "$record")"
    [[ $record == nogit:?* ]] || die "card $card: the path record is not 'nogit:<p1>,<p2>': $(printf '%q' "$record")"
    body=${record#nogit:}
    [[ $body != ,* && $body != *, && $body != *,,* ]] || die "card $card: the path record has an empty entry: $(printf '%q' "$record")"
    IFS=, read -r -a entries <<<"$body"
    for entry in "${entries[@]}"; do
        gs_paths_list_entry_problem "$entry"
        case $GS_ENTRY_PROBLEM in
            '') ;;
            'an absolute path' | 'a . or .. component')
                die "card $card: the record entry $(printf '%q' "$entry") names a path outside the worktree" ;;
            *) die "card $card: the record entry $(printf '%q' "$entry") is refused: $GS_ENTRY_PROBLEM" ;;
        esac
        resolved=$(realpath -m -- "$wt/$entry")
        [[ $resolved == "$wt/"* ]] || die "card $card: the record entry $(printf '%q' "$entry") resolves outside the worktree"
        found=0
        if [[ $entry == */ ]]; then
            for path in "${changed[@]+"${changed[@]}"}"; do
                if [[ $path == "$entry"* ]]; then found_paths+=("$path"); found=1; fi
            done
            [[ $found -eq 1 || -d $wt/$entry ]] || die "card $card: the record entry $(printf '%q' "$entry") is not a folder of the worktree"
        else
            [[ ! -d $wt/$entry ]] || die "card $card: the record entry $(printf '%q' "$entry") is a folder: end it with /"
            for path in "${changed[@]+"${changed[@]}"}"; do
                if [[ $path == "$entry" ]]; then found=1; fi
            done
            [[ $found -eq 1 || -e $wt/$entry || -L $wt/$entry ]] || die "card $card: the record entry $(printf '%q' "$entry") is not a file of the worktree"
            found_paths+=("$entry")
        fi
    done
    [[ ${#found_paths[@]} -gt 0 ]] || die "card $card: its record names no file of the worktree"
    printf '%s\n' "${found_paths[@]}" | LC_ALL=C sort -u >"$out"
    gs_paths_list_read "$out" || die "card $card: the paths.list written from its record is refused: $GS_LIST_REASON"
}

main() {
    [[ $# -ge 2 ]] || die "usage: ci-submit.sh <group worktree> PS-NNN [PS-MMM ...]"
    wt=$(cd "$1" && pwd -P) || die "no worktree $1"
    shift
    local card group record
    local -A named=()
    for card in "$@"; do
        [[ $card =~ ^PS-[0-9]+$ ]] || die "not a card id: $card"
        [[ -z ${named[$card]:-} ]] || die "card $card is named twice"
        named[$card]=1
    done
    group=ps${1#PS-}

    local server=${STUDIO_CI_SERVER:-http://127.0.0.1:3300}
    local repo=${STUDIO_CI_REPO:-studio-admin/pigeon-swarm}
    local token_file=${STUDIO_CI_TOKEN_FILE:-$(git -C "$wt" config --get studio.ciTokenFile || true)}
    local token=''
    if [[ -z ${STUDIO_CI_PATHS_ONLY:-} ]]; then
        [[ -r $token_file ]] || die "cannot read the token file $token_file"
        token=$(<"$token_file")
        # A Forgejo access token is 40 lower-case hex digits; nothing else reaches the curl config line written below.
        [[ $token =~ ^[0-9a-f]{40}$ ]] || die "the token file $token_file does not hold a Forgejo access token"
    fi
    kw=${STUDIO_CI_KW:-$repo_root/kw}
    local base_branch=${STUDIO_CI_BASE_BRANCH:-$(git -C "$wt" config --get studio.ciBaseBranch || echo feat/linux-gate-m1)}

    local branch pigeon_base index tree snapshot
    branch=$(git -C "$wt" symbolic-ref --short HEAD) || die "the worktree HEAD is detached"
    pigeon_base=$(git -C "$wt" config --get "branch.$branch.pigeonBase") || die "branch.$branch.pigeonBase is not set"
    git -C "$wt" merge-base --is-ancestor "$pigeon_base" "$base_branch" || die "pigeonBase $pigeon_base is not on $base_branch"

    staged=$(mktemp -d)
    index=$staged/index
    trap 'rm -rf "$staged"' EXIT
    GIT_INDEX_FILE=$index git -C "$wt" read-tree HEAD
    GIT_INDEX_FILE=$index git -C "$wt" add -A
    tree=$(GIT_INDEX_FILE=$index git -C "$wt" write-tree)
    snapshot=$(git -C "$wt" -c user.name=studio-ci -c user.email=studio-ci@localhost.invalid \
        commit-tree "$tree" -p HEAD -m "group-run snapshot $* of $branch")
    echo "ci-submit: snapshot $snapshot of $wt ($branch, pigeonBase $pigeon_base)"

    # The changed set is the snapshot against the card base, the set the run reads. A git call writes to a file, never
    # to a pipe: a failed call must not leave a partial list.
    git -C "$wt" diff-tree -r --no-renames --name-only -z "$pigeon_base" "$tree" >"$staged/changed.nul" \
        || die "git diff-tree of the snapshot against $pigeon_base failed"
    mapfile -d '' -t changed <"$staged/changed.nul"

    # Everything is validated and staged before the first write outside $staged.
    mkdir "$staged/lists"
    GS_ADMITTED=()
    for card in "$@"; do
        record=$(board_record "$card") || exit 2
        expand_card "$card" "$record" "$staged/lists/$card"
    done
    GS_PATHS=("${changed[@]+"${changed[@]}"}")
    gs_foreign_paths
    if [[ ${#GS_FOREIGN[@]} -gt 0 ]]; then
        printf 'ci-submit: a changed or new file lies outside the path records of %s:\n' "$*" >&2
        printf '  %q\n' "${GS_FOREIGN[@]}" >&2
        exit 2
    fi

    local scratch_mutants=${STUDIO_CI_SCRATCH:-$(dirname "$wt")/scratch}/mutants dest tmp
    for card in "$@"; do
        [[ ! -L $scratch_mutants/$card ]] || die "$scratch_mutants/$card is a link: refused before any write"
    done
    for card in "$@"; do
        dest=$scratch_mutants/$card
        mkdir -p -- "$dest"
        # A unique private name: two submits of one card never share a half-written file, a planted link is never written through.
        tmp=$(mktemp "$dest/.paths.list.XXXXXX")
        cp -- "$staged/lists/$card" "$tmp"
        chmod 0644 -- "$tmp"
        mv -f -- "$tmp" "$dest/paths.list"
        echo "ci-submit: $dest/paths.list from the board record: $(wc -l <"$dest/paths.list") files, sha256 $(sha256sum <"$dest/paths.list" | cut -d' ' -f1)"
    done
    [[ -z ${STUDIO_CI_PATHS_ONLY:-} ]] || { echo "ci-submit: STUDIO_CI_PATHS_ONLY set, nothing pushed"; exit 0; }
    local sync_check=$wt/tools/dev/product-artifact-check.sh sync_out
    [[ -f $sync_check ]] || die "the worktree has no tools/dev/product-artifact-check.sh"
    sync_out=$(bash "$sync_check" sync "$wt" 2>&1) || die "the marker list of the worktree is not in step with its gated items: $sync_out"

    # The token never travels on a command line (every user of the host can read /proc/<pid>/cmdline; /proc/<pid>/environ
    # only this user, who can also read the token file): git gets it in the environment of that one process, the way
    # .forgejo/scripts/ci-job.sh does; curl has no such variable, so it reads its header from a config on a pipe (-K),
    # written by the shell builtin printf.
    git_auth() {
        GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.extraHeader GIT_CONFIG_VALUE_0="Authorization: token $token" \
            git -C "$wt" "$@"
    }
    push_both() {
        git_auth push -q "$server/$repo.git" "refs/heads/$base_branch:refs/heads/$base_branch"
        git_auth push -q -f "$server/$repo.git" "$snapshot:refs/heads/run/$group"
    }
    api() { curl -fsS -K <(printf 'header = "Authorization: token %s"\n' "$token") -H 'Content-Type: application/json' "$@"; }
    local title="group-run $*" existing body number
    existing=$(api "$server/api/v1/repos/$repo/pulls?state=open&limit=50" \
        | python3 -I -c 'import json,sys; h=sys.argv[1]; print(next((str(p["number"]) for p in json.load(sys.stdin) if p["head"]["ref"]==h), ""))' "run/$group")
    if [[ -n $existing ]]; then
        api -X PATCH -d "$(python3 -I -c 'import json,sys; print(json.dumps({"title": sys.argv[1]}))' "$title")" \
            "$server/api/v1/repos/$repo/pulls/$existing" >/dev/null
        # The title names the cards the job reads, so it is set before the push that starts the job.
        push_both
        echo "ci-submit: pushed to the open pull request $server/$repo/pulls/$existing"
    else
        push_both
        body=$(python3 -I -c 'import json,sys; print(json.dumps({"title": sys.argv[1], "head": sys.argv[2], "base": sys.argv[3], "body": "Gate run sent by ci-submit.sh. The verdict is the commit status of the job."}))' "$title" "run/$group" "$base_branch")
        number=$(api -X POST -d "$body" "$server/api/v1/repos/$repo/pulls" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["number"])')
        echo "ci-submit: opened $server/$repo/pulls/$number"
    fi
}

main "$@"
