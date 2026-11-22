#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Send a group to the studio gate executor (local Forgejo, internal/audits/2026-11-22-studio-runner-design.md).
#
#   .forgejo/scripts/ci-submit.sh <group worktree> PS-NNN [PS-MMM ...]
#
# 1. Snapshots the group worktree as it is (tracked and untracked files, .gitignore honoured) into a commit
#    whose parent is the worktree HEAD, through a temporary index: the worktree, its index and its branch are
#    not changed.
# 2. Pushes the base branch (fast-forward only) and the snapshot as refs/heads/run/<group> to the Forgejo remote.
# 3. Opens the pull request `group-run <cards>` from run/<group> into the base branch, or reuses the open one
#    (a new push re-runs it). It prints the pull request URL.
#
# The caller chooses the cards and the tree; the verdict is written only by the Forgejo job. Configuration:
# git config in the main checkout, studio.ciBaseBranch (default feat/linux-gate-m1); the API token file
# STUDIO_CI_TOKEN_FILE (default /home/hasko/Projects/pigeon-forgejo/api.token).
set -euo pipefail

die() { echo "ci-submit: $*" >&2; exit 2; }
[[ $# -ge 2 ]] || die "usage: ci-submit.sh <group worktree> PS-NNN [PS-MMM ...]"
wt=$(cd "$1" && pwd) || die "no worktree $1"
shift
for card in "$@"; do [[ $card =~ ^PS-[0-9]+$ ]] || die "not a card id: $card"; done
group=ps${1#PS-}

server=${STUDIO_CI_SERVER:-http://127.0.0.1:3300}
repo=${STUDIO_CI_REPO:-studio-admin/pigeon-swarm}
token_file=${STUDIO_CI_TOKEN_FILE:-/home/hasko/Projects/pigeon-forgejo/api.token}
[[ -r $token_file ]] || die "cannot read the token file $token_file"
token=$(<"$token_file")
auth=(-c "http.extraHeader=Authorization: token $token")
base_branch=${STUDIO_CI_BASE_BRANCH:-$(git -C "$wt" config --get studio.ciBaseBranch || echo feat/linux-gate-m1)}

branch=$(git -C "$wt" symbolic-ref --short HEAD) || die "the worktree HEAD is detached"
pigeon_base=$(git -C "$wt" config --get "branch.$branch.pigeonBase") || die "branch.$branch.pigeonBase is not set"
git -C "$wt" merge-base --is-ancestor "$pigeon_base" "$base_branch" || die "pigeonBase $pigeon_base is not on $base_branch"

index=$(mktemp)
trap 'rm -f "$index"' EXIT
GIT_INDEX_FILE=$index git -C "$wt" read-tree HEAD
GIT_INDEX_FILE=$index git -C "$wt" add -A
tree=$(GIT_INDEX_FILE=$index git -C "$wt" write-tree)
snapshot=$(git -C "$wt" -c user.name=studio-ci -c user.email=studio-ci@localhost.invalid \
    commit-tree "$tree" -p HEAD -m "group-run snapshot $* of $branch")
echo "ci-submit: snapshot $snapshot of $wt ($branch, pigeonBase $pigeon_base)"


push_both() {
    git -C "$wt" "${auth[@]}" push -q "$server/$repo.git" "refs/heads/$base_branch:refs/heads/$base_branch"
    git -C "$wt" "${auth[@]}" push -q -f "$server/$repo.git" "$snapshot:refs/heads/run/$group"
}
api() { curl -fsS -H "Authorization: token $token" -H 'Content-Type: application/json' "$@"; }
title="group-run $*"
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
    body=$(python3 -I -c 'import json,sys; print(json.dumps({"title": sys.argv[1], "head": sys.argv[2], "base": sys.argv[3], "body": "Group run sent by ci-submit.sh. The verdict is the commit status of the job."}))' "$title" "run/$group" "$base_branch")
    number=$(api -X POST -d "$body" "$server/api/v1/repos/$repo/pulls" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["number"])')
    echo "ci-submit: opened $server/$repo/pulls/$number"
fi
