#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# The job of .forgejo/workflows/group-run.yml. This file is always read from the BASE commit of the pull
# request (the workflow fetches it by sha), never from the tree under test.
#
# What it does, in order:
#   1. checks the pull request title, `group-run PS-NNN [PS-MMM ...]`, and takes the group name from the first card;
#   2. checks out the head commit into the fixed CI worktree of the group, next to ../scratch, with
#      branch.card/<first card>.pigeonBase set to the merge base of the head and the base;
#   3. marks the run GATE-CHANGE when the diff from the merge base touches a path of .forgejo/gate-paths.txt
#      (read from the base);
#   4. runs the two host steps of docs/dev.md "Group run" with their fixed call line (advisory fetch, then
#      `just group-run` in the network-less container);
#   5. runs the pending host steps that the summary names (e2e, cross-namespace) on the same tree hash;
#   6. exits 0 only when the run is green and nothing is pending. A gate change still exits 0 when green: the board
#      reads the changed files from Forgejo itself and then asks for a security-lead or technical-director approve.
#
# Verdicts (the last line of the job log): CI-VERDICT GREEN | RED | GATE-CHANGE | REFUSED.
# A run of several cards also prints one CI-CARD line per card (GREEN, or RED with the stages that name or implicate it) before the verdict.
set -uo pipefail

say() { printf 'ci-job: %s\n' "$*"; }
verdict() { say "CI-VERDICT $1${2:+: $2}"; case $1 in GREEN) exit 0 ;; GATE-CHANGE) exit 0 ;; REFUSED) exit 2 ;; *) exit 1 ;; esac; }

for v in CI_TOKEN CI_SERVER CI_REPO CI_BASE_SHA CI_HEAD_SHA CI_TITLE; do
    [[ -n ${!v:-} ]] || verdict REFUSED "the workflow did not set $v"
done
[[ $CI_BASE_SHA =~ ^[0-9a-f]{40}$ && $CI_HEAD_SHA =~ ^[0-9a-f]{40}$ ]] || verdict REFUSED "base and head must be full commit ids"
[[ $CI_TITLE =~ ^group-run(\ PS-[0-9]+)+$ ]] || verdict REFUSED "the title must be 'group-run PS-NNN [PS-MMM ...]', got: $CI_TITLE"
read -r -a cards <<<"${CI_TITLE#group-run }"
first=${cards[0]}
# PS-1482 -> ps1482ci: the name of the group's volumes, images and containers. The `ci` suffix keeps them apart from
# the volumes of a group run started by hand (pigeon-target-ps1482), so the two never share a cargo target.
ps=ps${first#PS-}ci

# The worktree root holds the group worktrees and the shared ../scratch (AGENTS.md "Git and paths").
wt_root=${CI_WT_ROOT:-/home/hasko/Projects/new-pigeon-swarm-wt}
scratch=$wt_root/scratch
[[ -d $scratch/group-runs ]] || verdict REFUSED "$scratch/group-runs does not exist"
ci=$wt_root/ci-$ps
lock=$scratch/ci-$ps.lock

exec 9>"$lock" || verdict REFUSED "cannot open $lock"
flock -n 9 || { say "another run of $ps holds $lock, waiting"; flock 9; }

# The CI tree is a real worktree of the main repository (./dev classifies every tree in the worktrees folder and
# refuses anything else), on its own branch ci/<first card>, so it never takes the branch of the group worktree.
main=${CI_MAIN_REPO:-/home/hasko/Projects/new-pigeon-swarm}
git_auth=(-c "http.extraHeader=Authorization: token $CI_TOKEN")
git -C "$main" "${git_auth[@]}" fetch -q "$CI_SERVER/$CI_REPO" "+$CI_HEAD_SHA:refs/ci/$ps/head" "+$CI_BASE_SHA:refs/ci/$ps/base" \
    || verdict REFUSED "cannot fetch head and base"
if [[ -e $ci ]]; then git -C "$main" worktree remove --force "$ci" 2>/dev/null || rm -rf -- "$ci"; fi
git -C "$main" worktree prune
git -C "$main" worktree add -q -f -B "ci/$first" "$ci" "$CI_HEAD_SHA" || verdict REFUSED "cannot add the CI worktree $ci"
cd "$ci" || verdict REFUSED "cannot enter $ci"
# internal/ and spikes/ are gitignored, yet tools/studio/worktree.sh copies them into every group worktree and
# the guards read them (LISTED_CARGO_CONFIGS names spikes/s1/.cargo/config.toml). The runner copies them the same
# way, so its verdict matches a group run by hand. Residual, found by the first runner trial on 2026-11-22: a gate
# input outside git; the fix is a guard that reads tracked files only, then this copy goes.
for untracked in internal spikes; do
    [[ -d $main/$untracked ]] && cp -a -- "$main/$untracked" "$ci/$untracked"
done
merge_base=$(git merge-base "$CI_HEAD_SHA" "$CI_BASE_SHA") || verdict REFUSED "head and base have no merge base"
git config "branch.ci/$first.pigeonBase" "$merge_base"
say "group $ps, cards ${cards[*]}, head $CI_HEAD_SHA, base $CI_BASE_SHA, merge base $merge_base"

# Gate change: compare against the list of the BASE, never of the head.
gate_change=""
mapfile -t gate_paths < <(git show "$CI_BASE_SHA:.forgejo/gate-paths.txt" | grep -vE '^(#|$)')
[[ ${#gate_paths[@]} -gt 0 ]] || verdict REFUSED "the base has no .forgejo/gate-paths.txt entries"
while IFS= read -r changed; do
    for gate in "${gate_paths[@]}"; do
        if [[ $changed == "$gate" || ( $gate == */ && $changed == "$gate"* ) ]]; then gate_change+=" $changed"; break; fi
    done
done < <(git diff --name-only "$merge_base" "$CI_HEAD_SHA")
[[ -z $gate_change ]] || say "GATE-CHANGE: the diff touches gate paths:$gate_change"

# Host steps 1 and 2 of docs/dev.md "Group run", the fixed call line.
export DEV_MIN_FREE_GB=${DEV_MIN_FREE_GB:-60}
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-5}
mkdir -p "$scratch/advisory-db-$ps" "$scratch/mutants"
log=$scratch/ci-$ps-group-run.log
say "group run starts, log $log"
{ DEV_VOL_TARGET=pigeon-target-$ps DEV_DOCKER_ARGS="-v $scratch/advisory-db-$ps:/usr/local/cargo/advisory-dbs" ./dev cargo deny --locked fetch db \
&& date -u +%s > "$scratch/advisory-db-$ps/fetched-at" \
&& MUTANTS_JOBS=1 DEV_WASM=1 DEV_KEYLINT=1 DEV_SCCACHE=0 DEV_VOL_TARGET=pigeon-target-$ps DEV_SCRATCH="$scratch/mutants" \
DEV_DOCKER_ARGS="--network none -e DEV_MIN_FREE_GB -e MUTANTS_JOBS -v $scratch/group-runs:/runs -v $scratch/advisory-db-$ps:/advisory-db:ro" \
  ./dev just group-run "${cards[@]}"; } >"$log" 2>&1
code=$?
tail -n 60 "$log"

run_dir=$(grep -oE 'run directory /runs/[^ ;]+' "$log" | head -n 1 | sed 's|run directory /runs/||')
[[ -n $run_dir && -f $scratch/group-runs/$run_dir/summary.txt ]] || verdict RED "the group run wrote no summary (exit $code)"
summary=$scratch/group-runs/$run_dir/summary.txt
say "run directory $scratch/group-runs/$run_dir, exit $code"
# The verdict of each card of a run of several cards: the lines `card PS-NNN: GREEN|RED: <stages>` of the summary, one
# CI-CARD line each, so a red card is named while the others keep their green; the CI-VERDICT below stays the verdict of the whole run.
grep -E '^card PS-[0-9]+: (GREEN|RED)' "$summary" | while IFS= read -r line; do say "CI-CARD ${line#card }"; done
grep -q '^group-run: RED' "$summary" && verdict RED "$(grep '^group-run: RED' "$summary")"
grep -q '^DOCKERFILE-CARD' "$summary" && verdict RED "a tools/dev/Dockerfile change needs the full ci on an empty volume, not run by this job"
hash=$(grep -oE '^tree hash at start: [0-9a-f]{64}' "$summary" | awk '{print $5}')
[[ -n $hash ]] || verdict RED "the summary has no tree hash at start"

host_rc=0
# The cross-namespace host step (docs/dev.md "Group run", host steps).
if grep -q '^HOST-STEP-PENDING: the cross-namespace' "$summary"; then
    now=$(python3 -I tools/dev/tree-hash.py "$PWD" "$scratch/ci-$ps-tree-cross.txt")
    if [[ $now != "$hash" ]]; then say "cross-ns: VOID, the tree is not the one the group run tested"; host_rc=1
    else
        DEV_VOL_TARGET=pigeon-target-$ps bash tools/dev/secret-service/cross-ns.sh --prefix "pigeon-$ps" >"$scratch/ci-$ps-cross-ns.log" 2>&1 || host_rc=1
        say "cross-ns: $(tail -n 1 "$scratch/ci-$ps-cross-ns.log")"
    fi
fi
# The e2e host step: the command of docs/dev.md "Group run", "The e2e host step", unchanged, with HASH from the summary.
if grep -q '^HOST-STEP-PENDING: e2e' "$summary"; then
    LOCK=$(git rev-parse --path-format=absolute --git-common-dir)
    # shellcheck disable=SC2016 # the body is the documented command, expanded by its own bash
    flock "$LOCK/pigeon-e2e-host-step.lock" bash -c '
ps=$1 hash=$2 rc=0
scratch=$(cd ../scratch && pwd) || { echo "e2e host step: refused, there is no ../scratch folder"; exit 1; }
out=$scratch/e2e-$ps
mkdir -p "$out" || { echo "e2e host step: refused, cannot make $out"; exit 1; }
tree() { h=$(python3 -I tools/dev/tree-hash.py "$PWD" "$out/tree-$1.txt") || return 1; echo "e2e host step: tree hash at $1: $h"; [ "$h" = "$hash" ]; }
tree start || { echo "e2e host step: VOID, the tree is not the one the group run tested"; exit 1; }
keep=(PATH="$PATH" HOME="$HOME")
for v in DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG XDG_RUNTIME_DIR DEV_MIN_FREE_GB CARGO_BUILD_JOBS; do [ -z "${!v+x}" ] || keep+=("$v=${!v}"); done
source tools/dev/guards-select.sh || { echo "e2e host step: refused, cannot read tools/dev/guards-select.sh"; exit 1; }
mapfile -t runners < <(gs_e2e_runner_order e2e/harness/run.sh e2e/flows/*/run.sh)
names=; for run in "${runners[@]}"; do names+=" $(basename "$(dirname "$run")")"; done
echo "e2e host step: runners ${#runners[@]}:$names"
for run in "${runners[@]}"; do
  name=$(basename "$(dirname "$run")")
  vol=pigeon-$ps-e2e-other
  if [ "$name" = f06_link_device ]; then
    vol=pigeon-target-$ps
    for c in $(docker ps -q --filter volume=pigeon-target-$ps); do docker wait "$c" >/dev/null; done
  fi
  env -i "${keep[@]}" \
    E2E_IMAGE=pigeon-node:$ps-e2e E2E_CLI_IMAGE=pigeon-cli:$ps-e2e E2E_KEYRING_IMAGE=pigeon-secret-service:$ps-e2e \
    E2E_F01_PREFIX=pigeon-$ps-f01 E2E_F04_PREFIX=pigeon-$ps-f04 E2E_F05_PREFIX=pigeon-$ps-f05 E2E_F08_PREFIX=pigeon-$ps-f08 E2E_F09_PREFIX=pigeon-$ps-f09 \
    E2E_ARTIFACTS=$out/$name DEV_VOL_TARGET=$vol bash "$run" >"$out/$name.log" 2>&1; code=$?
  echo "e2e host step: $name exit $code: $(tail -n 1 "$out/$name.log")"
  grep -E "was built from this tree|: building pigeon-" "$out/$name.log" | cut -c1-200
  [ "$code" -eq 0 ] || rc=1
done
tree end || { echo "e2e host step: VOID, the tree changed during the step"; rc=1; }
echo "e2e host step: exit $rc"; exit $rc' _ "$ps" "$hash" || host_rc=1
fi

[[ $host_rc -eq 0 ]] || verdict RED "a host step failed"
if [[ $code -ne 0 ]] && ! grep -q '^HOST-STEP-PENDING' "$summary"; then verdict RED "the group run exited $code"; fi
[[ -z $gate_change ]] || verdict GATE-CHANGE "green, but the diff touches gate paths:$gate_change"
verdict GREEN "run $run_dir, tree $hash"
