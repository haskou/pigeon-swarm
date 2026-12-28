#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# The job of .forgejo/workflows/group-run.yml. This file is always read from the BASE commit of the pull
# request (the workflow fetches it by sha), never from the tree under test. The title picks the mode.
#
# Group mode, title `group-run PS-NNN [PS-MMM ...]`:
#   1. takes the group name from the first card;
#   2. checks out the head commit into the fixed CI worktree of the group, next to ../scratch, with
#      branch.card/<first card>.pigeonBase set to the merge base of the head and the base;
#   3. marks the run GATE-CHANGE when the diff from the merge base touches a path of .forgejo/gate-paths.txt
#      (read from the base);
#   4. runs the two host steps of docs/dev.md "Group run" with their fixed call line (advisory fetch, then
#      `just group-run` in the network-less container);
#   5. runs the host steps on the same tree hash. Beside the gate run once its `fast-clippy` stage is green, else after it:
#      the census step and then the public-API rows of the key adapter, each when its triggers differ from the merge base
#      (stopped at once when the gate run ends red), and the e2e step when the summary names it (when the gate run ends red,
#      no further runner starts and the job waits, bounded, for the running one to end with its teardown). After the gate
#      run: the cross-namespace step when the summary names it;
#   6. exits 0 only when the run is green and nothing is pending. A gate change still exits 0 when green: the board
#      reads the changed files from Forgejo itself and then asks for a gate approve that names those files.
#
# Milestone mode, title `milestone-gate <milestone>` and head branch gate/<milestone> (docs/dev.md, "Done evidence and
# the Forgejo gate executor"): the head is an empty commit on the milestone tip, so the tree under test is the tip tree
# and the judge is a file of it. The job checks that binding, checks the tree out into a worktree of its own, refuses
# when the target volume pigeon-target-<milestone>-gate or its census or public-API volume (the same name plus -census or -public-api-keys) exists, creates the first, and runs six steps unconditionally, each
# under `env -i` with a literal list of names: `just ci`, `just ci-selftest`, the cross-namespace step, the census step, the
# public-API rows of the key adapter and the e2e step. The tree hash is compared at every step boundary. GREEN only when all six
# exit 0. This mode never ends GATE-CHANGE.
#
# Verdicts (the last line of the job log): CI-VERDICT GREEN | RED | GATE-CHANGE | REFUSED.
# A gate run of several cards also prints one CI-CARD line per card (GREEN, or RED with the stages that name or implicate it) before the verdict.
set -uo pipefail

say() { printf 'ci-job: %s\n' "$*"; }
verdict() { say "CI-VERDICT $1${2:+: $2}"; case $1 in GREEN) exit 0 ;; GATE-CHANGE) exit 0 ;; REFUSED) exit 2 ;; *) exit 1 ;; esac; }

for v in CI_TOKEN CI_SERVER CI_REPO CI_BASE_SHA CI_HEAD_SHA CI_TITLE CI_BASE_REF CI_HEAD_REF CI_HEAD_REPO CI_WT_ROOT CI_MAIN_REPO; do
    [[ -n ${!v:-} ]] || verdict REFUSED "the workflow or the runner did not set $v"
done
[[ $CI_BASE_SHA =~ ^[0-9a-f]{40}$ && $CI_HEAD_SHA =~ ^[0-9a-f]{40}$ ]] || verdict REFUSED "base and head must be full commit ids"

group_title_re='^group-run( PS-[0-9]+)+$'
milestone_title_re='^milestone-gate (M[0-9A-Z]+(\.[0-9]+)?)$'

# The worktree root holds the group worktrees and the shared ../scratch.
wt_root=$CI_WT_ROOT
scratch=$wt_root/scratch
main=$CI_MAIN_REPO
export DEV_MIN_FREE_GB=${DEV_MIN_FREE_GB:-60}
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-5}

# Takes the lock of one run name and names its worktree. The CI tree is a real worktree of the main repository
# (./dev classifies every tree in the worktrees folder and refuses anything else) on its own branch, so it never
# takes the branch of a group worktree.
take_lock() {
    [[ -d $scratch/group-runs ]] || verdict REFUSED "$scratch/group-runs does not exist"
    ci=$wt_root/ci-$1
    lock=$scratch/ci-$1.lock
    exec 9>"$lock" || verdict REFUSED "cannot open $lock"
    flock -n 9 || { say "another run of $1 holds $lock, waiting"; flock 9; }
}

# Fetches the head and the base into refs/ci/<name>/. The token travels in the environment of that one git
# process, never in its arguments and never exported; every script that runs later runs without it.
fetch_head_and_base() {
    GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.extraHeader GIT_CONFIG_VALUE_0="Authorization: token $CI_TOKEN" \
        git -C "$main" fetch -q "$CI_SERVER/$CI_REPO" "+$CI_HEAD_SHA:refs/ci/$1/head" "+$CI_BASE_SHA:refs/ci/$1/base" \
        || verdict REFUSED "cannot fetch head and base"
    unset CI_TOKEN
}

# Checks the head out into $ci on branch $1: the files of the commit and nothing else, no ignored file, no copy.
add_ci_worktree() {
    if [[ -e $ci ]]; then git -C "$main" worktree remove --force "$ci" 2>/dev/null || rm -rf -- "$ci"; fi
    git -C "$main" worktree prune
    git -C "$main" worktree add -q -f -B "$1" "$ci" "$CI_HEAD_SHA" || verdict REFUSED "cannot add the CI worktree $ci"
    cd "$ci" || verdict REFUSED "cannot enter $ci"
}

# The words that start every host-step command: empty in group mode, `env -i` and its list in milestone mode.
host_env=()

# The cross-namespace host step (docs/dev.md "Group run", host steps). $1 run name, $2 target volume, $3 log file.
run_cross_ns() {
    "${host_env[@]}" env "DEV_VOL_TARGET=$2" DEV_SCCACHE=0 bash tools/dev/secret-service/cross-ns.sh --prefix "pigeon-$1" >"$3" 2>&1
    local code=$?
    say "cross-ns: $(tail -n 1 "$3")"
    return $code
}

# Before each container of a host check: while less than 4 GB of memory is available it waits, at the latest until the gate run
# ($run_pid of the group mode; the milestone mode has none beside it) has ended. Memory that cannot be read counts as none.
wait_for_memory() {
    while [[ -n ${run_pid:-} && $(awk '/^MemAvailable:/ { print $2 }' /proc/meminfo) -lt $((4 * 1024 * 1024)) ]] && kill -0 "$run_pid" 2>/dev/null; do sleep 10; done
}

# A host check of the tree (justfile `census`, `public-api-keys`): `due` asks whether a path that the check reads differs from the
# base $4 (`-`: no base, it always runs), then each mode after $6 runs on the host, in order. $1 label, $2 name of the array that holds
# the command, $3 the variable that names the check's containers, $5 run name, $6 prefix of the log files, $7 the variable that names the
# check's target volume (set to pigeon-target-$run-$label so that no tree reads another tree's build output; empty: the check's default).
# A red mode, or a `due` that exits with anything but 0 (due) or 1 (not due), is a red step; the check is never skipped without a line saying why.
census=(bash tools/guards/key-bans/census.sh)
public_api_keys=(bash tools/refactor/public-api.sh --keys)
run_host_check() {
    local label=$1 name_var=$3 base=$4 run=$5 prefix=$6 vol_var=$7 mode log due=0 vol=
    local -n check=$2
    shift 7
    [[ -z $vol_var ]] || vol=pigeon-target-$run-$label
    if [[ $base != - ]]; then
        "${check[@]}" due "$base" || due=$?
        case $due in
            0) ;;
            1) say "$label: no trigger differs from the base"; return 0 ;;
            *) say "$label: the due check exited $due, which is no answer"; return 1 ;;
        esac
    fi
    for mode; do
        log=$prefix-$mode.log
        wait_for_memory
        "${host_env[@]}" env "$name_var=$run-$label" ${vol:+"$vol_var=$vol"} "${check[@]}" "$mode" >"$log" 2>&1 \
            || { say "$label: $mode is red, last line: $(tail -n 1 "$log")"; return 1; }
        say "$label: $mode is green${vol:+, target volume $vol}"
    done
}

# The census step and the public-API rows of the key adapter: $1 base or `-`, $2 run name, $3 prefix of the log files.
run_census() {
    run_host_check census census CENSUS_NAME "$1" "$2" "$3" CENSUS_VOL_TARGET run selftest
}
run_public_api_keys() {
    run_host_check public-api-keys public_api_keys PUBLIC_API_NAME "$1" "$2" "$3" REFACTOR_VOL_TARGET rows plants
}

# Both of them, one after the other, each on the tree that the gate run tested: $1 run name, $2 its tree hash, $3 merge base. A job
# that was killed leaves its container behind, so the containers of the run are removed first.
host_checks() {
    local check now rc=0
    remove_check_containers "$1"
    for check in census public-api-keys; do
        now=$(python3 -I tools/dev/tree-hash.py "$PWD" "$scratch/ci-$1-tree-$check.txt")
        if [[ $now != "$2" ]]; then say "$check: VOID, the tree is not the one the gate run tested"; rc=1; continue; fi
        "run_${check//-/_}" "$3" "$1" "$scratch/ci-$1-$check" || rc=1
        now=$(python3 -I tools/dev/tree-hash.py "$PWD" "$scratch/ci-$1-tree-$check-end.txt")
        [[ $now == "$2" ]] || { say "$check: VOID, the tree changed during the step"; rc=1; }
    done
    return "$rc"
}
remove_check_containers() {
    docker rm -f -v "pigeon-$1-census-run" "pigeon-$1-census-selftest" "pigeon-$1-public-api-keys-rows" "pigeon-$1-public-api-keys-plants" >/dev/null 2>&1
}

# Process $1 and every process below it (breadth first), one id per line.
process_tree() {
    local i=0
    local -a ids=("$1")
    while [[ $i -lt ${#ids[@]} ]]; do
        mapfile -t -O "${#ids[@]}" ids < <(pgrep -P "${ids[$i]}")
        i=$((i + 1))
    done
    printf '%s\n' "${ids[@]}"
}

# The e2e host step. Its command is written only here; docs/dev.md "Group run", "The e2e host step", says what it does and why.
# $1 run name, $2 tree hash, $3 scope (`client`: only the client flow; anything else, or none: every runner, the gate of a milestone included).
run_e2e_host_step() {
    local lock script scope=${3:-all}
    lock=$(git rev-parse --path-format=absolute --git-common-dir)/pigeon-e2e-host-step.lock || return 1
    # shellcheck disable=SC2016 # the body is expanded by its own bash
    script='
ps=$1 hash=$2 scope=$3 rc=0
scratch=$(cd ../scratch && pwd) || { echo "e2e host step: refused, there is no ../scratch folder"; exit 1; }
out=$scratch/e2e-$ps
mkdir -p "$out" || { echo "e2e host step: refused, cannot make $out"; exit 1; }
tree() { h=$(python3 -I tools/dev/tree-hash.py "$PWD" "$out/tree-$1.txt") || return 1; echo "e2e host step: tree hash at $1: $h"; [ "$h" = "$hash" ]; }
tree start || { echo "e2e host step: VOID, the tree is not the one the gate run tested"; exit 1; }
keep=(PATH="$PATH" HOME="$HOME")
for v in DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG XDG_RUNTIME_DIR DEV_MIN_FREE_GB CARGO_BUILD_JOBS DEV_SCCACHE; do [ -z "${!v+x}" ] || keep+=("$v=${!v}"); done
source tools/dev/guards-select.sh || { echo "e2e host step: refused, cannot read tools/dev/guards-select.sh"; exit 1; }
mapfile -t runners < <(GS_E2E_SCOPE=$scope gs_e2e_runner_order e2e/harness/run.sh e2e/flows/*/run.sh)
[ "${#runners[@]}" -gt 0 ] || { echo "e2e host step: refused, scope $scope selects no runner"; exit 1; }
names=; for run in "${runners[@]}"; do names+=" $(basename "$(dirname "$run")")"; done
echo "e2e host step: scope $scope, runners ${#runners[@]}:$names"
for run in "${runners[@]}"; do
  name=$(basename "$(dirname "$run")")
  vol=pigeon-$ps-e2e-other
  env -i "${keep[@]}" \
    E2E_IMAGE=pigeon-node:$ps-e2e E2E_CLI_IMAGE=pigeon-cli:$ps-e2e E2E_KEYRING_IMAGE=pigeon-secret-service:$ps-e2e \
    E2E_F01_PREFIX=pigeon-$ps-f01 E2E_F04_PREFIX=pigeon-$ps-f04 E2E_F05_PREFIX=pigeon-$ps-f05 E2E_F08_PREFIX=pigeon-$ps-f08 E2E_F09_PREFIX=pigeon-$ps-f09 E2E_F18_PREFIX=pigeon-$ps-f18 E2E_F25_PREFIX=pigeon-$ps-f25 E2E_F26_PREFIX=pigeon-$ps-f26 \
    E2E_ARTIFACTS=$out/$name DEV_VOL_TARGET=$vol bash "$run" >"$out/$name.log" 2>&1; code=$?
  echo "e2e host step: $name exit $code: $(tail -n 1 "$out/$name.log")"
  grep -E "was built from this tree|: building pigeon-" "$out/$name.log" | cut -c1-200
  [ "$code" -eq 0 ] || rc=1
done
tree end || { echo "e2e host step: VOID, the tree changed during the step"; rc=1; }
echo "e2e host step: exit $rc"; exit $rc'
    "${host_env[@]}" flock "$lock" bash -c "$script" _ "$1" "$2" "$scope"
}

# The scope of the e2e step that a summary asks for: `client` only when exactly one select line exists and it holds the exact `runners=client` word,
# anything else (a missing, edited or repeated line included) is every runner.
e2e_scope_of() {
    if [[ $(grep -c '^select: the e2e host step is required' "$1") -eq 1 ]] && grep -qE '^select: the e2e host step is required \(runners=client\)' "$1"; then echo client; else echo all; fi
}

# ---------------------------------------------------------------------------------------------------------------
# Group mode: `group-run PS-NNN [PS-MMM ...]`.
# ---------------------------------------------------------------------------------------------------------------
# summary_is_pending_only <summary> <card>...: the run exits 1 by design and is valid: a host step is pending, no `group-run: RED` line stands and every
# card has its green line, the last lines the run writes. A run that died before them has the pending lines but no verdict. A missing or empty
# summary (a run that crashed before it wrote one) is not pending-only.
summary_is_pending_only() {
    local file=${1:-} card; shift
    [[ -s $file ]] && grep -q '^HOST-STEP-PENDING' "$file" && ! grep -q '^group-run: RED' "$file" || return 1
    for card; do grep -q "^card $card: GREEN" "$file" || return 1; done
}
group_run() {
    read -r -a cards <<<"${CI_TITLE#group-run }"
    local first=${cards[0]}
    # PS-<n> -> ps<n>ci: the name of the group's volumes, images and containers. The `ci` suffix keeps them apart from
    # the volumes of a gate run started by hand (pigeon-target-ps<n>), so the two never share a cargo target.
    local ps=ps${first#PS-}ci

    take_lock "$ps"
    fetch_head_and_base "$ps"
    add_ci_worktree "ci/$first"
    local merge_base
    merge_base=$(git merge-base "$CI_HEAD_SHA" "$CI_BASE_SHA") || verdict REFUSED "head and base have no merge base"
    git config "branch.ci/$first.pigeonBase" "$merge_base"
    say "group $ps, cards ${cards[*]}, head $CI_HEAD_SHA, base $CI_BASE_SHA, merge base $merge_base"

    # Gate change: compare against the list of the BASE, never of the head.
    local gate_change="" changed gate_path
    local -a gate_paths
    mapfile -t gate_paths < <(git show "$CI_BASE_SHA:.forgejo/gate-paths.txt" | grep -vE '^(#|$)')
    [[ ${#gate_paths[@]} -gt 0 ]] || verdict REFUSED "the base has no .forgejo/gate-paths.txt entries"
    while IFS= read -r changed; do
        for gate_path in "${gate_paths[@]}"; do
            if [[ $changed == "$gate_path" || ( $gate_path == */ && $changed == "$gate_path"* ) ]]; then gate_change+=" $changed"; break; fi
        done
    done < <(git diff --name-only "$merge_base" "$CI_HEAD_SHA")
    [[ -z $gate_change ]] || say "GATE-CHANGE: the diff touches gate paths:$gate_change"

    # Host steps 1 and 2 of docs/dev.md "Group run", the fixed call line.
    mkdir -p "$scratch/advisory-db-$ps" "$scratch/mutants"
    local log=$scratch/ci-$ps-group-run.log code run_pid
    local run_dir summary hash
    say "gate run starts, log $log"
    # Emptied here, before the fork: the poll below must never read the log of an earlier run of this group.
    : >"$log" || verdict REFUSED "cannot truncate $log"
    { DEV_VOL_TARGET=pigeon-target-$ps DEV_DOCKER_ARGS="-v $scratch/advisory-db-$ps:/usr/local/cargo/advisory-dbs" ./dev cargo deny --locked fetch db \
    && date -u +%s > "$scratch/advisory-db-$ps/fetched-at" \
    && DEV_WASM=1 DEV_SCCACHE=0 DEV_VOL_TARGET=pigeon-target-$ps DEV_SCRATCH="$scratch/mutants" \
    DEV_DOCKER_ARGS="--network none -e DEV_MIN_FREE_GB -v $scratch/group-runs:/runs -v $scratch/advisory-db-$ps:/advisory-db:ro" \
      ./dev just group-run "${cards[@]}"; } >"$log" 2>&1 &
    run_pid=$!

    # The host checks, and the e2e host step when the summary asks for it ("start it now, beside this run"), run beside the
    # gate run. They start once the summary shows `fast-clippy` green, so a run that is red in its first minutes starts
    # neither. The gate run is red when it exits not 0 and is not pending-only (a `group-run: RED` line, a crash, a missing
    # summary). Then the host checks are stopped at once: their processes first, so no further container starts, then the
    # container by its exact name, and once more after the wait for one that was just being created. The e2e runner loop
    # is stopped too: TERM to the step's subshell, its flock and the loop shell only, never to a runner, so no further
    # runner starts and the running one ends with its own teardown and leak check. The job waits for that runner
    # (bounded, 15 min) and for both parts before any verdict; the result of the e2e step counts only when the summary
    # ends with that step pending. The result of the host checks is red until the wait has read it.
    local e2e_pid="" e2e_rc=0 e2e_log=$scratch/ci-$ps-e2e-host.log start_hash="" red=0
    local checks_pid="" checks_rc=1 checks_log=$scratch/ci-$ps-host-checks.log
    while kill -0 "$run_pid" 2>/dev/null; do
        if [[ -z $start_hash ]]; then
            run_dir=$(grep -oE 'run directory /runs/[^ ;]+' "$log" 2>/dev/null | head -n 1 | sed 's|run directory /runs/||')
            summary=$scratch/group-runs/$run_dir/summary.txt
            if [[ -n $run_dir && -f $summary ]] && grep -qE '^PASS +fast-clippy ' "$summary"; then
                start_hash=$(grep -oE '^tree hash at start: [0-9a-f]{64}' "$summary" | awk '{print $5}')
            fi
            if [[ -n $start_hash ]]; then
                say "the host checks start beside the gate run, log $checks_log"
                host_checks "$ps" "$start_hash" "$merge_base" >"$checks_log" 2>&1 &
                checks_pid=$!
                if grep -q '^select: the e2e host step is required' "$summary"; then
                    say "e2e host step starts beside the gate run, log $e2e_log"
                    run_e2e_host_step "$ps" "$start_hash" "$(e2e_scope_of "$summary")" >"$e2e_log" 2>&1 &
                    e2e_pid=$!
                fi
            fi
        fi
        sleep 5
    done
    wait "$run_pid"
    code=$?
    tail -n 60 "$log"
    if [[ $code -ne 0 ]] && ! summary_is_pending_only "${summary:-}" "${cards[@]}"; then red=1; fi
    if [[ -n $checks_pid ]]; then
        if [[ $red -eq 1 ]]; then
            if kill -0 "$checks_pid" 2>/dev/null; then
                say "the gate run is red (exit $code): the host checks are stopped"
                local -a checks_tree=()
                mapfile -t checks_tree < <(process_tree "$checks_pid")
                kill -TERM "${checks_tree[@]}" 2>/dev/null
            fi
            remove_check_containers "$ps"
        fi
        wait "$checks_pid"; checks_rc=$?
        [[ $red -eq 0 ]] || remove_check_containers "$ps"
        cat "$checks_log"
    fi
    if [[ -n $e2e_pid ]]; then
        local stopped=0
        local -a e2e_tree=() e2e_loop=()
        if [[ $red -eq 1 ]] && kill -0 "$e2e_pid" 2>/dev/null; then
            say "the gate run is red (exit $code): the e2e runner loop is stopped, the running runner ends with its teardown"
            # Every process of the step, for the wait below.
            mapfile -t e2e_tree < <(process_tree "$e2e_pid")
            # Chosen by identity, not by depth: bash may exec the flock of run_e2e_host_step in place of the subshell, so
            # the flock is either $e2e_pid itself or its child named flock. Its children are the loop shell; the runners
            # are the loop shell's children and get no signal.
            local flock_pid=""
            if [[ $(ps -o comm= -p "$e2e_pid") == flock ]]; then flock_pid=$e2e_pid
            else flock_pid=$(pgrep -x -P "$e2e_pid" flock | head -n 1)
            fi
            [[ -z $flock_pid ]] || mapfile -t e2e_loop < <(pgrep -P "$flock_pid")
            kill -TERM "$e2e_pid" ${flock_pid:+"$flock_pid"} "${e2e_loop[@]}" 2>/dev/null
            stopped=1
        fi
        wait "$e2e_pid"
        e2e_rc=$?
        if [[ $stopped -eq 1 ]]; then
            local n=0
            # shellcheck disable=SC2143 # grep -q under pipefail can fail by SIGPIPE on ps; a zombie counts as ended
            while [[ $n -lt 180 && -n $(ps -o stat= -p "$(IFS=,; echo "${e2e_tree[*]}")" | grep -v Z) ]]; do
                sleep 5
                n=$((n + 1))
            done
            if [[ $n -lt 180 ]]; then say "e2e runner loop stopped; the running runner ended after $((n * 5)) s"
            else say "e2e runner loop stopped; the running runner is still running after the 900 s limit"
            fi
        fi
        cat "$e2e_log"
    fi

    run_dir=$(grep -oE 'run directory /runs/[^ ;]+' "$log" | head -n 1 | sed 's|run directory /runs/||')
    [[ -n $run_dir && -f $scratch/group-runs/$run_dir/summary.txt ]] || verdict RED "the gate run wrote no summary (exit $code)"
    summary=$scratch/group-runs/$run_dir/summary.txt
    say "run directory $scratch/group-runs/$run_dir, exit $code"
    # The verdict of each card of a run of several cards: the lines `card PS-NNN: GREEN|RED: <stages>` of the summary, one
    # CI-CARD line each, so a red card is named while the others keep their green; the CI-VERDICT below stays the verdict of the whole run.
    grep -E '^card PS-[0-9]+: (GREEN|RED)' "$summary" | while IFS= read -r line; do say "CI-CARD ${line#card }"; done
    grep -q '^group-run: RED' "$summary" && verdict RED "$(grep '^group-run: RED' "$summary")"
    grep -q '^DOCKERFILE-CARD' "$summary" && verdict RED "a tools/dev/Dockerfile change needs the full ci on an empty volume, not run by this job"
    hash=$(grep -oE '^tree hash at start: [0-9a-f]{64}' "$summary" | awk '{print $5}')
    [[ -n $hash ]] || verdict RED "the summary has no tree hash at start"

    local host_rc=0 now
    if grep -q '^HOST-STEP-PENDING: the cross-namespace' "$summary"; then
        now=$(python3 -I tools/dev/tree-hash.py "$PWD" "$scratch/ci-$ps-tree-cross.txt")
        if [[ $now != "$hash" ]]; then say "cross-ns: VOID, the tree is not the one the gate run tested"; host_rc=1
        else run_cross_ns "$ps" "pigeon-target-$ps" "$scratch/ci-$ps-cross-ns.log" || host_rc=1
        fi
    fi
    if grep -q '^HOST-STEP-PENDING: e2e' "$summary"; then
        if [[ -n $e2e_pid ]]; then [[ $e2e_rc -eq 0 && $start_hash == "$hash" ]] || host_rc=1
        else run_e2e_host_step "$ps" "$hash" "$(e2e_scope_of "$summary")" || host_rc=1
        fi
    fi

    # A run with no `fast-clippy` stage (no crate in the diff) has not started the host checks.
    if [[ -n $checks_pid ]]; then [[ $checks_rc -eq 0 && $start_hash == "$hash" ]] || host_rc=1
    else host_checks "$ps" "$hash" "$merge_base" || host_rc=1
    fi

    [[ $host_rc -eq 0 ]] || verdict RED "a host step failed"
    if [[ $code -ne 0 ]] && ! summary_is_pending_only "$summary" "${cards[@]}"; then verdict RED "the gate run exited $code without a pending host step and a green line for every card"; fi
    [[ -z $gate_change ]] || verdict GATE-CHANGE "green, but the diff touches gate paths:$gate_change"
    verdict GREEN "run $run_dir, tree $hash"
}

# ---------------------------------------------------------------------------------------------------------------
# Milestone mode: `milestone-gate <milestone>`.
# ---------------------------------------------------------------------------------------------------------------

# Removes the CI worktree, its branch and refs/ci/<name>/ on every path out of the job (GREEN, RED, REFUSED). The target,
# census and public-API volumes stay until they are removed by hand when the gate closes, and a rerun is refused until then.
# shellcheck disable=SC2329 # run by the EXIT trap
gate_cleanup() {
    cd "$wt_root" || return 0
    if [[ -e $ci ]]; then git -C "$main" worktree remove --force "$ci" || rm -rf -- "$ci"; fi
    git -C "$main" worktree prune
    git -C "$main" for-each-ref --format='%(refname)' "refs/heads/ci/$gate" "refs/ci/$gate" \
        | while IFS= read -r ref; do git -C "$main" update-ref -d "$ref"; done
}

# The binding of the pull request: the head is one empty commit whose only parent is the base, so the tree under
# test is the tree of the milestone tip, the judge included. Sets $tree.
check_gate_binding() {
    local parents head_tree base_tree
    parents=$(git -C "$main" rev-list --parents -n 1 "$CI_HEAD_SHA") || verdict REFUSED "cannot read the head commit"
    [[ $parents == "$CI_HEAD_SHA $CI_BASE_SHA" ]] \
        || verdict REFUSED "the head must have exactly one parent, the base $CI_BASE_SHA; got: $parents"
    head_tree=$(git -C "$main" rev-parse --verify "$CI_HEAD_SHA^{tree}") || verdict REFUSED "cannot read the head tree"
    base_tree=$(git -C "$main" rev-parse --verify "$CI_BASE_SHA^{tree}") || verdict REFUSED "cannot read the base tree"
    [[ $head_tree == "$base_tree" ]] || verdict REFUSED "the head tree $head_tree is not the base tree $base_tree"
    tree=$head_tree
}

# Refuses a ./dev that would mount tooling paths into the CI tree or names another volume, then a CI tree that holds
# anything but the files of the commit. ./dev is head-tree code, so it runs first: whatever it writes shows in the status.
check_gate_tree_is_clean() {
    local status where
    where=$("${gate_env[@]}" ./dev @where) || verdict REFUSED "./dev @where failed"
    grep -qxF "target_volume=$volume" <<<"$where" || verdict REFUSED "./dev does not name the target volume $volume"
    ! grep -q '^studio_mount=' <<<"$where" || verdict REFUSED "./dev mounts tooling paths into the CI tree"
    [[ $(git rev-parse HEAD) == "$CI_HEAD_SHA" ]] || verdict REFUSED "the CI tree is not at the head commit"
    status=$(git status --porcelain=v1 --ignored=matching --untracked-files=all) || verdict REFUSED "git status failed in the CI tree"
    [[ -z $status ]] || verdict REFUSED "the CI tree holds more than the commit: $(printf '%s' "$status" | head -n 3 | tr '\n' ' ')"
}

# True when the CI tree still has the tree hash taken at checkout. $1 names the snapshot file.
gate_tree_is_h0() {
    local now
    now=$(python3 -I tools/dev/tree-hash.py "$PWD" "$scratch/ci-$gate-tree-$1.txt") || return 1
    [[ $now == "$hash0" ]]
}

# Runs one step of the table with its output in $scratch/ci-<gate>-step-<name>.log. The tree hash is checked before and
# after; a failed check turns the step red whatever its own exit status, and the next step still runs.
run_gate_step() {
    local name=$1 code step_log=$scratch/ci-$gate-step-$1.log
    shift
    if gate_tree_is_h0 "before-$name"; then
        "$@" >"$step_log" 2>&1
        code=$?
        gate_tree_is_h0 "after-$name" || { say "$name: VOID, the tree is not the one taken at checkout"; code=1; }
    else
        say "$name: VOID, the tree is not the one taken at checkout"
        : >"$step_log"
        code=1
    fi
    tail -n 30 "$step_log"
    step_names+=("$name")
    step_codes+=("$code")
}

# The step functions are run by run_gate_step.
# shellcheck disable=SC2329
step_ci() { "${gate_env[@]}" ./dev just ci; }
# shellcheck disable=SC2329
step_ci_selftest() { "${gate_env[@]}" ./dev just ci-selftest; }
# shellcheck disable=SC2329
step_cross_ns() { host_env=("${gate_env[@]}"); run_cross_ns "$gate" "$volume" "$scratch/ci-$gate-cross-ns.log"; }
# shellcheck disable=SC2329
step_census() { host_env=("${gate_env[@]}"); run_census - "$gate" "$scratch/ci-$gate-census"; }
# shellcheck disable=SC2329
step_public_api_keys() { host_env=("${gate_env[@]}"); run_public_api_keys - "$gate" "$scratch/ci-$gate-public-api-keys"; }
# shellcheck disable=SC2329
step_e2e() { host_env=("${gate_env[@]}"); run_e2e_host_step "$gate" "$hash0"; }

milestone_gate() {
    local ms_id=$1 ms volume other_volume existing volumes stages name label
    [[ $CI_HEAD_REF == "gate/$ms_id" ]] || verdict REFUSED "the head branch must be gate/$ms_id, got: $CI_HEAD_REF"
    [[ $CI_HEAD_REPO == "$CI_REPO" ]] || verdict REFUSED "the head must come from $CI_REPO, got: $CI_HEAD_REPO"
    # M1.5 -> m15-gate: the name stem of the volumes, images, containers, worktree, branch and lock of this gate.
    ms=$(printf '%s' "${ms_id,,}" | tr -cd 'a-z0-9')
    gate=$ms-gate
    volume=pigeon-target-$gate
    other_volume=pigeon-$gate-e2e-other

    take_lock "$gate"
    trap gate_cleanup EXIT
    fetch_head_and_base "$gate"
    check_gate_binding
    # New volumes only: no earlier build output is reused, and a rerun waits until they are removed.
    volumes=$(docker volume ls -q) || verdict REFUSED "cannot list the docker volumes"
    for existing in "$volume" "$volume-census" "$volume-public-api-keys" "$other_volume"; do
        ! grep -qxF "$existing" <<<"$volumes" || verdict REFUSED "the volume $existing exists; remove it first"
    done
    add_ci_worktree "ci/$gate"

    # The environment of every ./dev and host-step call: a literal list, so no variable of the runner (DEV_DOCKER_ARGS,
    # RUSTFLAGS, CLEAN_CLONE_CMD, a compiler cache) reaches a step. DEV_SCCACHE=0 is forced: the gate compiles from source.
    gate_env=(env -i "PATH=$PATH" "HOME=$HOME")
    for name in DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG XDG_RUNTIME_DIR DEV_MIN_FREE_GB CARGO_BUILD_JOBS; do
        [[ -z ${!name+x} ]] || gate_env+=("$name=${!name}")
    done
    gate_env+=("DEV_VOL_TARGET=$volume" "DEV_SCCACHE=0")

    check_gate_tree_is_clean
    hash0=$(python3 -I tools/dev/tree-hash.py "$PWD" "$scratch/ci-$gate-tree-start.txt") || verdict REFUSED "cannot hash the CI tree"
    docker volume create --label "pigeon.gate.head=$CI_HEAD_SHA" "$volume" >/dev/null || verdict REFUSED "cannot create the volume $volume"
    # `docker volume create` of an existing name succeeds and returns that volume: only a volume with our label is ours.
    label=$(docker volume inspect -f '{{index .Labels "pigeon.gate.head"}}' "$volume") || verdict REFUSED "cannot inspect the volume $volume"
    [[ $label == "$CI_HEAD_SHA" ]] || verdict REFUSED "the volume $volume was not created by this run"
    # shellcheck disable=SC2016 # the variables expand inside the container
    "${gate_env[@]}" ./dev sh -c '[ -z "${RUSTC_WRAPPER-}${RUSTC_WORKSPACE_WRAPPER-}${CARGO_BUILD_RUSTC_WRAPPER-}${CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER-}${RUSTFLAGS-}${CARGO_ENCODED_RUSTFLAGS-}${CARGO_BUILD_RUSTFLAGS-}" ] && ! env | grep -q "^CARGO_TARGET_[A-Za-z0-9_]*_RUSTFLAGS="' \
        || verdict REFUSED "a compiler wrapper or a rustc flag reaches the container"
    say "milestone $ms_id into $CI_BASE_REF, head $CI_HEAD_SHA, tree $tree, tree hash $hash0, volume $volume"
    # The stages of this gate, for the gate report to compare with the previous gate.
    stages=$("${gate_env[@]}" ./dev just --evaluate ci_stages) || verdict REFUSED "cannot read ci_stages"
    say "ci_stages: $stages"
    say "ci-selftest steps:"
    "${gate_env[@]}" ./dev just --show ci-selftest || verdict REFUSED "cannot list the steps of ci-selftest"

    step_names=() step_codes=()
    run_gate_step ci step_ci
    run_gate_step ci-selftest step_ci_selftest
    run_gate_step cross-ns step_cross_ns
    run_gate_step census step_census
    run_gate_step public-api-keys step_public_api_keys
    run_gate_step e2e step_e2e

    local i red=0
    for i in "${!step_names[@]}"; do
        say "milestone step ${step_names[i]}: exit ${step_codes[i]}"
        [[ ${step_codes[i]} -eq 0 ]] || red=1
    done
    [[ $red -eq 0 ]] || verdict RED "a step of the milestone gate failed"
    verdict GREEN "milestone $ms_id, head $CI_HEAD_SHA, tree $tree, tree hash $hash0"
}

if [[ $CI_TITLE =~ $group_title_re ]]; then
    group_run
elif [[ $CI_TITLE =~ $milestone_title_re ]]; then
    milestone_gate "${BASH_REMATCH[1]}"
else
    verdict REFUSED "the title must be 'group-run PS-NNN [PS-MMM ...]' or 'milestone-gate <milestone>', got: $CI_TITLE"
fi
