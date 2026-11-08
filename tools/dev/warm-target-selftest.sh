#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/dev/warm-target.sh (card PS-1067).
# Run: bash tools/dev/warm-target-selftest.sh   (also run by tools/dev/disk-guard-selftest.sh)
# `docker` is a function that records its calls and answers from files; the long steps (the
# build, the copy) are replaced by recorders. Each scenario asserts the refusals and the order of
# the steps against the real script, then four planted-bug controls require the same assertions
# to fail against a script whose busy check, room check, build failure or completion-marker check
# is gone.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=tools/dev/warm-target.sh
source "$here/warm-target.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
log="$work/log"
GIB_KIB=$((1024 * 1024))

# --- the fake Docker daemon: state lives in files, so subshells see and keep it ---------------
# $work/ps        one line per running container: <id>|<name> <mounted volume names...>
# $work/volumes   one volume name per line
# $work/free_kib, $work/old_kib, $work/next_kib   sizes the replaced measurement functions print
# shellcheck disable=SC2329 # called by the script under test
docker() {
    echo "docker $*" >>"$log"
    case "$1 $2" in
        "ps -q") [ ! -f "$work/ps_fails" ] || return 1; cut -d'|' -f1 "$work/ps" ;;
        "inspect -f") grep "^$4|" "$work/ps" | cut -d'|' -f2- ;;
        "volume create") echo "$3" >>"$work/volumes" ;;
        "volume rm") grep -vx "$3" "$work/volumes" >"$work/volumes.new" || true; mv "$work/volumes.new" "$work/volumes" ;;
        *) echo "fake docker: unexpected call: $*" >&2; return 99 ;;
    esac
}
# shellcheck disable=SC2329 # called by the script under test
warm_target_image() { echo pigeon-dev:selftest; }
# shellcheck disable=SC2329 # called by the script under test
warm_target_volume_exists() { grep -qx "$1" "$work/volumes"; }
# shellcheck disable=SC2329 # called by the script under test
warm_target_free_kib() { cat "$work/free_kib"; }
# shellcheck disable=SC2329 # called by the script under test
warm_target_kib() {
    case "$1" in
        "$WARM_TARGET_NEXT") cat "$work/next_kib" ;;
        "$WARM_TARGET_VOLUME") cat "$work/old_kib" ;;
        *) echo "fake: size of an unexpected volume: $1" >&2; return 99 ;;
    esac
}
# shellcheck disable=SC2329 # called by the script under test
warm_target_next_complete() { [ ! -f "$work/next_incomplete" ] || return 1; cat "$work/next_kib"; }
# shellcheck disable=SC2329 # called by the script under test
warm_target_next_has_marker() { [ -f "$work/next_marker" ]; }
# shellcheck disable=SC2329 # called by the script under test
warm_target_build() {
    echo BUILD >>"$log"
    # A container that starts while the build runs.
    [ ! -f "$work/busy_after_build" ] || echo "c9|/pigeon-ps9-clone" >"$work/ps"
    [ ! -f "$work/build_fails" ] || return 1
}
# shellcheck disable=SC2329 # called by the script under test
warm_target_mark_complete() { echo MARK >>"$log"; touch "$work/next_marker"; }
# shellcheck disable=SC2329 # called by the script under test
warm_target_swap() { echo SWAP >>"$log"; [ ! -f "$work/swap_fails" ] || return 1; }

reset() {
    : >"$log"; : >"$work/ps"
    rm -f "$work"/ps_fails "$work"/busy_after_build "$work"/build_fails "$work"/swap_fails "$work"/next_incomplete
    echo "$WARM_TARGET_VOLUME" >"$work/volumes"
    echo $((100 * GIB_KIB)) >"$work/free_kib"
    echo 17500000 >"$work/old_kib"
    echo 12500000 >"$work/next_kib"
    # The fake build writes the marker; a scenario without a build keeps it to model a finished
    # build, and the scenarios that test a missing marker remove it.
    touch "$work/next_marker"
    unset DEV_MIN_FREE_GB WARM_TARGET_BUILD_GB
}

# run_main <args...>: runs the script's main; sets rc and out.
rc=0 out=""
run_main() { rc=0; out=$(warm_target_main "$@" 2>&1) || rc=$?; }
logged() { grep -qxF -- "$1" "$log"; }
logged_part() { grep -qF -- "$1" "$log"; }

# check_flows: every scenario against the functions in scope; prints each failure, returns 1.
check_flows() {
    local failed=0
    fail() { echo "FAIL $1"; failed=1; }

    reset; echo "c1|/laughing_roentgen pigeon-cargo-registry pigeon-target-ps1" >"$work/ps"
    run_main
    { [ "$rc" -eq 1 ] && grep -qF "studio container is running" <<<"$out" && ! logged_part "volume create" && ! logged BUILD; } \
        || fail "a running ./dev container must stop the rebuild before anything is created (rc $rc)"

    reset; echo "c1|/pigeon-ps5-clone" >"$work/ps"
    run_main
    { [ "$rc" -eq 1 ] && ! logged BUILD; } || fail "a container named pigeon-* must stop the rebuild (rc $rc)"

    reset; echo "c1|/cicrcle-web-1 cicrcle_web_data" >"$work/ps"
    run_main
    { [ "$rc" -eq 0 ] && logged BUILD; } || fail "a container of another project must not stop the rebuild (rc $rc)"

    reset; echo $((20 * GIB_KIB)) >"$work/free_kib"
    run_main
    { [ "$rc" -eq 1 ] && grep -qF "refused: the rebuild needs" <<<"$out" && ! logged_part "volume create" && ! logged BUILD; } \
        || fail "too little free disk must stop the rebuild before anything is created (rc $rc)"

    reset; echo $((26 * GIB_KIB)) >"$work/free_kib"
    run_main
    [ "$rc" -eq 0 ] || fail "free disk equal to the reserve plus the guard must pass (rc $rc)"

    reset; echo $((10 * GIB_KIB)) >"$work/free_kib"
    DEV_MIN_FREE_GB=0 run_main
    { [ "$rc" -eq 1 ] && ! logged BUILD; } || fail "the reserve must hold even when DEV_MIN_FREE_GB is 0 (rc $rc)"

    reset; echo "$WARM_TARGET_NEXT" >>"$work/volumes"
    run_main
    { [ "$rc" -eq 1 ] && grep -qF "did not finish" <<<"$out" && grep -qF -- "without --swap-only" <<<"$out" && ! logged BUILD; } \
        || fail "a leftover $WARM_TARGET_NEXT must stop the rebuild and name the marker rule (rc $rc)"

    reset; touch "$work/build_fails"
    run_main
    { [ "$rc" -eq 1 ] && logged BUILD && ! logged SWAP && logged "docker volume rm $WARM_TARGET_NEXT" && grep -qF "is untouched" <<<"$out"; } \
        || fail "a failed build must leave $WARM_TARGET_VOLUME untouched and remove $WARM_TARGET_NEXT (rc $rc)"

    reset
    run_main
    { [ "$rc" -eq 0 ] && logged MARK && [ "$(grep -nxE 'BUILD|MARK|SWAP|docker volume (create|rm) .*' "$log" | cut -d: -f2- | tr '\n' ';')" = \
        "docker volume create $WARM_TARGET_NEXT;BUILD;MARK;SWAP;docker volume rm $WARM_TARGET_NEXT;" ]; } \
        || fail "a rebuild must create, build, mark, swap and remove in this order (rc $rc: $(tr '\n' ';' <"$log"))"

    reset; touch "$work/busy_after_build"
    run_main
    { [ "$rc" -eq 1 ] && logged BUILD && ! logged SWAP && ! logged "docker volume rm $WARM_TARGET_NEXT" && grep -qF -- "--swap-only" <<<"$out"; } \
        || fail "a container that starts during the build must stop the swap and keep $WARM_TARGET_NEXT (rc $rc)"

    reset; touch "$work/swap_fails"
    run_main
    { [ "$rc" -eq 1 ] && logged SWAP && ! logged "docker volume rm $WARM_TARGET_NEXT" && grep -qF "FAILED" <<<"$out"; } \
        || fail "a failed copy must be reported and keep $WARM_TARGET_NEXT (rc $rc)"

    # A signal sent to the script while the fake docker is in the copy (warm_target_swap here)
    # must print the one-line resume message and exit non-zero.
    reset; echo "$WARM_TARGET_NEXT" >>"$work/volumes"
    local sig sig_rc
    for sig in INT TERM; do
        sig_rc=0
        # The subshell's pid is the parent of this sh (`$$` stays the outer test), so the trap
        # of warm_target_replace fires in the process that runs the copy.
        # shellcheck disable=SC2329 # replaces the fake copy for this scenario
        ( warm_target_swap() { sh -c "kill -$sig \"\$PPID\""; }; warm_target_main --swap-only ) >"$work/signal_out" 2>&1 || sig_rc=$?
        { [ "$sig_rc" -ne 0 ] \
            && grep -qF "$WARM_TARGET_VOLUME is incomplete" "$work/signal_out" \
            && [ "$(grep -cF "$WARM_TARGET_VOLUME is incomplete" "$work/signal_out")" -eq 1 ] \
            && grep -qF -- "tools/dev/warm-target.sh --swap-only" "$work/signal_out" \
            && ! grep -qF "FAILED" "$work/signal_out"; } \
            || fail "a SIG$sig during the copy must print one line naming $WARM_TARGET_VOLUME as incomplete and run --swap-only, and exit non-zero (rc $sig_rc)"
    done

    reset; touch "$work/next_incomplete"
    run_main
    { [ "$rc" -eq 1 ] && ! logged SWAP; } || fail "an unfinished new volume must never replace the warm volume (rc $rc)"

    reset; echo "$WARM_TARGET_NEXT" >>"$work/volumes"; echo 3000000 >"$work/free_kib"; echo 1000000 >"$work/old_kib"; echo 12500000 >"$work/next_kib"
    run_main --swap-only
    { [ "$rc" -eq 1 ] && ! logged SWAP && grep -qF "the copy into" <<<"$out"; } \
        || fail "a copy that does not fit even after the delete must be refused (rc $rc)"

    reset; echo "$WARM_TARGET_NEXT" >>"$work/volumes"; echo $((12 * GIB_KIB)) >"$work/free_kib"; touch "$work/next_marker"
    run_main --swap-only
    { [ "$rc" -eq 0 ] && logged SWAP && ! logged BUILD; } || fail "--swap-only must swap without a build when the old size makes room and the marker is there (rc $rc)"

    reset; echo "$WARM_TARGET_NEXT" >>"$work/volumes"; rm -f "$work/next_marker"
    run_main --swap-only
    { [ "$rc" -eq 1 ] && ! logged SWAP && grep -qF "did not finish" <<<"$out" && grep -qF -- "without --swap-only" <<<"$out"; } \
        || fail "--swap-only must refuse $WARM_TARGET_NEXT without the completion marker (rc $rc)"

    reset
    run_main --swap-only
    { [ "$rc" -eq 1 ] && ! logged SWAP && grep -qF "no $WARM_TARGET_NEXT" <<<"$out"; } \
        || fail "--swap-only without $WARM_TARGET_NEXT must refuse (rc $rc)"

    reset; touch "$work/ps_fails"
    run_main
    { [ "$rc" -ne 0 ] && ! logged_part "volume create" && ! logged BUILD; } \
        || fail "an unreadable container list must stop the rebuild, not read as an idle daemon (rc $rc)"

    reset; DEV_MIN_FREE_GB=abc run_main
    { [ "$rc" -ne 0 ] && ! logged BUILD; } || fail "a malformed DEV_MIN_FREE_GB must stop the rebuild (rc $rc)"

    reset; WARM_TARGET_BUILD_GB=0 run_main
    { [ "$rc" -ne 0 ] && ! logged BUILD; } || fail "a reserve of 0 must be refused (rc $rc)"

    reset; run_main --nonsense
    [ "$rc" -eq 2 ] || fail "an unknown option must be a usage error (rc $rc)"
    run_main --status --plan
    [ "$rc" -eq 2 ] || fail "two options must be a usage error (rc $rc)"

    reset; run_main --plan
    { [ "$rc" -eq 0 ] && grep -qF "ci-crate pigeon-sdk pigeon-node" <<<"$out" && ! logged_part "docker"; } \
        || fail "--plan must print the build command and call no docker (rc $rc)"

    reset; echo 17500000 >"$work/old_kib"
    run_main --status
    { [ "$rc" -eq 0 ] && grep -qF "rebuild due" <<<"$out"; } || fail "17.9 GB must be reported as due (rc $rc)"
    echo 13000000 >"$work/old_kib"
    run_main --status
    { [ "$rc" -eq 0 ] && grep -qF "rebuild not due" <<<"$out"; } || fail "13.3 GB must be reported as not due (rc $rc)"

    reset; run_main
    # Every volume the script created or removed in this run is one of its two names.
    if grep -E '^docker volume (create|rm) ' "$log" | grep -vE "^docker volume (create|rm) ($WARM_TARGET_NEXT|$WARM_TARGET_VOLUME)\$"; then
        fail "the script touched a volume that is not its own"
    fi
    return "$failed"
}

# The source names no volume but its two constants in a create or remove call.
check_source_names() {
    local offenders allowed
    # shellcheck disable=SC2016 # the dollar signs are regular-expression text, not expansions
    allowed='docker volume (rm|create) "\$WARM_TARGET_(NEXT|VOLUME)"|docker volume rm \$WARM_TARGET_NEXT|^[0-9]+:#|^[0-9]+:3\. docker volume create \$WARM_TARGET_NEXT;'
    offenders=$(grep -nE 'docker volume (rm|create)' "$here/warm-target.sh" | grep -vE "$allowed" || true)
    if [ -n "$offenders" ]; then
        echo "FAIL a docker volume create/rm in warm-target.sh names something else than its two constants:"
        echo "$offenders"
        return 1
    fi
}

# check_busy_detection: what counts as a studio container.
check_busy_detection() {
    local failed=0 listed
    reset
    listed=$(warm_target_busy_containers)
    [ -z "$listed" ] || { echo "FAIL an idle daemon listed: $listed"; failed=1; }
    echo "c1|/cicrcle-web-1 cicrcle_web_data cicrcle_db" >"$work/ps"
    listed=$(warm_target_busy_containers)
    [ -z "$listed" ] || { echo "FAIL a container of another project was listed: $listed"; failed=1; }
    echo "c2|/pigeon-ps1-clone" >"$work/ps"
    [ -n "$(warm_target_busy_containers)" ] || { echo "FAIL a container named pigeon-* was not listed"; failed=1; }
    echo "c3|/laughing_roentgen pigeon-cargo-registry pigeon-cargo-git pigeon-target" >"$work/ps"
    [ -n "$(warm_target_busy_containers)" ] || { echo "FAIL a ./dev container (random name, pigeon-* volumes) was not listed"; failed=1; }
    echo "c4|/notpigeon-thing some_volume" >"$work/ps"
    [ -z "$(warm_target_busy_containers)" ] || { echo "FAIL a name that only contains pigeon- was listed"; failed=1; }
    touch "$work/ps_fails"
    if warm_target_busy_containers >/dev/null 2>&1; then echo "FAIL a failing docker ps read as idle"; failed=1; fi
    return "$failed"
}

status=0
echo "scenarios against the real script"
check_flows || status=1
check_busy_detection || status=1
check_source_names || status=1
[ "$status" -ne 0 ] || echo "  ok"

# The controls run in subshells: the replaced function does not leak into later checks.
echo "planted-bug control: a busy check that never sees a container must be caught"
if (
    # shellcheck disable=SC2329 # replaces the real function inside this subshell
    warm_target_busy_containers() { return 0; }
    check_flows >/dev/null
); then
    echo "FAIL control: the planted busy check went unnoticed"; status=1
else echo "  ok caught"; fi

echo "planted-bug control: a room check that never refuses must be caught"
if (
    # shellcheck disable=SC2329 # replaces the real function inside this subshell
    warm_target_check_room() { return 0; }
    check_flows >/dev/null
); then
    echo "FAIL control: the planted room check went unnoticed"; status=1
else echo "  ok caught"; fi

echo "planted-bug control: a build that does not fail the run must be caught"
if (
    # shellcheck disable=SC2329 # replaces the real function inside this subshell
    warm_target_build() { echo BUILD >>"$log"; }
    check_flows >/dev/null
); then
    echo "FAIL control: the planted build went unnoticed"; status=1
else echo "  ok caught"; fi

echo "planted-bug control: a completion-marker check that never refuses must be caught"
if (
    # shellcheck disable=SC2329 # replaces the real function inside this subshell
    warm_target_next_has_marker() { return 0; }
    check_flows >/dev/null
); then
    echo "FAIL control: the planted marker check went unnoticed"; status=1
else echo "  ok caught"; fi

if [ "$status" -eq 0 ]; then echo "warm-target self-test: PASS"; else echo "warm-target self-test: FAIL"; fi
exit "$status"
