#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Self-test of tools/dev/warm-target.sh (card PS-1067), docker-free but run through ./dev.
# Run: ./dev bash tools/dev/warm-target-selftest.sh   (also run by tools/dev/disk-guard-selftest.sh)
# `docker` is a function that records its calls and answers from files; the long steps (the
# build, the copy) are replaced by recorders. Each scenario asserts the refusals and the order of
# the steps against the real script, then planted-bug controls require the same assertions
# to fail against a script whose busy check, room check, build failure or completion-marker check
# is gone, whose sweep failure is ignored before the marker (PS-1169, step 3b), or whose sweep
# leaves a workspace fingerprint or an orphan behind, deletes a live executable or deletes a
# proc-macro `.so`. The sweep itself runs for real (the `ci-crate-clean-only` recipe of the justfile and the
# orphan predicate) on a fixture target folder, with a fake `cargo` on PATH, so it needs `just` and `python3`
# (run it through ./dev); `./dev` is never called: the fake
# `warm_target_dev` below fails on anything but the sweep command.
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
# `./dev` of the real script would start a container: a call that is not the sweep command fails.
# $log gets the volume the sweep targets and the command it runs.
# shellcheck disable=SC2329 # called by the script under test
warm_target_dev() {
    [ "$1 $2" = "bash -c" ] || { echo "fake dev: unexpected call: $*" >&2; return 99; }
    echo "SWEEP ${DEV_VOL_TARGET-unset}" >>"$log"
    echo "SWEEPCMD $3" >>"$log"
    [ ! -f "$work/sweep_fails" ] || return 1
}
# A fake `cargo` for the sweep fixture, a script on PATH because the justfile recipe runs it in a child
# process: `metadata` prints the fixture, `clean -p <name>...` removes what cargo removes (the main debug
# folder only, as the real one does), a flag file breaks it.
mkdir -p "$work/bin"
cat >"$work/bin/cargo" <<'SH'
#!/usr/bin/env bash
echo "cargo $*" >>"$FAKE_CARGO_LOG"
case "$1" in
    metadata) cat "$FAKE_CARGO_WORK/metadata.json" ;;
    clean)
        [ ! -f "$FAKE_CARGO_WORK/clean_fails" ] || exit 1
        if [ ! -f "$FAKE_CARGO_WORK/clean_noop" ] && [ -z "${FAKE_CARGO_NOOP:-}" ]; then
            shift
            while [ $# -gt 0 ]; do
                if [ "$1" = -p ]; then
                    rm -rf "$FAKE_CARGO_WORK"/target/debug/.fingerprint/"$2"-*
                    rm -f "$FAKE_CARGO_WORK"/target/debug/deps/"${2//-/_}"-*
                    shift
                fi
                shift
            done
        fi ;;
    *) echo "fake cargo: unexpected call: $*" >&2; exit 99 ;;
esac
SH
chmod +x "$work/bin/cargo"
export PATH="$work/bin:$PATH" FAKE_CARGO_LOG="$log" FAKE_CARGO_WORK="$work" CARGO_TARGET_DIR="$work/target"
for tool in just python3; do
    command -v "$tool" >/dev/null || { echo "warm-target self-test: $tool is not installed (run it through ./dev)" >&2; exit 2; }
done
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
    rm -f "$work"/ps_fails "$work"/busy_after_build "$work"/build_fails "$work"/swap_fails "$work"/next_incomplete "$work"/sweep_fails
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

    reset; touch "$work/sweep_fails"
    run_main
    { [ "$rc" -eq 1 ] && logged BUILD && logged "SWEEP $WARM_TARGET_NEXT" && ! logged MARK && ! logged SWAP \
        && logged "docker volume rm $WARM_TARGET_NEXT" && grep -qF "is untouched" <<<"$out"; } \
        || fail "a failed sweep must write no marker, leave $WARM_TARGET_VOLUME untouched and remove $WARM_TARGET_NEXT (rc $rc)"

    reset
    run_main
    { [ "$rc" -eq 0 ] && logged MARK && [ "$(grep -nxE 'BUILD|SWEEP .*|MARK|SWAP|docker volume (create|rm) .*' "$log" | cut -d: -f2- | tr '\n' ';')" = \
        "docker volume create $WARM_TARGET_NEXT;BUILD;SWEEP $WARM_TARGET_NEXT;MARK;SWAP;docker volume rm $WARM_TARGET_NEXT;" ]; } \
        || fail "a rebuild must create, build, sweep $WARM_TARGET_NEXT, mark, swap and remove in this order (rc $rc: $(tr '\n' ';' <"$log"))"
    { logged_part "SWEEPCMD set -euo pipefail; source tools/dev/warm-target.sh; warm_target_sweep_inside" && ! logged "SWEEP $WARM_TARGET_VOLUME" && ! logged "SWEEP unset"; } \
        || fail "the sweep must run warm_target_sweep_inside from the sourced script, on $WARM_TARGET_NEXT and never on $WARM_TARGET_VOLUME or the ./dev default"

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
    { [ "$rc" -eq 0 ] && grep -qF "ci-crate pigeon-sdk pigeon-node" <<<"$out" && grep -qF "3b. " <<<"$out" && ! logged_part "docker"; } \
        || fail "--plan must print the build command and the sweep step and call no docker (rc $rc)"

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

# --- step 3b on a fixture target folder -------------------------------------------------------
# The workspace has pigeon-a and pigeon-b; serde is a registry dependency. Hashes are 16 hex.
fixture_target="$work/target"

exe() { mkdir -p "$(dirname "$1")"; : >"$1"; chmod 755 "$1"; }
make_plain_file() { mkdir -p "$(dirname "$1")"; : >"$1"; chmod 644 "$1"; }

# make_tree: the fixture before the sweep, and the metadata `cargo metadata` prints for it.
make_tree() {
    local t=$fixture_target deps
    rm -rf "$t" "$work/outside" "$work"/clean_fails "$work"/clean_noop
    deps=$t/debug/deps
    mkdir -p "$t/debug/.fingerprint/pigeon-a-aaaaaaaaaaaaaaaa" "$t/debug/.fingerprint/serde-dddddddddddddddd" \
        "$t/debug/.fingerprint/build_dep-eeeeeeeeeeeeeeee" \
        "$t/release/.fingerprint/pigeon-a-5555555555555555" \
        "$t/tests/trybuild/debug/.fingerprint/pigeon-a-tests-1212121212121212" \
        "$t/tests/trybuild/debug/.fingerprint/keep_dep-7777777777777777" \
        "$t/keylint-ws/debug/.fingerprint/pigeon-b-4444444444444444"
    exe "$deps/pigeon_a-aaaaaaaaaaaaaaaa"                       # removed by cargo clean -p
    exe "$deps/serde_live-dddddddddddddddd"; make_plain_file "$deps/serde_live-dddddddddddddddd.d"   # live
    exe "$deps/build_script_build-eeeeeeeeeeeeeeee"             # live
    exe "$deps/gone_orphan-0123456789abcdef"; make_plain_file "$deps/gone_orphan-0123456789abcdef.d"
    exe "$deps/gone_orphan2-fedcba9876543210"
    exe "$deps/trybuild_only-7777777777777777"                  # its hash is live under tests/trybuild only
    exe "$deps/libproc_macro-0123456789abcdef.so"; make_plain_file "$deps/libx-0123456789abcdef.rlib"; make_plain_file "$deps/libx-0123456789abcdef.rmeta"
    exe "$deps/my.tool-0123456789abcdef"                        # a dot in the name
    exe "$deps/two-part-0123456789abcdef"                       # a hyphen in the name part
    make_plain_file "$deps/noexec-0123456789abcdef"                       # not executable
    exe "$deps/upper-0123456789ABCDEF"                          # not lowercase hex
    exe "$work/outside"; ln -s "$work/outside" "$deps/linked-0123456789abcdef"
    exe "$t/keylint-ws/debug/deps/stray-0123456789abcdef"       # another folder
    cat >"$work/metadata.json" <<JSON
{"workspace_members": ["idA", "idB"], "target_directory": "$t",
 "packages": [{"id": "idA", "name": "pigeon-a", "source": null},
              {"id": "idB", "name": "pigeon-b", "source": null},
              {"id": "idS", "name": "serde", "source": "registry+https://github.com/rust-lang/crates.io-index"}]}
JSON
}

# check_sweep: runs the real step 3b on the fixture; prints each failed assertion, returns 1.
check_sweep() {
    local failed=0 t=$fixture_target deps sweep_rc=0 path where
    deps=$t/debug/deps
    fail() { echo "FAIL $1"; failed=1; }
    present() { [ -e "$1" ] || [ -L "$1" ]; }

    make_tree; : >"$log"
    (warm_target_sweep_inside) >"$work/sweep_out" 2>&1 || sweep_rc=$?
    [ "$sweep_rc" -eq 0 ] || fail "the sweep of the fixture must succeed (rc $sweep_rc: $(tail -3 "$work/sweep_out" | tr '\n' ' '))"
    grep -qF "cargo metadata --format-version 1 --locked" "$log" || fail "cargo metadata must run with --locked"
    { [ "$(grep -c '^cargo clean ' "$log")" -eq 1 ] && grep -qx 'cargo clean --locked -p pigeon-a -p pigeon-b' "$log"; } \
        || fail "cargo clean -p must name each workspace package and no dependency, in one call"
    for where in debug release tests/trybuild/debug keylint-ws/debug; do
        for path in "$t/$where/.fingerprint"/pigeon-*; do
            if present "$path"; then fail "a workspace fingerprint was left under $where: $path"; fi
        done
    done
    for path in "$t/debug/.fingerprint/serde-dddddddddddddddd" "$t/tests/trybuild/debug/.fingerprint/keep_dep-7777777777777777"; do
        present "$path" || fail "a dependency fingerprint was removed: $path"
    done
    for path in gone_orphan-0123456789abcdef gone_orphan-0123456789abcdef.d gone_orphan2-fedcba9876543210; do
        if present "$deps/$path"; then fail "an orphan was left in debug/deps: $path"; fi
    done
    # Literal rule: only <target>/debug/.fingerprint counts, so a hash live under tests/trybuild
    # only is an orphan of debug/deps.
    if present "$deps/trybuild_only-7777777777777777"; then fail "an executable whose hash has no folder under debug/.fingerprint was left"; fi
    for path in serde_live-dddddddddddddddd serde_live-dddddddddddddddd.d build_script_build-eeeeeeeeeeeeeeee \
        libproc_macro-0123456789abcdef.so libx-0123456789abcdef.rlib libx-0123456789abcdef.rmeta my.tool-0123456789abcdef \
        noexec-0123456789abcdef upper-0123456789ABCDEF linked-0123456789abcdef two-part-0123456789abcdef; do
        present "$deps/$path" || fail "a file the predicate must never touch was removed: $path"
    done
    present "$work/outside" || fail "the target of a link in debug/deps was removed"
    present "$t/keylint-ws/debug/deps/stray-0123456789abcdef" || fail "a file of another folder was removed"
    return "$failed"
}

# check_sweep_stops: a failing clean stops the sweep before the orphan predicate runs.
check_sweep_stops() {
    local failed=0 sweep_rc=0
    fail() { echo "FAIL $1"; failed=1; }
    make_tree; touch "$work/clean_fails"
    (warm_target_sweep_inside) >"$work/sweep_out" 2>&1 || sweep_rc=$?
    [ "$sweep_rc" -ne 0 ] || fail "a failing cargo clean must fail the sweep"
    [ -e "$fixture_target/debug/deps/gone_orphan2-fedcba9876543210" ] || fail "the orphan predicate ran after a failed clean"
    return "$failed"
}

# check_orphans_refusals: the predicate on its own, in the cases where it must delete nothing.
check_orphans_refusals() {
    local failed=0 deps=$fixture_target/debug/deps
    fail() { echo "FAIL $1"; failed=1; }
    refused() { # <label> <mode>: non-zero exit and the orphan still there
        if warm_target_orphans "$2" "$fixture_target" >"$work/orphans_out" 2>&1; then fail "$1: must refuse"; fi
        [ -e "$deps/gone_orphan2-fedcba9876543210" ] || [ ! -d "$deps" ] || fail "$1: removed a file"
    }
    make_tree; rm -rf "$fixture_target/debug/.fingerprint"/*
    refused "an empty .fingerprint folder (every executable would be an orphan)" sweep
    make_tree; rm -rf "$fixture_target/debug/.fingerprint"; mkdir "$work/fp"; ln -s "$work/fp" "$fixture_target/debug/.fingerprint"
    refused "a .fingerprint folder that is a link" sweep
    make_tree; mv "$deps" "$work/real-deps"; ln -s "$work/real-deps" "$deps"
    if warm_target_orphans sweep "$fixture_target" >"$work/orphans_out" 2>&1; then fail "a deps folder that is a link: must refuse"; fi
    [ -e "$work/real-deps/gone_orphan2-fedcba9876543210" ] || fail "a deps folder that is a link: removed a file through it"
    make_tree; rm -rf "$fixture_target/debug"
    refused "a missing debug folder" check
    make_tree
    if warm_target_orphans check "$fixture_target" >"$work/orphans_out" 2>&1; then fail "check must fail while an orphan is left"; fi
    [ -e "$deps/gone_orphan2-fedcba9876543210" ] || fail "check must not remove anything"
    warm_target_orphans sweep "$fixture_target" >/dev/null || fail "sweep must succeed on a fixture with orphans"
    warm_target_orphans check "$fixture_target" >/dev/null || fail "check must pass after the sweep"
    if warm_target_orphans sweep relative/path >"$work/orphans_out" 2>&1; then fail "a relative target must be refused"; fi
    return "$failed"
}

# Planted bugs of the sweep, each applied in a subshell and each required to turn check_sweep red.
# plant_orphans <name>: replaces warm_target_orphans by a buggy predicate.
plant_orphans() {
    local real
    real=$(declare -f warm_target_orphans)
    eval "${real/warm_target_orphans/warm_target_orphans_real}"
    case "$1" in
        keeps_orphans) warm_target_orphans() { return 0; } ;;
        deletes_live)  warm_target_orphans() { find "$fixture_target/debug/deps" -maxdepth 1 -type f -perm -100 -delete; } ;;
        deletes_so)    warm_target_orphans() { warm_target_orphans_real "$@" && rm -f "$fixture_target"/debug/deps/*.so; } ;;
        *) echo "unknown plant $1"; return 99 ;;
    esac
}
# plant_fingerprint_survivor <dir>: `cargo clean` removes nothing and exits 0, and the sweep and its post-check do not
# look into the folder <dir>, so a workspace fingerprint stays there. The recipe runs from a planted copy of the
# justfile: `just` is shadowed by a function that drops the `--justfile <path>` of the sweep and reads the copy instead.
plant_fingerprint_survivor() {
    export FAKE_CARGO_NOOP=1
    PLANT_JUSTFILE=$work/planted-justfile
    python3 -I - "$here/../../justfile" "$PLANT_JUSTFILE" "$1" <<'PY' || exit 1
import sys

source, target, folder = sys.argv[1:]
needle = "mapfile -d '' folders <\"$work/folders\""
text = open(source, encoding="utf-8").read()
if text.count(needle) != 1:
    sys.exit("planted bug: %d matches of %r" % (text.count(needle), needle))
replacement = "mapfile -d '' folders < <(tr '\\0' '\\n' <\"$work/folders\" | grep -vxF -- '%s' | tr '\\n' '\\0')" % folder
open(target, "w", encoding="utf-8").write(text.replace(needle, replacement))
PY
    # shellcheck disable=SC2329 # shadows the real `just` for the sweep under test
    just() { shift 2; command just --justfile "$PLANT_JUSTFILE" "$@"; }
}

status=0
echo "scenarios against the real script"
check_flows || status=1
check_busy_detection || status=1
check_source_names || status=1
echo "step 3b on a fixture target folder"
check_sweep || status=1
check_sweep_stops || status=1
check_orphans_refusals || status=1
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

echo "planted-bug control: a sweep failure that does not stop the run before the marker must be caught"
if (
    planted=$(declare -f warm_target_rebuild)
    ignored='if ! { warm_target_sweep || true; }; then'
    edited=${planted/if ! warm_target_sweep; then/$ignored}
    [ "$edited" != "$planted" ] || { echo "control is vacuous: the sweep call was not found"; exit 0; }
    eval "$edited"
    check_flows >/dev/null
); then
    echo "FAIL control: the planted sweep wiring went unnoticed"; status=1
else echo "  ok caught"; fi

for plant in keeps_orphans deletes_live deletes_so; do
    echo "planted-bug control: a predicate that $plant must be caught"
    if ( plant_orphans "$plant"; check_sweep >/dev/null ); then
        echo "FAIL control: the planted predicate ($plant) went unnoticed"; status=1
    else echo "  ok caught"; fi
done

for plant_dir in debug tests/trybuild/debug keylint-ws/debug; do
    echo "planted-bug control: a workspace fingerprint left under $plant_dir must be caught"
    if ( plant_fingerprint_survivor "$fixture_target/$plant_dir/.fingerprint"; check_sweep >/dev/null ); then
        echo "FAIL control: the fingerprint left under $plant_dir went unnoticed"; status=1
    else echo "  ok caught"; fi
done

if [ "$status" -eq 0 ]; then echo "warm-target self-test: PASS"; else echo "warm-target self-test: FAIL"; fi
exit "$status"
