#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Self-test of tools/dev/warm-target.sh docker-free but run through ./dev. Why not a standard tool: plain bash with planted-bug copies of the script under test; bats is the candidate framework but is not in the ./dev image.
# Run: ./dev bash tools/dev/warm-target-selftest.sh   (also run by tools/dev/disk-guard-selftest.sh)
# `docker` is a function that records its calls and answers from files; the long steps (the
# build, the copy) are replaced by recorders. Each scenario asserts the refusals and the order of
# the steps against the real script, then planted-bug controls require the same assertions
# to fail against a script whose busy check, room check, build failure or completion-marker check
# is gone, whose sweep failure is ignored before the marker (step 3b), or whose sweep
# leaves a workspace fingerprint or an orphan behind, deletes a live executable or deletes a
# proc-macro `.so`, and against a build that skips the guards lane. The sweep itself runs for real (the
# `ci-crate-clean-only` recipe of the justfile and the orphan predicate) on a fixture target folder, with
# a fake `cargo` on PATH, so it needs `just` and `python3` (run it through ./dev); `./dev` is never
# called: the fake `warm_target_dev` below fails on anything but the sweep command.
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
# $work/free_kib, $work/old_kib, $work/next_kib   sizes the fake df and du print
# shellcheck disable=SC2329 # called by the script under test
docker() {
    echo "docker $*" >>"$log"
    case "$1 $2" in
        "ps -q") [ ! -f "$work/ps_fails" ] || return 1; cut -d'|' -f1 "$work/ps" ;;
        "inspect -f") grep "^$4|" "$work/ps" | cut -d'|' -f2- ;;
        "volume create") echo "$3" >>"$work/volumes" ;;
        "volume rm") grep -vx "$3" "$work/volumes" >"$work/volumes.new" || true; mv "$work/volumes.new" "$work/volumes" ;;
        "volume inspect") grep -qx "$3" "$work/volumes" ;;
        "run --rm") # each run of the script is told apart by its command
            case "$*" in
                *touch*) echo MARK >>"$log"; touch "$work/next_marker" ;;
                *"entrypoint df"*) printf 'Filesystem 1K Used Available Capacity Mounted\nx 0 0 %s 0%% /t\n' "$(cat "$work/free_kib")" ;;
                *"entrypoint du"*"$WARM_TARGET_NEXT:/t"*) printf '%s\t/t\n' "$(cat "$work/next_kib")" ;;
                *"entrypoint du"*"$WARM_TARGET_VOLUME:/t"*) printf '%s\t/t\n' "$(cat "$work/old_kib")" ;;
                *"-f /t/"*) [ -f "$work/next_marker" ] ;;
                *"-d /t/"*) [ ! -f "$work/next_incomplete" ] ;;
                *"--name "*) echo SWAP >>"$log"
                    [ ! -f "$work/swap_fails" ] || return 1 ;;
                *) echo "fake docker: unexpected run: $*" >&2; return 99 ;;
            esac ;;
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
    metadata) sed "s|\"target_directory\": \"[^\"]*\"|\"target_directory\": \"$CARGO_TARGET_DIR\"|" "$FAKE_CARGO_WORK/metadata.json" ;;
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
real_build=$(declare -f warm_target_build)
for tool in just python3; do
    command -v "$tool" >/dev/null || { echo "warm-target self-test: $tool is not installed (run it through ./dev)" >&2; exit 2; }
done
# shellcheck disable=SC2329 # called by the script under test
warm_target_image() { echo pigeon-dev:selftest; }
# shellcheck disable=SC2329 # called by the script under test
warm_target_build() {
    echo BUILD >>"$log"
    # A container that starts while the build runs.
    [ ! -f "$work/busy_after_build" ] || echo "c9|/pigeon-ps9-clone" >"$work/ps"
    [ ! -f "$work/build_fails" ] || return 1
}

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
# fail <what>: prints it and sets `failed` of the calling check.
fail() { echo "FAIL $1"; failed=1; }

# check_flows: every scenario against the functions in scope; prints each failure, returns 1.
check_flows() {
    local failed=0 ids line script ps bad
    # A ./dev container (random name, pigeon-* volume) and a pigeon-* name.
    for ps in "c1|/x pigeon-target-ps1" "c1|/pigeon-ps5-clone" "c1|/pigeon-forgejo pigeon-forgejo-data pigeon-target"; do
        reset; echo "$ps" >"$work/ps"
        run_main
        { [ "$rc" -eq 1 ] && grep -qF "project container is running" <<<"$out" && ! logged_part "volume create" && ! logged BUILD; } \
            || fail "$ps must stop the rebuild first (rc $rc)"
    done

    reset; echo $((20 * GIB_KIB)) >"$work/free_kib"
    run_main
    { [ "$rc" -eq 1 ] && grep -qF "refused: the rebuild needs" <<<"$out" && ! logged_part "volume create" && ! logged BUILD; } \
        || fail "too little free disk must stop the rebuild before anything is created (rc $rc)"

    reset; echo $((28 * GIB_KIB)) >"$work/free_kib"; echo "c1|/pigeon-forgejo pigeon-forgejo-conf pigeon-forgejo-data" >"$work/ps"
    run_main
    [ "$rc" -eq 0 ] || fail "the Forgejo server alone, with free disk equal to the reserve plus the guard, must pass (rc $rc)"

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

    reset; run_main
    { [ "$rc" -eq 0 ] && logged MARK && [ "$(grep -nxE 'BUILD|SWEEP .*|MARK|SWAP|docker volume (create|rm) .*' "$log" | cut -d: -f2- | tr '\n' ';')" = \
        "docker volume create $WARM_TARGET_NEXT;BUILD;SWEEP $WARM_TARGET_NEXT;MARK;SWAP;docker volume rm $WARM_TARGET_NEXT;" ]; } \
        || fail "a rebuild must create, build, sweep $WARM_TARGET_NEXT, mark, swap and remove in this order (rc $rc: $(tr '\n' ';' <"$log"))"
    # Every docker run (df, du, test, marker write, copy) runs as the host user
    # with no-new-privileges. The copy script runs here on a fixture: it must
    # change no owner, and its files must be the host user's.
    ids="$(id -u):$(id -g)"
    runs=$(grep -c '^docker run' "$log" || true)
    mkdir -p "$work/a" "$work/b"; touch "$work/a/f"
    line=$(grep -F -- '--name' "$log")
    script=${line#* -c }; script=${script// \/a/ a}; script=${script// \/target/ b}
    { [ "$runs" -gt 0 ] && ! grep -qF chown "$log" \
        && [ "$(grep '^docker run' "$log" | grep -cF -- " --user $ids ")" = "$runs" ] \
        && [ "$(grep '^docker run' "$log" | grep -cF no-new-privileges)" = "$runs" ] \
        && (cd "$work" && sh -c "$script") \
        && [ "$(stat -c %u:%g "$work/b/f")" = "$ids" ]; } \
        || fail "every docker run must be $ids with no-new-privileges, the copy owned by $ids"
    { logged_part "SWEEPCMD set -euo pipefail; source tools/dev/warm-target.sh; warm_target_sweep_inside" && ! logged "SWEEP $WARM_TARGET_VOLUME" && ! logged "SWEEP unset"; } \
        || fail "the sweep must run warm_target_sweep_inside from the sourced script, on $WARM_TARGET_NEXT and never on $WARM_TARGET_VOLUME or the ./dev default"
    # The df of ./dev itself runs as the host user without any extra flag.
    reset; disk_guard_measure i v >/dev/null
    logged_part " --user $ids --entrypoint df " || fail "the df of ./dev must run as $ids"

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

    reset; run_main --swap-only
    { [ "$rc" -eq 1 ] && ! logged SWAP && grep -qF "no $WARM_TARGET_NEXT" <<<"$out"; } \
        || fail "--swap-only without $WARM_TARGET_NEXT must refuse (rc $rc)"

    reset; touch "$work/ps_fails"
    run_main
    { [ "$rc" -ne 0 ] && ! logged_part "volume create" && ! logged BUILD; } \
        || fail "an unreadable container list must stop the rebuild, not read as an idle daemon (rc $rc)"

    for bad in DEV_MIN_FREE_GB=abc WARM_TARGET_BUILD_GB=0; do
        reset; export "${bad?}"; run_main
        { [ "$rc" -ne 0 ] && ! logged BUILD; } \
            || fail "$bad must stop the rebuild (rc $rc)"
    done

    reset; run_main --nonsense
    [ "$rc" -eq 2 ] || fail "an unknown option must be a usage error (rc $rc)"
    run_main --status --plan
    [ "$rc" -eq 2 ] || fail "two options must be a usage error (rc $rc)"

    reset; run_main --plan
    { [ "$rc" -eq 0 ] && grep -qF "ci-crate pigeon-sdk pigeon-node" <<<"$out" && grep -qF "3b. " <<<"$out" && ! logged_part "docker"; } \
        || fail "--plan must print the build command and the sweep step and call no docker (rc $rc)"

    reset; echo 20000000 >"$work/old_kib"
    run_main --status
    { [ "$rc" -eq 0 ] && grep -qF "rebuild due" <<<"$out"; } || fail "20.5 GB must be reported as due (rc $rc)"
    echo 17500000 >"$work/old_kib"
    run_main --status
    { [ "$rc" -eq 0 ] && grep -qF "rebuild not due" <<<"$out"; } || fail "17.9 GB must be reported as not due (rc $rc)"

    reset; run_main
    # Every volume the script created or removed in this run is one of its two names.
    if grep -E '^docker volume (create|rm) ' "$log" | grep -vE "^docker volume (create|rm) ($WARM_TARGET_NEXT|$WARM_TARGET_VOLUME)\$"; then
        fail "the script touched a volume that is not its own"
    fi
    return "$failed"
}

# check_source_names <file>: the file names no volume but its two constants
# in a create or remove call, and every `docker run` of it sets `--user`.
check_source_names() {
    local offenders allowed
    # shellcheck disable=SC2016 # the dollar signs are regular-expression text, not expansions
    allowed='docker volume (rm|create) "\$WARM_TARGET_(NEXT|VOLUME)"|docker volume rm \$WARM_TARGET_NEXT|^[0-9]+:#|^[0-9]+:3\. docker volume create \$WARM_TARGET_NEXT;'
    offenders=$({ grep -nE 'docker volume (rm|create)' "$1" | grep -vE "$allowed"
        grep -nE 'docker run' "$1" | grep -vE '^[0-9]+:#|--user'; } || true)
    if [ -n "$offenders" ]; then
        echo "FAIL warm-target.sh names a third volume or runs docker as root:"
        echo "$offenders"
        return 1
    fi
}

# check_busy_detection: what counts as a project container.
check_busy_detection() {
    local failed=0 listed
    busy() { # <ps line> <1 when it must be listed> <what>
        reset; echo "$1" >"$work/ps"; listed=0
        [ -z "$(warm_target_busy_containers)" ] || listed=1
        [ "$listed" = "$2" ] || fail "$3 (listed: $listed)"
    }
    busy "" 0 "an idle daemon"
    busy "c1|/cicrcle-web-1 cicrcle_web_data cicrcle_db" 0 "another project"
    busy "c2|/pigeon-ps1-clone" 1 "a container named pigeon-*"
    busy "c3|/laughing_roentgen pigeon-cargo-git pigeon-target" 1 "a ./dev one"
    busy "c4|/notpigeon-thing some_volume" 0 "a name with only pigeon-"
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
        "$t/keylint-ws/debug/.fingerprint/pigeon-b-4444444444444444" \
        "$t/guards-lane/debug/.fingerprint/pigeon-a-6666666666666666"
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
    present() { [ -e "$1" ] || [ -L "$1" ]; }

    make_tree; : >"$log"
    (warm_target_sweep_inside) >"$work/sweep_out" 2>&1 || sweep_rc=$?
    [ "$sweep_rc" -eq 0 ] || fail "the sweep of the fixture must succeed (rc $sweep_rc: $(tail -3 "$work/sweep_out" | tr '\n' ' '))"
    grep -qF "cargo metadata --format-version 1 --locked" "$log" || fail "cargo metadata must run with --locked"
    { [ "$(grep -c '^cargo clean ' "$log")" -eq 2 ] && [ "$(grep -cx 'cargo clean --locked -p pigeon-a -p pigeon-b' "$log")" -eq 2 ]; } \
        || fail "cargo clean -p must name each workspace package and no dependency, one call for the target and one for its guards lane"
    for where in debug release tests/trybuild/debug keylint-ws/debug guards-lane/debug; do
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

# check_build <function text>: the build step with ./dev replaced by a recorder: the card tier, then
# the gate guards in the folder of the guards lane, and nothing after a failed card tier.
check_build() (
    local failed=0
    eval "$1"
    # shellcheck disable=SC2329 # called by the script under test
    warm_target_dev() { echo "DEV $DEV_VOL_TARGET ${DEV_KEYLINT-unset} $*" >>"$log"; [ ! -f "$work/build_fails" ] || return 1; }
    reset; warm_target_build
    [ "$(tr '\n' ';' <"$log")" = "DEV $WARM_TARGET_NEXT unset just ci-crate pigeon-sdk pigeon-node;DEV $WARM_TARGET_NEXT 1 bash -c CARGO_TARGET_DIR=/target/guards-lane just guards;" ] \
        || fail "the build must run the card tier, then just guards in /target/guards-lane (log: $(tr '\n' ';' <"$log"))"
    reset; touch "$work/build_fails"
    if warm_target_build; then fail "a failed card tier must fail the build"; fi
    [ "$(wc -l <"$log")" -eq 1 ] || fail "the guards lane must not run after a failed card tier"
    return "$failed"
)

# check_sweep_stops: a failing clean stops the sweep before the orphan predicate runs.
check_sweep_stops() {
    local failed=0 sweep_rc=0
    make_tree; touch "$work/clean_fails"
    (warm_target_sweep_inside) >"$work/sweep_out" 2>&1 || sweep_rc=$?
    [ "$sweep_rc" -ne 0 ] || fail "a failing cargo clean must fail the sweep"
    [ -e "$fixture_target/debug/deps/gone_orphan2-fedcba9876543210" ] || fail "the orphan predicate ran after a failed clean"
    return "$failed"
}

# check_orphans_refusals: the predicate on its own, in the cases where it must delete nothing.
check_orphans_refusals() {
    local failed=0 deps=$fixture_target/debug/deps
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
check_build "$real_build" || status=1
check_busy_detection || status=1
check_source_names "$here/warm-target.sh" || status=1
echo "step 3b on a fixture target folder"
check_sweep || status=1
check_sweep_stops || status=1
check_orphans_refusals || status=1
[ "$status" -ne 0 ] || echo "  ok"

# The controls run in subshells: the replaced function does not leak into later checks.
plants=(
    "a busy check that sees nothing|warm_target_busy_containers() { return 0; }"
    "a room check that never refuses|warm_target_check_room() { return 0; }"
    "a build that never fails|warm_target_build() { echo BUILD >>\"\$log\"; }"
    "a marker check that says yes|warm_target_next_has_marker() { return 0; }"
    "a free-disk check without flags|warm_target_free_kib() { disk_guard_measure i v | disk_guard_free_kib; }"
    "a copy that runs as root|warm_target_swap() { docker run --rm --name n \
        --entrypoint sh i -c :; }"
)
for row in "${plants[@]}"; do
    echo "planted-bug control: ${row%%|*} must be caught"
    if ( eval "${row#*|}"; check_flows >/dev/null ); then
        echo "FAIL control: ${row%%|*} went unnoticed"; status=1
    else echo "  ok caught"; fi
done

echo "planted-bug control: a third volume name and a run as root must be caught"
for plant in 'docker volume rm pigeon-cargo-registry' 'docker run --rm i'; do
    printf '%s\n' "$plant" >"$work/planted-names.sh"
    if check_source_names "$work/planted-names.sh" >/dev/null; then
        echo "FAIL control: the planted line went unnoticed: $plant"; status=1
    else echo "  ok caught"; fi
done

echo "planted-bug control: a sweep failure that does not stop the run before the marker must be caught"
if (
    planted=$(declare -f warm_target_rebuild)
    edited=${planted/warm_target_sweep ||/"{ warm_target_sweep || true; } ||"}
    [ "$edited" != "$planted" ] || { echo "control is vacuous: the sweep call was not found"; exit 0; }
    eval "$edited"
    check_flows >/dev/null
); then
    echo "FAIL control: the planted sweep wiring went unnoticed"; status=1
else echo "  ok caught"; fi

echo "planted-bug control: a build without the guards lane must be caught"
if check_build "${real_build/just guards/true}" >/dev/null; then echo "FAIL control: the build without the guards lane went unnoticed"; status=1
else echo "  ok caught"; fi

for plant in keeps_orphans deletes_live deletes_so; do
    echo "planted-bug control: a predicate that $plant must be caught"
    if ( plant_orphans "$plant"; check_sweep >/dev/null ); then
        echo "FAIL control: the planted predicate ($plant) went unnoticed"; status=1
    else echo "  ok caught"; fi
done

for plant_dir in debug tests/trybuild/debug keylint-ws/debug guards-lane/debug; do
    echo "planted-bug control: a workspace fingerprint left under $plant_dir must be caught"
    if ( plant_fingerprint_survivor "$fixture_target/$plant_dir/.fingerprint"; check_sweep >/dev/null ); then
        echo "FAIL control: the fingerprint left under $plant_dir went unnoticed"; status=1
    else echo "  ok caught"; fi
done

if [ "$status" -eq 0 ]; then echo "warm-target self-test: PASS"; else echo "warm-target self-test: FAIL"; fi
exit "$status"
