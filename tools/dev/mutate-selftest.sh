#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/dev/mutate.sh (card PS-402).
# Run: bash tools/dev/mutate-selftest.sh   (also inside ./dev: it needs no docker)
#
# mutate.sh is driven through MUTATE_DOCKER, a fake docker that keeps volumes
# and containers as files in a state directory and logs every call. The same
# assertions then run against planted-bug copies of mutate.sh (cleanup trap
# skipped, volume removal skipped, a volume that is not ours adopted, a failed
# patch ignored, the free-disk check skipped, the copy not restored between
# patches, surviving mutants reported as a pass); each copy must be caught, or
# the assertions prove nothing.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
work=$(cd "$(mktemp -d)" && pwd -P)
trap 'rm -rf "$work"' EXIT

# --- fake docker ---------------------------------------------------------------
# State: $FAKE_STATE/volumes/<name>, $FAKE_STATE/containers/<name>, log in
# $FAKE_STATE/log. Knobs: FAKE_PATCH_EXIT, FAKE_RUN_EXIT, FAKE_RUN_LEAK=1 (the run
# container is left behind, as when the client is interrupted); FAKE_PATCH_EXITS
# and FAKE_RUN_EXITS, space-separated lists used one per call (several patches);
# FAKE_DF_AVAIL_KIB and FAKE_DU_KIB (what the fake df and du report, default 100
# GiB free and 1 GiB used) or FAKE_DF_TEXT and FAKE_DU_TEXT (the whole output);
# FAKE_DF_EXIT and FAKE_DU_EXIT (the measuring container fails) and
# FAKE_LEAK_SUFFIX=df|du (that container is left behind, as when interrupted);
# FAKE_CHECK_EXIT (the patch pre-check container's code) or FAKE_CHECK_TREE (a host
# directory: the pre-check script then runs for real, with the host's patch, in
# that directory, the mounted patch files mapped to their host paths);
# FAKE_HOLD_RUN and FAKE_HOLD_CLONE (a file name: the run or clone container
# stays "running" until that file exists, which is how runs overlap).
cat >"$work/fake-docker" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
state=$FAKE_STATE
echo "$*" >>"$state/log"
case "$1 ${2:-}" in
  "volume ls")
    filter=""
    for arg in "$@"; do case "$arg" in name=*) filter=${arg#name=} ;; esac; done
    for f in "$state"/volumes/*; do
      [ -e "$f" ] || continue
      [ "$(basename "$f")" = "$filter" ] && basename "$f"
    done
    exit 0 ;;
  "volume create")
    for last; do :; done
    : >"$state/volumes/$last"; echo "$last"; exit 0 ;;
  "volume rm")
    # A volume is in use while a container that mounts it exists (other runs' containers do not count).
    for f in "$state"/containers/*; do
      [ -e "$f" ] || continue
      if grep -qF -- "-v $3:" "$f"; then echo "volume $3 in use" >&2; exit 1; fi
    done
    [ -e "$state/volumes/$3" ] || { echo "no such volume $3" >&2; exit 1; }
    rm "$state/volumes/$3"; echo "$3"; exit 0 ;;
esac
case "$1" in
  ps)
    name=""
    for arg in "$@"; do case "$arg" in name=*) name=${arg#name=}; name=${name#^}; name=${name%\$} ;; esac; done
    [ -e "$state/containers/$name" ] && echo "id-$name"
    exit 0 ;;
  rm)
    rm -f "$state/containers/$3"; echo "$3"; exit 0 ;;
  run)
    name=""
    prev=""
    for arg in "$@"; do
      [ "$prev" = "--name" ] && name=$arg
      # Docker would create a missing volume silently; the helper must create its own first.
      case "$prev $arg" in "-v pigeon-t-"*) vol=${arg%%:*}
        [ -e "$state/volumes/$vol" ] || { echo "fake: volume $vol was never created" >&2; exit 125; } ;; esac
      prev=$arg
    done
    printf '%s\n' "$*" >"$state/containers/$name"
    # FAKE_RUN_HOOK: a command run while the run container "executes" (edits the helper).
    case "$name" in *-run) if [ -n "${FAKE_RUN_HOOK:-}" ]; then eval "$FAKE_RUN_HOOK"; fi ;; esac
    code=0
    hold=""
    case "$name" in *-run) hold=${FAKE_HOLD_RUN:-} ;; *-clone) hold=${FAKE_HOLD_CLONE:-} ;; esac
    if [ -n "$hold" ]; then until [ -e "$hold" ]; do sleep 0.1; done; fi
    # nth_exit <list> <default> <counter>: the next entry of a space-separated list.
    nth_exit() {
      local count=0 entry
      [ -e "$state/$3" ] && count=$(cat "$state/$3")
      echo $((count + 1)) >"$state/$3"
      [ -n "$1" ] || { echo "$2"; return; }
      # shellcheck disable=SC2086 # splitting the list is the point
      set -- $1
      shift "$count"
      echo "${1:-0}"
    }
    case "$name" in
      *-patch) code=$(nth_exit "${FAKE_PATCH_EXITS:-}" "${FAKE_PATCH_EXIT:-0}" patch-count) ;;
      *-run) code=$(nth_exit "${FAKE_RUN_EXITS:-}" "${FAKE_RUN_EXIT:-0}" run-count) ;;
      *-build) code=${FAKE_BUILD_EXIT:-0} ;;
      *-check)
        code=${FAKE_CHECK_EXIT:-0}
        if [ -n "${FAKE_CHECK_TREE:-}" ]; then
          from_paths=() to_paths=() script="" rest=() prev="" seen_script=0
          for arg in "$@"; do
            case "$prev $arg" in
              "-v "*:/mutate/check-*:ro)
                from_paths+=("/mutate/${arg#*:/mutate/}"); to_paths+=("${arg%%:/mutate/*}") ;;
            esac
            if [ "$seen_script" = 1 ]; then script=$arg; seen_script=2
            elif [ "$seen_script" = 2 ]; then seen_script=3  # the "sh" that names $0
            elif [ "$seen_script" = 3 ]; then rest+=("$arg")
            elif [ "$arg" = "-c" ]; then seen_script=1; fi
            prev=$arg
          done
          mapped=()
          for arg in ${rest[@]+"${rest[@]}"}; do
            for i in "${!from_paths[@]}"; do
              if [ "$arg" = "${from_paths[$i]%:ro}" ]; then arg=${to_paths[$i]}; fi
            done
            mapped+=("$arg")
          done
          code=0
          (cd "$FAKE_CHECK_TREE" && sh -c "$script" sh ${mapped[@]+"${mapped[@]}"}) || code=$?
        fi ;;
      *-df)
        code=${FAKE_DF_EXIT:-0}
        if [ -n "${FAKE_DF_TEXT+x}" ]; then printf '%s\n' "$FAKE_DF_TEXT"; else
          printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 83886080 1000 %s 1%% /t\n' "${FAKE_DF_AVAIL_KIB:-104857600}"
        fi ;;
      *-du)
        code=${FAKE_DU_EXIT:-0}
        if [ -n "${FAKE_DU_TEXT+x}" ]; then printf '%s\n' "$FAKE_DU_TEXT"; else
          printf '%s\t/a\n' "${FAKE_DU_KIB:-1048576}"
        fi ;;
    esac
    leak=0
    [ "${FAKE_RUN_LEAK:-0}" = 1 ] && [ "${name##*-}" = run ] && leak=1
    [ "${FAKE_LEAK_SUFFIX:-}" = "${name##*-}" ] && leak=1
    if [ "$leak" = 0 ]; then rm -f "$state/containers/$name"; fi
    exit "$code" ;;
esac
echo "fake docker: unsupported call: $*" >&2
exit 99
FAKE
chmod +x "$work/fake-docker"

echo '# mutant' >"$work/mutant.py"
echo 'diff' >"$work/mutant.diff"
# A tree and three patches for the pre-check, which runs for real (the host's patch) through
# FAKE_CHECK_TREE: good applies; fuzzy applies only with fuzz (its last context line is wrong);
# stale removes a line the tree does not have.
mkdir "$work/checktree"
printf 'a\nb\nc\nd\ne\nf\ng\nh\n' >"$work/checktree/f.txt"
cat >"$work/good.diff" <<'DIFF'
--- a/f.txt
+++ b/f.txt
@@ -2,7 +2,7 @@
 b
 c
 d
-e
+E
 f
 g
 h
DIFF
sed 's/^ h$/ ZZ/' "$work/good.diff" >"$work/fuzzy.diff"
sed 's/^-e$/-X/' "$work/good.diff" >"$work/stale.diff"
# mutate.sh sources disk-guard.sh from its own directory; planted copies live in $work.
cp "$here/disk-guard.sh" "$work/disk-guard.sh"
cp "$here/mutate-reset.sh" "$work/mutate-reset.sh"
cp "$here/mutate-compare.sh" "$work/mutate-compare.sh"
mkdir "$work/tmp" # TMPDIR of the helper runs: the self-copy directory must not outlive a run
mkdir "$work/locks" # MUTATE_LOCK_DIR of the helper runs: no run slot may outlive a run

readonly GIB=1048576 # KiB per GiB

# new_state: fresh fake-docker state with the volume to clone present.
new_state() {
  state="$work/state-$1"
  mkdir -p "$state/volumes" "$state/containers"
  : >"$state/log"
  : >"$state/volumes/pigeon-target-src"
  echo "$state"
}

# run_helper <script> <state> [env assignments...] -- <helper args...>
# Sets $code and $err_text.
run_helper() {
  local script=$1 st=$2; shift 2
  local envs=()
  while [ "$1" != "--" ]; do envs+=("$1"); shift; done
  shift
  code=0
  env FAKE_STATE="$st" MUTATE_DOCKER="$work/fake-docker" MUTATE_IMAGE=pigeon-dev:test TMPDIR="$work/tmp" \
    MUTATE_LOCK_DIR="$work/locks" MUTATE_LOCK_POLL_SECS=0.2 \
    ${envs[@]+"${envs[@]}"} bash "$script" "$@" >"$work/out" 2>"$work/err" || code=$?
  err_text=$(cat "$work/err")
}

fail() { echo "FAIL ($label): $*"; echo "--- stderr"; cat "$work/err"; return 1; }

expect_code() { [ "$code" = "$1" ] || fail "exit $code, wanted $1"; }
expect_clean() { # no volume of the helper and no container is left
  local left
  left=""
  for f in "$state"/volumes/*; do
    [ -e "$f" ] || continue
    [ "$(basename "$f")" = pigeon-target-src ] || left="$left $(basename "$f")"
  done
  [ -z "$left" ] || fail "volumes left behind: $left"
  [ -z "$(ls "$work/tmp")" ] || fail "self-copy directory left behind: $(ls "$work/tmp")"
  [ -z "$(ls "$work/locks")" ] || fail "run slot left behind: $(ls "$work/locks")"
  [ -z "$(ls "$state/containers")" ] || fail "containers left behind: $(ls "$state/containers")"
}
expect_err() { grep -qF -- "$1" <<<"$err_text" || fail "stderr lacks '$1'"; }
expect_log() { grep -qF -- "$1" "$state/log" || fail "docker log lacks '$1'"; }
expect_no_log() { if grep -qF -- "$1" "$state/log"; then fail "docker log has '$1'"; fi; }

# assert_helper <script>: 0 when every behaviour holds for that copy of the helper.
assert_helper() {
  local script=$1 st

  label=success
  st=$(new_state ok); state=$st
  run_helper "$script" "$st" -- --prefix t --volume pigeon-target-src --patch "$work/mutant.py" -- cargo test || return 1
  expect_code 0 && expect_clean || return 1
  expect_log ":/orig:ro" && expect_log "pigeon-target-src:/a:ro" || return 1
  expect_log "pigeon-t-src:/w" && expect_log "pigeon-t-target:/target" || return 1
  # The patch container sees the comparison script; the check never reads the live repo.
  expect_log "mutate-compare.sh:/mutate/compare.sh:ro" || return 1
  expect_log "CARGO_TARGET_DIR=/target" && expect_log "pigeon-dev:test cargo test" || return 1
  # PS-1126: the node the tests start is built first, by `just node-prebuild` in a container of
  # its own, and the run is told where it is.
  expect_log "pigeon-dev:test just node-prebuild" && expect_log "PIGEON_NODE_BIN=/target/prebuilt/pigeon-node" || return 1
  expect_err "command exit=0" || return 1
  expect_log "--entrypoint df" && expect_log "--entrypoint du" || return 1
  # The shared target volume is only ever read.
  expect_no_log "volume rm pigeon-target-src" || return 1
  [ -e "$st/volumes/pigeon-target-src" ] || fail "the named volume was removed" || return 1

  label=diff-patch
  st=$(new_state diff); state=$st
  run_helper "$script" "$st" -- --prefix t --volume pigeon-target-src --patch "$work/mutant.diff" -- true || return 1
  expect_code 0 && expect_clean && expect_log "patch-1:ro" || return 1

  label=command-fails
  st=$(new_state cmdfail); state=$st
  run_helper "$script" "$st" FAKE_RUN_EXIT=7 -- --prefix t --volume pigeon-target-src -- cargo test || return 1
  expect_code 7 && expect_clean && expect_err "command exit=7" || return 1

  label=a-node-that-does-not-build-stops-the-command
  st=$(new_state nodered); state=$st
  run_helper "$script" "$st" FAKE_BUILD_EXIT=5 -- --prefix t --volume pigeon-target-src -- cargo test || return 1
  expect_code 5 && expect_clean && expect_err "pigeon-node did not build" && expect_no_log "--name pigeon-t-run" || return 1

  label=patch-fails
  st=$(new_state patchfail); state=$st
  run_helper "$script" "$st" FAKE_PATCH_EXIT=1 -- --prefix t --volume pigeon-target-src --patch "$work/mutant.diff" -- cargo test || return 1
  expect_code 70 && expect_clean && expect_err "did not apply" && expect_no_log "--name pigeon-t-run" || return 1

  label=interrupted-run-container
  st=$(new_state leak); state=$st
  run_helper "$script" "$st" FAKE_RUN_EXIT=3 FAKE_RUN_LEAK=1 -- --prefix t --volume pigeon-target-src -- cargo test || return 1
  expect_code 3 && expect_clean || return 1

  label=refuses-existing-volume
  st=$(new_state taken); state=$st
  : >"$st/volumes/pigeon-t-src"
  run_helper "$script" "$st" -- --prefix t --volume pigeon-target-src -- cargo test || return 1
  expect_code 71 && expect_err "already exists" || return 1
  [ -e "$st/volumes/pigeon-t-src" ] || fail "a volume that was not ours was removed" || return 1
  expect_no_log "--name pigeon-t-run" || return 1

  label=refuses-existing-container
  for taken in copy check clone patch run; do
    st=$(new_state "takenc-$taken"); state=$st
    : >"$st/containers/pigeon-t-$taken"
    run_helper "$script" "$st" -- --prefix t --volume pigeon-target-src --patch "$work/mutant.py" -- cargo test || return 1
    expect_code 71 && expect_err "container pigeon-t-$taken already exists" || return 1
    [ -e "$st/containers/pigeon-t-$taken" ] || fail "a container that was not ours was removed" || return 1
    expect_no_log "volume create" && expect_no_log "rm -f" || return 1
  done

  label=missing-source-volume
  st=$(new_state nosrc); state=$st
  rm "$st/volumes/pigeon-target-src"
  run_helper "$script" "$st" -- --prefix t --volume pigeon-target-src -- cargo test || return 1
  expect_code 71 && expect_err "does not exist" && expect_no_log "volume create" || return 1

  label=usage
  st=$(new_state usage); state=$st
  run_helper "$script" "$st" -- --prefix t --volume pigeon-target-src || return 1
  expect_code 2 && expect_err "no command" || return 1
  run_helper "$script" "$st" -- --volume pigeon-target-src -- true || return 1
  expect_code 2 && expect_err "--prefix is required" || return 1
  run_helper "$script" "$st" -- --prefix 'Bad_Prefix' -- true || return 1
  expect_code 2 || return 1
  run_helper "$script" "$st" -- --prefix t --patch "$work/missing.py" -- true || return 1
  expect_code 2 && expect_err "not a file" || return 1
  [ ! -s "$st/log" ] || fail "docker was called for a usage error" || return 1

  label=disk-refuses-when-the-clone-would-leave-too-little
  # 12 GiB free, clone 5 GiB: 7 GiB would remain, under the default 10.
  st=$(new_state diskfull); state=$st
  run_helper "$script" "$st" FAKE_DF_AVAIL_KIB=$((12 * GIB)) FAKE_DU_KIB=$((5 * GIB)) -- --prefix t --volume pigeon-target-src -- cargo test || return 1
  expect_code 71 && expect_err "refusing to clone pigeon-target-src" && expect_err "clone size 5 GiB, free now 12 GiB" || return 1
  expect_no_log "volume create" && expect_no_log "--name pigeon-t-copy" && expect_no_log "--name pigeon-t-run" && expect_clean || return 1
  # One KiB under the line is refused, exactly on the line is allowed.
  run_helper "$script" "$st" FAKE_DF_AVAIL_KIB=$((15 * GIB - 1)) FAKE_DU_KIB=$((5 * GIB)) -- --prefix t --volume pigeon-target-src -- cargo test || return 1
  expect_code 71 || return 1
  st=$(new_state diskedge); state=$st
  run_helper "$script" "$st" FAKE_DF_AVAIL_KIB=$((15 * GIB)) FAKE_DU_KIB=$((5 * GIB)) -- --prefix t --volume pigeon-target-src -- cargo test || return 1
  expect_code 0 && expect_clean || return 1

  label=disk-threshold-follows-dev-min-free-gb
  st=$(new_state diskmin); state=$st
  run_helper "$script" "$st" DEV_MIN_FREE_GB=96 FAKE_DF_AVAIL_KIB=$((100 * GIB)) FAKE_DU_KIB=$((5 * GIB)) -- --prefix t --volume pigeon-target-src -- cargo test || return 1
  expect_code 71 && expect_err "at least 96 GiB must remain" || return 1
  run_helper "$script" "$st" DEV_MIN_FREE_GB=95 FAKE_DF_AVAIL_KIB=$((100 * GIB)) FAKE_DU_KIB=$((5 * GIB)) -- --prefix t --volume pigeon-target-src -- cargo test || return 1
  expect_code 0 || return 1

  label=disk-check-off
  st=$(new_state diskoff); state=$st
  run_helper "$script" "$st" DEV_MIN_FREE_GB=0 FAKE_DF_AVAIL_KIB=1 -- --prefix t --volume pigeon-target-src -- cargo test || return 1
  expect_code 0 && expect_err "disk check is off" && expect_no_log "--entrypoint df" && expect_no_log "--entrypoint du" || return 1

  label=disk-readings-that-cannot-be-parsed
  st=$(new_state diskgarbled); state=$st
  run_helper "$script" "$st" FAKE_DF_TEXT=nonsense -- --prefix t --volume pigeon-target-src -- cargo test || return 1
  expect_code 71 && expect_err "could not read the free Docker disk" && expect_no_log "volume create" || return 1
  run_helper "$script" "$st" FAKE_DU_TEXT='lots /a' -- --prefix t --volume pigeon-target-src -- cargo test || return 1
  expect_code 71 && expect_err "is not a number" && expect_no_log "volume create" || return 1
  run_helper "$script" "$st" FAKE_DU_TEXT= -- --prefix t --volume pigeon-target-src -- cargo test || return 1
  expect_code 71 && expect_err "expected one line" && expect_no_log "volume create" || return 1
  run_helper "$script" "$st" DEV_MIN_FREE_GB=ten -- --prefix t --volume pigeon-target-src -- cargo test || return 1
  expect_code 2 && expect_err "whole number of GiB" && expect_no_log "volume create" || return 1

  label=measuring-containers-are-cleaned-up
  # The measuring container is interrupted or fails and is left behind: the trap must remove it.
  for suffix in df du; do
    st=$(new_state "leak-$suffix"); state=$st
    suffix_upper=$(echo "$suffix" | tr '[:lower:]' '[:upper:]')
    run_helper "$script" "$st" "FAKE_${suffix_upper}_EXIT=3" FAKE_LEAK_SUFFIX=$suffix -- --prefix t --volume pigeon-target-src -- cargo test || return 1
    expect_code 71 && expect_clean && expect_no_log "volume create" || return 1
    expect_log "rm -f pigeon-t-$suffix" || return 1
  done

  label=single-patch-keeps-the-command-exit-code
  st=$(new_state onepatch); state=$st
  run_helper "$script" "$st" FAKE_RUN_EXIT=7 -- --prefix t --volume pigeon-target-src --patch "$work/mutant.py" -- cargo test || return 1
  expect_code 7 && expect_clean && expect_no_log "--name pigeon-t-reset" || return 1

  label=several-patches-share-one-clone
  st=$(new_state several); state=$st
  run_helper "$script" "$st" FAKE_RUN_EXITS="1 101" -- --prefix t --volume pigeon-target-src --patch "$work/mutant.py" --patch "$work/mutant.diff" -- cargo test || return 1
  expect_code 0 && expect_clean || return 1
  expect_err "mutant.py" && expect_err "exit=1 " && expect_err "exit=101" && expect_err "all 2 mutants killed" || return 1
  # One clone, the copy restored between the two mutants, never before the first.
  local sequence
  sequence=$(grep -o -- '--name pigeon-t-[a-z]*' "$st/log" | sed 's/--name pigeon-t-//' | tr '\n' ' ')
  [ "$sequence" = "df du copy check clone patch build run reset patch build run " ] || fail "container order was '$sequence'" || return 1
  expect_log "patch-1:ro" && expect_log "mutate-reset.sh:/mutate/reset.sh:ro" || return 1
  # Neither the copy nor the restore may write to the repo mount; no snapshot volume without the option.
  expect_no_log ":/orig -v" && expect_no_log "pigeon-t-snap" || return 1

  label=a-surviving-mutant-fails-the-run
  st=$(new_state survivor); state=$st
  run_helper "$script" "$st" FAKE_RUN_EXITS="1 0" -- --prefix t --volume pigeon-target-src --patch "$work/mutant.py" --patch "$work/mutant.diff" -- cargo test || return 1
  expect_code 73 && expect_clean && expect_err "SURVIVED" && expect_err "1 of 2 mutants survived" || return 1
  run_helper "$script" "$st" FAKE_RUN_EXITS="0 0" -- --prefix t --volume pigeon-target-src --patch "$work/mutant.py" --patch "$work/mutant.diff" -- cargo test || return 1
  expect_code 73 && expect_err "2 of 2 mutants survived" || return 1

  label=second-patch-fails-to-apply
  st=$(new_state patch2); state=$st
  run_helper "$script" "$st" FAKE_PATCH_EXITS="0 1" -- --prefix t --volume pigeon-target-src --patch "$work/mutant.py" --patch "$work/mutant.diff" -- cargo test || return 1
  expect_code 70 && expect_clean && expect_err "did not apply" || return 1
  sequence=$(grep -o -- '--name pigeon-t-[a-z]*' "$st/log" | sed 's/--name pigeon-t-//' | tr '\n' ' ')
  [ "$sequence" = "df du copy check clone patch build run reset patch " ] || fail "container order was '$sequence'" || return 1

  label=snapshot-freezes-the-tree-the-restore-copies-from
  # PS-713: with --snapshot the live repo is read once (into pigeon-t-snap); the
  # restore between mutants reads the snapshot, never the repo.
  st=$(new_state snapshot); state=$st
  run_helper "$script" "$st" FAKE_RUN_EXITS="1 101" -- --prefix t --volume pigeon-target-src --snapshot --patch "$work/mutant.py" --patch "$work/mutant.diff" -- cargo test || return 1
  expect_code 0 && expect_clean && expect_err "all 2 mutants killed" || return 1
  expect_log "pigeon-t-snap:/snap" && expect_log "pigeon-t-snap:/orig:ro" && expect_no_log ":/orig -v" || return 1
  [ "$(grep -c -- 'pigeon-t-snap:/orig:ro' "$st/log")" = 1 ] || fail "the restore does not read the snapshot exactly once" || return 1
  sequence=$(grep -o -- '--name pigeon-t-[a-z]*' "$st/log" | sed 's/--name pigeon-t-//' | tr '\n' ' ')
  [ "$sequence" = "df du copy check clone patch build run reset patch build run " ] || fail "container order was '$sequence'" || return 1

  label=baseline-runs-the-unmutated-copy-first
  st=$(new_state baseline); state=$st
  run_helper "$script" "$st" FAKE_RUN_EXITS="0 1 101" -- --prefix t --volume pigeon-target-src --baseline --patch "$work/mutant.py" --patch "$work/mutant.diff" -- cargo test || return 1
  expect_code 0 && expect_clean && expect_err "baseline" && expect_err "all 2 mutants killed" || return 1
  expect_log "pigeon-t-snap:/orig:ro" || fail "--baseline did not imply --snapshot" || return 1
  sequence=$(grep -o -- '--name pigeon-t-[a-z]*' "$st/log" | sed 's/--name pigeon-t-//' | tr '\n' ' ')
  # The baseline run writes into the copy: it is restored (from the snapshot) before mutant 1 as well.
  [ "$sequence" = "df du copy check clone build run reset patch build run reset patch build run " ] || fail "container order was '$sequence'" || return 1
  [ "$(grep -c -- 'pigeon-t-snap:/orig:ro' "$st/log")" = 2 ] || fail "the restore does not read the snapshot once per mutant" || return 1

  label=a-red-baseline-stops-before-any-patch
  st=$(new_state baselinered); state=$st
  run_helper "$script" "$st" FAKE_RUN_EXITS="101" -- --prefix t --volume pigeon-target-src --baseline --patch "$work/mutant.py" -- cargo test || return 1
  expect_code 74 && expect_clean && expect_err "unmutated copy fails" && expect_err "exit 101" && expect_no_log "--name pigeon-t-patch" || return 1

  label=baseline-needs-a-patch
  st=$(new_state baselinenopatch); state=$st
  run_helper "$script" "$st" -- --prefix t --volume pigeon-target-src --baseline -- cargo test || return 1
  expect_code 2 && expect_err "--baseline needs at least one --patch" || return 1
  [ ! -s "$st/log" ] || fail "docker was called for a usage error" || return 1

  label=refuses-existing-snapshot-volume
  st=$(new_state snaptaken); state=$st
  : >"$st/volumes/pigeon-t-snap"
  run_helper "$script" "$st" -- --prefix t --volume pigeon-target-src --snapshot --patch "$work/mutant.py" -- cargo test || return 1
  expect_code 71 && expect_err "already exists" && [ -e "$st/volumes/pigeon-t-snap" ] || fail "a snapshot volume that was not ours was removed" || return 1

  label=editing-the-helper-during-a-run-is-safe
  # The original script and its siblings are rewritten while the command runs;
  # the run keeps going from its private copy.
  mkdir -p "$work/live"
  cp "$script" "$work/live/mutate.sh"
  cp "$work/disk-guard.sh" "$work/mutate-reset.sh" "$work/mutate-compare.sh" "$work/live/"
  st=$(new_state selfcopy); state=$st
  run_helper "$work/live/mutate.sh" "$st" FAKE_RUN_EXIT=7 \
    "FAKE_RUN_HOOK=: >$work/live/mutate.sh; echo broken >$work/live/mutate-reset.sh; echo broken >$work/live/disk-guard.sh" \
    -- --prefix t --volume pigeon-target-src --patch "$work/mutant.py" --patch "$work/mutant.diff" -- cargo test || return 1
  expect_code 0 && expect_clean && expect_err "command exit=7" && expect_err "all 2 mutants killed" || return 1
  expect_no_log "$work/live/mutate-reset.sh" && expect_no_log "$work/live/mutate-compare.sh" || return 1

  label=foreign-self-copy-directory-is-refused-and-kept
  # A stale MUTATE_SELF_DIR that merely has the right name must not be trusted or removed.
  st=$(new_state selfforeign); state=$st
  mkdir -p "$work/tmp/mutate-self.foreign"; echo precious >"$work/tmp/mutate-self.foreign/keep"
  run_helper "$script" "$st" MUTATE_SELF_DIR="$work/tmp/mutate-self.foreign" MUTATE_REPO_ROOT="$work" -- --prefix t -- true || return 1
  expect_code 2 && expect_err "was not made by this run" || return 1
  [ -e "$work/tmp/mutate-self.foreign/keep" ] || fail "a directory that was not ours was removed" || return 1
  echo "$$" >"$work/tmp/mutate-self.foreign/owner"
  run_helper "$script" "$st" MUTATE_SELF_DIR="$work/tmp/mutate-self.foreign" MUTATE_REPO_ROOT="$work" -- --prefix t -- true || return 1
  expect_code 2 && [ -e "$work/tmp/mutate-self.foreign/keep" ] || fail "a directory with another process id was trusted" || return 1
  rm -rf "$work/tmp/mutate-self.foreign"

  label=failing-exec-removes-the-self-copy-directory
  # Only mktemp, cp, dirname and rm are on PATH, so the first stage cannot start bash.
  rm -rf "$work/nobash"; mkdir "$work/nobash"
  for tool in mktemp cp dirname rm; do ln -s "$(command -v "$tool")" "$work/nobash/$tool"; done
  st=$(new_state noexec); state=$st
  code=0
  env PATH="$work/nobash" TMPDIR="$work/tmp" "$(command -v bash)" "$script" --prefix t -- true >"$work/out" 2>"$work/err" || code=$?
  err_text=$(cat "$work/err")
  expect_code 71 && expect_err "could not start the copy" || return 1
  [ -z "$(ls "$work/tmp")" ] || fail "a failed exec left the self-copy directory: $(ls "$work/tmp")" || return 1

  label=self-copy-directory-removed-on-every-exit
  st=$(new_state selfcopy2); state=$st
  run_helper "$script" "$st" -- --prefix t --dry-run -- true || return 1
  expect_code 0 && expect_clean || return 1
  run_helper "$script" "$st" -- --volume pigeon-target-src -- true || return 1
  expect_code 2 && [ -z "$(ls "$work/tmp")" ] || fail "usage error left the self-copy directory" || return 1
  run_helper "$script" "$st" -- --help || return 1
  expect_code 0 && [ -z "$(ls "$work/tmp")" ] || fail "--help left the self-copy directory" || return 1

  label=dry-run-with-several-patches
  st=$(new_state drymany); state=$st
  run_helper "$script" "$st" -- --prefix t --dry-run --patch "$work/mutant.py" --patch "$work/mutant.diff" -- cargo test || return 1
  expect_code 0 && expect_err "+ docker run" || return 1
  [ ! -s "$st/log" ] || fail "dry-run called docker" || return 1

  label=dry-run
  st=$(new_state dry); state=$st
  run_helper "$script" "$st" -- --prefix t --dry-run --patch "$work/mutant.py" -- cargo test || return 1
  expect_code 0 && expect_err "+ docker run" && expect_err "CARGO_TARGET_DIR=/target" || return 1
  [ ! -s "$st/log" ] || fail "dry-run called docker" || return 1

  label=the-precheck-accepts-a-patch-that-applies-and-writes-nothing
  st=$(new_state precheck-good); state=$st
  run_helper "$script" "$st" FAKE_CHECK_TREE="$work/checktree" -- --prefix t --volume pigeon-target-src --patch "$work/good.diff" -- cargo test || return 1
  expect_code 0 && expect_clean && expect_err "checking that 1 patch(es) apply to the copy without fuzz" || return 1
  expect_log "pigeon-t-src:/w:ro" || fail "the pre-check may write the copy" || return 1
  [ "$(ls -A "$work/checktree")" = f.txt ] && [ "$(sed -n 5p "$work/checktree/f.txt")" = e ] || fail "the dry run changed the tree or left a file" || return 1
  sequence=$(grep -o -- '--name pigeon-t-[a-z]*' "$st/log" | sed 's/--name pigeon-t-//' | tr '\n' ' ')
  [ "$sequence" = "df du copy check clone patch build run " ] || fail "container order was '$sequence'" || return 1

  label=a-python-patch-has-no-dry-run
  st=$(new_state precheck-py); state=$st
  run_helper "$script" "$st" FAKE_CHECK_EXIT=1 -- --prefix t --volume pigeon-target-src --patch "$work/mutant.py" -- cargo test || return 1
  expect_code 0 && expect_clean && expect_no_log "--name pigeon-t-check" || return 1

  label=a-fuzzy-patch-is-refused-before-the-clone
  st=$(new_state precheck-fuzzy); state=$st
  run_helper "$script" "$st" FAKE_CHECK_TREE="$work/checktree" -- --prefix t --volume pigeon-target-src --patch "$work/fuzzy.diff" -- cargo test || return 1
  expect_code 71 && expect_clean && expect_err "fuzzy.diff" && expect_err "does not apply without fuzz" || return 1
  expect_no_log "--name pigeon-t-clone" && expect_no_log "--name pigeon-t-patch" && expect_no_log "--name pigeon-t-run" || return 1

  label=a-stale-patch-is-refused-before-the-clone
  st=$(new_state precheck-stale); state=$st
  run_helper "$script" "$st" FAKE_CHECK_TREE="$work/checktree" -- --prefix t --volume pigeon-target-src --patch "$work/stale.diff" -- cargo test || return 1
  expect_code 71 && expect_clean && expect_err "stale.diff" || return 1
  expect_no_log "--name pigeon-t-clone" && expect_no_log "--name pigeon-t-run" || return 1

  label=every-failing-patch-is-listed-and-the-baseline-never-runs
  st=$(new_state precheck-all); state=$st
  run_helper "$script" "$st" FAKE_CHECK_TREE="$work/checktree" -- --prefix t --volume pigeon-target-src --baseline \
    --patch "$work/fuzzy.diff" --patch "$work/good.diff" --patch "$work/stale.diff" -- cargo test || return 1
  expect_code 71 && expect_clean && expect_err "fuzz, stale hunk or already applied): fuzzy.diff" && expect_err "already applied): stale.diff" || return 1
  if grep -qF "already applied): good.diff" <<<"$err_text"; then fail "a patch that applies was listed as failing" || return 1; fi
  expect_no_log "--name pigeon-t-run" || return 1

  assert_locking "$script" || return 1
}


# --- run slots and clone lock (PS-789) -----------------------------------------------
# Background runs for the locking cases: output in $work/bg-<tag>.out and .err, pid in bg_pid.
start_bg() { # start_bg <tag> <script> <state> [env assignments...] -- <helper args...>
  local tag=$1 script=$2 st=$3; shift 3
  local envs=()
  while [ "$1" != "--" ]; do envs+=("$1"); shift; done
  shift
  env FAKE_STATE="$st" MUTATE_DOCKER="$work/fake-docker" MUTATE_IMAGE=pigeon-dev:test TMPDIR="$work/tmp" \
    MUTATE_LOCK_DIR="$work/locks" MUTATE_LOCK_POLL_SECS=0.2 \
    ${envs[@]+"${envs[@]}"} bash "$script" "$@" >"$work/bg-$tag.out" 2>"$work/bg-$tag.err" &
  bg_pid=$!
}
wait_for_file() { # up to 20 s
  local tries=0
  until [ -e "$1" ]; do tries=$((tries + 1)); [ "$tries" -lt 200 ] || return 1; sleep 0.1; done
}
wait_for_text() { # wait_for_text <file> <text>: up to 20 s
  local tries=0
  until grep -qF -- "$2" "$1"; do tries=$((tries + 1)); [ "$tries" -lt 200 ] || return 1; sleep 0.1; done
}
wait_code() { code=0; wait "$1" || code=$?; }

assert_locking() {
  local script=$1 status=0
  rm -f "$work/hold-run" "$work/hold-clone"
  locking_cases "$script" || status=$?
  # Whatever happened, let every held fake container finish.
  : >"$work/hold-run"; : >"$work/hold-clone"
  wait
  return "$status"
}

locking_cases() {
  local script=$1 pid_a pid_b pid_c me stale_pid
  me="$$:$(ps -o lstart= -p "$$")"

  label=a-third-run-is-refused-while-two-hold-the-slots
  st=$(new_state slots); state=$st
  start_bg a "$script" "$st" FAKE_HOLD_RUN="$work/hold-run" -- --prefix a --volume pigeon-target-src -- cargo test; pid_a=$bg_pid
  start_bg b "$script" "$st" FAKE_HOLD_RUN="$work/hold-run" -- --prefix b --volume pigeon-target-src -- cargo test; pid_b=$bg_pid
  wait_for_file "$st/containers/pigeon-a-run" && wait_for_file "$st/containers/pigeon-b-run" || fail "the first two runs did not both reach their command" || return 1
  run_helper "$script" "$st" -- --prefix c --volume pigeon-target-src --no-wait -- cargo test || return 1
  expect_code 75 && expect_err "all 2 slots are held by" && expect_err "pid $pid_a" && expect_err "pid $pid_b" || return 1
  expect_no_log "--name pigeon-c-" || return 1

  label=a-third-run-waits-and-starts-when-a-slot-frees
  start_bg c "$script" "$st" -- --prefix c --volume pigeon-target-src -- cargo test; pid_c=$bg_pid
  wait_for_text "$work/bg-c.err" "waiting for one to finish" || fail "the third run did not say it waits" || return 1
  sleep 1
  expect_no_log "--name pigeon-c-" || return 1
  kill -0 "$pid_c" || fail "the waiting run is gone" || return 1
  : >"$work/hold-run"
  wait_code "$pid_a"; expect_code 0 || return 1
  wait_code "$pid_b"; expect_code 0 || return 1
  wait_code "$pid_c"; expect_code 0 || return 1
  expect_log "--name pigeon-c-run" && expect_clean || return 1

  label=the-second-run-measures-the-disk-after-the-first-clone
  st=$(new_state clonelock); state=$st
  start_bg a "$script" "$st" FAKE_HOLD_CLONE="$work/hold-clone" -- --prefix a --volume pigeon-target-src -- cargo test; pid_a=$bg_pid
  wait_for_file "$st/containers/pigeon-a-clone" || fail "the first run did not reach its clone" || return 1
  start_bg b "$script" "$st" -- --prefix b --volume pigeon-target-src -- cargo test; pid_b=$bg_pid
  wait_for_text "$work/bg-b.err" "waiting for another run to finish its clone" || fail "the second run did not wait for the clone lock" || return 1
  sleep 1
  expect_no_log "--name pigeon-b-df" || return 1
  : >"$work/hold-clone"
  wait_code "$pid_a"; expect_code 0 || return 1
  wait_code "$pid_b"; expect_code 0 || return 1
  expect_log "--name pigeon-b-df" && expect_clean || return 1

  label=a-terminated-run-frees-its-slots
  st=$(new_state killed); state=$st
  rm -f "$work/hold-run"
  start_bg a "$script" "$st" FAKE_HOLD_RUN="$work/hold-run" -- --prefix a --volume pigeon-target-src -- cargo test; pid_a=$bg_pid
  wait_for_file "$st/containers/pigeon-a-run" || fail "the run did not reach its command" || return 1
  kill -TERM "$pid_a"
  wait_code "$pid_a"; expect_code 143 && expect_clean || return 1
  : >"$work/hold-run"

  label=a-dead-owner-does-not-keep-its-slots
  st=$(new_state deadowner); state=$st
  true & stale_pid=$!
  wait "$stale_pid"
  ln -s "$stale_pid:Thu Jan  1 00:00:00 1970" "$work/locks/mutate-run-1"
  ln -s "$stale_pid:Thu Jan  1 00:00:00 1970" "$work/locks/mutate-run-2"
  ln -s "$stale_pid:Thu Jan  1 00:00:00 1970" "$work/locks/mutate-clone-1"
  run_helper "$script" "$st" -- --prefix t --volume pigeon-target-src --no-wait -- cargo test || return 1
  expect_code 0 && expect_clean || return 1

  label=a-recycled-pid-does-not-keep-its-slot
  st=$(new_state recycled); state=$st
  ln -s "$me" "$work/locks/mutate-run-1"
  ln -s "$$:Thu Jan  1 00:00:00 1970" "$work/locks/mutate-run-2"
  run_helper "$script" "$st" -- --prefix t --volume pigeon-target-src --no-wait -- cargo test || return 1
  expect_code 0 || return 1
  [ "$(readlink "$work/locks/mutate-run-1")" = "$me" ] || fail "a live owner lost its slot" || return 1
  rm "$work/locks/mutate-run-1"
  expect_clean || return 1

  label=two-live-owners-refuse-a-run-but-not-a-dry-run
  st=$(new_state liveowners); state=$st
  ln -s "$me" "$work/locks/mutate-run-1"
  ln -s "$me" "$work/locks/mutate-run-2"
  run_helper "$script" "$st" -- --prefix t --volume pigeon-target-src --no-wait -- cargo test || return 1
  expect_code 75 && expect_err "pid $$, pid $$" && expect_no_log "--name pigeon-t-" || return 1
  run_helper "$script" "$st" -- --prefix t --volume pigeon-target-src --no-wait --dry-run -- cargo test || return 1
  expect_code 0 && expect_err "+ docker run" || return 1
  rm "$work/locks/mutate-run-1" "$work/locks/mutate-run-2"
  expect_clean || return 1
}

# --- the helper must pass; every planted-bug copy must not -------------------------
if ! out=$(assert_helper "$here/mutate.sh" 2>&1); then
  echo "selftest: the real helper FAILED"; echo "$out"; exit 1
fi
echo "ok: mutate.sh behaviours hold (success, failing command, failed patch, leaked container, taken volume or container, usage, dry-run, free-disk check, several patches)"

# --- the reset script, on temporary directories -----------------------------------
# assert_reset <script>: runs a copy of mutate-reset.sh on a mutated tree and
# requires the original tree back: edit, delete, create, rename (file and
# directory) and symlink changes, with the created and renamed files carrying
# OLD modification times (a rename keeps its mtime, so an mtime test cannot see it).
assert_reset() {
  local script=$1 root orig copy link name
  root=$(mktemp -d "$work/reset.XXXXXX")
  orig=$root/orig copy=$root/copy
  mkdir -p "$orig/src/deep" "$orig/empty-dir"
  echo one >"$orig/src/edit.rs"; echo two >"$orig/src/delete.rs"; echo three >"$orig/src/rename-me.rs"
  echo four >"$orig/src/deep/keep.rs"; echo five >"$orig/untouched.rs"
  ln -s edit.rs "$orig/src/link"; ln -s edit.rs "$orig/src/link-to-file"
  find "$orig" -exec touch -h -t 201001010000 {} +
  cp -a "$orig"/. "$copy"/
  touch -t 202001010000 "$root/marker"

  # The mutant's work. Everything created or moved keeps a 2005 or 2010 mtime.
  echo mutated >"$copy/src/edit.rs"; touch -t 202101010000 "$copy/src/edit.rs"
  rm "$copy/src/delete.rs"
  mv "$copy/src/rename-me.rs" "$copy/src/renamed.rs"
  echo created >"$copy/src/created-old.rs"; touch -t 200501010000 "$copy/src/created-old.rs"
  mv "$copy/src/deep" "$copy/src/deeper"
  ln -s edit.rs "$copy/src/extra-link"
  rm "$copy/src/link"; ln -s elsewhere "$copy/src/link"
  rm "$copy/src/link-to-file"; echo not-a-link >"$copy/src/link-to-file"
  mkdir "$copy/new-dir"; echo x >"$copy/new-dir/inner.rs"

  label=reset-script
  if ! sh "$script" "$orig" "$copy" "$root/marker" 0 0 >"$work/out" 2>"$work/err"; then
    fail "the reset script failed" || return 1
  fi
  if ! diff <(cd "$orig" && find . | sort) <(cd "$copy" && find . | sort) >"$work/out"; then
    fail "the restored tree lists differently: $(cat "$work/out")" || return 1
  fi
  diff -r "$orig" "$copy" >"$work/out" || { fail "contents differ: $(cat "$work/out")" || return 1; }
  for link in src/link src/link-to-file; do
    [ -L "$copy/$link" ] && [ "$(readlink "$copy/$link")" = "$(readlink "$orig/$link")" ] || fail "$link is not the original link" || return 1
  done
  # Restored files are newer than the originals (cargo must rebuild them); files nobody
  # touched keep their time; nothing is newer than the marker the next scan will use.
  for name in src/edit.rs src/delete.rs src/rename-me.rs src/deep/keep.rs; do
    [ "$copy/$name" -nt "$orig/$name" ] || fail "$name was not given a new modification time" || return 1
    [ ! "$copy/$name" -nt "$root/marker" ] || fail "$name is newer than the marker" || return 1
  done
  [ ! "$copy/untouched.rs" -nt "$orig/untouched.rs" ] || fail "an untouched file got a new modification time" || return 1
}

# plant_reset <name> <exact text in mutate-reset.sh> <replacement>
plant_reset() {
  local name=$1 needle=$2 replacement=$3 text planted
  text=$(cat "$here/mutate-reset.sh")
  planted=${text/"$needle"/"$replacement"}
  if [ "$planted" = "$text" ]; then
    echo "selftest: planted reset bug '$name' did not change the script (marker moved?)"; exit 1
  fi
  printf '%s\n' "$planted" >"$work/planted-reset-$name.sh"
  if assert_reset "$work/planted-reset-$name.sh" >/dev/null 2>&1; then
    echo "selftest: planted reset bug '$name' NOT caught (assertions are vacuous)"; exit 1
  fi
  echo "ok: planted bug caught: reset-$name"
}

if ! out=$(assert_reset "$here/mutate-reset.sh" 2>&1); then
  echo "selftest: the real reset script FAILED"; echo "$out"; exit 1
fi
echo "ok: mutate-reset.sh restores edit, delete, create, rename and symlink changes"
# shellcheck disable=SC2016 # the needles are literal source text of mutate-reset.sh
plant_reset reverse-scan-dropped '<"$scratch/dst-files"' '</dev/null'
# shellcheck disable=SC2016 # the needles are literal source text of mutate-reset.sh
plant_reset reverse-scan-tests-the-mtime '<"$scratch/dst-files"' '<"$scratch/changed"'
# shellcheck disable=SC2016 # the needles are literal source text of mutate-reset.sh
plant_reset restored-files-not-touched '<"$scratch/touch"' '</dev/null'
# shellcheck disable=SC2016 # the needles are literal source text of mutate-reset.sh
plant_reset stray-directories-kept '<"$scratch/dst-dirs"' '</dev/null'

# --- the patch check (mutate-compare.sh), on temporary directories -----------------
# assert_compare <script>: sources a copy of mutate-compare.sh in sh, takes the
# snapshot of a small tree, runs a mutant on it and then mutate_report_changes.
# Every file carries an OLD modification time, as after cp -a, so a time-based
# check sees nothing: only a comparison with the tree as it was can pass. A
# sibling tree "orig" stands for the live repo, which may move at any moment.
compare_case() { # compare_case <script> <expected exit> <expected text in stderr> <live before snapshot> <live after snapshot> <mutant>
  local script=$1 want=$2 text=$3 live_before=$4 live_after=$5 mutant=$6
  rm -rf "$cmp_root/orig" "$cmp_root/copy" "$cmp_root/snapshot"
  cp -a "$cmp_root/base" "$cmp_root/orig"
  cp -a "$cmp_root/base" "$cmp_root/copy"
  (cd "$cmp_root/orig" && eval "$live_before") || { fail "the live-repo setup failed: $live_before" || return 1; }
  code=0
  # The caller's variables (the patch script has kind and file) survive both calls.
  sh -c 'kind=py file=x; . "$1"; mutate_snapshot "$2" "$3" && [ "$kind$file" = pyx ]' sh "$script" "$cmp_root/copy" "$cmp_root/snapshot" \
    >"$work/out" 2>"$work/err" || code=$?
  err_text=$(cat "$work/err")
  expect_code 0 || return 1
  (cd "$cmp_root/orig" && eval "$live_after") || { fail "the live-repo move failed: $live_after" || return 1; }
  (cd "$cmp_root/copy" && eval "$mutant") || { fail "the mutant setup failed: $mutant" || return 1; }
  code=0
  sh -c 'kind=py file=x; . "$1"; mutate_report_changes "$2" "$3" || { rc=$?; [ "$kind$file" = pyx ] && exit "$rc"; exit 9; }; [ "$kind$file" = pyx ]' sh "$script" "$cmp_root/copy" "$cmp_root/snapshot" \
    >"$work/out" 2>"$work/err" || code=$?
  err_text=$(cat "$work/err")
  expect_code "$want" || return 1
  expect_err "$text" || return 1
}

assert_compare() {
  local script=$1 base
  cmp_root=$(mktemp -d "$work/compare.XXXXXX")
  base=$cmp_root/base
  mkdir -p "$base/src/deep" "$base/empty-dir" "$base/.git"
  echo one >"$base/src/edit.rs"; echo two >"$base/src/delete.rs"
  echo three >"$base/src/rename-me.rs"; echo four >"$base/src/deep/keep.rs"
  echo same >"$base/src/same-content.rs"; echo head >"$base/.git/HEAD"
  echo board >"$base/board.json"
  ln -s edit.rs "$base/src/link"; ln -s edit.rs "$base/src/link-to-file"
  find "$base" -exec touch -h -t 201001010000 {} +
  local none=':' no_op="the patch changed no file"

  # The live repo moves: the board file differs from the copy before the patch,
  # or changes between the snapshot and the report. Neither is the patch's doing.
  label=compare-live-repo-moved-before-is-a-no-op
  compare_case "$script" 1 "$no_op" 'echo moved >board.json' "$none" ':' || return 1
  label=compare-live-repo-moving-during-a-no-op-patch
  compare_case "$script" 1 "$no_op" "$none" 'echo moved >board.json; rm src/delete.rs' ':' || return 1
  label=compare-live-repo-moving-during-a-rename-only-patch
  compare_case "$script" 0 "mutated ./src/renamed.rs" "$none" 'echo moved >board.json; echo new >new-live.json' 'mv src/rename-me.rs src/renamed.rs' || return 1
  if grep -qF "board.json" <<<"$err_text" || grep -qF "new-live.json" <<<"$err_text"; then fail "the live repo's move was blamed on the patch" || return 1; fi
  label=compare-patch-edits-a-file-the-live-repo-also-moved
  compare_case "$script" 0 "mutated ./board.json" 'echo moved >board.json' "$none" 'echo patched >board.json' || return 1

  label=compare-no-op
  compare_case "$script" 1 "$no_op" "$none" "$none" ':' || return 1
  label=compare-rename-only
  compare_case "$script" 0 "mutated ./src/renamed.rs" "$none" "$none" 'mv src/rename-me.rs src/renamed.rs' || return 1
  expect_err "mutated ./src/rename-me.rs" || return 1
  label=compare-directory-rename-only
  compare_case "$script" 0 "mutated ./src/deeper/keep.rs" "$none" "$none" 'mv src/deep src/deeper' || return 1
  label=compare-delete-only
  compare_case "$script" 0 "mutated ./src/delete.rs" "$none" "$none" 'rm src/delete.rs' || return 1
  label=compare-delete-symlink-only
  compare_case "$script" 0 "mutated ./src/link" "$none" "$none" 'rm src/link' || return 1
  label=compare-symlink-replaced-by-identical-file
  compare_case "$script" 0 "mutated ./src/link-to-file" "$none" "$none" 'rm src/link-to-file; cp ../orig/src/edit.rs src/link-to-file' || return 1
  label=compare-file-replaced-by-symlink-to-identical-file
  compare_case "$script" 0 "mutated ./src/same-content.rs" "$none" "$none" 'rm src/same-content.rs; echo same >src/target.tmp; touch -t 201001010000 src/target.tmp; ln -s target.tmp src/same-content.rs' || return 1
  label=compare-symlink-target-changed
  compare_case "$script" 0 "mutated ./src/link" "$none" "$none" 'rm src/link; ln -s elsewhere src/link' || return 1
  label=compare-edit-with-the-old-modification-time
  compare_case "$script" 0 "mutated ./src/edit.rs" "$none" "$none" 'echo ONE >src/edit.rs; touch -t 201001010000 src/edit.rs' || return 1
  label=compare-created-file-with-an-old-modification-time
  compare_case "$script" 0 "mutated ./src/created.rs" "$none" "$none" 'echo x >src/created.rs; touch -t 200501010000 src/created.rs' || return 1
  label=compare-created-directory
  compare_case "$script" 0 "mutated ./new-dir" "$none" "$none" 'mkdir new-dir' || return 1
  label=compare-deleted-directory
  compare_case "$script" 0 "mutated ./empty-dir" "$none" "$none" 'rmdir empty-dir' || return 1
  label=compare-git-directory-is-ignored
  compare_case "$script" 1 "$no_op" "$none" "$none" 'echo moved >.git/HEAD; touch .git/new-ref' || return 1
  label=compare-touch-only-is-not-a-change
  compare_case "$script" 1 "$no_op" "$none" "$none" 'touch src/edit.rs' || return 1

  label=compare-missing-tree
  code=0
  sh -c '. "$1"; mutate_snapshot "$2" "$3"' sh "$script" "$cmp_root/nowhere" "$cmp_root/snapshot" \
    >"$work/out" 2>"$work/err" || code=$?
  err_text=$(cat "$work/err")
  expect_code 2 && expect_err "not a directory" || return 1
  label=compare-unreadable-file-stops-the-snapshot
  if [ "$(id -u)" != 0 ]; then
    mkdir -p "$cmp_root/locked"
    echo secret >"$cmp_root/locked/hidden"; chmod 000 "$cmp_root/locked/hidden"
    code=0
    sh -c '. "$1"; mutate_snapshot "$2" "$3"' sh "$script" "$cmp_root/locked" "$cmp_root/snapshot" \
      >"$work/out" 2>"$work/err" || code=$?
    chmod 600 "$cmp_root/locked/hidden"
    expect_code 2 || return 1
  fi
}

# plant_compare <name> <exact text in mutate-compare.sh> <replacement>
plant_compare() {
  local name=$1 needle=$2 replacement=$3 text planted
  text=$(cat "$here/mutate-compare.sh")
  planted=${text/"$needle"/"$replacement"}
  if [ "$planted" = "$text" ]; then
    echo "selftest: planted compare bug '$name' did not change the script (marker moved?)"; exit 1
  fi
  printf '%s\n' "$planted" >"$work/planted-compare-$name.sh"
  if out=$(assert_compare "$work/planted-compare-$name.sh" 2>&1); then
    echo "selftest: planted compare bug '$name' NOT caught (assertions are vacuous)"; exit 1
  fi
  echo "ok: planted bug caught: compare-$name ($(head -1 <<<"$out" | cut -c1-70))"
}

if ! out=$(assert_compare "$here/mutate-compare.sh" 2>&1); then
  echo "selftest: the real compare script FAILED"; echo "$out"; exit 1
fi
echo "ok: mutate-compare.sh accepts rename-only, delete-only, symlink-kind and old-mtime mutants and refuses a no-op"
# The old check: files newer than a marker. The orig directory stands in for the marker.
# shellcheck disable=SC2016 # the needles are literal source text of mutate-compare.sh
plant_compare falls-back-to-find-newer 'LC_ALL=C sort -u "$3/listed" >"$3/changed"' 'find "$1" -newer "$2" -type f -not -path "$1/.git/*" >"$3/changed"'
# The earlier design: after the patch, snapshot the live repo (the sibling "orig" here).
# shellcheck disable=SC2016 # the needles are literal source text of mutate-compare.sh
plant_compare compares-against-the-live-repo 'mutate_snapshot "$1" "$3/after"' 'mutate_snapshot "$(dirname "$1")/orig" "$3/after"'
# shellcheck disable=SC2016 # the needles are literal source text of mutate-compare.sh
plant_compare content-not-compared 'f \\1 \\2/' 'f 0 0/'
# shellcheck disable=SC2016 # the needles are literal source text of mutate-compare.sh
plant_compare directories-not-recorded "sed \"s/\\\$/\${snap_tab}d/\" \"\$snap_out.dirs\" >>\"\$snap_out.parts\"" ':'
# shellcheck disable=SC2016 # the needles are literal source text of mutate-compare.sh
plant_compare link-target-not-compared "printf '%s\\tl %s\\n' \"\$snap_link\" \"\$snap_target\"" "printf '%s\\tl\\n' \"\$snap_link\""
# shellcheck disable=SC2016 # the needles are literal source text of mutate-compare.sh
plant_compare git-directory-compared 'find . -path ./.git -prune -o -type f -exec' 'find . -type f -exec'
# shellcheck disable=SC2016 # the needles are literal source text of mutate-compare.sh
plant_compare caller-variable-clobbered 'report_status=0' 'kind=x; report_status=0'
# shellcheck disable=SC2016 # the needles are literal source text of mutate-compare.sh
plant_compare unreadable-file-ignored '>"$snap_out.files" || return 2' '>"$snap_out.files" || true'
# shellcheck disable=SC2016 # the needles are literal source text of mutate-compare.sh
plant_compare no-op-accepted 'echo "mutate: the patch changed no file" >&2
    return 1' 'return 0'

# plant <name> <exact text in mutate.sh> <replacement>
plant() {
  local name=$1 needle=$2 replacement=$3 text planted
  text=$(cat "$here/mutate.sh")
  planted=${text/"$needle"/"$replacement"}
  if [ "$planted" = "$text" ]; then
    echo "selftest: planted bug '$name' did not change the helper (marker moved?)"; exit 1
  fi
  printf '%s\n' "$planted" >"$work/planted-$name.sh"
  if assert_helper "$work/planted-$name.sh" >/dev/null 2>&1; then
    echo "selftest: planted bug '$name' NOT caught (assertions are vacuous)"; exit 1
  fi
  echo "ok: planted bug caught: $name"
}
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant cleanup-trap-skipped 'trap cleanup EXIT' ':'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant volume-removal-skipped '  "$docker_bin" volume rm "$1" >/dev/null' '  true'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant container-removal-skipped '    "$docker_bin" rm -f "$1" >/dev/null' '    true'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant foreign-volume-adopted 'require_absent "$src_volume"' ':'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant failed-patch-ignored 'die "$EX_PATCH" "a patch did not apply or changed nothing; the command was not run"' 'true'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant source-not-read-only '-v "$root":/orig:ro' '-v "$root":/orig'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant patch-container-without-the-comparison '-v "$here/mutate-compare.sh":/mutate/compare.sh:ro' '-v "$here/mutate-compare.sh":/mutate/other.sh:ro'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant self-copy-runs-the-original 'exec bash "$self_dir/mutate.sh" "$@"' 'exec bash "$here/mutate.sh" "$@"'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant foreign-self-copy-trusted '[ "$owner_pid" != "$$" ]' 'false'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant failing-exec-leaks-the-self-copy "{ rm -rf \"\$self_dir\"; echo \"mutate: could not start" "{ echo \"mutate: could not start"
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant clone-source-not-read-only '-v "$source_volume":/a:ro' '-v "$source_volume":/a'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant disk-check-skipped 'check_free_disk
create_volume "$src_volume"' 'create_volume "$src_volume"'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant disk-check-never-refuses '[ "$left_kib" -lt "$min_kib" ]' '[ 0 -gt 1 ]'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant disk-check-ignores-the-clone-size 'local left_kib=$((free_kib - clone_kib))' 'local left_kib=$((free_kib))'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant broken-df-guessed '|| die "$EX_SETUP" "could not read the free Docker disk"' '|| free_kib=999999999'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant copy-not-restored-between-patches '    restore_workspace
  fi
  apply_patch' '    :
  fi
  apply_patch'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant surviving-mutants-pass 'exit "$EX_SURVIVOR"' 'exit 0'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant measuring-containers-not-registered 'started_containers+=("$container_prefix-df" "$container_prefix-du")' ':'
# PS-713: the options that keep another agent's edit out of a verdict.
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant restore-reads-the-live-repo-with-snapshot 'pristine_volume_args=(-v "$snap_volume":/orig:ro)' 'pristine_volume_args=(-v "$root":/orig:ro)'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant red-baseline-ignored 'die "$EX_BASELINE" "the unmutated copy fails the command (exit $command_status): no mutant was applied, a kill would prove nothing"' 'true'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant baseline-skipped 'if [ "$baseline" = 1 ]; then
  say "baseline: running' 'if [ "$baseline" = 7 ]; then
  say "baseline: running'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant baseline-does-not-imply-snapshot '--baseline) baseline=1; snapshot=1; shift ;;' '--baseline) baseline=1; shift ;;'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant baseline-run-not-restored-before-mutant-one 'if [ ${#mutant_names[@]} -gt 0 ] || [ "$baseline" = 1 ]; then' 'if [ ${#mutant_names[@]} -gt 0 ]; then'
# PS-789: the patch pre-check and the run slots.
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant precheck-skipped 'check_patches

say "cloning' 'say "cloning'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant precheck-allows-fuzz 'patch -p1 --dry-run -F0 --forward' 'patch -p1 --dry-run --forward'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant precheck-stops-at-the-first-failure '    status=1
  fi
done' '    exit 1
  fi
done'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant precheck-failure-ignored 'die "$EX_SETUP" "at least one patch does not apply without fuzz (listed above); nothing was cloned or run. Rebuild the patch against the current tree"' 'true'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant precheck-may-write-the-copy '-v "$src_volume":/w:ro -w /w "${mounts[@]}"' '-v "$src_volume":/w -w /w "${mounts[@]}"'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant run-slot-not-released '  lock_release "$run_slot"' '  :'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant three-runs-allowed 'readonly MAX_RUNS=2' 'readonly MAX_RUNS=3'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant busy-run-exits-zero 'exit "$EX_BUSY"' 'exit 0'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant dead-owner-keeps-the-slot '    if ! lock_owner_alive "$owner"; then' '    if false; then'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant recycled-pid-keeps-the-slot '  [ "$now" = "$started" ]' '  [ -n "$now" ]'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant clone-lock-skipped '  lock_acquire clone 1 "waiting for another run to finish its clone"' '  lock_slot=""'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant clone-lock-never-released 'lock_release "$clone_slot"
clone_slot=""' 'clone_slot=""'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant node-not-built 'mutant_container build just node-prebuild || command_status=$?' ':'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant node-build-failure-ignored 'mutant_container build just node-prebuild || command_status=$?' 'mutant_container build just node-prebuild || true'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant node-not-rebuilt-per-run 'mutant_container build just node-prebuild || command_status=$?' 'if [ "${node_built:-0}" = 0 ]; then node_built=1; mutant_container build just node-prebuild || command_status=$?; fi'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant node-path-not-handed-to-the-run '-e PIGEON_NODE_BIN=/target/prebuilt/pigeon-node' '-e PIGEON_NODE_BIN=/target/elsewhere'
# shellcheck disable=SC2016 # the needle is literal source text of mutate.sh
plant slot-released-without-checking-the-owner '  if [ "$owner" = "$lock_token" ]; then rm -f "$1"; fi' '  rm -f "$1"'
echo "mutate selftest: PASS (forty planted bugs in mutate.sh, four in mutate-reset.sh and nine in mutate-compare.sh caught)"
