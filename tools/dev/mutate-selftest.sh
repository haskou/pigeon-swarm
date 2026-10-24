#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of tools/dev/mutate.sh (card PS-402).
# Run: bash tools/dev/mutate-selftest.sh   (also inside ./dev: it needs no docker)
#
# mutate.sh is driven through MUTATE_DOCKER, a fake docker that keeps volumes
# and containers as files in a state directory and logs every call. The same
# assertions then run against planted-bug copies of mutate.sh (cleanup trap
# skipped, volume removal skipped, a volume that is not ours adopted, a failed
# patch ignored); each copy must be caught, or the assertions prove nothing.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
work=$(cd "$(mktemp -d)" && pwd -P)
trap 'rm -rf "$work"' EXIT

# --- fake docker ---------------------------------------------------------------
# State: $FAKE_STATE/volumes/<name>, $FAKE_STATE/containers/<name>, log in
# $FAKE_STATE/log. Knobs: FAKE_PATCH_EXIT, FAKE_RUN_EXIT, FAKE_RUN_LEAK=1 (the run
# container is left behind, as when the client is interrupted).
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
    if [ -n "$(ls "$state/containers")" ]; then echo "volume $3 in use" >&2; exit 1; fi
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
    : >"$state/containers/$name"
    code=0
    case "$name" in
      *-patch) code=${FAKE_PATCH_EXIT:-0} ;;
      *-run) code=${FAKE_RUN_EXIT:-0} ;;
    esac
    if [ "${FAKE_RUN_LEAK:-0}" != 1 ] || [ "${name##*-}" != run ]; then rm "$state/containers/$name"; fi
    exit "$code" ;;
esac
echo "fake docker: unsupported call: $*" >&2
exit 99
FAKE
chmod +x "$work/fake-docker"

echo '# mutant' >"$work/mutant.py"
echo 'diff' >"$work/mutant.diff"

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
  env FAKE_STATE="$st" MUTATE_DOCKER="$work/fake-docker" MUTATE_IMAGE=pigeon-dev:test \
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
  expect_log "CARGO_TARGET_DIR=/target" && expect_log "pigeon-dev:test cargo test" || return 1
  expect_err "command exit=0" || return 1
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
  for taken in copy patch run; do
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

  label=dry-run
  st=$(new_state dry); state=$st
  run_helper "$script" "$st" -- --prefix t --dry-run --patch "$work/mutant.py" -- cargo test || return 1
  expect_code 0 && expect_err "+ docker run" && expect_err "CARGO_TARGET_DIR=/target" || return 1
  [ ! -s "$st/log" ] || fail "dry-run called docker" || return 1
}

# --- the helper must pass; every planted-bug copy must not -------------------------
if ! out=$(assert_helper "$here/mutate.sh" 2>&1); then
  echo "selftest: the real helper FAILED"; echo "$out"; exit 1
fi
echo "ok: mutate.sh behaviours hold (success, failing command, failed patch, leaked container, taken volume or container, usage, dry-run)"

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
plant clone-source-not-read-only '-v "$source_volume":/a:ro' '-v "$source_volume":/a'
echo "mutate selftest: PASS (seven planted bugs caught)"
