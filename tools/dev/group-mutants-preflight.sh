#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=bash
# The in-place group mutant runner: what runs before the first patch (worktree, volume, index and
# disk-floor refusals, the stale-state marker, the killer list, the baseline and the container
# environment). Sourced by tools/dev/group-mutants-lib.sh, which holds the state and the helpers
# every part uses (docs/dev.md, "Group-run mutants in place"). Bash 3.2 safe: the runner starts on
# the macOS host.

# gm_volume_idle: no running container mounts the group volume (another build on it would test a
# mutant, or be tested by one). Checked in the preflight and again before every patch.
gm_volume_idle() {
  _gm_users=$("$GM_DOCKER" ps -q --filter "volume=$GM_VOLUME") || gm_die "$GM_EX_VOLUME" VOLUME-REFUSED "docker ps failed"
  [ -z "$_gm_users" ] || gm_die "$GM_EX_VOLUME" VOLUME-REFUSED "a running container mounts $GM_VOLUME"
}

gm_preflight() {
  _gm_top=$(git rev-parse --show-toplevel 2>/dev/null) || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "the current directory is not in a git tree"
  _gm_top=$(cd "$_gm_top" && pwd -P)
  _gm_want=$(cd "$GM_WORKTREE" 2>/dev/null && pwd -P) || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "the manifest worktree does not exist"
  [ "$_gm_top" = "$_gm_want" ] || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "the current directory is in $_gm_top, the manifest names $_gm_want"
  [ "$(pwd -P)" = "$_gm_top" ] || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "run from the root of the worktree ($_gm_top), where ./dev is"
  GM_WORKTREE=$_gm_want
  GM_GITDIR=$(gm_git rev-parse --absolute-git-dir) || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "no git directory"
  _gm_common=$(gm_git rev-parse --path-format=absolute --git-common-dir) || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "no common git directory"
  if [ "$(cd "$GM_GITDIR" && pwd -P)" = "$(cd "$_gm_common" && pwd -P)" ]; then
    gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "$GM_WORKTREE is the main tree, not a card worktree"
  fi
  _gm_branch=$(gm_git symbolic-ref --short HEAD 2>/dev/null) || _gm_branch=''
  case "$_gm_branch" in
    card/PS-[0-9]*) ;;
    *) gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "branch '$_gm_branch' is not card/PS-<number>" ;;
  esac
  case "${_gm_branch#card/PS-}" in
    *[!0-9]*) gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "branch '$_gm_branch' is not card/PS-<number>" ;;
  esac
  _gm_out=$(cd "$GM_OUTDIR" 2>/dev/null && pwd -P) || gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "outdir $GM_OUTDIR does not exist"
  case "$_gm_out/" in
    "$GM_WORKTREE"/*) gm_die "$GM_EX_WORKTREE" WORKTREE-REFUSED "outdir is inside the worktree" ;;
  esac
  GM_OUTDIR=$_gm_out
  # The volume: never the shared warm one, an existing one, and not in use by a running container.
  [ "$GM_VOLUME" != pigeon-target ] || gm_die "$GM_EX_VOLUME" VOLUME-REFUSED "the shared volume pigeon-target is never a group volume"
  "$GM_DOCKER" volume inspect "$GM_VOLUME" >/dev/null 2>"$GM_WORK/volume.err" || gm_die "$GM_EX_VOLUME" VOLUME-REFUSED "volume $GM_VOLUME does not exist, or docker does not answer"
  gm_volume_idle
  # The index: a flag that hides a modified file from git (assume-unchanged, skip-worktree) also
  # hides it from the tree hash.
  gm_git ls-files -v -z >"$GM_WORK/index-tags" || gm_die "$GM_EX_INDEX" INDEX-REFUSED "git ls-files -v failed"
  tr '\0' '\n' <"$GM_WORK/index-tags" >"$GM_WORK/index-tags.txt"
  if grep -qv '^H ' "$GM_WORK/index-tags.txt"; then
    gm_die "$GM_EX_INDEX" INDEX-REFUSED "an index entry is not a plain cached file (assume-unchanged, skip-worktree or unmerged)"
  fi
  # The disk guard: the floor is never lowered; only a value at or above the default is accepted.
  GM_MIN_FREE_GB=${DEV_MIN_FREE_GB-$GM_DEFAULT_MIN_FREE_GB}
  case "$GM_MIN_FREE_GB" in
    '' | *[!0-9]*) gm_die "$GM_EX_DISK_REFUSED" DISK-REFUSED "DEV_MIN_FREE_GB='$GM_MIN_FREE_GB' is not a whole number" ;;
  esac
  if [ "$GM_MIN_FREE_GB" -lt "$GM_DEFAULT_MIN_FREE_GB" ]; then
    gm_die "$GM_EX_DISK_REFUSED" DISK-REFUSED "DEV_MIN_FREE_GB=$GM_MIN_FREE_GB is below the default $GM_DEFAULT_MIN_FREE_GB (never lowered)"
  fi
  export DEV_MIN_FREE_GB=$GM_MIN_FREE_GB
}

# gm_marker_check: a marker left by an interrupted or mismatched run means the group volume may
# hold mutant artifacts: empty it before anything is built. `cargo clean` cannot do it: it removes
# the target directory itself, and /target is the mount point of the volume (Permission denied, the
# G-M13-1 r2 run). So every entry under /target goes, the directory stays, and the run stops
# (TIER-RED, the marker stays) when the container still shows an entry after that, or when any step of
# the clean fails: every exit status is checked and the listing is read without a pipe, so an error can
# never read as an empty folder.
gm_marker_check() {
  if [ -e "$GM_GITDIR/$GM_MARKER_NAME" ]; then
    gm_report "stale-state: in-flight marker found ($(tr '\n' ' ' <"$GM_GITDIR/$GM_MARKER_NAME")); emptying $GM_VOLUME"
    # shellcheck disable=SC2016 # the text is for the container shell, which expands it
    gm_dev_plain sh -c 'gm_clean_target=1
dir=$1
if [ ! -d "$dir" ] || [ "$dir" = / ]; then echo "not a target directory: $dir"; exit 1; fi
find "$dir" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} + || exit 1
[ -d "$dir" ] || exit 1
left=$(find "$dir" -mindepth 1 -maxdepth 1 -print) || exit 1
if [ -n "$left" ]; then echo "entries are left in $dir:"; echo "$left"; exit 1; fi' sh /target \
      >"$GM_RUN_DIR/stale-clean.log" 2>&1 ||
      gm_die "$GM_EX_TIER_RED" TIER-RED "emptying the stale volume failed or left entries (stale-clean.log); the marker stays"
    rm -f "$GM_GITDIR/$GM_MARKER_NAME"
  fi
}

# gm_nextest_argv <selection> <filter> <run|list>: sets GM_ARGV for the dev call. The run form sets
# PIGEON_NODE_BIN as `ci-crate` does (the prebuilt node under the target directory) through a fixed
# `sh -c` text; the selection and filter are arguments, never part of that text.
GM_ARGV=()
gm_nextest_argv() {
  GM_ARGV=()
  # shellcheck disable=SC2206 # the selection is validated words without spaces or globs
  _gm_sel=($2)
  if [ "$1" = list ]; then
    GM_ARGV=(cargo nextest list "${_gm_sel[@]}" --locked -E "$3")
  else
    # shellcheck disable=SC2016 # the text is for the container shell, which expands it
    GM_ARGV=(sh -c 'export PIGEON_NODE_BIN="${CARGO_TARGET_DIR:-target}/prebuilt/pigeon-node"; exec "$@"' sh \
      cargo nextest run "${_gm_sel[@]}" --locked --no-fail-fast --no-tests=fail -E "$3")
  fi
}

# gm_check_killers: every named killer is listed by nextest with the patch's filter.
gm_check_killers() {
  _gm_i=0
  while [ "$_gm_i" -lt "${#GM_M_ID[@]}" ]; do
    _gm_id=${GM_M_ID[$_gm_i]}
    # A row carried over from the resumed run runs no list (it is not applied or run again).
    if [ "${GM_M_SKIP[$_gm_i]-0}" = 1 ]; then _gm_i=$((_gm_i + 1)); continue; fi
    if [ "${GM_M_KIND[$_gm_i]}" != just ]; then
      gm_nextest_argv list "${GM_M_SELECT[$_gm_i]}" "${GM_M_FILTER[$_gm_i]}"
      gm_dev_plain "${GM_ARGV[@]}" >"$GM_RUN_DIR/list-$_gm_id.out" 2>"$GM_RUN_DIR/list-$_gm_id.err" ||
        gm_die "$GM_EX_KILLER_UNLISTED" KILLER-UNLISTED "$_gm_id: cargo nextest list failed (see list-$_gm_id.err)"
      if [ "${GM_M_KIND[$_gm_i]}" = generated ]; then
        [ -s "$GM_RUN_DIR/list-$_gm_id.out" ] ||
          gm_die "$GM_EX_KILLER_UNLISTED" KILLER-UNLISTED "$_gm_id: the filter lists no test"
        gm_report "listed $_gm_id: $(grep -c . "$GM_RUN_DIR/list-$_gm_id.out") tests"
        while IFS= read -r _gm_line; do gm_report "  $_gm_line"; done <"$GM_RUN_DIR/list-$_gm_id.out"
      else
        for _gm_word in ${GM_M_KILLERS[$_gm_i]}; do
          _gm_binary=${_gm_word%%$'\x1f'*}
          _gm_test=${_gm_word#*$'\x1f'}
          grep -qxF -- "$_gm_binary $_gm_test" "$GM_RUN_DIR/list-$_gm_id.out" ||
            gm_die "$GM_EX_KILLER_UNLISTED" KILLER-UNLISTED "$_gm_id: killer '$_gm_binary $_gm_test' is not listed by the filter"
        done
        gm_report "listed $_gm_id: every named killer"
      fi
    fi
    _gm_i=$((_gm_i + 1))
  done
}

# gm_baseline: the unmutated tree must pass each killer command (the card tier does not run the
# dependents' tests, so this is not repeated work). Equal commands run once.
gm_baseline() {
  _gm_node_built=0
  : >"$GM_WORK/baselines-done"
  _gm_i=0
  while [ "$_gm_i" -lt "${#GM_M_ID[@]}" ]; do
    _gm_id=${GM_M_ID[$_gm_i]}
    # A row carried over from the resumed run needs no baseline (it was green when it was recorded).
    if [ "${GM_M_SKIP[$_gm_i]-0}" = 1 ]; then _gm_i=$((_gm_i + 1)); continue; fi
    _gm_key="${GM_M_KIND[$_gm_i]}|${GM_M_SELECT[$_gm_i]}|${GM_M_FILTER[$_gm_i]}|${GM_M_RECIPE[$_gm_i]}|${GM_M_EXPECT_LINE[$_gm_i]}"
    # One key per line, matched as a whole line: an expect-line may hold spaces, so a space-joined
    # list would let the key `...|licenses` match inside `...|licenses FAILED`.
    if grep -qxF -- "$_gm_key" "$GM_WORK/baselines-done"; then
      _gm_i=$((_gm_i + 1))
      continue
    fi
    printf '%s\n' "$_gm_key" >>"$GM_WORK/baselines-done"
    if [ "${GM_M_KIND[$_gm_i]}" = just ]; then
      gm_dev_plain just "${GM_M_RECIPE[$_gm_i]}" >"$GM_RUN_DIR/baseline-$_gm_id.log" 2>&1
      _gm_rc=$?
      if [ "$_gm_rc" -ne 0 ] || grep -qF -- "${GM_M_EXPECT_LINE[$_gm_i]}" "$GM_RUN_DIR/baseline-$_gm_id.log"; then
        gm_die "$GM_EX_BASELINE_RED" BASELINE-RED "$_gm_id: just ${GM_M_RECIPE[$_gm_i]} on the unmutated tree: rc=$_gm_rc or the expected failure line is present"
      fi
    else
      if [ "$_gm_node_built" = 0 ]; then
        gm_dev_plain just node-prebuild >"$GM_RUN_DIR/baseline-node-prebuild.log" 2>&1 ||
          gm_die "$GM_EX_BASELINE_RED" BASELINE-RED "just node-prebuild failed on the unmutated tree"
        _gm_node_built=1
      fi
      gm_nextest_argv run "${GM_M_SELECT[$_gm_i]}" "${GM_M_FILTER[$_gm_i]}"
      gm_dev_plain "${GM_ARGV[@]}" >"$GM_RUN_DIR/baseline-$_gm_id.log" 2>&1 ||
        gm_die "$GM_EX_BASELINE_RED" BASELINE-RED "$_gm_id: the killer command is red on the unmutated tree (baseline-$_gm_id.log)"
    fi
    gm_report "baseline $_gm_id: green"
    _gm_i=$((_gm_i + 1))
  done
}

# gm_env_preflight: the first mutant container must see CARGO_INCREMENTAL=0 and no compiler cache
# wrapper. Prints variable names only. Fails closed.
gm_env_preflight() {
  # shellcheck disable=SC2016 # the text is for the container shell, which expands it
  gm_dev_mutant sh -c 'test "${CARGO_INCREMENTAL-}" = 0 || { echo "CARGO_INCREMENTAL is not 0"; exit 1; }
names=$(env | cut -d= -f1 | grep -E "^(RUSTC_WRAPPER|CARGO_BUILD_RUSTC_WRAPPER|RUSTC_WORKSPACE_WRAPPER|SCCACHE_)")
if [ -n "$names" ]; then echo "a compiler wrapper variable is set"; exit 1; fi' \
    >"$GM_RUN_DIR/env-preflight.log" 2>&1 ||
    gm_die "$GM_EX_ENV_PREFLIGHT" ENV-PREFLIGHT "a mutant container does not run with CARGO_INCREMENTAL=0 and no compiler wrapper (env-preflight.log)"
}
# end of group-mutants-preflight.sh
