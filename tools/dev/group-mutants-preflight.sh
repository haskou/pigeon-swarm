#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=bash
# The in-place group mutant runner: what runs before the first patch (worktree, volume, index and
# disk-floor refusals, the stale-state marker, the killer list, the readers of the prebuilt node, the
# baseline and the container environment). Sourced by tools/dev/group-mutants-lib.sh, which holds the state and the helpers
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

# gm_nextest_argv <run|list> <selection> <filter> [<node flag>]: sets GM_ARGV for the dev call. The run form of
# a row that reads the node (flag 1, and the default: a missing flag fails closed) sets PIGEON_NODE_BIN as
# `ci-crate` does (the prebuilt node under the target directory) through a fixed `sh -c` text. The run form of a
# row that does not (flag 0) runs `unset PIGEON_NODE_BIN` in a fixed text instead, which also clears a value that
# the environment brought: the node is unreachable for that row, and a test that spawns it panics with
# `PIGEON_NODE_BIN is not set` (the stale prebuilt node of an earlier row can never answer it). The selection and
# the filter are arguments, never part of either text.
GM_ARGV=()
gm_nextest_argv() {
  GM_ARGV=()
  # shellcheck disable=SC2206 # the selection is validated words without spaces or globs
  _gm_sel=($2)
  if [ "$1" = list ]; then
    GM_ARGV=(cargo nextest list "${_gm_sel[@]}" --locked -E "$3")
  elif [ "${4-1}" = 0 ]; then
    # shellcheck disable=SC2016 # the text is for the container shell, which expands it
    GM_ARGV=(sh -c 'unset PIGEON_NODE_BIN; exec "$@"' sh \
      cargo nextest run "${_gm_sel[@]}" --locked --no-fail-fast --no-tests=fail -E "$3")
  else
    # shellcheck disable=SC2016 # the text is for the container shell, which expands it
    GM_ARGV=(sh -c 'export PIGEON_NODE_BIN="${CARGO_TARGET_DIR:-target}/prebuilt/pigeon-node"; exec "$@"' sh \
      cargo nextest run "${_gm_sel[@]}" --locked --no-fail-fast --no-tests=fail -E "$3")
  fi
}

# gm_row_node_flag <index>: prints 0 when the row runs no node build and its tests run with PIGEON_NODE_BIN
# unset, else 1. The value is set once per row by gm_decide_prebuild and read by every place that builds the
# node or runs the row's tests (the baseline, the two builds of gm_one_mutant, every killer run and repeat), so
# the one decision cannot be taken twice differently. An entry that was never set means the node is built.
gm_row_node_flag() {
  if [ "${GM_M_PREBUILD[$1]-1}" = 0 ]; then echo 0; else echo 1; fi
}

# gm_list_key <index>: the key of a nextest list: the exact selection and the exact filter, joined by the unit
# separator (the manifest parser refuses it in both, so the key tells two lists apart and never mixes them).
gm_list_key() { printf '%s\037%s' "${GM_M_SELECT[$1]}" "${GM_M_FILTER[$1]}"; }

# gm_list_fail <index> <key number> <key>: the list of a key failed. Every row that shares the key keeps its
# own copy of the output and error, and the run stops naming every one of them.
gm_list_fail() {
  _gm_lf_ids=''
  _gm_lf_j=0
  while [ "$_gm_lf_j" -lt "${#GM_M_ID[@]}" ]; do
    if [ "${GM_M_SKIP[$_gm_lf_j]-0}" != 1 ] && [ "${GM_M_KIND[$_gm_lf_j]}" != just ] && [ "$(gm_list_key "$_gm_lf_j")" = "$3" ]; then
      cp "$GM_WORK/list-key-$2.out" "$GM_RUN_DIR/list-${GM_M_ID[$_gm_lf_j]}.out" || gm_write_failed "list-${GM_M_ID[$_gm_lf_j]}.out could not be written"
      cp "$GM_WORK/list-key-$2.err" "$GM_RUN_DIR/list-${GM_M_ID[$_gm_lf_j]}.err" || gm_write_failed "list-${GM_M_ID[$_gm_lf_j]}.err could not be written"
      _gm_lf_ids="$_gm_lf_ids ${GM_M_ID[$_gm_lf_j]}"
    fi
    _gm_lf_j=$((_gm_lf_j + 1))
  done
  gm_die "$GM_EX_KILLER_UNLISTED" KILLER-UNLISTED "${GM_M_ID[$1]}: cargo nextest list failed (see list-${GM_M_ID[$1]}.err); rows that share this selection and filter:${_gm_lf_ids}"
}

# gm_list_row <index>: the nextest list of a row, once per key (selection and filter, exactly equal) on the
# unmutated tree: the first row of a key runs it into the work folder, and every row of the key, that first one
# included, gets a byte copy as list-<id>.out and list-<id>.err in the run directory. The key file holds one key
# per line and is matched as a whole line.
gm_list_row() {
  _gm_lr_id=${GM_M_ID[$1]}
  _gm_lr_key=$(gm_list_key "$1")
  _gm_lr_n=$(grep -nxF -- "$_gm_lr_key" "$GM_WORK/list-keys" | head -n 1 | cut -d: -f1)
  if [ -z "$_gm_lr_n" ]; then
    printf '%s\n' "$_gm_lr_key" >>"$GM_WORK/list-keys"
    _gm_lr_n=$(grep -c '' "$GM_WORK/list-keys")
    gm_nextest_argv list "${GM_M_SELECT[$1]}" "${GM_M_FILTER[$1]}"
    gm_dev_plain "${GM_ARGV[@]}" >"$GM_WORK/list-key-$_gm_lr_n.out" 2>"$GM_WORK/list-key-$_gm_lr_n.err"
    printf '%s\n' "$?" >"$GM_WORK/list-key-$_gm_lr_n.rc"
  fi
  read -r _gm_lr_rc <"$GM_WORK/list-key-$_gm_lr_n.rc" || _gm_lr_rc=1
  if [ "$_gm_lr_rc" != 0 ]; then gm_list_fail "$1" "$_gm_lr_n" "$_gm_lr_key"; fi
  cp "$GM_WORK/list-key-$_gm_lr_n.out" "$GM_RUN_DIR/list-$_gm_lr_id.out" || gm_write_failed "list-$_gm_lr_id.out could not be written"
  cp "$GM_WORK/list-key-$_gm_lr_n.err" "$GM_RUN_DIR/list-$_gm_lr_id.err" || gm_write_failed "list-$_gm_lr_id.err could not be written"
}

# gm_check_killers: every named killer is listed by nextest with the patch's filter. The list runs once per
# key (gm_list_row); every row still checks its own killers against its own copy and reports its own line.
gm_check_killers() {
  : >"$GM_WORK/list-keys"
  _gm_i=0
  while [ "$_gm_i" -lt "${#GM_M_ID[@]}" ]; do
    _gm_id=${GM_M_ID[$_gm_i]}
    # A row carried over from the resumed run runs no list and seeds no key (it is not applied or run again).
    if [ "${GM_M_SKIP[$_gm_i]-0}" = 1 ]; then _gm_i=$((_gm_i + 1)); continue; fi
    if [ "${GM_M_KIND[$_gm_i]}" != just ]; then
      gm_list_row "$_gm_i"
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

# --- the readers of the prebuilt node ---------------------------------------------------------

# gm_name_ok <word>: a package name as the derivation prints it.
gm_name_ok() {
  case "$1" in
    '' | *[!A-Za-z0-9_-]*) return 1 ;;
  esac
}

# gm_derive_readers: the packages whose tests can reach the prebuilt node, read from the worktree (never
# from the main tree or the start directory) by tools/dev/group-mutants-readers.py, once, after the card
# tier and before the first patch. Sets GM_MEMBER_PKGS and GM_READER_PKGS (one name per line) or, when the
# derivation cannot be trusted, GM_READERS_ALL (the reason: every row is then a reader). It fails closed: a
# script that fails, a line the parser below does not know, output without its last line `end`, and a
# reader set that is empty all mean every row is a reader. The reader set and the file that made each
# package a reader are in the report.
gm_derive_readers() {
  GM_MEMBER_PKGS=''
  GM_READER_PKGS=''
  GM_READERS_ALL=''
  _gm_dr_ended=0
  _gm_dr_lines=''
  if ! gm_py "$GM_PY_READERS" "$GM_WORKTREE" >"$GM_WORK/readers.out" 2>"$GM_WORK/readers.err"; then
    GM_READERS_ALL="the derivation script failed: $(head -n 1 "$GM_WORK/readers.err" 2>/dev/null | tr -d '\000-\037')"
  else
    while IFS= read -r _gm_dr_line; do
      if [ "$_gm_dr_ended" = 1 ]; then _gm_dr_line="after end: $_gm_dr_line"; fi
      case "$_gm_dr_line" in
        "member "?*)
          _gm_dr_name=${_gm_dr_line#member }
          if gm_name_ok "$_gm_dr_name"; then
            GM_MEMBER_PKGS="$GM_MEMBER_PKGS$_gm_dr_name
"
          elif [ -z "$GM_READERS_ALL" ]; then
            GM_READERS_ALL="the derivation printed a member name that is not a package name"
          fi
          ;;
        "reader "?*)
          _gm_dr_rest=${_gm_dr_line#reader }
          _gm_dr_name=${_gm_dr_rest%% *}
          if gm_name_ok "$_gm_dr_name" && [ "$_gm_dr_name" != "$_gm_dr_rest" ]; then
            GM_READER_PKGS="$GM_READER_PKGS$_gm_dr_name
"
            _gm_dr_lines="$_gm_dr_lines$_gm_dr_name ${_gm_dr_rest#* }
"
          elif [ -z "$GM_READERS_ALL" ]; then
            GM_READERS_ALL="the derivation printed a reader line that does not parse"
          fi
          ;;
        "all "?*) if [ -z "$GM_READERS_ALL" ]; then GM_READERS_ALL=${_gm_dr_line#all }; fi ;;
        end) _gm_dr_ended=1 ;;
        *) if [ -z "$GM_READERS_ALL" ]; then GM_READERS_ALL="the derivation printed a line the runner does not know"; fi ;;
      esac
    done <"$GM_WORK/readers.out"
    if [ "$_gm_dr_ended" != 1 ] && [ -z "$GM_READERS_ALL" ]; then
      GM_READERS_ALL="the output of the derivation is cut short (no end line)"
    fi
  fi
  if [ -z "$GM_READERS_ALL" ] && [ -z "$GM_READER_PKGS" ]; then
    GM_READERS_ALL="the reader set is empty (no package holds the node path)"
  fi
  if [ -n "$GM_READERS_ALL" ]; then
    gm_report "readers: every row is a reader: $GM_READERS_ALL"
  else
    while IFS= read -r _gm_dr_line; do
      [ -n "$_gm_dr_line" ] || continue
      gm_report "reader-set $_gm_dr_line"
    done <<LINES
$_gm_dr_lines
LINES
  fi
}

# gm_row_reader_why <index>: 0 and the reason in GM_RW_WHY when the row's tests can reach the prebuilt node
# (a reader), 1 when no selected package can. Every doubt is a reader: the derivation failed, a selection by
# manifest path (its package set is not known here), a package that is not a workspace member, a word of the
# selection that is not `-p <package>`, a list that is missing, a list line that does not parse, or a listed
# binary of a reader package.
gm_row_reader_why() {
  GM_RW_WHY=''
  if [ -n "$GM_READERS_ALL" ]; then GM_RW_WHY="every row is a reader: $GM_READERS_ALL"; return 0; fi
  case "${GM_M_SELECT[$1]}" in
    --manifest-path*) GM_RW_WHY="selected by --manifest-path: its packages are not known"; return 0 ;;
  esac
  # shellcheck disable=SC2206 # the selection is validated words without spaces or globs
  _gm_rw_words=(${GM_M_SELECT[$1]})
  _gm_rw_prev=''
  for _gm_rw_word in "${_gm_rw_words[@]}"; do
    if [ "$_gm_rw_prev" = -p ]; then
      if ! grep -qxF -- "$_gm_rw_word" <<<"$GM_MEMBER_PKGS"; then
        GM_RW_WHY="package $_gm_rw_word is not a workspace member"
        return 0
      fi
      if grep -qxF -- "$_gm_rw_word" <<<"$GM_READER_PKGS"; then
        GM_RW_WHY="package $_gm_rw_word reads the prebuilt node"
        return 0
      fi
      _gm_rw_prev=''
    elif [ "$_gm_rw_word" = -p ]; then
      _gm_rw_prev=-p
    else
      GM_RW_WHY="the selection word $_gm_rw_word is not -p <package>"
      return 0
    fi
  done
  if [ -n "$_gm_rw_prev" ]; then GM_RW_WHY="the selection ends with -p and no package"; return 0; fi
  _gm_rw_list=$GM_RUN_DIR/list-${GM_M_ID[$1]}.out
  if [ ! -f "$_gm_rw_list" ]; then GM_RW_WHY="the list of the row is missing"; return 0; fi
  while IFS= read -r _gm_rw_line; do
    [ -n "$_gm_rw_line" ] || continue
    _gm_rw_binary=${_gm_rw_line%% *}
    _gm_rw_package=${_gm_rw_binary%%::*}
    if ! gm_name_ok "$_gm_rw_package"; then GM_RW_WHY="a list line does not parse: $_gm_rw_line"; return 0; fi
    if grep -qxF -- "$_gm_rw_package" <<<"$GM_READER_PKGS"; then
      GM_RW_WHY="the list holds a binary of the reader package $_gm_rw_package"
      return 0
    fi
  done <"$_gm_rw_list"
  return 1
}

# gm_decide_prebuild: after gm_derive_readers and the lists, one decision per row: `just node-prebuild` (after
# the patch and after the revert, together) and PIGEON_NODE_BIN exported for a reader, neither for any other row
# (its tests run with the variable unset). The decision depends only on the row's selection and list, which are
# the same for every row of a key. A reader row keeps no entry, so the fail-closed default of gm_row_node_flag
# is what runs the node build. The report has one line per row.
gm_decide_prebuild() {
  GM_M_PREBUILD=()
  _gm_dp_i=0
  while [ "$_gm_dp_i" -lt "${#GM_M_ID[@]}" ]; do
    _gm_dp_id=${GM_M_ID[$_gm_dp_i]}
    if [ "${GM_M_SKIP[$_gm_dp_i]-0}" = 1 ]; then
      GM_M_PREBUILD[_gm_dp_i]=0
      gm_report "row $_gm_dp_id prebuild skipped (carried from the resumed run)"
    elif [ "${GM_M_KIND[$_gm_dp_i]}" = just ]; then
      GM_M_PREBUILD[_gm_dp_i]=0
      gm_report "row $_gm_dp_id prebuild skipped (kind just builds nothing)"
    elif gm_row_reader_why "$_gm_dp_i"; then
      gm_report "row $_gm_dp_id prebuild ran ($GM_RW_WHY)"
    else
      GM_M_PREBUILD[_gm_dp_i]=0
      gm_report "row $_gm_dp_id prebuild skipped (no selected package reads the prebuilt node)"
    fi
    _gm_dp_i=$((_gm_dp_i + 1))
  done
}

# gm_baseline_red <id>: the killer command is red on the unmutated tree. When its log shows the refusal of
# the node-spawning tests, the row was taken for a non-reader and its tests need the node: the derivation
# missed a reader, and the message says so.
gm_baseline_red() {
  if grep -qF 'PIGEON_NODE_BIN is not set' "$GM_RUN_DIR/baseline-$1.log" 2>/dev/null; then
    gm_die "$GM_EX_BASELINE_RED" BASELINE-RED "$1: the tests ask for the prebuilt node and PIGEON_NODE_BIN is unset: the row selects a package that reads the node and the reader derivation missed it (baseline-$1.log)"
  fi
  gm_die "$GM_EX_BASELINE_RED" BASELINE-RED "$1: the killer command is red on the unmutated tree (baseline-$1.log)"
}

# gm_baseline: the unmutated tree must pass each killer command (the card tier does not run the
# dependents' tests, so this is not repeated work). Equal commands run once. The node is built once, for the
# first reader row; a row that is not a reader runs with PIGEON_NODE_BIN unset, as its mutants will.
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
      _gm_nodeflag=$(gm_row_node_flag "$_gm_i")
      if [ "$_gm_nodeflag" = 1 ] && [ "$_gm_node_built" = 0 ]; then
        gm_dev_plain just node-prebuild >"$GM_RUN_DIR/baseline-node-prebuild.log" 2>&1 ||
          gm_die "$GM_EX_BASELINE_RED" BASELINE-RED "just node-prebuild failed on the unmutated tree"
        _gm_node_built=1
      fi
      gm_nextest_argv run "${GM_M_SELECT[$_gm_i]}" "${GM_M_FILTER[$_gm_i]}" "$_gm_nodeflag"
      gm_dev_plain "${GM_ARGV[@]}" >"$GM_RUN_DIR/baseline-$_gm_id.log" 2>&1 || gm_baseline_red "$_gm_id"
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
