#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=bash
# The in-place group mutant runner: one mutant: the disk check, the apply, the build evidence, the killer run, the revert.
# Sourced by tools/dev/group-mutants-lib.sh, which holds the state and the helpers every part uses
# (docs/dev.md, "Group-run mutants in place"). Bash 3.2 safe: the runner starts on the macOS host.


# gm_free_disk_check <exit code> <NAME> <extra GiB> <what follows>: the free space on the disk of the
# group volume is at least the guard floor (DEV_MIN_FREE_GB) plus the extra room, else the named
# refusal. Sets GM_LAST_FREE_KIB. The caller decides whether the volume must be idle too.
gm_free_disk_check() {
  _gm_df=$(gm_dev_plain df -Pk /target 2>"$GM_WORK/df.err") ||
    gm_die "$1" "$2" "could not read the free disk space of $GM_VOLUME"
  _gm_need=$((GM_MIN_FREE_GB + $3))
  _gm_free=$(printf '%s\n' "$_gm_df" | disk_guard_free_kib 2>>"$GM_WORK/df.err") ||
    gm_die "$1" "$2" "unreadable df output"
  # shellcheck disable=SC2034 # read by gm_main in group-mutants-run.sh
  GM_LAST_FREE_KIB=$_gm_free
  printf '%s\n' "$_gm_df" | disk_guard_evaluate "$_gm_need" "$GM_VOLUME" 2>"$GM_WORK/df.err" ||
    gm_die "$1" "$2" "free disk ${_gm_free} KiB is below $_gm_need GiB (DEV_MIN_FREE_GB $GM_MIN_FREE_GB + $3); $4"
}

# gm_disk_check: the volume is still idle, and the free space on its disk stays at the guard floor
# plus 5 GiB. Before every patch.
gm_disk_check() {
  gm_volume_idle
  gm_free_disk_check "$GM_EX_DISK_STOP" DISK-STOP "$GM_STOP_EXTRA_GB" "the run stops before the next patch"
}

# gm_start_disk_check: the same floor before the card tier, so a run that would stop at its first
# patch is refused before 15 to 25 minutes of tier (the G-M13-3 r3 run passed its tier and stopped
# at 13 GiB). It runs after the stale-volume clean, which frees space, and does not repeat the volume
# check of the preflight. The manifest always holds a mutant row (the parser refuses an empty run), so
# the check needs no condition. It also gives the first free-disk figure of the report.
gm_start_disk_check() {
  gm_free_disk_check "$GM_EX_DISK_REFUSED" DISK-REFUSED "$GM_STOP_EXTRA_GB" "refused before the card tier, which would end at the first patch"
  gm_report "free-kib-start $GM_LAST_FREE_KIB"
}

# gm_run_killer <index> <attempt>: runs the killer command in a mutant container into its own
# log (in this shell: a signal must reach the runner, not a subshell) and sets GM_RK_VERDICT and
# GM_RK_FAILS. A row that builds no node runs it with PIGEON_NODE_BIN unset (gm_nextest_argv).
gm_run_killer() {
  _gm_i=$1
  _gm_log=$GM_RUN_DIR/${GM_M_ID[$_gm_i]}/run$2.log
  if [ "${GM_M_KIND[$_gm_i]}" = just ]; then
    gm_dev_mutant just "${GM_M_RECIPE[$_gm_i]}" >"$_gm_log" 2>&1
    _gm_rc=$?
    GM_RK_OUT=$(gm_classify_just "$_gm_log" "$_gm_rc" "${GM_M_EXPECT_RC[$_gm_i]}" "${GM_M_EXPECT_LINE[$_gm_i]}")
  else
    gm_nextest_argv run "${GM_M_SELECT[$_gm_i]}" "${GM_M_FILTER[$_gm_i]}" "$(gm_row_node_flag "$_gm_i")"
    gm_dev_mutant "${GM_ARGV[@]}" >"$_gm_log" 2>&1
    _gm_rc=$?
    GM_RK_OUT=$(gm_classify_nextest "$_gm_log" "$_gm_rc" "${GM_M_KIND[$_gm_i]}" "${GM_M_KILLERS[$_gm_i]}")
  fi
  # The exit code goes next to the log: a later resume classifies the old log again and needs it.
  printf '%s\n' "$_gm_rc" >"${_gm_log%.log}.rc"
  GM_RK_VERDICT=$(printf '%s\n' "$GM_RK_OUT" | sed -n '1p')
  GM_RK_FAILS=$(printf '%s\n' "$GM_RK_OUT" | sed '1d')
}

# gm_log_names_missing_patched_file <log>: the log shows a "file is missing" message and names a
# file of the applied patch: the container read the tree before the host write reached it (the
# G-M13-1 run: `couldn't find file` for a patched file that the host has). Broad on purpose: the
# worst outcome of a false match is an ERROR, which stops a generated mutant from passing.
gm_log_names_missing_patched_file() {
  grep -qE "couldn't find|couldn't read|No such file|file not found" "$1" || return 1
  while IFS= read -r _gm_mp; do
    [ -n "$_gm_mp" ] || continue
    if grep -qF -- "$_gm_mp" "$1"; then return 0; fi
  done <<EOF
$GM_APPLIED_FILES
EOF
  return 1
}

# gm_compile_error <log>: the log of a step shows cargo's own compile failure. Only this makes a
# mutant UNVIABLE: any other failure (a disk refusal, a docker error) is an ERROR, which a
# generated mutant may not hide. A compile error that names a missing file of the patch is no
# verdict about the mutant (the container did not see the file): it is never UNVIABLE.
gm_compile_error() {
  grep -q '^error: could not compile' "$1" || return 1
  ! gm_log_names_missing_patched_file "$1"
}

# gm_require_visible <index> <step name>: the container must show every patched file as the host
# has it before any build of this step (gm_container_sees). When it does not within the wait, the
# mutant is ERROR and the run stops INTERRUPTED: never UNVIABLE, KILLED or a clean revert. After
# an apply the EXIT trap reverts the patch; the marker stays.
gm_require_visible() {
  if gm_container_sees "$1" "$2"; then return 0; fi
  gm_report "mutant ${GM_M_ID[$1]} card ${GM_M_CARD[$1]} kind ${GM_M_KIND[$1]} ERROR free-kib-before $GM_LAST_FREE_KIB container-did-not-see-the-files-$2"
  gm_die "$GM_EX_INTERRUPTED" INTERRUPTED "${GM_M_ID[$1]}: the container does not show the files of the patch with the host content and time, or the check itself failed (docker or host hash error) ($2, visible-$2.log): no build ran on them; the run stops (marker stays)"
}

# gm_build_check <index> <step name>: `cargo test --no-run` of the selection on the current tree
# into its own log; 0 = built and every patched package shows its Compiling line, 1 = cargo could
# not compile it (rc 101 and its own message), 2 = built without the Compiling evidence, 3 = any
# other failure.
gm_build_check() {
  _gm_i=$1
  _gm_dir=$GM_RUN_DIR/${GM_M_ID[$_gm_i]}
  # kind just runs a recipe that reads files (cargo deny): nothing is built, nothing can go stale.
  if [ "${GM_M_KIND[$_gm_i]}" = just ]; then return 0; fi
  # shellcheck disable=SC2206 # validated words without spaces or globs
  _gm_sel=(${GM_M_SELECT[$_gm_i]})
  gm_dev_mutant cargo test --no-run "${_gm_sel[@]}" --locked >"$_gm_dir/$2.log" 2>&1
  _gm_brc=$?
  if [ "$_gm_brc" -ne 0 ]; then
    if [ "$_gm_brc" = 101 ] && gm_compile_error "$_gm_dir/$2.log"; then return 1; fi
    return 3
  fi
  gm_check_compiling "$_gm_dir/$2.log" "${GM_M_REQUIRED[$_gm_i]}" || return 2
  return 0
}

# gm_one_mutant <index>: the steps of the holder, section 3.3 item 5, with the two visibility checks. Sets GM_VERDICT
# and GM_FAILS. A refusal inside exits the run with its named code. The prebuilt node is built twice, after the patch
# and after the revert, or not at all: one value (gm_row_node_flag, read once before the patch) decides both, so no
# path builds the mutated node without building it again from the reverted tree.
# shellcheck disable=SC2034 # the verdict, the failing names and the applied patch are read by gm_main and gm_apply
gm_one_mutant() {
  _gm_i=$1
  _gm_id=${GM_M_ID[$_gm_i]}
  mkdir -p "$GM_RUN_DIR/$_gm_id" || gm_write_failed "$_gm_id: the folder of the row could not be created in $GM_RUN_DIR"
  GM_VERDICT=ERROR
  GM_FAILS=''
  GM_REVERT_BAD=0
  _gm_node=$(gm_row_node_flag "$_gm_i")
  gm_disk_check
  gm_verify_tree "before $_gm_id"
  cp "$GM_WORK/snap-now" "$GM_WORK/snap-before"
  GM_APPLIED_PATCH=${GM_M_PATCH[$_gm_i]}
  GM_APPLIED_FILES=${GM_M_FILES[$_gm_i]}
  printf 'h0 %s\nrun %s\nmutant %s\n' "$GM_H0" "$GM_RUN_DIR" "$_gm_id" >"$GM_GITDIR/$GM_MARKER_NAME"
  gm_apply || gm_die "$GM_EX_PATCH_REFUSED" PATCH-REFUSED "$_gm_id: git apply failed on the tree that just passed --check"
  _gm_after=$(gm_tree_hash "$GM_WORK/snap-after") || gm_die "$GM_EX_TREE_MISMATCH" TREE-MISMATCH "$_gm_id: the patched tree could not be hashed"
  if [ "$_gm_after" = "$GM_H0" ]; then
    gm_revert
    gm_die "$GM_EX_PATCH_NO_OP" PATCH-NO-OP "$_gm_id: the patch leaves the tree unchanged"
  fi
  # Only the patch's files may differ from the snapshot taken before the apply.
  _gm_stray=$(gm_py "$GM_PY_STRAY_PATHS" "$GM_WORK/snap-before" "$GM_WORK/snap-after" "$GM_APPLIED_FILES") || _gm_stray='?'
  if [ -n "$_gm_stray" ]; then
    gm_revert
    gm_die "$GM_EX_TREE_MISMATCH" TREE-MISMATCH "$_gm_id: the apply changed files outside the patch: $_gm_stray"
  fi
  gm_require_visible "$_gm_i" after-apply
  gm_build_check "$_gm_i" build1
  _gm_built=$?
  # The prebuilt node of the mutated tree, for a row that reads it: a compile error in it is UNVIABLE, any other
  # failure ERROR. A mutant that breaks only the node build is no test failure of a row that never runs the node.
  if [ "$_gm_built" = 0 ] && [ "${GM_M_KIND[$_gm_i]}" != just ] && [ "$_gm_node" = 1 ]; then
    if ! gm_dev_mutant just node-prebuild >"$GM_RUN_DIR/$_gm_id/prebuild1.log" 2>&1; then
      if gm_compile_error "$GM_RUN_DIR/$_gm_id/prebuild1.log"; then _gm_built=1; else _gm_built=3; fi
    fi
  fi
  if [ "$_gm_built" = 1 ]; then
    GM_VERDICT=UNVIABLE
  elif [ "$_gm_built" = 2 ]; then
    GM_VERDICT=NOT-REBUILT
  elif [ "$_gm_built" = 3 ]; then
    GM_VERDICT=ERROR
  else
    _gm_n=1
    _gm_worst=''
    while [ "$_gm_n" -le "${GM_M_REPEAT[$_gm_i]}" ]; do
      gm_run_killer "$_gm_i" "$_gm_n"
      GM_FAILS=$GM_RK_FAILS
      # A repeat run is a kill only when every run kills; the worst verdict wins.
      case "$GM_RK_VERDICT:$_gm_worst" in
        KILLED:*) ;;
        ERROR:*) _gm_worst=ERROR ;;
        TIMEOUT:ERROR) ;;
        TIMEOUT:*) _gm_worst=TIMEOUT ;;
        *:ERROR | *:TIMEOUT) ;;
        *) _gm_worst=$GM_RK_VERDICT ;;
      esac
      gm_report "  $_gm_id run $_gm_n/${GM_M_REPEAT[$_gm_i]}: $GM_RK_VERDICT"
      _gm_n=$((_gm_n + 1))
    done
    GM_VERDICT=${_gm_worst:-KILLED}
  fi
  gm_revert || gm_die "$GM_EX_TREE_MISMATCH" TREE-MISMATCH "$_gm_id: git apply -R failed"
  gm_require_visible "$_gm_i" after-revert
  if [ "${GM_M_KIND[$_gm_i]}" != just ]; then
    # Without both rebuilds the volume may still hold the mutant's artifacts: the run stops. The node build is the
    # one of the gate above; the build of the selection after the revert runs for every row.
    if [ "$_gm_node" = 1 ] && ! gm_dev_mutant just node-prebuild >"$GM_RUN_DIR/$_gm_id/prebuild2.log" 2>&1; then
      GM_VERDICT=NOT-REBUILT
      GM_REVERT_BAD=1
    fi
    if ! gm_build_check "$_gm_i" build2; then
      GM_VERDICT=NOT-REBUILT
      GM_REVERT_BAD=1
    fi
  fi
  gm_verify_tree "after the revert of $_gm_id"
}
# end of group-mutants-mutant.sh
