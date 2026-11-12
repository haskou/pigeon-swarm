#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=bash
# The in-place group mutant runner: the card-tier stages, the signal handlers and the main flow.
# Sourced by tools/dev/group-mutants-lib.sh, which holds the state and the helpers every part uses
# (docs/dev.md, "Group-run mutants in place"). Bash 3.2 safe: the runner starts on the macOS host.


# gm_stage <name> <command...>: one card-tier stage into its own log; a red stage is remembered.
GM_TIER_RED=0
gm_stage() {
  _gm_name=$1
  shift
  gm_dev_plain "$@" >"$GM_RUN_DIR/tier-$_gm_name.log" 2>&1
  _gm_rc=$?
  if [ "$_gm_rc" -ne 0 ]; then GM_TIER_RED=1; fi
  gm_report "stage $_gm_name rc=$_gm_rc"
}

gm_on_signal() {
  gm_say "$1: reverting the patch in flight"
  gm_revert || gm_say "git apply -R failed: the tree may still be patched"
  if [ -n "$GM_H0" ]; then
    _gm_now=$(gm_tree_hash "$GM_WORK/snap-int") || _gm_now='unhashable'
    [ "$_gm_now" = "$GM_H0" ] || gm_say "after the revert the tree hash is $_gm_now, not $GM_H0"
  fi
  gm_report "interrupted by $1"
  exit "$GM_EX_INTERRUPTED"
}

gm_on_exit() {
  _gm_status=$?
  trap - EXIT
  if [ "$GM_APPLIED" = 1 ]; then gm_revert || gm_say "git apply -R failed on exit: the tree may still be patched"; fi
  if [ -n "$GM_WORK" ] && [ -d "$GM_WORK" ]; then rm -rf "$GM_WORK"; fi
  if [ -n "$GM_SELF_DIR" ] && [ -d "$GM_SELF_DIR" ]; then rm -rf "$GM_SELF_DIR"; fi
  exit "$_gm_status"
}

# --- the card tier and the rows ---------------------------------------------------------------

# gm_card_tier: flows and reuse always run (they read the ignored studio links that the tree hash does
# not cover); ci-crate and the extra stages run unless a resume proved them (gm_tier_skippable). Any
# red stage stops before a mutant (no mutant after a red tier).
gm_card_tier() {
  gm_tier_skippable || true
  gm_stage flows just flows
  gm_stage reuse just reuse
  if [ "$GM_SKIP_TIER" = 0 ]; then
    # shellcheck disable=SC2086 # the crates are validated words
    gm_stage ci-crate just ci-crate $GM_CRATES
    _gm_i=0
    while [ "$_gm_i" -lt "${#GM_EXTRA_NAMES[@]}" ]; do
      # shellcheck disable=SC2086 # the words are validated, never a shell text
      gm_stage "extra-${GM_EXTRA_NAMES[$_gm_i]}" ${GM_EXTRA_ARGV[$_gm_i]}
      _gm_i=$((_gm_i + 1))
    done
  fi
  gm_record_tier_result
  if [ "$GM_TIER_RED" = 1 ]; then
    gm_die "$GM_EX_TIER_RED" TIER-RED "the card tier is red: no mutant and no review (see tier-*.log)"
  fi
}

# The rows: whether one is not KILLED (a generated UNVIABLE is allowed), and how many a resume carried.
GM_ROWS_RED=0
GM_ROWS_SKIPPED=0

# gm_report_fails: the names of the failing tests of the last verdict, indented under its line.
gm_report_fails() {
  if [ -n "$GM_FAILS" ]; then printf '%s\n' "$GM_FAILS" | sed 's/^/    /' | tee -a "$GM_REPORT" >&3; fi
}

# gm_run_rows: every row of the plan, in order: carried over from the resumed run, or applied, run and
# reverted (and then recorded). A row whose rebuild after the revert is deferred to the next row is recorded by
# that row, once its revert is proven (group-mutants-mutant.sh, gm_defer_settle); no deferral is pending at a
# carried row or after the last row.
gm_run_rows() {
  _gm_i=0
  while [ "$_gm_i" -lt "${#GM_M_ID[@]}" ]; do
    if [ "${GM_M_SKIP[$_gm_i]-0}" = 1 ]; then
      gm_defer_assert_none "the next row is carried over from $GM_RESUME_NAME"
      gm_skip_row "$_gm_i" || gm_write_failed "${GM_M_ID[$_gm_i]}: the logs of the row could not be carried from $GM_RESUME_NAME into $GM_RUN_DIR (the row gets no verdict)"
      GM_ROWS_SKIPPED=$((GM_ROWS_SKIPPED + 1))
      gm_report_fails
    else
      gm_one_mutant "$_gm_i"
      gm_report "mutant ${GM_M_ID[$_gm_i]} card ${GM_M_CARD[$_gm_i]} kind ${GM_M_KIND[$_gm_i]} $GM_VERDICT free-kib-before $GM_LAST_FREE_KIB revert-ok build2=$GM_BUILD2"
      gm_report_fails
      if [ "$GM_REVERT_BAD" = 1 ]; then
        gm_die "$GM_EX_REVERT_NOT_REBUILT" REVERT-NOT-REBUILT "${GM_M_ID[$_gm_i]}: after the revert the node or the build did not rebuild clean: the volume may hold the mutant (marker stays, no review)"
      fi
      # The volume is clean only after a row whose build2 ran (GM_BUILD2=run, GM_REVERT_BAD=0 above) and with no
      # deferral open: after build2=deferred-to-<id> it still holds this row's artifacts until the next row's build
      # proves its revert, so the marker stays the INFLIGHT of the row. A failed rewrite leaves the INFLIGHT.
      if [ "$GM_BUILD2" = run ] && [ -z "$GM_DEFER_FROM" ]; then
        gm_volume_idle
        gm_marker_write clean || gm_report "marker-rewrite-failed: the marker of ${GM_M_ID[$_gm_i]} stays in flight (the next run cleans the workspace output)"
      fi
      if [ "$GM_DEFER_FROM" != "$_gm_i" ]; then gm_record_row "$_gm_i"; fi
    fi
    case "$GM_VERDICT:${GM_M_KIND[$_gm_i]}" in
      KILLED:*) ;;
      UNVIABLE:generated) ;;
      *) GM_ROWS_RED=1 ;;
    esac
    _gm_i=$((_gm_i + 1))
  done
  gm_defer_assert_none "after the last row"
}

# --- main -------------------------------------------------------------------------------------

# gm_main [--resume <run dir>] <manifest>: runs the whole group mutant run. GM_DEV, GM_DOCKER and
# GM_TOUCH must be bound by the caller; the current directory must be the card worktree.
gm_main() {
  exec 3>&1 4>&2
  _gm_resuming=0
  _gm_resume_arg=''
  if [ "${1-}" = --resume ] && [ "$#" -eq 3 ]; then
    _gm_resuming=1
    _gm_resume_arg=$2
    shift 2
  fi
  if [ "$#" -ne 1 ]; then
    gm_say "usage: group-mutants.sh [--resume <run dir>] <manifest file>"
    exit 2
  fi
  if [ -z "${GM_DEV-}" ] || [ -z "${GM_DOCKER-}" ] || [ -z "${GM_TOUCH-}" ]; then
    gm_say "internal: GM_DEV, GM_DOCKER and GM_TOUCH are not bound"
    exit 2
  fi
  [ -f "$1" ] || { gm_say "manifest $1 is not a file"; exit 2; }
  _gm_manifest=$(cd "$(dirname "$1")" && pwd -P)/$(basename "$1")
  python3 -I -c 'import tomllib' 2>/dev/null || { gm_say "python3 with tomllib (3.11 or later) is required"; exit 2; }
  GM_WORK=$(mktemp -d "${TMPDIR:-/tmp}/group-mutants-work.XXXXXX") || exit 2
  trap gm_on_exit EXIT
  trap 'gm_on_signal INT' INT
  trap 'gm_on_signal TERM' TERM
  trap 'gm_on_signal HUP' HUP
  gm_py "$GM_PY_MANIFEST" "$_gm_manifest" >"$GM_WORK/plan" || exit 2
  gm_load_plan || exit 2
  # shellcheck source=tools/dev/disk-guard.sh
  . "$GM_LIB_DIR/disk-guard.sh"
  gm_preflight
  GM_RUN_DIR=$GM_OUTDIR/group-mutants-$(date -u +%Y%m%dT%H%M%SZ)-$$
  mkdir -p "$GM_RUN_DIR" || exit 2
  GM_REPORT=$GM_RUN_DIR/report.txt
  : >"$GM_REPORT"
  _gm_head=$(gm_git rev-parse HEAD)
  GM_H_START=$(gm_tree_hash "$GM_WORK/snap-start") || gm_die "$GM_EX_TREE_MISMATCH" TREE-MISMATCH "the tree could not be hashed"
  gm_record_open
  gm_report "group-mutants report"
  gm_report "worktree $GM_WORKTREE"
  gm_report "head $_gm_head"
  gm_report "tree-hash-start $GM_H_START"
  gm_report "volume $GM_VOLUME"
  gm_report "manifest-sha256 $(gm_sha256_file "$_gm_manifest")"
  if [ -n "$GM_SELF_DIR" ]; then
    gm_report "runner-sha256 $(gm_sha256_file "$GM_SELF_DIR/group-mutants.sh") $(gm_sha256_file "$GM_SELF_DIR/group-mutants-lib.sh") $(gm_sha256_file "$GM_SELF_DIR/disk-guard.sh")"
  else
    gm_report "runner-sha256 $(gm_sha256_file "$GM_LIB_DIR/group-mutants-lib.sh") $(gm_sha256_file "$GM_LIB_DIR/disk-guard.sh") (library only)"
  fi
  # The library is split into parts (shell files and Python scripts next to it): every part of the
  # closed list GM_PARTS is hashed too, so the report names all the code that ran.
  for _gm_part in "${GM_PARTS[@]}"; do
    gm_report "runner-part-sha256 $_gm_part $(gm_sha256_file "$GM_LIB_DIR/$_gm_part")"
  done
  _gm_i=0
  while [ "$_gm_i" -lt "${#GM_M_ID[@]}" ]; do
    GM_M_PATCH_SHA[_gm_i]=$(gm_sha256_file "${GM_M_PATCH[$_gm_i]}")
    gm_report "patch ${GM_M_ID[$_gm_i]} ${GM_M_PATCH_SHA[$_gm_i]}"
    _gm_i=$((_gm_i + 1))
  done
  # Every refusal of the resume source comes before the first ./dev call.
  if [ "$_gm_resuming" = 1 ]; then gm_resume_open "$_gm_resume_arg"; fi
  gm_marker_check
  gm_workspace_sweep
  gm_start_disk_check
  gm_facts
  gm_card_tier
  gm_check_patches
  gm_decide_row_skips
  gm_check_killers
  # The readers of the prebuilt node are read from the worktree after the card tier and before the first
  # patch (H0 below equals the start hash, so the derivation saw the tree the mutants start from), and
  # after the lists, which are one input of the decision of every row.
  gm_derive_readers
  gm_decide_prebuild
  gm_baseline
  gm_env_preflight
  GM_H0=$(gm_tree_hash "$GM_WORK/snap-h0") || gm_die "$GM_EX_TREE_MISMATCH" TREE-MISMATCH "the tree could not be hashed"
  [ "$GM_H0" = "$GM_H_START" ] || gm_die "$GM_EX_TREE_MISMATCH" TREE-MISMATCH "the card tier changed the tree: $GM_H_START != $GM_H0"
  gm_report "tree-hash-h0 $GM_H0"
  gm_marker_write clean || gm_die "$GM_EX_PATCH_REFUSED" PATCH-REFUSED "the in-flight marker could not be written (a field outside its charset, or the marker or its temp file is a link or a folder): nothing was applied"
  gm_run_rows
  # The review runs last: its clean and sweep purge every mutant artifact from the volume. It also
  # runs when a resume carried every row over.
  # shellcheck disable=SC2086
  gm_dev_plain just ci-crate-review $GM_CRATES >"$GM_RUN_DIR/tier-ci-crate-review.log" 2>&1
  _gm_rc=$?
  gm_report "stage ci-crate-review rc=$_gm_rc"
  gm_report "resume-summary tier-skipped $GM_SKIP_TIER rows-skipped $GM_ROWS_SKIPPED of ${#GM_M_ID[@]}"
  if [ "$_gm_rc" -ne 0 ]; then
    gm_report "RED: ci-crate-review failed (the in-flight marker stays)"
    exit 1
  fi
  rm -f "$GM_GITDIR/$GM_MARKER_NAME"
  if [ "$GM_ROWS_RED" = 1 ]; then
    gm_report "RED: a mutant is not KILLED (see the verdicts above)"
    exit 1
  fi
  gm_report "GREEN: every mutant KILLED, review green"
  exit 0
}
# end of group-mutants-run.sh
