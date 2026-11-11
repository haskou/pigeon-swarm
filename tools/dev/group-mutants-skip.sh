#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=bash
# The in-place group mutant runner: what a resume may skip, the card tier and the rows, and the lines
# that record them. Sourced by tools/dev/group-mutants-lib.sh, which holds the state and the helpers
# every part uses (docs/dev.md, "Group-run mutants in place"). Bash 3.2 safe: the runner starts on
# the macOS host. The record, the facts and the check of the run directory are in
# group-mutants-resume.sh; the binds that make a skip safe are listed in its header.

# --- the card tier ----------------------------------------------------------------------------

# gm_tier_log_digests <dir>: sets GM_TL_LOG (the sha256 of the ci-crate log) and GM_TL_EXTRA (the
# sha256 of the `name sha256` lines of the extra stage logs, in manifest order) from the tier logs in <dir>.
gm_tier_log_digests() {
  GM_TL_LOG=$(gm_sha256_file "$1/tier-ci-crate.log" 2>/dev/null) || return 1
  _gm_tl_text=''
  _gm_tl_i=0
  while [ "$_gm_tl_i" -lt "${#GM_EXTRA_NAMES[@]}" ]; do
    _gm_tl_sha=$(gm_sha256_file "$1/tier-extra-${GM_EXTRA_NAMES[$_gm_tl_i]}.log" 2>/dev/null) || return 1
    _gm_tl_text="$_gm_tl_text${GM_EXTRA_NAMES[$_gm_tl_i]} $_gm_tl_sha
"
    _gm_tl_i=$((_gm_tl_i + 1))
  done
  GM_TL_EXTRA=$(gm_sha256_text "$_gm_tl_text")
}

# gm_tier_line <state> <ci-crate log sha256> <extra logs sha256>: the record line of the tier, built the
# same way to write it and to look for it.
gm_tier_line() {
  printf 'tier %s %s log=%s extra-logs=%s' "$1" "$(gm_facts_field)" "$2" "$3"
}

# gm_tier_skippable: with --resume, 0 (and GM_SKIP_TIER=1) only when the old record holds the green
# tier line that THIS run's facts and the old logs give. A red line, a line of other facts or a
# changed log never matches.
gm_tier_skippable() {
  GM_SKIP_TIER=0
  [ -n "$GM_RESUME_DIR" ] || return 1
  [ -n "$GM_FACTS" ] || { gm_report "resume: the facts are not complete, the tier runs"; return 1; }
  mkdir -p "$GM_WORK/old-tier" || return 1
  gm_snapshot_file "$GM_RESUME_DIR/tier-ci-crate.log" "$GM_WORK/old-tier/tier-ci-crate.log" || true
  _gm_ts_i=0
  while [ "$_gm_ts_i" -lt "${#GM_EXTRA_NAMES[@]}" ]; do
    gm_snapshot_file "$GM_RESUME_DIR/tier-extra-${GM_EXTRA_NAMES[$_gm_ts_i]}.log" "$GM_WORK/old-tier/tier-extra-${GM_EXTRA_NAMES[$_gm_ts_i]}.log" || true
    _gm_ts_i=$((_gm_ts_i + 1))
  done
  if gm_tier_log_digests "$GM_WORK/old-tier"; then
    GM_TIER_LINE=$(gm_tier_line green "$GM_TL_LOG" "$GM_TL_EXTRA")
    if gm_record_has "$GM_TIER_LINE"; then
      GM_SKIP_TIER=1
      gm_report "skip tier ci-crate+extras line-sha256 $(gm_sha256_text "$GM_TIER_LINE") ci-crate-log-sha256 $GM_TL_LOG"
      return 0
    fi
  fi
  if grep -qF -- "tier red $GM_FACTS " "$GM_RESUME_DIR/resume-record.txt"; then
    gm_report "resume: tier record red, not used"
  fi
  gm_report "resume: no tier record matches this run, the tier runs"
  return 1
}

# gm_record_tier_result: after the tier stages. The tier is green only when every stage of this run
# is rc 0 AND the tree hashes to the start hash again right now (a stage that wrote into the tree
# proves nothing about the tree it started on). A skipped tier carries the old logs into this run, so
# that a resume of this run needs only this directory; a carry that fails stops the run (WRITE-FAILED),
# it is never dropped without a word. Every run writes a tier line, red included and with invalid
# facts included (gm_facts_field): the newer-run scan reads it.
gm_record_tier_result() {
  _gm_tr_state=red
  _gm_tr_post=$(gm_tree_hash "$GM_WORK/snap-tier") || _gm_tr_post=''
  if [ "$GM_TIER_RED" = 0 ]; then
    if [ "$_gm_tr_post" = "$GM_H_START" ]; then _gm_tr_state=green; fi
  fi
  _gm_tr_src=$GM_RUN_DIR
  if [ "$GM_SKIP_TIER" = 1 ]; then
    _gm_tr_src=$GM_WORK/old-tier
    cp -- "$_gm_tr_src/"* "$GM_RUN_DIR/" || gm_write_failed "the old tier logs could not be carried into $GM_RUN_DIR"
    gm_record_line "from tier $GM_RESUME_NAME"
  fi
  # A tier log that is missing cannot back a green line: the line is red and names no log.
  if ! gm_tier_log_digests "$_gm_tr_src"; then
    GM_TL_LOG=none
    GM_TL_EXTRA=none
    _gm_tr_state=red
  fi
  gm_record_line "$(gm_tier_line "$_gm_tr_state" "$GM_TL_LOG" "$GM_TL_EXTRA")"
}

# --- the rows ---------------------------------------------------------------------------------

# gm_plan_digest <index>: the sha256 of the plan record of a row (the parser output: id, card, patch
# path, kind, repeat, selection, filter, killers, recipe, expected exit code and line).
gm_plan_digest() {
  gm_sha256_text "$(printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s' \
    "${GM_M_ID[$1]}" "${GM_M_CARD[$1]}" "${GM_M_PATCH[$1]}" "${GM_M_KIND[$1]}" "${GM_M_REPEAT[$1]}" \
    "${GM_M_SELECT[$1]}" "${GM_M_FILTER[$1]}" "${GM_M_KILLERS[$1]}" "${GM_M_RECIPE[$1]}" \
    "${GM_M_EXPECT_RC[$1]}" "${GM_M_EXPECT_LINE[$1]}")"
}

# gm_row_runs <dir> <id> <repeat>: reads <dir>/<id>/run<n>.log and run<n>.rc for every repeat. Sets
# GM_ROW_RCS (the exit codes, space separated) and GM_ROW_LOGS (the sha256 of the `n log-sha256 rc`
# lines). Fails when a file is missing or an exit code is not a number of up to three digits.
gm_row_runs() {
  _gm_rr_text=''
  GM_ROW_RCS=''
  _gm_rr_n=1
  while [ "$_gm_rr_n" -le "$3" ]; do
    _gm_rr_sha=$(gm_sha256_file "$1/$2/run$_gm_rr_n.log" 2>/dev/null) || return 1
    read -r _gm_rr_rc <"$1/$2/run$_gm_rr_n.rc" 2>/dev/null || return 1
    case "$_gm_rr_rc" in
      '' | *[!0-9]*) return 1 ;;
    esac
    [ "${#_gm_rr_rc}" -le 3 ] || return 1
    _gm_rr_text="$_gm_rr_text$_gm_rr_n $_gm_rr_sha $_gm_rr_rc
"
    GM_ROW_RCS="$GM_ROW_RCS $_gm_rr_rc"
    _gm_rr_n=$((_gm_rr_n + 1))
  done
  GM_ROW_LOGS=$(gm_sha256_text "$_gm_rr_text")
}

# gm_row_line <index> <verdict> <logs digest>: the record line of a row, in one fixed format, built the
# same way to write a verdict and to look for one.
gm_row_line() {
  _gm_rl="row ${GM_M_ID[$1]} $2 $(gm_facts_field)"
  _gm_rl="$_gm_rl patch=${GM_M_PATCH_SHA[$1]}"
  _gm_rl="$_gm_rl plan=$(gm_plan_digest "$1")"
  _gm_rl="$_gm_rl logs=$3"
  printf '%s' "$_gm_rl"
}

# gm_record_row <index>: after a real run of a row (its revert verified, its rebuilds green); a run
# with invalid facts writes the line too (gm_facts_field).
gm_record_row() {
  _gm_rw_logs=none
  if gm_row_runs "$GM_RUN_DIR" "${GM_M_ID[$1]}" "${GM_M_REPEAT[$1]}"; then _gm_rw_logs=$GM_ROW_LOGS; fi
  gm_record_line "$(gm_row_line "$1" "$GM_VERDICT" "$_gm_rw_logs")"
}

# gm_row_reclassify <index>: the old logs of the row, with their exit codes, give KILLED for every
# repeat under the current classifier and the current killers. Sets GM_FAILS from the last repeat.
gm_row_reclassify() {
  _gm_rk_n=1
  for _gm_rk_rc in $GM_ROW_RCS; do
    _gm_rk_log=$GM_WORK/old-row-$1/${GM_M_ID[$1]}/run$_gm_rk_n.log
    if [ "${GM_M_KIND[$1]}" = just ]; then
      _gm_rk_out=$(gm_classify_just "$_gm_rk_log" "$_gm_rk_rc" "${GM_M_EXPECT_RC[$1]}" "${GM_M_EXPECT_LINE[$1]}")
    else
      _gm_rk_out=$(gm_classify_nextest "$_gm_rk_log" "$_gm_rk_rc" "${GM_M_KIND[$1]}" "${GM_M_KILLERS[$1]}")
    fi
    [ "$(printf '%s\n' "$_gm_rk_out" | sed -n '1p')" = KILLED ] || return 1
    GM_FAILS=$(printf '%s\n' "$_gm_rk_out" | sed '1d')
    _gm_rk_n=$((_gm_rk_n + 1))
  done
}

# gm_row_skippable <index>: with --resume, 0 only when the old record holds the KILLED line that this
# run's facts, patch hash, plan record and the old logs give, AND the old logs classify KILLED again.
# The snapshot of the logs lives in the work folder until gm_skip_row carries it on.
gm_row_skippable() {
  [ -n "$GM_RESUME_DIR" ] && [ -n "$GM_FACTS" ] || return 1
  _gm_rs_id=${GM_M_ID[$1]}
  mkdir -p "$GM_WORK/old-row-$1/$_gm_rs_id" || return 1
  _gm_rs_n=1
  while [ "$_gm_rs_n" -le "${GM_M_REPEAT[$1]}" ]; do
    for _gm_rs_ext in log rc; do
      gm_snapshot_file "$GM_RESUME_DIR/$_gm_rs_id/run$_gm_rs_n.$_gm_rs_ext" "$GM_WORK/old-row-$1/$_gm_rs_id/run$_gm_rs_n.$_gm_rs_ext" || return 1
    done
    _gm_rs_n=$((_gm_rs_n + 1))
  done
  # The listed tests of a generated row are part of its report: a carried row needs them too. An old
  # run without the file does not carry the row. The list is evidence only; what binds the skip is the
  # line and the logs.
  if [ "${GM_M_KIND[$1]}" = generated ]; then
    gm_snapshot_file "$GM_RESUME_DIR/list-$_gm_rs_id.out" "$GM_WORK/old-row-$1/list-$_gm_rs_id.out" || return 1
  fi
  gm_row_runs "$GM_WORK/old-row-$1" "$_gm_rs_id" "${GM_M_REPEAT[$1]}" || return 1
  _gm_rs_line=$(gm_row_line "$1" KILLED "$GM_ROW_LOGS")
  gm_record_has "$_gm_rs_line" || return 1
  gm_row_reclassify "$1" || return 1
  GM_M_SKIP_LINE[$1]=$_gm_rs_line
  GM_M_SKIP_FAILS[$1]=$GM_FAILS
}

# gm_decide_row_skips: after the patch checks. GM_M_SKIP[i] is 1 for a row to carry over; the report
# names the line hash that allowed each skip.
# shellcheck disable=SC2034 # GM_M_SKIP is read by gm_run_rows, gm_check_killers and gm_baseline
gm_decide_row_skips() {
  GM_M_SKIP=()
  GM_M_SKIP_LINE=()
  GM_M_SKIP_FAILS=()
  _gm_ds_i=0
  while [ "$_gm_ds_i" -lt "${#GM_M_ID[@]}" ]; do
    GM_M_SKIP[_gm_ds_i]=0
    if gm_row_skippable "$_gm_ds_i"; then
      GM_M_SKIP[_gm_ds_i]=1
      gm_report "skip row ${GM_M_ID[$_gm_ds_i]} tree=$GM_H_START patch=${GM_M_PATCH_SHA[$_gm_ds_i]} line-sha256 $(gm_sha256_text "${GM_M_SKIP_LINE[$_gm_ds_i]}")"
    fi
    _gm_ds_i=$((_gm_ds_i + 1))
  done
}

# gm_skip_row <index>: a skipped row stays in the record of this run with its logs, its line and where
# it came from; the verdict line says so. A carry copies <id>/run<n>.log and <id>/run<n>.rc for every
# repeat and, for a generated row, list-<id>.out. It returns 1 when a copy fails, with no verdict claimed
# (GM_VERDICT=ERROR, no failing names): gm_run_rows stops the run then, so a row never gets a verdict
# line whose logs and record line are not in this run directory.
gm_skip_row() {
  GM_VERDICT=ERROR
  GM_FAILS=''
  _gm_sk_id=${GM_M_ID[$1]}
  mkdir -p "$GM_RUN_DIR/$_gm_sk_id" || return 1
  cp -- "$GM_WORK/old-row-$1/$_gm_sk_id/"* "$GM_RUN_DIR/$_gm_sk_id/" || return 1
  if [ "${GM_M_KIND[$1]}" = generated ]; then
    cp -- "$GM_WORK/old-row-$1/list-$_gm_sk_id.out" "$GM_RUN_DIR/list-$_gm_sk_id.out" || return 1
    gm_report "listed $_gm_sk_id: $(grep -c . "$GM_RUN_DIR/list-$_gm_sk_id.out") tests (carried from $GM_RESUME_NAME)"
    while IFS= read -r _gm_sk_line; do gm_report "  $_gm_sk_line"; done <"$GM_RUN_DIR/list-$_gm_sk_id.out"
  fi
  gm_record_line "from row $_gm_sk_id $GM_RESUME_NAME"
  gm_record_line "${GM_M_SKIP_LINE[$1]}"
  GM_VERDICT=KILLED
  GM_FAILS=${GM_M_SKIP_FAILS[$1]}
  gm_report "mutant $_gm_sk_id card ${GM_M_CARD[$1]} kind ${GM_M_KIND[$1]} KILLED skipped-from $GM_RESUME_DIR line-sha256 $(gm_sha256_text "${GM_M_SKIP_LINE[$1]}")"
}
# end of group-mutants-skip.sh
