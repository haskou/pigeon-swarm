#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=bash
# The cases and the planted bugs of the resume record and of the start disk check of the in-place group
# mutant runner (tools/dev/group-mutants-resume.sh, docs/dev.md, "Group-run mutants in place").
# Sourced by tools/dev/group-mutants-selftest.sh, which holds the fixture, the fakes and the harness.
#
# Every resume case builds a real first run in a fixture, changes ONE input (a byte of the tree, a
# manifest line, a variable of the environment, a file of the old run directory) and resumes. The
# plants of the main file make one comparison of the record always equal; the case named for it in
# resume_plant_cases must then turn red. The run directories are named by the second, so a case waits
# a second between two runs.

ALL_CASES+=(
  disk_refused_at_start_below_the_mutant_floor disk_at_the_mutant_floor_starts_the_run
  disk_check_at_start_follows_the_stale_clean record_has_a_tier_line_and_a_row_line_per_verdict
  resume_skips_the_tier_and_names_the_hashes resume_skips_a_killed_row_and_runs_the_rest
  resume_always_runs_flows_reuse_and_the_review_last
  resume_runs_the_tier_when_one_byte_of_the_tree_differs resume_runs_the_tier_when_an_untracked_file_differs
  resume_runs_the_tier_when_main_differs resume_runs_the_tier_when_the_crates_differ
  resume_runs_the_tier_when_the_extras_differ resume_runs_the_tier_when_the_volume_differs
  resume_runs_the_tier_when_a_runner_part_differs resume_runs_the_tier_when_the_dev_image_id_differs
  resume_runs_the_tier_when_the_lint_image_id_differs resume_runs_the_tier_when_the_old_log_changes
  resume_runs_the_tier_when_DEV_env_differs resume_runs_the_tier_when_KEYLINT_env_differs
  resume_runs_the_tier_when_CARGO_env_differs resume_runs_the_tier_when_RUST_env_differs
  resume_runs_the_tier_when_SCCACHE_env_differs resume_runs_the_tier_when_NEXTEST_env_differs
  resume_runs_the_tier_when_PIGEON_env_differs resume_runs_the_tier_when_CI_env_differs
  resume_runs_the_tier_when_TRYBUILD_env_differs resume_runs_the_tier_when_PROPTEST_env_differs
  resume_runs_the_tier_when_GM_env_differs
  resume_skips_nothing_when_a_fact_is_unreadable resume_refuses_a_record_of_a_red_tier
  resume_refuses_a_tier_that_changed_the_tree resume_ignores_a_truncated_record_line
  resume_ignores_a_record_line_with_extra_text
  resume_runs_a_row_when_the_patch_differs resume_runs_a_row_when_the_filter_differs
  resume_runs_a_row_when_the_repeat_or_killers_differ resume_runs_a_row_recorded_as_survived_or_unviable
  resume_runs_a_row_when_the_record_says_survived_over_a_kill_log
  resume_runs_a_row_whose_old_log_does_not_classify_killed
  resume_refuses_a_link_a_foreign_name_or_a_dir_without_a_record
  resume_refuses_when_a_newer_run_of_the_same_tree_holds_evidence
  resume_of_a_resume_reads_one_directory resume_needs_the_flag_not_the_environment
  resume_stops_when_the_carry_of_a_row_fails resume_stops_when_the_carry_of_the_tier_fails
  resume_carries_the_listed_tests_of_a_generated_row resume_runs_a_generated_row_when_the_old_list_is_missing
  resume_refuses_when_a_newer_run_with_invalid_facts_was_red
  carried_row_does_not_seed_a_list_key resume_reclassifies_a_not_set_log_as_error
  resume_runs_the_tier_when_the_readers_script_differs
)

PLANTS+=(
  "resume: tree not compared" "resume: main and base not compared" "resume: crates not compared"
  "resume: extras not compared" "resume: volume not compared" "resume: runner not compared"
  "resume: image not compared" "resume: env not compared"
  "resume: env prefix DEV_ dropped" "resume: env prefix KEYLINT_ dropped" "resume: env prefix CARGO dropped"
  "resume: env prefix RUST dropped" "resume: env prefix SCCACHE_ dropped" "resume: env prefix NEXTEST_ dropped"
  "resume: env prefix PIGEON_ dropped" "resume: env prefix CI_ dropped" "resume: env prefix TRYBUILD dropped"
  "resume: env prefix PROPTEST dropped" "resume: env prefix GM_ dropped"
  "resume: fact validation dropped" "resume: patch not compared" "resume: plan not compared"
  "resume: non-KILLED verdict accepted" "resume: log re-classification dropped"
  "resume: red tier written green" "resume: tier re-hash dropped" "resume: tier logs not compared"
  "resume: record line matched as a substring" "resume: source directory checks dropped"
  "resume: newer-run scan dropped" "resume: tier logs not carried" "resume: row logs not carried"
  "resume: review skipped when every row is carried" "resume: flows skipped with the tier"
  "resume: reuse skipped with the tier" "start floor 10 instead of 15" "start disk check before the stale clean"
  "per-patch disk check removed" "resume directory taken from the environment"
  "resume: row carry failure ignored" "resume: tier carry failure ignored"
  "resume: invalid-facts tier line not written" "resume: invalid-facts row line not written"
  "resume: listed tests of a carried row not carried" "resume: generated row without an old list carried"
)

# plant name -> the cases that guard it (the plants of this card; the main file holds the older ones).
resume_plant_cases() {
  case "$1" in
    "resume: tree not compared") echo resume_runs_the_tier_when_one_byte_of_the_tree_differs resume_runs_the_tier_when_an_untracked_file_differs ;;
    "resume: main and base not compared") echo resume_runs_the_tier_when_main_differs ;;
    "resume: crates not compared") echo resume_runs_the_tier_when_the_crates_differ ;;
    "resume: extras not compared") echo resume_runs_the_tier_when_the_extras_differ ;;
    "resume: volume not compared") echo resume_runs_the_tier_when_the_volume_differs ;;
    "resume: runner not compared") echo resume_runs_the_tier_when_a_runner_part_differs ;;
    "resume: image not compared") echo resume_runs_the_tier_when_the_dev_image_id_differs resume_runs_the_tier_when_the_lint_image_id_differs ;;
    "resume: env not compared") echo resume_runs_the_tier_when_DEV_env_differs ;;
    "resume: env prefix DEV_ dropped") echo resume_runs_the_tier_when_DEV_env_differs ;;
    "resume: env prefix KEYLINT_ dropped") echo resume_runs_the_tier_when_KEYLINT_env_differs ;;
    "resume: env prefix CARGO dropped") echo resume_runs_the_tier_when_CARGO_env_differs ;;
    "resume: env prefix RUST dropped") echo resume_runs_the_tier_when_RUST_env_differs ;;
    "resume: env prefix SCCACHE_ dropped") echo resume_runs_the_tier_when_SCCACHE_env_differs ;;
    "resume: env prefix NEXTEST_ dropped") echo resume_runs_the_tier_when_NEXTEST_env_differs ;;
    "resume: env prefix PIGEON_ dropped") echo resume_runs_the_tier_when_PIGEON_env_differs ;;
    "resume: env prefix CI_ dropped") echo resume_runs_the_tier_when_CI_env_differs ;;
    "resume: env prefix TRYBUILD dropped") echo resume_runs_the_tier_when_TRYBUILD_env_differs ;;
    "resume: env prefix PROPTEST dropped") echo resume_runs_the_tier_when_PROPTEST_env_differs ;;
    "resume: env prefix GM_ dropped") echo resume_runs_the_tier_when_GM_env_differs ;;
    "resume: fact validation dropped") echo resume_skips_nothing_when_a_fact_is_unreadable ;;
    "resume: patch not compared") echo resume_runs_a_row_when_the_patch_differs ;;
    "resume: plan not compared") echo resume_runs_a_row_when_the_filter_differs ;;
    "resume: non-KILLED verdict accepted") echo resume_runs_a_row_when_the_record_says_survived_over_a_kill_log ;;
    "resume: log re-classification dropped") echo resume_runs_a_row_whose_old_log_does_not_classify_killed ;;
    "resume: red tier written green") echo resume_refuses_a_record_of_a_red_tier ;;
    "resume: tier re-hash dropped") echo resume_refuses_a_tier_that_changed_the_tree ;;
    "resume: tier logs not compared") echo resume_runs_the_tier_when_the_old_log_changes ;;
    "resume: record line matched as a substring") echo resume_ignores_a_record_line_with_extra_text ;;
    "resume: source directory checks dropped") echo resume_refuses_a_link_a_foreign_name_or_a_dir_without_a_record ;;
    "resume: newer-run scan dropped") echo resume_refuses_when_a_newer_run_of_the_same_tree_holds_evidence ;;
    "resume: tier logs not carried" | "resume: row logs not carried") echo resume_of_a_resume_reads_one_directory ;;
    "resume: review skipped when every row is carried" | "resume: flows skipped with the tier" | "resume: reuse skipped with the tier") echo resume_always_runs_flows_reuse_and_the_review_last ;;
    "start floor 10 instead of 15") echo disk_refused_at_start_below_the_mutant_floor ;;
    "start disk check before the stale clean") echo disk_check_at_start_follows_the_stale_clean ;;
    "resume directory taken from the environment") echo resume_needs_the_flag_not_the_environment ;;
    "resume: row carry failure ignored") echo resume_stops_when_the_carry_of_a_row_fails ;;
    "resume: tier carry failure ignored") echo resume_stops_when_the_carry_of_the_tier_fails ;;
    "resume: invalid-facts tier line not written") echo resume_skips_nothing_when_a_fact_is_unreadable resume_refuses_when_a_newer_run_with_invalid_facts_was_red ;;
    "resume: invalid-facts row line not written") echo resume_skips_nothing_when_a_fact_is_unreadable ;;
    "resume: listed tests of a carried row not carried") echo resume_carries_the_listed_tests_of_a_generated_row ;;
    "resume: generated row without an old list carried") echo resume_runs_a_generated_row_when_the_old_list_is_missing ;;
    *) echo '' ;;
  esac
}

# --- helpers ----------------------------------------------------------------------------------

HEX40='[0-9a-f]\{40\}'
HEX64='[0-9a-f]\{64\}'
FACTS_RE="tree=$HEX64 main=$HEX40 base=$HEX40 crates=$HEX64 extras=$HEX64 volume=pigeon-target-ps-1 runner=$HEX64 image=$HEX64 env=$HEX64"
KILLER2='pigeon-store::database/a_short_wal_frame_for_a_data_page_is_refused_and_never_returns_a_row'

# The variables a case sets for its resume run: a library directory (a changed copy of the runner), and
# the variables to export.
RESUME_LIB=''
RESUME_EXPORT=''
# A directory put in front of PATH for the resume run (a `cp` that fails on purpose); empty = none.
RESUME_SHIM=''

# last_rd: the newest run directory of the outdir.
last_rd() { find "$OUTD" -maxdepth 1 -type d -name 'group-mutants-*' | LC_ALL=C sort | tail -n 1; }

# wait_a_second: a run directory is named by the second; the call log starts again for the next run.
wait_a_second() {
  sleep 1
  : >"$FK/calls.log"
}

# set_disk <KiB>...: the free disk the fake reports for the next reads, counted from the first read.
set_disk() {
  printf '%s\n' "$@" >"$FK/disk"
  rm -f "$FK/count.df"
}

# run_gm_resume <run dir>: gm_main --resume with the fakes bound, in a subshell (like run_gm).
run_gm_resume() {
  (
    cd "$WT" || exit 99
    # shellcheck disable=SC2034 # read by gm_main in the library
    if [ -n "$RESUME_LIB" ]; then GM_LIB_DIR=$RESUME_LIB; fi
    for _kv in $RESUME_EXPORT; do export "${_kv?}"; done
    # The shim directory, when a case sets one, is in front of PATH for this call only.
    PATH=${RESUME_SHIM:+$RESUME_SHIM:}$PATH GM_DEV=$WT/dev GM_DOCKER=$FX/bin/docker GM_TOUCH=$FX/bin/touch gm_main --resume "$1" "$MF"
  ) >"$FX/run.out" 2>&1
  RC=$?
}

# run_runner <args...>: the real runner and its self-copy, from the library directory under test.
run_runner() {
  # shellcheck disable=SC2154 # libdir is set by cases_mode in group-mutants-selftest.sh
  ( cd "$WT" && TMPDIR=$FX/tmp PATH="$FX/bin:$PATH" bash "$libdir/group-mutants.sh" "$@" ) >"$FX/run.out" 2>&1
  RC=$?
}

# rec_rewrite <run dir> <python expression>: replaces the lines of the resume record of a run by the
# value of the expression (a list built from `lines`).
rec_rewrite() {
  python3 -I -c 'import sys
path = sys.argv[1] + "/resume-record.txt"
lines = open(path).read().split("\n")[:-1]
lines = eval(sys.argv[2])
open(path, "w").write("".join(line + "\n" for line in lines))' "$1" "$2" || exit 2
}

# call_tags: the calls of the fake ./dev as one letter each, in order: D df, f flows, u reuse, C ci-crate,
# V ci-crate-review, L nextest list, N node-prebuild, B build, S visibility check, E environment
# preflight, R nextest run, X full empty of the volume, W the workspace sweep (`ci-crate.sh --clean-only /target`),
# K the same with `--prebuilt` (the dirty path of an in-flight marker in scope).
call_tags() {
  sed 's/^.* :: //' "$FK/calls.log" | awk '
    /^df -Pk/ { printf "D"; next }
    $0 == "just flows" { printf "f"; next }
    $0 == "just reuse" { printf "u"; next }
    /^just ci-crate-review/ { printf "V"; next }
    /^just ci-crate/ { printf "C"; next }
    /^cargo nextest list/ { printf "L"; next }
    $0 == "just node-prebuild" { printf "N"; next }
    /^cargo test --no-run/ { printf "B"; next }
    /^sh -c gm_visible_check=1/ { printf "S"; next }
    /^sh -c test/ { printf "E"; next }
    /^sh -c gm_clean_target/ { printf "X"; next }
    /^bash tools\/dev\/ci-crate.sh --clean-only \/target --prebuilt / { printf "K"; next }
    $0 == "bash tools/dev/ci-crate.sh --clean-only /target" { printf "W"; next }
    /cargo nextest run/ { printf "R"; next }
    { printf "?" }
    END { print "" }'
}

# green_first_run <fixture>: one row m1 that kills; run 1 is green. Leaves RD1 and a clean resume setup.
green_first_run() {
  RESUME_LIB=''
  RESUME_EXPORT=''
  RESUME_SHIM=''
  fx_new "$1"
  one mf_nextest m1 kill
  expect_rc 0
  RD1=$(last_rd)
  [ -f "$RD1/resume-record.txt" ] || fail "the first run left no resume record"
}

# disk_stopped_run <fixture>: m1 kills and m2 survives, and the disk stops the run before m2 (exit 89).
disk_stopped_run() {
  RESUME_LIB=''
  RESUME_EXPORT=''
  RESUME_SHIM=''
  fx_new "$1"
  set_disk 104857600 104857600 10485760
  { mf_head; mf_nextest m1 kill; mf_nextest m2 survive; } >"$MF"
  run_gm
  expect_rc 89
  RD1=$(last_rd)
}

# resume_with_room <run dir>: a second later, with room on the disk, resume the run.
resume_with_room() {
  wait_a_second
  set_disk 104857600
  run_gm_resume "$1"
}

# expect_tier_runs: the resume ran ci-crate again and used no tier record.
expect_tier_runs() {
  expect_call 'just ci-crate pigeon'
  expect_out 'resume: no tier record matches'
  expect_no_out 'skip tier'
}

# expect_row_runs: the resume did not carry the row over.
expect_row_runs() {
  expect_no_out 'skipped-from'
  expect_no_out 'skip row'
}

# --- the start disk check ---------------------------------------------------------------------

# 15 GiB is 15728640 KiB: DEV_MIN_FREE_GB 10 plus the 5 GiB of the mutant stage.
case_disk_refused_at_start_below_the_mutant_floor() {
  fx_new diskstartlow
  set_disk 15728639
  one mf_nextest m1 kill
  expect_rc 83
  expect_out 'DISK-REFUSED'
  expect_out 'before the card tier'
  expect_no_call 'just flows'
  expect_no_call 'just ci-crate'
  expect_tree
}

case_disk_at_the_mutant_floor_starts_the_run() {
  fx_new diskstartok
  set_disk 15728640
  one mf_nextest m1 kill
  expect_rc 0
  expect_out 'free-kib-start 15728640'
}

# The stale clean frees the space: a disk that is full before it and has room after it starts the run.
case_disk_check_at_start_follows_the_stale_clean() {
  fx_new diskstale
  # A valid INFLIGHT marker of a file outside crates/ and apps/: the full empty (X), then the sweep (W).
  marker_inflight_text m1 kill tools/guards/src/lib.rs '*' >"$(marker_path)"
  mkdir -p "$FK/target-dir/debug"
  : >"$FK/target-dir/debug/old"
  : >"$FK/df-low-until-clean"
  one mf_nextest m1 kill
  expect_rc 0
  expect_out 'stale-state'
  expect_no_out 'DISK-REFUSED'
}

# --- the record -------------------------------------------------------------------------------

case_record_has_a_tier_line_and_a_row_line_per_verdict() {
  RESUME_LIB=''
  RESUME_EXPORT=''
  fx_new recordlines
  PIGEON_CANARY=canary-value-1 one mf_nextest m1 kill
  expect_rc 0
  local rd rec
  rd=$(last_rd)
  rec=$rd/resume-record.txt
  grep -qx 'resume-record 1' "$rec" || fail "no format line"
  grep -qx "worktree $WT" "$rec" || fail "no worktree line"
  grep -qx "tree $H_BEFORE" "$rec" || fail "no tree line with the start hash"
  grep -q "^facts $FACTS_RE\$" "$rec" || fail "no facts line of the fixed format"
  grep -q "^tier green $FACTS_RE log=$HEX64 extra-logs=$HEX64\$" "$rec" || fail "no green tier line"
  grep -q "^row m1 KILLED $FACTS_RE patch=$HEX64 plan=$HEX64 logs=$HEX64\$" "$rec" || fail "no KILLED row line"
  [ "$(cat "$rd/m1/run1.rc")" = 100 ] || fail "the exit code of the killer run is not next to its log"
  grep -q 'free-kib-start ' "$rd/report.txt" || fail "no free-kib-start in the report"
  # Digests only: never a value of the environment.
  if grep -rq canary-value "$rd" "$FX/run.out"; then fail "an environment value is in the record, the report or the output"; fi
  fx_new recordsurvive
  one mf_nextest m1 survive
  expect_rc 1
  rd=$(last_rd)
  grep -q "^row m1 SURVIVED $FACTS_RE patch=$HEX64 plan=$HEX64 logs=$HEX64\$" "$rd/resume-record.txt" || fail "no SURVIVED row line"
}

# --- what a resume skips ----------------------------------------------------------------------

case_resume_skips_the_tier_and_names_the_hashes() {
  disk_stopped_run resumetier
  resume_with_room "$RD1"
  expect_rc 1
  expect_no_call 'just ci-crate pigeon'
  expect_call 'just flows'
  expect_call 'just reuse'
  local rd2 line sha
  rd2=$(last_rd)
  expect_out "resume-from $RD1 record-sha256 $(gm_sha256_file "$RD1/resume-record.txt")"
  line=$(grep '^tier green ' "$RD1/resume-record.txt")
  sha=$(printf '%s' "$line" | shasum -a 256 | cut -d' ' -f1)
  grep -qxF "skip tier ci-crate+extras line-sha256 $sha ci-crate-log-sha256 $(gm_sha256_file "$RD1/tier-ci-crate.log")" "$rd2/report.txt" ||
    fail "the report does not name the matched line and the old log hash"
  grep -qxF "$line" "$rd2/resume-record.txt" || fail "the matched tier line is not carried into the new record"
  [ -f "$rd2/tier-ci-crate.log" ] || fail "the old tier log is not carried into the new run"
}

case_resume_skips_a_killed_row_and_runs_the_rest() {
  disk_stopped_run resumerow
  resume_with_room "$RD1"
  expect_rc 1
  local rd2 line sha
  rd2=$(last_rd)
  expect_out "mutant m1 card PS-1 kind nextest KILLED skipped-from $RD1 line-sha256 "
  expect_out 'pigeon-store::database the_linked_sqlcipher_is_the_pinned_one_on_openssl_with_the_page_hmac'
  line=$(grep '^row m1 KILLED ' "$RD1/resume-record.txt")
  sha=$(printf '%s' "$line" | shasum -a 256 | cut -d' ' -f1)
  grep -qxF "skip row m1 tree=$H_BEFORE patch=$(gm_sha256_file "$PD/kill.patch") line-sha256 $sha" "$rd2/report.txt" ||
    fail "the report does not name the tree, the patch and the matched line of the row"
  expect_out 'mutant m2 card PS-1 kind nextest SURVIVED'
  expect_out 'resume-summary tier-skipped 1 rows-skipped 1 of 2'
  # The stopped run's last row (m1, build2=run) proved its revert and left the clean marker: the volume is kept, no
  # clean of it (no X), and the workspace sweep (W) comes first. m1 is not listed, not a baseline, not built; m2 is:
  # list, baseline run, 2 builds, killer run.
  expect_out 'volume was clean at the stop, kept'
  [ "$(call_tags)" = WDfuLNREDSBNRSNBV ] || fail "call sequence: $(call_tags)"
}

case_resume_always_runs_flows_reuse_and_the_review_last() {
  green_first_run fullskip
  wait_a_second
  run_gm_resume "$RD1"
  expect_rc 0
  expect_out 'resume-summary tier-skipped 1 rows-skipped 1 of 1'
  expect_out 'GREEN'
  # start disk check, flows, reuse, the environment preflight and the review: nothing else.
  [ "$(call_tags)" = WDfuEV ] || fail "call sequence of a full skip: $(call_tags)"
  expect_tree
}

# --- the tier runs again when one input differs -----------------------------------------------

# resume_tier_case <fixture> <command...>: run 1 is green; the command changes one input; the resume
# must run the tier and use no record.
resume_tier_case() {
  green_first_run "$1"
  shift
  "$@"
  wait_a_second
  run_gm_resume "$RD1"
  expect_tier_runs
}

mut_tree_byte() { echo 'pub fn z() {}' >>"$WT/crates/store/src/other.rs"; }
mut_untracked() { echo y >"$WT/crates/store/untracked-extra.rs"; }
mut_main() { git -C "$MAIN" commit -q --allow-empty -m 'main moves'; }
mut_crates() { { printf 'worktree %s\nvolume pigeon-target-ps-1\noutdir %s\ncrates pigeon-store\n' "$WT" "$OUTD"; mf_nextest m1 kill; } >"$MF"; }
mut_extras() { { mf_head; printf 'extra docs just doc\n'; mf_nextest m1 kill; } >"$MF"; }
mut_volume() { { printf 'worktree %s\nvolume pigeon-target-ps-2\noutdir %s\ncrates pigeon-store pigeon-node\n' "$WT" "$OUTD"; mf_nextest m1 kill; } >"$MF"; }
mut_dev_image() { printf 'sha256:%064d\n' 7 >"$FK/image-id.pigeon-dev"; }
mut_lint_image() { printf 'sha256:%064d\n' 8 >"$FK/image-id.pigeon-ps796-nightly"; }
mut_old_log() { echo more >>"$RD1/tier-ci-crate.log"; }
# One more comment line in a part of the runner: it still loads (the trailer stays last) and its hash changes.
mut_runner_part() {
  part_lib_copy
  { sed '$d' "$FX/lib/group-mutants-verdicts.sh"; echo '# one more comment line'; echo '# end of group-mutants-verdicts.sh'; } >"$FX/lib/cut"
  mv "$FX/lib/cut" "$FX/lib/group-mutants-verdicts.sh"
  RESUME_LIB=$FX/lib
}

case_resume_runs_the_tier_when_one_byte_of_the_tree_differs() { resume_tier_case tiertree mut_tree_byte; }
case_resume_runs_the_tier_when_an_untracked_file_differs() { resume_tier_case tieruntracked mut_untracked; }
case_resume_runs_the_tier_when_main_differs() { resume_tier_case tiermain mut_main; }
case_resume_runs_the_tier_when_the_crates_differ() { resume_tier_case tiercrates mut_crates; }
# An extra stage that is new has no old log; an extra with the same name and another command has one, and
# only the extras fact tells the two runs apart.
case_resume_runs_the_tier_when_the_extras_differ() {
  resume_tier_case tierextranew mut_extras
  RESUME_LIB=''
  RESUME_EXPORT=''
  fx_new tierextrasame
  { mf_head; printf 'extra docs just doc\n'; mf_nextest m1 kill; } >"$MF"
  run_gm
  expect_rc 0
  RD1=$(last_rd)
  { mf_head; printf 'extra docs just reuse\n'; mf_nextest m1 kill; } >"$MF"
  wait_a_second
  run_gm_resume "$RD1"
  expect_tier_runs
}
case_resume_runs_the_tier_when_the_volume_differs() { resume_tier_case tiervolume mut_volume; }
case_resume_runs_the_tier_when_a_runner_part_differs() { resume_tier_case tierrunner mut_runner_part; }
case_resume_runs_the_tier_when_the_dev_image_id_differs() { resume_tier_case tierdevimage mut_dev_image; }
case_resume_runs_the_tier_when_the_lint_image_id_differs() { resume_tier_case tierlintimage mut_lint_image; }
case_resume_runs_the_tier_when_the_old_log_changes() { resume_tier_case tieroldlog mut_old_log; }

# resume_env_case <fixture> <variable>: the variable is set in the resume run only.
resume_env_case() {
  green_first_run "$1"
  RESUME_EXPORT="$2=1"
  wait_a_second
  run_gm_resume "$RD1"
  expect_tier_runs
}

case_resume_runs_the_tier_when_DEV_env_differs() { resume_env_case envdev DEV_WASM; }
case_resume_runs_the_tier_when_KEYLINT_env_differs() { resume_env_case envkeylint KEYLINT_STAGES; }
case_resume_runs_the_tier_when_CARGO_env_differs() { resume_env_case envcargo CARGO_BUILD_JOBS; }
case_resume_runs_the_tier_when_RUST_env_differs() { resume_env_case envrust RUSTFLAGS; }
case_resume_runs_the_tier_when_SCCACHE_env_differs() { resume_env_case envsccache SCCACHE_BUCKET; }
case_resume_runs_the_tier_when_NEXTEST_env_differs() { resume_env_case envnextest NEXTEST_PROFILE; }
case_resume_runs_the_tier_when_PIGEON_env_differs() { resume_env_case envpigeon PIGEON_NODE_BIN; }
case_resume_runs_the_tier_when_CI_env_differs() { resume_env_case envci CI_CRATE_NODE; }
case_resume_runs_the_tier_when_TRYBUILD_env_differs() { resume_env_case envtrybuild TRYBUILD; }
case_resume_runs_the_tier_when_PROPTEST_env_differs() { resume_env_case envproptest PROPTEST_CASES; }
case_resume_runs_the_tier_when_GM_env_differs() { resume_env_case envgm GM_PROBE; }

# A fact that cannot be computed (the main branch is gone): nothing is skipped, also when the same fact is
# unreadable in both runs, and the lines of the run say facts-invalid.
case_resume_skips_nothing_when_a_fact_is_unreadable() {
  RESUME_LIB=''
  RESUME_EXPORT=''
  fx_new factsbad
  git -C "$MAIN" update-ref -d refs/heads/main
  one mf_nextest m1 kill
  expect_rc 0
  expect_out 'facts-invalid main'
  RD1=$(last_rd)
  # The run is seen by the newer-run scan: its tier and row lines exist and say facts-invalid, and no line
  # holds facts that a lookup could match.
  if grep -qE '^facts ' "$RD1/resume-record.txt"; then fail "a run with an unreadable fact recorded a facts line"; fi
  if grep -qE '^(tier|row) .* tree=' "$RD1/resume-record.txt"; then fail "a line of a run with an unreadable fact holds facts"; fi
  grep -q '^tier green facts-invalid log=' "$RD1/resume-record.txt" || fail "no tier line that says facts-invalid"
  grep -q '^row m1 KILLED facts-invalid patch=' "$RD1/resume-record.txt" || fail "no row line that says facts-invalid"
  wait_a_second
  run_gm_resume "$RD1"
  expect_call 'just ci-crate pigeon'
  expect_no_out 'skip tier'
  expect_row_runs
}

case_resume_refuses_a_record_of_a_red_tier() {
  RESUME_LIB=''
  RESUME_EXPORT=''
  fx_new redtier
  echo 1 >"$FK/rc.ci-crate"
  one mf_nextest m1 kill
  expect_rc 84
  RD1=$(last_rd)
  grep -q '^tier red ' "$RD1/resume-record.txt" || fail "no red tier line"
  if grep -q '^tier green ' "$RD1/resume-record.txt"; then fail "a red tier was recorded green"; fi
  rm -f "$FK/rc.ci-crate"
  wait_a_second
  run_gm_resume "$RD1"
  expect_rc 0
  expect_call 'just ci-crate pigeon'
  expect_out 'tier record red, not used'
  expect_no_out 'skip tier'
}

# A tier stage that wrote into the tree proves nothing about the tree it started on: the run is red
# (the tree changed), and its tier line is red even when the tree is put back before the resume.
case_resume_refuses_a_tier_that_changed_the_tree() {
  RESUME_LIB=''
  RESUME_EXPORT=''
  fx_new tierdirty
  : >"$FK/tier-dirties"
  one mf_nextest m1 kill
  expect_rc 90
  RD1=$(last_rd)
  if grep -q '^tier green ' "$RD1/resume-record.txt"; then fail "a tier that changed the tree was recorded green"; fi
  rm -f "$WT/crates/store/tier-made.rs" "$FK/tier-dirties"
  wait_a_second
  run_gm_resume "$RD1"
  expect_tier_runs
  expect_tree
}

case_resume_ignores_a_truncated_record_line() {
  green_first_run recordcut
  rec_rewrite "$RD1" '[line[:-5] if line.startswith(("tier ", "row ")) else line for line in lines]'
  wait_a_second
  run_gm_resume "$RD1"
  expect_tier_runs
  expect_row_runs
}

# A line that holds the expected line and more is another line: the match is the whole line.
case_resume_ignores_a_record_line_with_extra_text() {
  green_first_run recordlong
  rec_rewrite "$RD1" '[line + "0" if line.startswith(("tier ", "row ")) else line for line in lines]'
  wait_a_second
  run_gm_resume "$RD1"
  expect_tier_runs
  expect_row_runs
}

# --- the rows run again when one input differs ------------------------------------------------

case_resume_runs_a_row_when_the_patch_differs() {
  green_first_run rowpatch
  # The same path and the same plan, other bytes: the patch of the survive scenario.
  cp "$PD/survive.patch" "$PD/kill.patch"
  wait_a_second
  run_gm_resume "$RD1"
  expect_rc 1
  expect_out 'mutant m1 card PS-1 kind nextest SURVIVED'
  expect_row_runs
  expect_out 'skip tier'
}

case_resume_runs_a_row_when_the_filter_differs() {
  green_first_run rowfilter
  # shellcheck disable=SC2153 # KILLER1 is set in group-mutants-selftest.sh
  { mf_head; printf 'mutant id=m1 card=PS-1 patch=%s/kill.patch kind=nextest pkg=pigeon-store filter=%s killer=%s\n' "$PD" 'binary(database)&test(/the_linked_sqlcipher_is_the_pinned/)' "$KILLER1"; } >"$MF"
  wait_a_second
  run_gm_resume "$RD1"
  expect_rc 0
  expect_out ' KILLED free-kib'
  expect_row_runs
}

case_resume_runs_a_row_when_the_repeat_or_killers_differ() {
  green_first_run rowrepeat
  { mf_head; mf_nextest m1 kill repeat=3; } >"$MF"
  wait_a_second
  run_gm_resume "$RD1"
  expect_rc 0
  expect_out 'm1 run 3/3: KILLED'
  expect_row_runs
  green_first_run rowkillers
  # A second killer that the canned run does not fail: the row is ERROR now, and was not carried over.
  { mf_head; mf_nextest m1 kill "killer=$KILLER2"; } >"$MF"
  wait_a_second
  run_gm_resume "$RD1"
  expect_rc 1
  expect_out ' ERROR free-kib'
  expect_row_runs
}

case_resume_runs_a_row_recorded_as_survived_or_unviable() {
  RESUME_LIB=''
  RESUME_EXPORT=''
  fx_new rowsurvived
  { mf_head; mf_nextest m1 survive; mf_generated g2 unviable; } >"$MF"
  run_gm
  expect_rc 1
  RD1=$(last_rd)
  grep -q '^row m1 SURVIVED ' "$RD1/resume-record.txt" || fail "no SURVIVED row line"
  grep -q '^row g2 UNVIABLE ' "$RD1/resume-record.txt" || fail "no UNVIABLE row line"
  wait_a_second
  run_gm_resume "$RD1"
  expect_row_runs
  expect_out 'mutant m1 card PS-1 kind nextest SURVIVED'
  expect_out 'mutant g2 card PS-1 kind generated UNVIABLE'
  expect_out 'skip tier'
}

# The record says SURVIVED, the log is a real kill: a verdict other than KILLED never skips.
case_resume_runs_a_row_when_the_record_says_survived_over_a_kill_log() {
  green_first_run rowsaysurvived
  rec_rewrite "$RD1" '[line.replace(" KILLED ", " SURVIVED ") if line.startswith("row ") else line for line in lines]'
  wait_a_second
  run_gm_resume "$RD1"
  expect_rc 0
  expect_out ' KILLED free-kib'
  expect_row_runs
}

# The record says KILLED over a log that survived (its hashes match the log): the old log is
# classified again, and the word of the line is never trusted.
case_resume_runs_a_row_whose_old_log_does_not_classify_killed() {
  RESUME_LIB=''
  RESUME_EXPORT=''
  fx_new rowoldlog
  one mf_nextest m1 survive
  expect_rc 1
  RD1=$(last_rd)
  rec_rewrite "$RD1" '[line.replace(" SURVIVED ", " KILLED ") if line.startswith("row ") else line for line in lines]'
  wait_a_second
  run_gm_resume "$RD1"
  expect_rc 1
  expect_out 'mutant m1 card PS-1 kind nextest SURVIVED'
  expect_row_runs
}

# --- the resume source ------------------------------------------------------------------------

# expect_refused <path> <what>: a resume of the path ends with exit 94 before any ./dev call.
expect_refused() {
  : >"$FK/calls.log"
  run_gm_resume "$1"
  if [ "$RC" != 94 ]; then fail "$2: exit $RC, wanted 94"; fi
  expect_out RESUME-REFUSED
  if [ -s "$FK/calls.log" ]; then fail "$2: a dev call was made before the refusal"; fi
}

case_resume_refuses_a_link_a_foreign_name_or_a_dir_without_a_record() {
  green_first_run refusals
  local far=$OUTD/group-mutants-20990101T0000
  ln -s "$RD1" "${far}01Z-1"
  expect_refused "${far}01Z-1" "a link"
  rm -f "${far}01Z-1"
  cp -R "$RD1" "$OUTD/not-a-run-directory"
  expect_refused "$OUTD/not-a-run-directory" "a foreign name"
  rm -rf "$OUTD/not-a-run-directory"
  mkdir "${far}03Z-3"
  expect_refused "${far}03Z-3" "a directory without a record"
  rm -rf "${far}03Z-3"
  cp -R "$RD1" "${far}04Z-4"
  rec_rewrite "${far}04Z-4" '["worktree /elsewhere" if line.startswith("worktree ") else line for line in lines]'
  expect_refused "${far}04Z-4" "the record of another worktree"
  rm -rf "${far}04Z-4"
  cp -R "$RD1" "${far}05Z-5"
  ln -s /etc/hosts "${far}05Z-5/evil.log"
  expect_refused "${far}05Z-5" "a link inside the directory"
  rm -rf "${far}05Z-5"
  mkdir -p "$FX/elsewhere"
  cp -R "$RD1" "$FX/elsewhere/group-mutants-20990101T000006Z-6"
  expect_refused "$FX/elsewhere/group-mutants-20990101T000006Z-6" "a directory outside the outdir"
  cp -R "$RD1" "${far}07Z-7"
  rm "${far}07Z-7/resume-record.txt"
  ln -s "$RD1/resume-record.txt" "${far}07Z-7/resume-record.txt"
  expect_refused "${far}07Z-7" "a record that is a link"
  rm -rf "${far}07Z-7"
  # An empty path and a missing manifest are usage errors, not a resume.
  ( cd "$WT" && GM_DEV=$WT/dev GM_DOCKER=$FX/bin/docker GM_TOUCH=$FX/bin/touch gm_main --resume "$RD1" ) >"$FX/run.out" 2>&1
  RC=$?
  expect_rc 2
}

case_resume_refuses_when_a_newer_run_of_the_same_tree_holds_evidence() {
  disk_stopped_run newerrun
  resume_with_room "$RD1"
  expect_rc 1
  wait_a_second
  set_disk 104857600
  expect_refused "$RD1" "an older record with a newer run of the same tree"
  expect_out 'newer run'
  # The other way: a newer run of ANOTHER tree does not make the record stale.
  disk_stopped_run newerother
  wait_a_second
  set_disk 104857600
  echo other >"$WT/zz-other-tree.txt"
  run_gm
  expect_rc 1
  rm -f "$WT/zz-other-tree.txt"
  resume_with_room "$RD1"
  expect_rc 1
  expect_out 'skip tier'
  expect_out 'skipped-from'
}

# The record of a resume holds what it carried, with its logs: a third run reads the second directory
# only. The first directory is removed to prove it.
case_resume_of_a_resume_reads_one_directory() {
  disk_stopped_run chain
  resume_with_room "$RD1"
  expect_rc 1
  local rd2
  rd2=$(last_rd)
  grep -qx "from tier $(basename "$RD1")" "$rd2/resume-record.txt" || fail "the record of the resume does not say where the tier came from"
  grep -qx "from row m1 $(basename "$RD1")" "$rd2/resume-record.txt" || fail "the record of the resume does not say where the row came from"
  rm -rf "$RD1"
  resume_with_room "$rd2"
  expect_rc 1
  expect_out "resume-from $rd2 record-sha256 "
  expect_out 'skip tier'
  expect_out 'skip row m1 tree='
  expect_out "KILLED skipped-from $rd2"
  expect_no_call 'just ci-crate pigeon'
  # The second run ended with its review, so it left no marker: no clean first.
  [ "$(call_tags)" = WDfuLNREDSBNRSNBV ] || fail "call sequence: $(call_tags)"
}

# No variable of the environment and no option but --resume turns a skip on: the real runner (its
# library resets the resume state) is started with the old run directory in the environment.
case_resume_needs_the_flag_not_the_environment() {
  green_first_run envflag
  wait_a_second
  { mf_head; mf_nextest m1 kill; } >"$MF"
  ( cd "$WT" && GM_RESUME_DIR=$RD1 TMPDIR=$FX/tmp PATH="$FX/bin:$PATH" bash "$libdir/group-mutants.sh" "$MF" ) >"$FX/run.out" 2>&1
  RC=$?
  expect_rc 0
  expect_call 'just ci-crate pigeon'
  expect_no_out 'resume:'
  expect_no_out 'skip tier'
  expect_no_out 'skipped-from'
  # The flag does: the real runner, started twice the same way, carries the tier and the row over.
  fx_new envflagon
  { mf_head; mf_nextest m1 kill; } >"$MF"
  run_runner "$MF"
  expect_rc 0
  RD1=$(last_rd)
  wait_a_second
  run_runner --resume "$RD1" "$MF"
  expect_rc 0
  expect_out 'resume-summary tier-skipped 1 rows-skipped 1 of 1'
  expect_no_call 'just ci-crate pigeon'
}
# --- a carry that fails, the listed tests, a run that is not valid ------------------------------

# shim_cp <dir> <sh text>: a `cp` in <dir> that runs the text first (it sees the last argument as $last and
# exits 1 to fail the copy) and delegates every copy it did not fail. It stands for the scratch disk that fills during a
# carry, which is the case this card is about; no hook in the runner is needed.
shim_cp() {
  mkdir -p "$1"
  {
    printf '#!/bin/sh\n'
    printf 'for last; do :; done\n'
    printf '%s\n' "$2"
    printf 'exec /bin/cp "$@"\n'
  } >"$1/cp"
  chmod +x "$1/cp"
}

# A copy into the row folder fails: the run stops with exit 95 and the row gets no verdict line, so the
# run is not GREEN and no "skipped-from" line claims a row whose logs are not in this run directory.
case_resume_stops_when_the_carry_of_a_row_fails() {
  green_first_run carryrow
  # shellcheck disable=SC2016 # the text is for the shim, which expands it
  shim_cp "$FX/shim-row" 'case "$last" in */m1/) exit 1 ;; esac'
  RESUME_SHIM=$FX/shim-row
  wait_a_second
  run_gm_resume "$RD1"
  RESUME_SHIM=''
  expect_rc 95
  expect_out WRITE-FAILED
  expect_no_out GREEN
  expect_no_out 'skipped-from'
}

# The same for the old tier logs: the run stops before its patch checks, with its own record kept.
case_resume_stops_when_the_carry_of_the_tier_fails() {
  green_first_run carrytier
  # The last path component of a copy into the run directory starts with group-mutants-.
  # shellcheck disable=SC2016 # the text is for the shim, which expands it
  shim_cp "$FX/shim-tier" 'base=${last%/}; case "${base##*/}" in group-mutants-[0-9]*) exit 1 ;; esac'
  RESUME_SHIM=$FX/shim-tier
  wait_a_second
  run_gm_resume "$RD1"
  RESUME_SHIM=''
  expect_rc 95
  expect_out WRITE-FAILED
  expect_no_out GREEN
  expect_no_call 'cargo nextest list'
}

# A carried generated row reports the tests it listed, from the copy in its run directory; a resume of
# that resume (the first directory removed) still does.
case_resume_carries_the_listed_tests_of_a_generated_row() {
  RESUME_LIB=''
  RESUME_EXPORT=''
  RESUME_SHIM=''
  fx_new genlist
  one mf_generated g1 killgen
  expect_rc 0
  RD1=$(last_rd)
  [ -s "$RD1/list-g1.out" ] || fail "the first run left no list of g1"
  local first
  first=$(sed -n '1p' "$RD1/list-g1.out")
  wait_a_second
  run_gm_resume "$RD1"
  expect_rc 0
  expect_out 'skip row g1 tree='
  expect_out "(carried from $(basename "$RD1"))"
  expect_out "  $first"
  local rd2
  rd2=$(last_rd)
  cmp -s "$RD1/list-g1.out" "$rd2/list-g1.out" || fail "the list is not carried into the new run directory"
  rm -rf "$RD1"
  wait_a_second
  run_gm_resume "$rd2"
  expect_rc 0
  expect_out 'skip row g1 tree='
  expect_out "  $first"
}

# An old run of a generated row without its list cannot give the listed tests of the report: the row runs.
case_resume_runs_a_generated_row_when_the_old_list_is_missing() {
  RESUME_LIB=''
  RESUME_EXPORT=''
  RESUME_SHIM=''
  fx_new genlistgone
  one mf_generated g1 killgen
  expect_rc 0
  RD1=$(last_rd)
  rm -f "$RD1/list-g1.out"
  wait_a_second
  run_gm_resume "$RD1"
  expect_rc 0
  expect_row_runs
  expect_out 'skip tier'
}

# A run whose facts are invalid and whose tier is red is newer evidence for the tree (the ps-992 flake
# shape): its red tier line says facts-invalid, which no lookup can match, but the newer-run scan sees it,
# so a resume from the older green record is refused.
case_resume_refuses_when_a_newer_run_with_invalid_facts_was_red() {
  disk_stopped_run newerinvalid
  local main_sha rd2
  main_sha=$(git -C "$MAIN" rev-parse refs/heads/main)
  git -C "$MAIN" update-ref -d refs/heads/main
  echo 1 >"$FK/rc.ci-crate"
  wait_a_second
  set_disk 104857600
  run_gm
  expect_rc 84
  expect_out 'facts-invalid main'
  rd2=$(last_rd)
  grep -q '^tier red facts-invalid log=' "$rd2/resume-record.txt" || fail "the run with invalid facts wrote no red tier line"
  git -C "$MAIN" update-ref refs/heads/main "$main_sha"
  rm -f "$FK/rc.ci-crate"
  wait_a_second
  set_disk 104857600
  expect_refused "$RD1" "an older green record with a newer red run of invalid facts"
  expect_out 'newer run'
}

# --- the prebuilt node only for a row that reads it (PS-1162) ----------------------------------

# A carried row runs no list and seeds no key: the resume lists once, for the row that runs, into its own run
# directory, and the carried row has no list file there.
case_carried_row_does_not_seed_a_list_key() {
  disk_stopped_run carriedlist
  resume_with_room "$RD1"
  expect_rc 1
  local rd2
  rd2=$(last_rd)
  [ "$(grep -c 'cargo nextest list' "$FK/calls.log")" = 1 ] || fail "the resume did not list exactly once: $(grep -c 'cargo nextest list' "$FK/calls.log")"
  [ ! -e "$rd2/list-m1.out" ] || fail "a carried row got a list"
  [ -s "$rd2/list-m2.out" ] || fail "the row that runs has no list of its own"
}

# The classifier of a resume reads the old log of a carried row again: a log that holds the refusal of the
# node-spawning tests is ERROR whatever its record line says. The record line is rewritten with the digest of the
# changed log (else the line would not match and the row would run again for another reason).
case_resume_reclassifies_a_not_set_log_as_error() {
  RESUME_LIB=''
  RESUME_EXPORT=''
  RESUME_SHIM=''
  fx_new resumenotset
  node_list
  one mf_node_nextest n1 nodekill
  expect_rc 0
  RD1=$(last_rd)
  local old new
  old=$(sed -n 's/^row n1 KILLED .* logs=//p' "$RD1/resume-record.txt")
  # shellcheck disable=SC2016 # the text holds literal backticks
  printf 'PIGEON_NODE_BIN is not set: run the tests through `just test` or `just node-prebuild` first\n' >>"$RD1/n1/run1.log"
  mkdir -p "$FX/work"
  new=$(export GM_WORK=$FX/work; gm_row_runs "$RD1" n1 1 && printf '%s' "$GM_ROW_LOGS")
  if [ -z "$old" ] || [ -z "$new" ] || [ "$old" = "$new" ]; then fail "the digest of the changed log was not computed ($old, $new)"; fi
  rec_rewrite "$RD1" "[line.replace('logs=$old', 'logs=$new') if line.startswith('row ') else line for line in lines]"
  wait_a_second
  run_gm_resume "$RD1"
  expect_row_runs
  expect_out ' KILLED free-kib'
}

# The readers script is a part of the runner that the resume record binds: one more comment line in it changes the
# runner digest, so the tier runs again.
mut_readers_part() {
  part_lib_copy
  cp "$libdir/group-mutants-readers.py" "$FX/lib/"
  { sed '$d' "$FX/lib/group-mutants-readers.py"; echo '# one more comment line'; echo '# end of group-mutants-readers.py'; } >"$FX/lib/cut"
  mv "$FX/lib/cut" "$FX/lib/group-mutants-readers.py"
  RESUME_LIB=$FX/lib
}
case_resume_runs_the_tier_when_the_readers_script_differs() { resume_tier_case tierreaders mut_readers_part; }
# end of group-mutants-selftest-resume.sh
