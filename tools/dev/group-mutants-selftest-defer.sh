#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=bash
# The cases and the planted bugs of the rebuild after the revert, once per block of rows, of the in-place group
# mutant runner (tools/dev/group-mutants-mutant.sh, gm_may_defer_build2 and the gm_defer_* functions;
# docs/dev.md, "Group-run mutants in place"). Sourced by tools/dev/group-mutants-selftest.sh, which holds the
# fixture, the fakes, the harness and the plant table (PLANT_PY); this file adds its cases to ALL_CASES, its
# plant names to PLANTS and answers defer_plant_cases.
#
# The fixture's reader of the prebuilt node is pigeon-store, so a row that selects it never defers its rebuild
# (a reader row keeps both node builds and its build2). The deferral cases use rows that select pigeon-node
# only: `-p pigeon-node`, the filter binary(wire), the killer pigeon-node::wire/a_client_reaches_the_node, and
# patches of crates/node (the d_* patches, cut by defer_mk_patches from fx_new). The fake build prints a
# `Compiling` line for each package whose file was touched since the last build; the knob $FK/omit.<n> holds
# fixed patterns that build call <n> leaves out of its output (a package whose rebuild is missing).
#
# Each end-to-end case leaves exactly one term of the deferral predicate refusing; the terms that the parser
# makes impossible to reach alone (a row of kind just has the selection `-`, so its selection never equals
# another row's) are held by the direct cases of the predicate and of the state functions.

ALL_CASES+=(
  defer_build2_when_the_next_row_has_the_same_selection_and_every_file
  a_block_of_rows_rebuilds_once
  a_different_file_of_the_same_package_runs_build2
  crypto_then_core_runs_build2
  a_row_before_a_different_selection_runs_build2
  an_unviable_row_runs_build2 an_error_row_runs_build2 a_timeout_row_runs_build2
  a_star_row_runs_build2 a_row_before_a_star_row_runs_build2
  a_row_before_a_just_row_runs_build2 a_row_before_a_resumed_row_runs_build2
  a_reader_row_runs_both_prebuilds_and_build2
  a_row_before_a_reader_row_runs_build2 a_reader_row_before_a_non_reader_row_runs_build2
  the_last_row_runs_build2_before_the_review
  build1_without_the_deferred_package_line_exits_93
  a_failed_build1_after_a_deferral_runs_build2_with_the_union_check
  report_names_build2_and_the_checked_packages
  a_stop_after_a_deferred_row_keeps_the_in_flight_marker a_block_that_ends_with_build2_run_leaves_the_clean_marker
  a_deferred_row_is_recorded_only_after_its_revert_is_proven
  the_checks_after_the_revert_stay_on_a_row_that_defers
  a_deferral_needs_every_term_of_the_predicate
  an_unproven_deferral_stops_the_run
  a_build_check_after_a_deferral_needs_the_deferred_package
)

PLANTS+=(
  "deferral: files compared as packages" "deferral: files matched as substrings"
  "deferral: selection compared as packages" "deferral: any verdict accepted"
  "deferral: star of the row not refused" "deferral: star of the next row not refused"
  "deferral: next row of kind just not refused" "deferral: row of kind just not refused"
  "deferral: carried next row not refused" "deferral: bound dropped"
  "deferral: reader flag of the row ignored" "deferral: reader flag of the next row ignored"
  "deferral: failed build accepted" "deferral: missing proof falls to the row mark"
  "deferral: deferred packages left out of the build check" "deferral: marker removed after a deferred row"
  "deferral: deferred row recorded at once" "deferral: deferred row recorded with the verdict of the next row"
  "deferral: settled after a failed rebuild" "deferral: pending deferral not checked"
  "deferral: two deferrals at once" "deferral: a row that builds nothing proves a deferral"
  "rebuild field dropped from the report line" "deferral: checked packages not reported"
)

# plant name -> the cases that guard it (the texts of the plants are in PLANT_PY of the main file).
defer_plant_cases() {
  case "$1" in
    "deferral: files compared as packages") echo a_different_file_of_the_same_package_runs_build2 a_deferral_needs_every_term_of_the_predicate ;;
    "deferral: files matched as substrings") echo a_deferral_needs_every_term_of_the_predicate ;;
    "deferral: selection compared as packages") echo a_row_before_a_different_selection_runs_build2 a_deferral_needs_every_term_of_the_predicate ;;
    "deferral: any verdict accepted") echo an_error_row_runs_build2 a_timeout_row_runs_build2 a_deferral_needs_every_term_of_the_predicate ;;
    "deferral: star of the row not refused") echo a_star_row_runs_build2 a_deferral_needs_every_term_of_the_predicate ;;
    "deferral: star of the next row not refused") echo a_row_before_a_star_row_runs_build2 a_deferral_needs_every_term_of_the_predicate ;;
    "deferral: next row of kind just not refused" | "deferral: row of kind just not refused") echo a_row_before_a_just_row_runs_build2 a_deferral_needs_every_term_of_the_predicate ;;
    "deferral: carried next row not refused") echo a_row_before_a_resumed_row_runs_build2 a_deferral_needs_every_term_of_the_predicate ;;
    "deferral: bound dropped") echo the_last_row_runs_build2_before_the_review ;;
    "deferral: reader flag of the row ignored") echo a_reader_row_before_a_non_reader_row_runs_build2 a_deferral_needs_every_term_of_the_predicate ;;
    "deferral: reader flag of the next row ignored") echo a_row_before_a_reader_row_runs_build2 a_deferral_needs_every_term_of_the_predicate ;;
    "deferral: failed build accepted") echo a_deferral_needs_every_term_of_the_predicate ;;
    "deferral: missing proof falls to the row mark") echo build1_without_the_deferred_package_line_exits_93 ;;
    "deferral: deferred packages left out of the build check") echo a_build_check_after_a_deferral_needs_the_deferred_package ;;
    "deferral: marker removed after a deferred row") echo a_stop_after_a_deferred_row_keeps_the_in_flight_marker ;;
    "deferral: deferred row recorded at once" | "deferral: deferred row recorded with the verdict of the next row") echo a_deferred_row_is_recorded_only_after_its_revert_is_proven ;;
    "deferral: settled after a failed rebuild") echo a_failed_build1_after_a_deferral_runs_build2_with_the_union_check ;;
    "deferral: pending deferral not checked" | "deferral: two deferrals at once" | "deferral: a row that builds nothing proves a deferral") echo an_unproven_deferral_stops_the_run ;;
    "rebuild field dropped from the report line" | "deferral: checked packages not reported") echo report_names_build2_and_the_checked_packages ;;
    *) echo '' ;;
  esac
}

# --- the patches ------------------------------------------------------------------------------

# defer_replace <path> <old> <new>: the first occurrence of a text in a file (python, never sed -i).
defer_replace() {
  python3 -I -c 'import sys
path, old, new = sys.argv[1:4]
text = open(path).read()
assert old in text, old
open(path, "w").write(text.replace(old, new, 1))' "$1" "$2" "$3"
}

# defer_edit_tree <scenario file> <scenario> [other] [lock]: run in the worktree by mk_edit. It sets the scenario of
# the file and, for the words that follow, edits one more file: `other` the second node file, `lock` Cargo.lock
# (a patch that needs no package and so names `*`).
defer_edit_tree() {
  local file=$1 scenario=$2 more
  shift 2
  defer_replace "$file" 'scenario: none' "scenario: $scenario" || return 1
  for more in "$@"; do
    case "$more" in
      other) defer_replace crates/node/src/other.rs 'pub fn a() -> u32 { 1 }' 'pub fn a() -> u32 { 11 }' || return 1 ;;
      lock) defer_replace Cargo.lock 'version = 4' 'version = 4 # edit' || return 1 ;;
    esac
  done
}

# defer_mk_patches: cut the d_* patches from the clean tree (called by fx_new). The files of each:
#   d_<scenario>              crates/node/src/lib.rs
#   d_nodekill_other          lib.rs and crates/node/src/other.rs (a superset of d_nodekill)
#   d_nodekill_lock           lib.rs and Cargo.lock (a `*` requirement)
#   d_nodekill_lock_other     lib.rs, other.rs and Cargo.lock (a superset of d_nodekill_lock)
#   d_other_only              crates/node/src/other.rs (another file of the same package)
defer_mk_patches() {
  local scenario
  for scenario in nodekill survive unviable otherfail refuse timeout nodedirty; do
    mk_edit "d_$scenario" defer_edit_tree crates/node/src/lib.rs "$scenario"
  done
  mk_edit d_nodekill_other defer_edit_tree crates/node/src/lib.rs nodekill other
  mk_edit d_nodekill_lock defer_edit_tree crates/node/src/lib.rs nodekill lock
  mk_edit d_nodekill_lock_other defer_edit_tree crates/node/src/lib.rs nodekill other lock
  mk_edit d_other_only defer_edit_tree crates/node/src/other.rs nodekill
}

# --- helpers ----------------------------------------------------------------------------------

# defer_rows <id> <patch name> ...: the manifest of node rows (non-readers) and a run.
defer_rows() {
  { mf_head; while [ "$#" -ge 2 ]; do mf_node_nextest "$1" "$2"; shift 2; done; } >"$MF"
  : >"$FK/calls.log"
  run_gm
}

# expect_seq <call tags>: the whole sequence of ./dev calls (call_tags of the resume file: D df, f flows, u reuse,
# C ci-crate, L list, N node-prebuild, R nextest run, E environment preflight, S visibility check, B build,
# V review, X stale clean, W workspace sweep, K workspace sweep with the prebuilt node).
expect_seq() {
  local got
  got=$(call_tags)
  [ "$got" = "$1" ] || fail "call sequence $got, wanted $1"
}

# The start of every run of non-reader rows: the workspace sweep (W), the disk (D), the tier (f u C), one list (L), one
# baseline (R), the environment preflight (E). A row that rebuilds is D S B R S B; a row that defers is D S B R S.
DEFER_START=WDfuCLRE

# expect_builds <number>: the builds (`cargo test --no-run`) of the run.
expect_builds() {
  local got
  got=$(grep -c -- '--no-run' "$FK/calls.log")
  [ "$got" = "$1" ] || fail "$got builds, wanted $1"
}

# expect_no_deferral: the report names no deferral.
expect_no_deferral() {
  expect_no_out 'build2=deferred-to'
  expect_no_out 'build1 after deferral'
}

# marker_is_there: the in-flight marker is in the git directory of the worktree.
marker_is_there() { [ -e "$MAIN/.git/worktrees/wt/group-mutants-in-flight" ]; }

# record_rows: the row ids of the resume record of the newest run, in order, one per line.
record_rows() { awk '$1 == "row" { print $2 " " $3 }' "$(last_rd)/resume-record.txt"; }

# --- the end-to-end cases ---------------------------------------------------------------------

# The next row builds the same selection and patches every file of this row: the rebuild after the revert is
# deferred to its first build, which shows the package; the last row rebuilds before the review.
case_defer_build2_when_the_next_row_has_the_same_selection_and_every_file() {
  fx_new defer-same
  node_list
  defer_rows n1 d_nodekill n2 d_nodekill_other
  expect_rc 0
  expect_seq "${DEFER_START}DSBRSDSBRSBV"
  expect_builds 3
  expect_no_call 'just node-prebuild'
  expect_out 'build2=deferred-to-n2'
  expect_out 'n2 build1 after deferral from n1 checked: pigeon-node'
  [ "$(record_rows | tr '\n' ' ')" = 'n1 KILLED n2 KILLED ' ] || fail "the record of the rows: $(record_rows | tr '\n' ' ')"
  expect_tree
}

# Three rows in a block rebuild once, after the last; each row's first build proves the one before.
case_a_block_of_rows_rebuilds_once() {
  fx_new defer-block
  node_list
  defer_rows n1 d_nodekill n2 d_nodekill_other n3 d_nodekill_other
  expect_rc 0
  expect_seq "${DEFER_START}DSBRSDSBRSDSBRSBV"
  expect_out 'mutant n1 card PS-1 kind nextest KILLED'
  expect_out 'build2=deferred-to-n2'
  expect_out 'build2=deferred-to-n3'
  expect_out 'n2 build1 after deferral from n1 checked: pigeon-node'
  expect_out 'n3 build1 after deferral from n2 checked: pigeon-node'
  [ "$(record_rows | tr '\n' ' ')" = 'n1 KILLED n2 KILLED n3 KILLED ' ] || fail "the record of the rows: $(record_rows | tr '\n' ' ')"
  expect_tree
}

# C1: another file of the same package is no superset: the row rebuilds between the two (D S B R S B twice). The
# other direction (the next row patches fewer files) rebuilds too.
case_a_different_file_of_the_same_package_runs_build2() {
  fx_new defer-otherfile
  node_list
  defer_rows n1 d_nodekill n2 d_other_only
  expect_rc 0
  expect_seq "${DEFER_START}DSBRSBDSBRSBV"
  expect_no_deferral
  defer_rows n1 d_nodekill_other n2 d_nodekill
  expect_rc 0
  expect_seq "${DEFER_START}DSBRSBDSBRSBV"
  expect_no_deferral
}

# C2, second case: row N patches the store, row N+1 only the node (the false KILLED of a union rule: N+1 would link
# the unrebuilt store of N). Both select pigeon-node, so the selection alone does not stop it: the files do.
case_crypto_then_core_runs_build2() {
  fx_new defer-cryptocore
  node_list
  defer_rows n1 nodekill n2 d_nodekill
  expect_rc 0
  expect_seq "${DEFER_START}DSBRSBDSBRSBV"
  expect_no_deferral
}

# The same files, another selection string: no deferral, though the packages are the same.
case_a_row_before_a_different_selection_runs_build2() {
  fx_new defer-selection
  node_list
  { mf_head
    mf_raw n1 d_nodekill '-p pigeon-node' "$FILTER_NODE" "$NODE_KILLER"
    mf_raw n2 d_nodekill_other '-p pigeon-node -p pigeon-node' "$FILTER_NODE" "$NODE_KILLER"
  } >"$MF"
  run_gm
  expect_rc 0
  expect_seq WDfuCLLRREDSBRSBDSBRSBV
  expect_no_deferral
}

# C3: an UNVIABLE row, an ERROR row and a TIMEOUT row rebuild at once. UNVIABLE and the failed build are also
# held by the build term; the killer-side ERROR and the TIMEOUT only by the verdict term.
case_an_unviable_row_runs_build2() {
  fx_new defer-unviable
  node_list
  defer_rows n1 d_unviable n2 d_nodekill_other
  expect_rc 1
  expect_out ' UNVIABLE free-kib'
  expect_seq "${DEFER_START}DSBSBDSBRSBV"
  expect_no_deferral
  expect_tree
}

case_an_error_row_runs_build2() {
  fx_new defer-error
  node_list
  defer_rows n1 d_otherfail n2 d_nodekill_other
  expect_rc 1
  expect_out ' ERROR free-kib'
  expect_seq "${DEFER_START}DSBRSBDSBRSBV"
  expect_no_deferral
  # A build that failed with no compile error of cargo is an ERROR too.
  defer_rows n1 d_refuse n2 d_nodekill_other
  expect_rc 1
  expect_out ' ERROR free-kib'
  expect_seq "${DEFER_START}DSBSBDSBRSBV"
  expect_no_deferral
}

case_a_timeout_row_runs_build2() {
  fx_new defer-timeout
  printf 'r3 tests::fails_on_purpose\nr3 tests::sleeps_past_the_timeout\n' >"$FK/list.out"
  { mf_head
    mf_raw n1 d_timeout '-p pigeon-node' 'binary(r3)' 'r3/tests::sleeps_past_the_timeout'
    mf_raw n2 d_nodekill_other '-p pigeon-node' 'binary(r3)' 'r3/tests::sleeps_past_the_timeout'
  } >"$MF"
  run_gm
  expect_rc 1
  expect_out ' TIMEOUT free-kib'
  expect_seq "${DEFER_START}DSBRSBDSBRSBV"
  expect_no_deferral
}

# C3: a row whose files need no package (Cargo.lock) names `*`: no deferral from it, and none into it.
case_a_star_row_runs_build2() {
  fx_new defer-star
  node_list
  defer_rows n1 d_nodekill_lock n2 d_nodekill_lock_other
  expect_rc 0
  expect_seq "${DEFER_START}DSBRSBDSBRSBV"
  expect_no_deferral
}

case_a_row_before_a_star_row_runs_build2() {
  fx_new defer-beforestar
  node_list
  defer_rows n1 d_nodekill n2 d_nodekill_lock
  expect_rc 0
  expect_seq "${DEFER_START}DSBRSBDSBRSBV"
  expect_no_deferral
}

# A recipe row builds nothing: no deferral into it and none from it (the row N+1 of kind just has the selection `-`,
# so the selection term holds here first; the direct case of the predicate holds the kind terms alone).
case_a_row_before_a_just_row_runs_build2() {
  fx_new defer-just
  node_list
  { mf_head; mf_node_nextest n1 d_nodekill; mf_deny d1 denyfail; } >"$MF"
  : >"$FK/calls.log"
  run_gm
  expect_rc 0
  expect_builds 2
  expect_no_deferral
  { mf_head; mf_deny d1 denyfail; mf_node_nextest n1 d_nodekill; } >"$MF"
  : >"$FK/calls.log"
  run_gm
  expect_builds 2
  expect_no_deferral
}

# A resumed run carries a KILLED row over: the row before it cannot defer to it (a carried row builds nothing). Run
# 1 defers n1 (SURVIVED) to n2 and records both after the proof; the resume reruns n1 and carries n2.
case_a_row_before_a_resumed_row_runs_build2() {
  # shellcheck disable=SC2034 # read by run_gm_resume in group-mutants-selftest-resume.sh, sourced with this file
  RESUME_LIB='' RESUME_EXPORT='' RESUME_SHIM=''
  fx_new defer-resumed
  node_list
  defer_rows n1 d_survive n2 d_nodekill_other
  expect_rc 1
  expect_out 'build2=deferred-to-n2'
  [ "$(record_rows | tr '\n' ' ')" = 'n1 SURVIVED n2 KILLED ' ] || fail "the record of the rows: $(record_rows | tr '\n' ' ')"
  local rd1
  rd1=$(last_rd)
  wait_a_second
  set_disk 104857600
  run_gm_resume "$rd1"
  expect_rc 1
  expect_out 'skip row n2'
  expect_builds 2
  expect_no_deferral
  expect_out 'mutant n1 card PS-1 kind nextest SURVIVED'
  expect_tree
}

# Option A: a reader row keeps both node builds and its build2, whatever the next row is.
case_a_reader_row_runs_both_prebuilds_and_build2() {
  fx_new defer-reader
  { mf_head; mf_nextest m1 kill; mf_nextest m2 kill; } >"$MF"
  : >"$FK/calls.log"
  run_gm
  expect_rc 0
  expect_seq WDfuCLNREDSBNRSNBDSBNRSNBV
  expect_no_deferral
  expect_out 'revert-ok build2=run'
}

# A next row that is a reader (its list holds a binary of the reader package) takes no deferral: the same selection
# string, another filter and another list. N is no reader, so only the term of the next row stops it.
case_a_row_before_a_reader_row_runs_build2() {
  fx_new defer-before-reader
  node_list
  node_list_reader_second
  { mf_head
    mf_raw n1 d_nodekill '-p pigeon-node' "$FILTER_NODE" "$NODE_KILLER"
    mf_raw n2 d_nodekill_other '-p pigeon-node' "$FILTER_NODE|binary(extra)" "$NODE_KILLER"
  } >"$MF"
  run_gm
  expect_rc 0
  expect_seq WDfuCLLRNREDSBRSBDSBNRSNBV
  expect_no_deferral
}

# And a reader row N takes none into a next row that is no reader.
case_a_reader_row_before_a_non_reader_row_runs_build2() {
  fx_new defer-reader-first
  node_list
  node_list_reader_first
  { mf_head
    mf_raw n1 d_nodekill '-p pigeon-node' "$FILTER_NODE" "$NODE_KILLER"
    mf_raw n2 d_nodekill_other '-p pigeon-node' "$FILTER_NODE|binary(extra)" "$NODE_KILLER"
  } >"$MF"
  run_gm
  expect_rc 0
  expect_seq WDfuCLLNRREDSBNRSNBDSBRSBV
  expect_no_deferral
}

# list.<call>.out for the two keys of the reader cases: the first call (row n1) and the second (row n2).
node_list_reader_second() {
  cp "$FK/list.out" "$FK/list.1.out"
  { cat "$FK/list.out"; echo 'pigeon-store::database a_database_test'; } >"$FK/list.2.out"
}
node_list_reader_first() {
  cp "$FK/list.out" "$FK/list.2.out"
  { cat "$FK/list.out"; echo 'pigeon-store::database a_database_test'; } >"$FK/list.1.out"
}

# C5: the last row always runs its build2, and it comes before the review; alone or after a block.
case_the_last_row_runs_build2_before_the_review() {
  fx_new defer-last
  node_list
  defer_rows n1 d_nodekill
  expect_rc 0
  expect_seq "${DEFER_START}DSBRSBV"
  defer_rows n1 d_nodekill n2 d_nodekill_other
  expect_rc 0
  expect_seq "${DEFER_START}DSBRSDSBRSBV"
  [[ "$(call_tags)" == *BV ]] || fail "the last call before the review is not a build"
  expect_no_out 'refused'
}

# C4: row N+1 builds without a Compiling line for the package of the deferred row: the run stops with exit 93, the
# marker stays, no killer runs for N+1, no review, the patch of N+1 is reverted (the EXIT trap) and N is not recorded.
case_build1_without_the_deferred_package_line_exits_93() {
  fx_new defer-missing
  node_list
  echo 'Compiling pigeon-node v' >"$FK/omit.2"
  defer_rows n1 d_nodekill n2 d_nodekill_other
  expect_rc 93
  expect_out 'REVERT-NOT-REBUILT'
  expect_out 'mutant n2 card PS-1 kind nextest NOT-REBUILT free-kib'
  expect_no_call 'ci-crate-review'
  expect_seq "${DEFER_START}DSBRSDSB"
  marker_is_there || fail "the in-flight marker is gone"
  [ "$(grep -c '^row n1 ' "$(last_rd)/resume-record.txt")" = 0 ] || fail "n1 is in the record before its revert was proven"
  expect_tree
}

# The first build after a deferral fails (not a missing line): no stop yet, the row's own build2 runs and checks the
# packages of both rows. Its Compiling line proves n1 (recorded then); a build2 without the line stops the run
# (exit 93) and n1 is not recorded.
case_a_failed_build1_after_a_deferral_runs_build2_with_the_union_check() {
  fx_new defer-failed-build1
  node_list
  echo 2 >"$FK/fail-build-call"
  defer_rows n1 d_nodekill n2 d_nodekill_other
  expect_rc 1
  expect_out 'n2 build1 after deferral from n1 rc 3: proof moves to build2'
  expect_out ' ERROR free-kib'
  expect_seq "${DEFER_START}DSBRSDSBSBV"
  [ "$(record_rows | tr '\n' ' ')" = 'n1 KILLED n2 ERROR ' ] || fail "the record of the rows: $(record_rows | tr '\n' ' ')"
  fx_new defer-failed-build2
  node_list
  echo 2 >"$FK/fail-build-call"
  echo 'Compiling pigeon-node v' >"$FK/omit.3"
  defer_rows n1 d_nodekill n2 d_nodekill_other
  expect_rc 93
  expect_out 'REVERT-NOT-REBUILT'
  expect_no_call 'ci-crate-review'
  marker_is_there || fail "the in-flight marker is gone"
  [ "$(grep -c '^row n1 ' "$(last_rd)/resume-record.txt")" = 0 ] || fail "n1 is in the record before its revert was proven"
  expect_tree
}

# C8: every row says build2=run or build2=deferred-to-<id> after revert-ok, and the build after a deferral names the
# packages it checked (the report file holds the same lines).
case_report_names_build2_and_the_checked_packages() {
  fx_new defer-report
  node_list
  defer_rows n1 d_nodekill n2 d_nodekill_other
  expect_rc 0
  local report
  report=$(last_rd)/report.txt
  grep -q '^mutant n1 card PS-1 kind nextest KILLED free-kib-before [0-9]* revert-ok build2=deferred-to-n2$' "$report" || fail "no build2=deferred-to-n2 on the line of n1"
  grep -q '^mutant n2 card PS-1 kind nextest KILLED free-kib-before [0-9]* revert-ok build2=run$' "$report" || fail "no build2=run on the line of n2"
  grep -qx '  n2 build1 after deferral from n1 checked: pigeon-node' "$report" || fail "the build after the deferral names no packages"
  fx_new defer-report-store
  node_list
  defer_rows n1 d_nodekill_other n2 d_nodekill_lock_other
  report=$(last_rd)/report.txt
  grep -q ' revert-ok build2=run$' "$report" || fail "a row that rebuilds says no build2=run"
}

# C6: no path clears the marker between rows. The disk stops the run before the second patch of a block (exit 89): the
# first row deferred its rebuild, so the volume still holds its output and the marker is still the INFLIGHT form of n1
# (a CLEAN marker here would let the next run keep a volume that holds a mutant build). The next run, with the tree at h0,
# takes the dirty path (K: the workspace packages and the prebuilt node) and keeps the third-party output.
case_a_stop_after_a_deferred_row_keeps_the_in_flight_marker() {
  fx_new defer-stop
  node_list
  set_disk 104857600 104857600 10485760
  defer_rows n1 d_nodekill n2 d_nodekill_other
  expect_rc 89
  expect_out 'DISK-STOP'
  expect_out 'build2=deferred-to-n2'
  marker_is_there || fail "the marker is gone after a stop inside a block"
  expect_marker_form inflight n1
  mkdir -p "$FK/target-dir/debug"
  : >"$FK/target-dir/debug/third-party-dep"
  wait_a_second
  set_disk 104857600
  run_gm
  expect_rc 0
  expect_first_calls K
  grep -q ':: bash tools/dev/ci-crate.sh --clean-only /target --prebuilt pigeon-node$' "$FK/calls.log" || fail "the dirty path did not name the package of the marker"
  [ -e "$FK/target-dir/debug/third-party-dep" ] || fail "the third-party output of the kept volume was removed"
  expect_out 'stale-state: in-flight marker of n1'
}

# A block that ends with a row whose rebuild ran leaves the CLEAN marker at the disk stop that follows: the volume was
# rebuilt from the reverted tree, so the next run keeps it (W only, no K, no X).
case_a_block_that_ends_with_build2_run_leaves_the_clean_marker() {
  fx_new defer-block-end
  node_list
  set_disk 104857600 104857600 104857600 10485760
  defer_rows n1 d_nodekill n2 d_nodekill_other n3 d_nodekill
  expect_rc 89
  expect_out 'build2=deferred-to-n2'
  expect_out 'mutant n2 card PS-1 kind nextest KILLED'
  expect_marker_form clean
  wait_a_second
  set_disk 104857600
  run_gm
  expect_first_calls W
  case "$(call_tags)" in *K* | *X*) fail "a clean marker emptied the volume or took the dirty path: $(call_tags)" ;; esac
  expect_out 'marker without a mutant'
}

# H3: a deferred row goes into the record after its revert is proven and with its own verdict: the line of n1 is
# before the line of n2 and says SURVIVED; a stop before the proof leaves n1 out, so a resume reruns it.
case_a_deferred_row_is_recorded_only_after_its_revert_is_proven() {
  # shellcheck disable=SC2034 # read by run_gm_resume in group-mutants-selftest-resume.sh, sourced with this file
  RESUME_LIB='' RESUME_EXPORT='' RESUME_SHIM=''
  fx_new defer-record
  node_list
  defer_rows n1 d_survive n2 d_nodekill_other
  expect_rc 1
  [ "$(record_rows | tr '\n' ' ')" = 'n1 SURVIVED n2 KILLED ' ] || fail "the record of the rows: $(record_rows | tr '\n' ' ')"
  fx_new defer-record-stop
  node_list
  set_disk 104857600 104857600 10485760
  defer_rows n1 d_nodekill n2 d_nodekill_other
  expect_rc 89
  [ "$(grep -c '^row ' "$(last_rd)/resume-record.txt")" = 0 ] || fail "a row is in the record before its revert was proven: $(record_rows | tr '\n' ' ')"
  local rd1
  rd1=$(last_rd)
  wait_a_second
  set_disk 104857600
  run_gm_resume "$rd1"
  expect_rc 0
  expect_no_out 'skip row n1'
  expect_builds 3
  [ "$(record_rows | tr '\n' ' ')" = 'n1 KILLED n2 KILLED ' ] || fail "the record of the rows after the resume: $(record_rows | tr '\n' ' ')"
}

# C7: the per-row checks after the revert are the same on a row that defers: the container check (exit 92, no
# build) and the tree hash (exit 90).
case_the_checks_after_the_revert_stay_on_a_row_that_defers() {
  fx_new defer-visible
  node_list
  echo 2 >"$FK/stale-from"
  echo 1000 >"$FK/stale-per-call"
  defer_rows n1 d_nodekill n2 d_nodekill_other
  expect_rc 92
  expect_out 'INTERRUPTED'
  expect_builds 1
  expect_no_call 'ci-crate-review'
  marker_is_there || fail "the marker is gone"
  expect_tree
  fx_new defer-hash
  node_list
  defer_rows n1 d_nodedirty n2 d_nodekill_other
  expect_rc 90
  expect_out 'TREE-MISMATCH'
  expect_no_call 'ci-crate-review'
  marker_is_there || fail "the marker is gone after a tree mismatch"
}

# --- the direct cases -------------------------------------------------------------------------

NL=$'\n'
F_LIB=crates/node/src/lib.rs
F_OTHER=crates/node/src/other.rs

# defer_plan: the arrays of a plan of two rows (n1, n2) for which every term of the predicate holds: the same
# selection, the second row patches the first row's file and one more, KILLED, a package line each, neither a reader.
# shellcheck disable=SC2034 # read by the library functions
defer_plan() {
  GM_M_ID=(n1 n2)
  GM_M_CARD=(PS-1 PS-1)
  GM_M_KIND=(nextest nextest)
  GM_M_SELECT=('-p pigeon-node' '-p pigeon-node')
  GM_M_FILES=("$F_LIB" "$F_LIB$NL$F_OTHER")
  GM_M_REQUIRED=(pigeon-node pigeon-node)
  GM_M_SKIP=(0 0)
  GM_M_PREBUILD=(0 0)
  GM_VERDICT=KILLED
  GM_DEFER_FROM=''
  GM_DEFER_REQ=''
  GM_DEFER_VERDICT=''
  GM_WORKTREE=$WT
}

# defer_pred <wanted 0|1> <label> <change> [node flag of the row] [build rc] [row index]: gm_may_defer_build2 on the
# base plan after one change (a command, run with eval). The function is called directly in a subshell: an abort of
# the shell (an unset value under `set -u`) is an answer of 1 (refuse).
defer_pred() {
  local want=$1 label=$2 change=$3 flag=${4-0} brc=${5-0} index=${6-0} got
  (
    defer_plan
    eval "$change"
    gm_may_defer_build2 "$index" "$flag" "$brc"
  ) 2>>"$FX/predicate.err"
  got=$?
  [ "$got" = "$want" ] || fail "$label: the predicate answered $got, wanted $want"
}

# Every term of the predicate refuses on its own, and the base plan (and two variations that must pass) accepts.
# shellcheck disable=SC2016 # the changes are text for eval inside defer_pred
case_a_deferral_needs_every_term_of_the_predicate() {
  fx_new defer-terms
  local verdict
  defer_pred 0 'every term holds' ':'
  defer_pred 0 'a verdict of SURVIVED' 'GM_VERDICT=SURVIVED'
  defer_pred 0 'a next row that patches more files' 'GM_M_FILES[1]="$F_LIB$NL$F_OTHER${NL}crates/node/src/more.rs"'
  defer_pred 1 'no next row' ':' 0 0 1
  defer_pred 1 'a carried next row' 'GM_M_SKIP[1]=1'
  defer_pred 1 'a row of kind just' 'GM_M_KIND[0]=just'
  defer_pred 1 'a next row of kind just, the rest equal' 'GM_M_KIND[1]=just'
  defer_pred 1 'two rows of kind just' 'GM_M_KIND[0]=just; GM_M_KIND[1]=just; GM_M_SELECT[0]=-; GM_M_SELECT[1]=-'
  defer_pred 1 'another selection' 'GM_M_SELECT[1]="-p pigeon-node -p pigeon-store"'
  defer_pred 1 'the same packages in another selection string' 'GM_M_SELECT[0]="-p pigeon-store -p pigeon-node"; GM_M_SELECT[1]="-p pigeon-node -p pigeon-store"'
  defer_pred 1 'an empty selection in both rows' 'GM_M_SELECT[0]=""; GM_M_SELECT[1]=""'
  defer_pred 1 'another file of the same package' 'GM_M_FILES[1]="$F_OTHER"'
  defer_pred 1 'a file name that only starts like the file' 'GM_M_FILES[1]="${F_LIB}2$NL$F_OTHER"'
  defer_pred 1 'no file in the row' 'GM_M_FILES[0]=""'
  defer_pred 1 'a failed build' ':' 0 3
  defer_pred 1 'a build without the Compiling line' ':' 0 2
  defer_pred 1 'a failed compile' ':' 0 1
  for verdict in UNVIABLE ERROR TIMEOUT NOT-REBUILT ''; do
    defer_pred 1 "a verdict of '$verdict'" "GM_VERDICT=$verdict"
  done
  defer_pred 1 'a star in the row' 'GM_M_REQUIRED[0]="*${NL}pigeon-node"'
  defer_pred 1 'a star in the next row' 'GM_M_REQUIRED[1]="*${NL}pigeon-node"'
  defer_pred 1 'no requirement in the row' 'GM_M_REQUIRED[0]=""'
  defer_pred 1 'no requirement in the next row' 'GM_M_REQUIRED[1]=""'
  defer_pred 1 'a reader row' ':' 1
  defer_pred 1 'a next row that is a reader' 'GM_M_PREBUILD[1]=1'
  defer_pred 1 'a next row without a decision of the prebuild gate' 'unset "GM_M_PREBUILD[1]"'
}

# The state of a deferral: opened by the row, proven by a build, never left pending at a carried row or at the end,
# never opened twice, never proven by a row that builds nothing.
# shellcheck disable=SC2016 # the commands are text for eval inside defer_state
case_an_unproven_deferral_stops_the_run() {
  fx_new defer-state
  defer_state 0 'gm_defer_assert_none "the end"'
  defer_state 93 'GM_DEFER_FROM=0; gm_defer_assert_none "the end"'
  defer_state 0 'gm_defer_open 0; [ "$GM_DEFER_FROM" = 0 ] && [ "$GM_BUILD2" = deferred-to-n2 ] && [ "$GM_DEFER_REQ" = pigeon-node ]'
  defer_state 93 'GM_DEFER_FROM=0; gm_defer_open 1'
  defer_state 0 'gm_defer_after_build1 1 2'
  defer_state 93 'GM_DEFER_FROM=0; gm_defer_after_build1 1 2'
  defer_state 93 'GM_DEFER_FROM=0; GM_M_KIND[1]=just; gm_defer_after_build1 1 0'
}

# defer_state <wanted exit code> <commands>: the commands run on the base plan in a subshell with the report
# descriptors open; a refusal of the runner (gm_die) is its exit code.
defer_state() {
  (
    defer_plan
    exec 3>/dev/null 4>/dev/null
    # shellcheck disable=SC2034 # read by the report lines
    GM_LAST_FREE_KIB=1
    eval "$2"
  ) 2>>"$FX/state.err"
  local got=$?
  [ "$got" = "$1" ] || fail "'$2': exit $got, wanted $1"
}

# The packages of a pending deferral are required by the build check too: a build that shows only the package of
# its own row is refused (rc 2) while a deferral from another package is pending, and accepted when it shows both.
case_a_build_check_after_a_deferral_needs_the_deferred_package() {
  fx_new defer-union
  local rc
  rc=$(defer_build_rc '' "$WT/crates/node/src/lib.rs")
  [ "$rc" = 0 ] || fail "no deferral pending, the package of the row shown: rc $rc, wanted 0"
  rc=$(defer_build_rc pigeon-store "$WT/crates/node/src/lib.rs")
  [ "$rc" = 2 ] || fail "a deferral from pigeon-store pending, only pigeon-node shown: rc $rc, wanted 2"
  rc=$(defer_build_rc pigeon-store "$WT/crates/node/src/lib.rs" "$WT/crates/store/src/lib.rs")
  [ "$rc" = 0 ] || fail "a deferral from pigeon-store pending, both shown: rc $rc, wanted 0"
}

# defer_build_rc <pending packages> <touched file>...: the exit code of gm_build_check for row n2 (it requires
# pigeon-node) when the fake build shows a Compiling line for the packages of the touched files.
defer_build_rc() {
  local pending=$1
  shift
  printf '%s\n' "$@" >"$FK/touched"
  mkdir -p "$FX/rd/n2"
  (
    cd "$WT" || exit 99
    defer_plan
    # shellcheck disable=SC2034 # read by the library functions
    GM_RUN_DIR=$FX/rd GM_VOLUME=pigeon-target-ps-1 GM_DEV=$WT/dev GM_DEFER_REQ=$pending
    gm_build_check 1 build1
    echo "$?"
  )
}
# end of group-mutants-selftest-defer.sh
