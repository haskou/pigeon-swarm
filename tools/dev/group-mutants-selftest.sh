#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the in-place group mutant runner (tools/dev/group-mutants.sh, its library
# tools/dev/group-mutants-lib.sh and the parts and Python scripts next to it), with planted-bug controls.
#
#   bash tools/dev/group-mutants-selftest.sh                 every case, then every planted bug
#   bash tools/dev/group-mutants-selftest.sh --list          the inventory: every case, every plant and its guard cases
#   bash tools/dev/group-mutants-selftest.sh --cases <dir> [--quiet] [case ...]
#                                                            the cases against the library in <dir>
#
# Each case builds a git fixture in a temp directory (a main repository, a card worktree on
# `card/PS-1`, an uncommitted edit, an untracked file) and a fake `./dev`, `docker` and `touch`
# that log every call and answer from canned output. The nextest output is taken verbatim from the
# producer's group run of the card that this runner replaces (a FAIL line below the Summary line,
# exit 100, the list line format, the deny exit 4).
#
# The fake `touch` models the one fact that matters: cargo recompiles a package only when a file
# of it was touched since the last build, so a runner that never touches a patched file gets no
# `Compiling` line from the fake build and its verdict is NOT-REBUILT.
#
# Planted bugs (mutation control, `ci-crate-mutants.sh` pattern): the library is copied, one exact
# text is replaced (it must occur once, else the self-test exits 2), and the cases that guard that
# line must turn red. Plant M0 replaces a text by itself and must stay green.
# Exit: 0 all green and every planted bug caught; 1 a case is red or a planted bug survived;
# 2 the self-test itself is broken.
set -u

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)

# The plants: <name> <file> <old text> <new text>, applied to a copy of the library (the library and
# every part and Python script next to it; the file is the one that holds the text).
# shellcheck disable=SC2016
PLANT_PY='
import os, sys
where, name = sys.argv[1], sys.argv[2]
P = {
 "M0 no-op copy": ("group-mutants-lib.sh", "gm_say() {", "gm_say() {"),
 "revert hash check dropped": ("group-mutants-mutant.sh", "  gm_verify_tree \"after the revert of $_gm_id\"\n", "  :\n"),
 "any nonzero rc counted as a kill": ("group-mutants-verdicts.sh", "    100) ;;\n    *) echo ERROR; return 0 ;;", "    100) ;;\n    *) echo KILLED; return 0 ;;"),
 "build rc ignored": ("group-mutants-mutant.sh", "  if [ \"$_gm_brc\" -ne 0 ]; then", "  if false; then"),
 "any build failure counted as unviable": ("group-mutants-mutant.sh", "    if [ \"$_gm_brc\" = 101 ] && gm_compile_error \"$_gm_dir/$2.log\"; then return 1; fi\n    return 3", "    return 1"),
 "killer list check dropped": ("group-mutants-preflight.sh", "          grep -qxF -- \"$_gm_binary $_gm_test\" \"$GM_RUN_DIR/list-$_gm_id.out\" ||", "          true ||"),
 "touch dropped": ("group-mutants-patches.sh", "    \"$GM_TOUCH\" \"$GM_WORKTREE/$_gm_path\" || return 1", "    : \"$GM_WORKTREE/$_gm_path\" || return 1"),
 "post-revert rebuild dropped": ("group-mutants-mutant.sh", "    if ! gm_build_check \"$_gm_i\" build2; then", "    if false; then"),
 "node-prebuild after revert dropped": ("group-mutants-mutant.sh", "    if [ \"$_gm_node\" = 1 ] && ! gm_dev_mutant just node-prebuild >\"$GM_RUN_DIR/$_gm_id/prebuild2.log\" 2>&1; then", "    if false; then"),
 "mutants run after a red tier": ("group-mutants-run.sh", "  if [ \"$GM_TIER_RED\" = 1 ]; then", "  if [ \"$GM_TIER_RED\" = 99 ]; then"),
 "review before mutants": ("group-mutants-run.sh", "  gm_check_patches\n  gm_decide_row_skips", "  gm_dev_plain just ci-crate-review $GM_CRATES >/dev/null 2>&1\n  gm_check_patches\n  gm_decide_row_skips"),
 "DEV_MIN_FREE_GB=0 accepted": ("group-mutants-preflight.sh", "if [ \"$GM_MIN_FREE_GB\" -lt \"$GM_DEFAULT_MIN_FREE_GB\" ]; then", "if [ \"$GM_MIN_FREE_GB\" -lt 0 ]; then"),
 "--exclude-standard in the hash": ("group-mutants-tree-hash.py", "\"--others\", \"--exclude-per-directory=.gitignore\").split(", "\"--others\", \"--exclude-standard\").split("),
 "ignored untracked file accepted": ("group-mutants-patch-files.py", "        if path not in untracked:", "        if False:"),
 "untracked symlink accepted": ("group-mutants-patch-files.py", "        if os.path.islink(os.path.join(root, text)) or not os.path.isfile(os.path.join(root, text)):", "        if False:"),
 "--exclude-standard in the untracked set of the patch check": ("group-mutants-patch-files.py", "\"--others\", \"--exclude-per-directory=.gitignore\")[1]", "\"--others\", \"--exclude-standard\")[1]"),
 "trap dropped": ("group-mutants-run.sh", "  trap '\''gm_on_signal TERM'\'' TERM\n", "  :\n"),
 "non-Rust file adds no requirement": ("group-mutants-patches.sh", "      *)\n        # Every other patched file too", "      *.rs | */Cargo.toml | Cargo.toml)\n        # Every other patched file too"),
 "post-revert failure does not stop the run": ("group-mutants-run.sh", "    if [ \"$GM_REVERT_BAD\" = 1 ]; then", "    if false; then"),
 "INT trap dropped": ("group-mutants-run.sh", "  trap '\''gm_on_signal INT'\'' INT\n", "  :\n"),
 "HUP trap dropped": ("group-mutants-run.sh", "  trap '\''gm_on_signal HUP'\'' HUP\n", "  :\n"),
 "just baseline key without expect-line": ("group-mutants-preflight.sh", "|${GM_M_RECIPE[$_gm_i]}|${GM_M_EXPECT_LINE[$_gm_i]}\"", "|${GM_M_RECIPE[$_gm_i]}\""),
 "volume not rechecked before a patch": ("group-mutants-mutant.sh", "gm_disk_check() {\n  gm_volume_idle\n", "gm_disk_check() {\n"),
 "baseline done-list matched as a substring": ("group-mutants-preflight.sh", "    if grep -qxF -- \"$_gm_key\" \"$GM_WORK/baselines-done\"; then", "    if grep -qF -- \"$_gm_key\" \"$GM_WORK/baselines-done\"; then"),
 "marker ignored": ("group-mutants-preflight.sh", "  if [ ! -e \"$GM_GITDIR/$GM_MARKER_NAME\" ] && [ ! -L \"$GM_GITDIR/$GM_MARKER_NAME\" ]; then return 0; fi\n", "  return 0\n"),
 "part check dropped": ("group-mutants-lib.sh", "gm_check_parts || return 1\n", ":\n"),
 "tree hash hex check dropped": ("group-mutants-lib.sh", "    '\'''\'' | *[!0-9a-f]*) return 1 ;;\n", "    '\'''\'') return 1 ;;\n"),
 "tree hash length check dropped": ("group-mutants-lib.sh", "  [ \"${#_gm_th}\" = 64 ] || return 1\n", "  :\n"),
 "TIMEOUT mapped to a kill": ("group-mutants-verdicts.sh", "  if [ \"$_gm_timed_out\" = 1 ]; then echo TIMEOUT; return 0; fi", "  if [ \"$_gm_timed_out\" = 1 ]; then echo KILLED; return 0; fi"),
 "visibility check after the apply dropped": ("group-mutants-mutant.sh", "  gm_require_visible \"$_gm_i\" after-apply\n", "  :\n"),
 "visibility check after the revert dropped": ("group-mutants-mutant.sh", "  gm_require_visible \"$_gm_i\" after-revert\n", "  :\n"),
 "stale clean leaves entries unchecked": ("group-mutants-preflight.sh", "if [ -n \"$left\" ]; then echo", "if false; then echo"),
 "stale clean exit status ignored": ("group-mutants-preflight.sh", "left=$(find \"$dir\" -mindepth 1 -maxdepth 1 -print) || exit 1", "left=$(find \"$dir\" -mindepth 1 -maxdepth 1 -print)"),
 "stale clean removes the mount point": ("group-mutants-preflight.sh", "find \"$dir\" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} + || exit 1", "rm -rf -- \"$dir\""),
 "container hash never compared": ("group-mutants-lib.sh", "      if [ \"$have\" != \"$want\" ]; then\n        bad=", "      if false; then\n        bad="),
 "container mtime never compared": ("group-mutants-lib.sh", "        if [ \"$seen\" != \"$mtime\" ]; then bad=\"$bad $path\"; fi", "        :"),
 "container absent branch dropped": ("group-mutants-lib.sh", "      if [ -e \"$path\" ]; then bad=\"$bad $path\"; fi", "      :"),
 "missing patched file counted as unviable": ("group-mutants-mutant.sh", "  ! gm_log_names_missing_patched_file \"$1\"\n", "  :\n"),
 # The resume binds (PS-1161): one plant per comparison that is dropped, per prefix of the environment
 # digest, and per order or skip rule. The cases that guard them are in group-mutants-selftest-resume.sh.
 "resume: tree not compared": ("group-mutants-resume.sh", "  GM_FACTS=\"tree=$GM_H_START\"\n", "  GM_FACTS=\"tree=0000000000000000000000000000000000000000000000000000000000000000\"\n"),
 "resume: main and base not compared": ("group-mutants-resume.sh", "main=$_gm_f_main base=$_gm_f_base\"", "main=0000000000000000000000000000000000000000 base=0000000000000000000000000000000000000000\""),
 "resume: crates not compared": ("group-mutants-resume.sh", "crates=$_gm_f_crates\"", "crates=0000000000000000000000000000000000000000000000000000000000000000\""),
 "resume: extras not compared": ("group-mutants-resume.sh", "extras=$_gm_f_extras\"", "extras=0000000000000000000000000000000000000000000000000000000000000000\""),
 "resume: volume not compared": ("group-mutants-resume.sh", "volume=$GM_VOLUME\"", "volume=x\""),
 "resume: runner not compared": ("group-mutants-resume.sh", "runner=$_gm_f_runner\"", "runner=0000000000000000000000000000000000000000000000000000000000000000\""),
 "resume: image not compared": ("group-mutants-resume.sh", "image=$_gm_f_image\"", "image=0000000000000000000000000000000000000000000000000000000000000000\""),
 "resume: env not compared": ("group-mutants-resume.sh", "env=$_gm_f_env\"", "env=0000000000000000000000000000000000000000000000000000000000000000\""),
 "resume: env prefix DEV_ dropped": ("group-mutants-env-digest.py", "    \"DEV_\",\n", ""),
 "resume: env prefix KEYLINT_ dropped": ("group-mutants-env-digest.py", "    \"KEYLINT_\",\n", ""),
 "resume: env prefix CARGO dropped": ("group-mutants-env-digest.py", "    \"CARGO\",\n", ""),
 "resume: env prefix RUST dropped": ("group-mutants-env-digest.py", "    \"RUST\",\n", ""),
 "resume: env prefix SCCACHE_ dropped": ("group-mutants-env-digest.py", "    \"SCCACHE_\",\n", ""),
 "resume: env prefix NEXTEST_ dropped": ("group-mutants-env-digest.py", "    \"NEXTEST_\",\n", ""),
 "resume: env prefix PIGEON_ dropped": ("group-mutants-env-digest.py", "    \"PIGEON_\",\n", ""),
 "resume: env prefix CI_ dropped": ("group-mutants-env-digest.py", "    \"CI_\",\n", ""),
 "resume: env prefix TRYBUILD dropped": ("group-mutants-env-digest.py", "    \"TRYBUILD\",\n", ""),
 "resume: env prefix PROPTEST dropped": ("group-mutants-env-digest.py", "    \"PROPTEST\",\n", ""),
 "resume: env prefix GM_ dropped": ("group-mutants-env-digest.py", "    \"GM_\",\n", ""),
 "resume: fact validation dropped": ("group-mutants-resume.sh", "gm_hex_is() {\n", "gm_hex_is() {\n  return 0\n"),
 "resume: patch not compared": ("group-mutants-skip.sh", "patch=${GM_M_PATCH_SHA[$1]}\"", "patch=0000000000000000000000000000000000000000000000000000000000000000\""),
 "resume: plan not compared": ("group-mutants-skip.sh", "plan=$(gm_plan_digest \"$1\")\"", "plan=0000000000000000000000000000000000000000000000000000000000000000\""),
 "resume: non-KILLED verdict accepted": ("group-mutants-skip.sh", "  _gm_rs_line=$(gm_row_line \"$1\" KILLED \"$GM_ROW_LOGS\")", "  _gm_rs_line=$(gm_row_line \"$1\" SURVIVED \"$GM_ROW_LOGS\")"),
 "resume: log re-classification dropped": ("group-mutants-skip.sh", "gm_row_reclassify() {\n", "gm_row_reclassify() {\n  return 0\n"),
 "resume: red tier written green": ("group-mutants-skip.sh", "  if [ \"$GM_TIER_RED\" = 0 ]; then\n", "  if true; then\n"),
 "resume: tier re-hash dropped": ("group-mutants-skip.sh", "    if [ \"$_gm_tr_post\" = \"$GM_H_START\" ]; then _gm_tr_state=green; fi", "    _gm_tr_state=green"),
 "resume: tier logs not compared": ("group-mutants-skip.sh", "\"$1\" \"$(gm_facts_field)\" \"$2\" \"$3\"", "\"$1\" \"$(gm_facts_field)\" 0 0"),
 "resume: record line matched as a substring": ("group-mutants-resume.sh", "  grep -qxF -- \"$1\" \"$GM_RESUME_DIR/resume-record.txt\"", "  grep -qF -- \"$1\" \"$GM_RESUME_DIR/resume-record.txt\""),
 "resume: source directory checks dropped": ("group-mutants-resume.sh", "gm_resume_check_dir() {\n", "gm_resume_check_dir() {\n  GM_RESUME_DIR=${1%/}\n  GM_RESUME_NAME=${GM_RESUME_DIR##*/}\n  return 0\n"),
 "resume: newer-run scan dropped": ("group-mutants-resume.sh", "gm_resume_newer_run() {\n", "gm_resume_newer_run() {\n  return 0\n"),
 "resume: tier logs not carried": ("group-mutants-skip.sh", "    cp -- \"$_gm_tr_src/\"* \"$GM_RUN_DIR/\" || gm_write_failed \"the old tier logs could not be carried into $GM_RUN_DIR\"\n", "    :\n"),
 "resume: row logs not carried": ("group-mutants-skip.sh", "  cp -- \"$GM_WORK/old-row-$1/$_gm_sk_id/\"* \"$GM_RUN_DIR/$_gm_sk_id/\" || return 1\n", "  :\n"),
 "resume: review skipped when every row is carried": ("group-mutants-run.sh", "  gm_dev_plain just ci-crate-review $GM_CRATES >\"$GM_RUN_DIR/tier-ci-crate-review.log\" 2>&1\n", "  if [ \"$GM_ROWS_SKIPPED\" -lt \"${#GM_M_ID[@]}\" ]; then gm_dev_plain just ci-crate-review $GM_CRATES >\"$GM_RUN_DIR/tier-ci-crate-review.log\" 2>&1; fi\n"),
 "resume: flows skipped with the tier": ("group-mutants-run.sh", "  gm_stage flows just flows\n", "  if [ \"$GM_SKIP_TIER\" = 0 ]; then gm_stage flows just flows; fi\n"),
 "resume: reuse skipped with the tier": ("group-mutants-run.sh", "  gm_stage reuse just reuse\n", "  if [ \"$GM_SKIP_TIER\" = 0 ]; then gm_stage reuse just reuse; fi\n"),
 "start floor 10 instead of 15": ("group-mutants-mutant.sh", "DISK-REFUSED \"$((GM_STOP_EXTRA_GB + GM_TIER_MARGIN_GB))\"", "DISK-REFUSED 0"),
 "start disk check before the stale clean": ("group-mutants-run.sh", "  gm_marker_check\n  gm_workspace_sweep\n  gm_start_disk_check\n", "  gm_start_disk_check\n  gm_marker_check\n  gm_workspace_sweep\n"),
 "resume: row carry failure ignored": ("group-mutants-run.sh", " || gm_write_failed \"${GM_M_ID[$_gm_i]}: the logs of the row could not be carried from $GM_RESUME_NAME into $GM_RUN_DIR (the row gets no verdict)\"", " || true"),
 "resume: tier carry failure ignored": ("group-mutants-skip.sh", " || gm_write_failed \"the old tier logs could not be carried into $GM_RUN_DIR\"", " || true"),
 "resume: invalid-facts tier line not written": ("group-mutants-skip.sh", "  gm_record_line \"$(gm_tier_line \"$_gm_tr_state\" \"$GM_TL_LOG\" \"$GM_TL_EXTRA\")\"\n", "  [ -z \"$GM_FACTS\" ] || gm_record_line \"$(gm_tier_line \"$_gm_tr_state\" \"$GM_TL_LOG\" \"$GM_TL_EXTRA\")\"\n"),
 "resume: invalid-facts row line not written": ("group-mutants-skip.sh", "  gm_record_line \"$(gm_row_line \"$1\" \"$GM_VERDICT\" \"$_gm_rw_logs\")\"\n", "  [ -z \"$GM_FACTS\" ] || gm_record_line \"$(gm_row_line \"$1\" \"$GM_VERDICT\" \"$_gm_rw_logs\")\"\n"),
 "resume: listed tests of a carried row not carried": ("group-mutants-skip.sh", "    cp -- \"$GM_WORK/old-row-$1/list-$_gm_sk_id.out\" \"$GM_RUN_DIR/list-$_gm_sk_id.out\" || return 1\n", "    : >\"$GM_RUN_DIR/list-$_gm_sk_id.out\"\n"),
 "resume: generated row without an old list carried": ("group-mutants-skip.sh", "    gm_snapshot_file \"$GM_RESUME_DIR/list-$_gm_rs_id.out\" \"$GM_WORK/old-row-$1/list-$_gm_rs_id.out\" || return 1\n", "    gm_snapshot_file \"$GM_RESUME_DIR/list-$_gm_rs_id.out\" \"$GM_WORK/old-row-$1/list-$_gm_rs_id.out\" || : >\"$GM_WORK/old-row-$1/list-$_gm_rs_id.out\"\n"),
 "per-patch disk check removed": ("group-mutants-mutant.sh", "  gm_disk_check\n  gm_verify_tree \"before $_gm_id\"", "  :\n  gm_verify_tree \"before $_gm_id\""),
 "resume directory taken from the environment": ("group-mutants-lib.sh", "GM_RESUME_DIR='\'''\''\n", "GM_RESUME_DIR=${GM_RESUME_DIR-}\n"),
 # The prebuilt node only for a row that reads it (PS-1162): the reader derivation, its fail-closed rules, the one
 # gate of both prebuilds, the unset variable and its refusal, and the list once per selection and filter.
 "skipped prebuild2 with prebuild1 kept": ("group-mutants-mutant.sh", "    if [ \"$_gm_node\" = 1 ] && ! gm_dev_mutant just node-prebuild >\"$GM_RUN_DIR/$_gm_id/prebuild2.log\" 2>&1; then", "    if [ \"$_gm_node\" = 2 ] && ! gm_dev_mutant just node-prebuild >\"$GM_RUN_DIR/$_gm_id/prebuild2.log\" 2>&1; then"),
 "prebuild1 kept on a skipped row": ("group-mutants-mutant.sh", " && [ \"${GM_M_KIND[$_gm_i]}\" != just ] && [ \"$_gm_node\" = 1 ]; then", " && [ \"${GM_M_KIND[$_gm_i]}\" != just ]; then"),
 "killer run of a skipped row keeps the export form": ("group-mutants-mutant.sh", "\"${GM_M_FILTER[$_gm_i]}\" \"$(gm_row_node_flag \"$_gm_i\")\"", "\"${GM_M_FILTER[$_gm_i]}\" 1"),
 "PIGEON_NODE_BIN still exported in a skipped row": ("group-mutants-preflight.sh", "  elif [ \"${4-1}\" = 0 ]; then", "  elif false; then"),
 "skipped baseline keeps the export form": ("group-mutants-preflight.sh", "gm_nextest_argv run \"${GM_M_SELECT[$_gm_i]}\" \"${GM_M_FILTER[$_gm_i]}\" \"$_gm_nodeflag\"", "gm_nextest_argv run \"${GM_M_SELECT[$_gm_i]}\" \"${GM_M_FILTER[$_gm_i]}\" 1"),
 "prebuild gate defaults to skip": ("group-mutants-preflight.sh", "  if [ \"${GM_M_PREBUILD[$1]-1}\" = 0 ]; then echo 0; else echo 1; fi", "  if [ \"${GM_M_PREBUILD[$1]-0}\" = 0 ]; then echo 0; else echo 1; fi"),
 "refusal counted as KILLED": ("group-mutants-verdicts.sh", "'\''PIGEON_NODE_BIN is not set'\'' \"$_gm_log\" 2>/dev/null; then echo ERROR; return 0; fi", "'\''PIGEON_NODE_BIN is not set'\'' \"$_gm_log\" 2>/dev/null; then echo KILLED; return 0; fi"),
 "refusal checked after the KILLED path": ("group-mutants-verdicts.sh", "  if grep -qF '\''PIGEON_NODE_BIN is not set'\'' \"$_gm_log\" 2>/dev/null; then echo ERROR; return 0; fi\n  case \"$_gm_rc\" in\n    0) echo SURVIVED; return 0 ;;\n    100) ;;\n    *) echo ERROR; return 0 ;;\n  esac\n  _gm_fails=$(gm_summary_status_lines \"$_gm_log\" FAIL)\n  _gm_timeouts=$(gm_summary_status_lines \"$_gm_log\" TIMEOUT)\n  if [ \"$_gm_kind\" = generated ]; then\n    if [ -n \"$_gm_fails\" ]; then echo KILLED; printf '\''%s\\n'\'' \"$_gm_fails\"; return 0; fi", "  case \"$_gm_rc\" in\n    0) echo SURVIVED; return 0 ;;\n    100) ;;\n    *) echo ERROR; return 0 ;;\n  esac\n  _gm_fails=$(gm_summary_status_lines \"$_gm_log\" FAIL)\n  _gm_timeouts=$(gm_summary_status_lines \"$_gm_log\" TIMEOUT)\n  if [ \"$_gm_kind\" = generated ]; then\n    if [ -n \"$_gm_fails\" ]; then echo KILLED; printf '\''%s\\n'\'' \"$_gm_fails\"; return 0; fi\n  if grep -qF '\''PIGEON_NODE_BIN is not set'\'' \"$_gm_log\" 2>/dev/null; then echo ERROR; return 0; fi"),
 "derivation error read as an empty set": ("group-mutants-preflight.sh", "\"all \"?*) if [ -z \"$GM_READERS_ALL\" ]; then GM_READERS_ALL=${_gm_dr_line#all }; fi ;;", "\"all \"?*) : ;;"),
 "killers checked against another key'\''s list output": ("group-mutants-preflight.sh", "          grep -qxF -- \"$_gm_binary $_gm_test\" \"$GM_RUN_DIR/list-$_gm_id.out\" ||", "          grep -qxF -- \"$_gm_binary $_gm_test\" \"$GM_WORK/list-key-1.out\" ||"),
 "list key without the filter": ("group-mutants-preflight.sh", "gm_list_key() { printf '\''%s\\037%s'\'' \"${GM_M_SELECT[$1]}\" \"${GM_M_FILTER[$1]}\"; }", "gm_list_key() { printf '\''%s\\037%s'\'' \"${GM_M_SELECT[$1]}\" '\'''\''; }"),
 "list key matched as a substring": ("group-mutants-preflight.sh", "grep -nxF -- \"$_gm_lr_key\"", "grep -nF -- \"$_gm_lr_key\""),
 "list failure names one row": ("group-mutants-preflight.sh", "rows that share this selection and filter:${_gm_lf_ids}\"", "rows that share this selection and filter: ${GM_M_ID[$1]}\""),
 "carried row lists": ("group-mutants-preflight.sh", "(it is not applied or run again).\n    if [ \"${GM_M_SKIP[$_gm_i]-0}\" = 1 ]; then _gm_i=$((_gm_i + 1)); continue; fi\n    if [ \"${GM_M_KIND[$_gm_i]}\" != just ]; then\n      gm_list_row", "(it is not applied or run again).\n    if false; then _gm_i=$((_gm_i + 1)); continue; fi\n    if [ \"${GM_M_KIND[$_gm_i]}\" != just ]; then\n      gm_list_row"),
 "manifest row treated as a non-reader": ("group-mutants-preflight.sh", "    --manifest-path*) GM_RW_WHY=", "    --no-such-selection*) GM_RW_WHY="),
 "unknown package word is a non-reader": ("group-mutants-preflight.sh", "      if ! grep -qxF -- \"$_gm_rw_word\" <<<\"$GM_MEMBER_PKGS\"; then", "      if false; then"),
 "list binary of a reader package ignored": ("group-mutants-preflight.sh", "    if grep -qxF -- \"$_gm_rw_package\" <<<\"$GM_READER_PKGS\"; then", "    if false; then"),
 "empty reader set accepted": ("group-mutants-preflight.sh", "  if [ -z \"$GM_READERS_ALL\" ] && [ -z \"$GM_READER_PKGS\" ]; then", "  if false; then"),
 "cut-short derivation output accepted": ("group-mutants-preflight.sh", "    if [ \"$_gm_dr_ended\" != 1 ] && [ -z \"$GM_READERS_ALL\" ]; then", "    if false; then"),
 "derivation reads the start dir": ("group-mutants-preflight.sh", "gm_py \"$GM_PY_READERS\" \"$GM_WORKTREE\" >\"$GM_WORK/readers.out\"", "gm_py \"$GM_PY_READERS\" \"$PWD\" >\"$GM_WORK/readers.out\""),
 "reader set always empty": ("group-mutants-readers.py", "    return any(needle in data for needle in NEEDLES)", "    return False"),
 "dependents closure dropped": ("group-mutants-readers.py", "    while changed:", "    while False:"),
 "mod-following dropped": ("group-mutants-readers.py", "        pulled = include_targets(data, path) + module_targets(data, path)", "        pulled = include_targets(data, path)"),
 "src-only hit ignored": ("group-mutants-readers.py", "            folders[:] = [name for name in folders if name != \"target\"]", "            folders[:] = [name for name in folders if name not in (\"target\", \"src\")]"),
 "non-member owner accepted": ("group-mutants-readers.py", "                if owner not in names:", "                if False:"),
 "refusal text of the classifier changed": ("group-mutants-verdicts.sh", "'\''PIGEON_NODE_BIN is not set'\'' \"$_gm_log\"", "'\''PIGEON_NODE_BIN is unset'\'' \"$_gm_log\""),
 "readers.py dropped from GM_PARTS": ("group-mutants-lib.sh", "  group-mutants-env-digest.py group-mutants-readers.py\n  group-mutants-marker.py\n)", "  group-mutants-env-digest.py\n  group-mutants-marker.py\n)"),
 # The rebuild after the revert once per block of rows (PS-1163): one plant per term of the deferral predicate and per
 # place that proves, records or reports a deferral. The cases that guard them are in group-mutants-selftest-defer.sh.
 "deferral: files compared as packages": ("group-mutants-mutant.sh", "    grep -qxF -- \"$_gm_dd_f\" <<<\"${GM_M_FILES[$_gm_dd_n]}\" || return 1", "    grep -qxF -- \"$(gm_py \"$GM_PY_PACKAGE_OF\" \"$GM_WORKTREE\" \"$_gm_dd_f\")\" <<<\"${GM_M_REQUIRED[$_gm_dd_n]}\" || return 1"),
 "deferral: files matched as substrings": ("group-mutants-mutant.sh", "    grep -qxF -- \"$_gm_dd_f\" <<<", "    grep -qF -- \"$_gm_dd_f\" <<<"),
 "deferral: selection compared as packages": ("group-mutants-mutant.sh", "  [ \"${GM_M_SELECT[$_gm_dd_i]}\" = \"${GM_M_SELECT[$_gm_dd_n]}\" ] || return 1", "  [ \"$(printf '\''%s\\n'\'' ${GM_M_SELECT[$_gm_dd_i]} | sort -u)\" = \"$(printf '\''%s\\n'\'' ${GM_M_SELECT[$_gm_dd_n]} | sort -u)\" ] || return 1"),
 "deferral: any verdict accepted": ("group-mutants-mutant.sh", "    KILLED | SURVIVED) ;;\n    *) return 1 ;;", "    *) ;;"),
 "deferral: star of the row not refused": ("group-mutants-mutant.sh", "  if grep -qxF '\''*'\'' <<<\"${GM_M_REQUIRED[$_gm_dd_i]}\"; then return 1; fi", "  :"),
 "deferral: star of the next row not refused": ("group-mutants-mutant.sh", "  if grep -qxF '\''*'\'' <<<\"${GM_M_REQUIRED[$_gm_dd_n]}\"; then return 1; fi", "  :"),
 "deferral: next row of kind just not refused": ("group-mutants-mutant.sh", "  [ \"${GM_M_KIND[$_gm_dd_n]}\" != just ] || return 1\n", "  :\n"),
 "deferral: row of kind just not refused": ("group-mutants-mutant.sh", "  [ \"${GM_M_KIND[$_gm_dd_i]}\" != just ] || return 1\n", "  :\n"),
 "deferral: carried next row not refused": ("group-mutants-mutant.sh", "  [ \"${GM_M_SKIP[$_gm_dd_n]}\" = 0 ] || return 1\n", "  :\n"),
 "deferral: bound dropped": ("group-mutants-mutant.sh", "  [ \"$_gm_dd_n\" -lt \"${#GM_M_ID[@]}\" ] || return 1\n", "  :\n"),
 "deferral: reader flag of the row ignored": ("group-mutants-mutant.sh", "  [ \"$2\" = 0 ] || return 1\n", "  :\n"),
 "deferral: reader flag of the next row ignored": ("group-mutants-mutant.sh", "  [ \"$(gm_row_node_flag \"$_gm_dd_n\")\" = 0 ] || return 1\n", "  :\n"),
 "deferral: failed build accepted": ("group-mutants-mutant.sh", "  [ \"$3\" = 0 ] || return 1\n", "  :\n"),
 "deferral: missing proof falls to the row mark": ("group-mutants-mutant.sh", "    2)\n      gm_report \"mutant $_gm_defer_id card ${GM_M_CARD[$1]} kind ${GM_M_KIND[$1]} NOT-REBUILT free-kib-before $GM_LAST_FREE_KIB build1-after", "    99)\n      gm_report \"mutant $_gm_defer_id card ${GM_M_CARD[$1]} kind ${GM_M_KIND[$1]} NOT-REBUILT free-kib-before $GM_LAST_FREE_KIB build1-after"),
 "deferral: deferred packages left out of the build check": ("group-mutants-mutant.sh", "  if [ -z \"$GM_DEFER_REQ\" ]; then printf '\''%s'\'' \"${GM_M_REQUIRED[$1]}\"; return 0; fi", "  if true; then printf '\''%s'\'' \"${GM_M_REQUIRED[$1]}\"; return 0; fi"),
 "deferral: marker removed after a deferred row": ("group-mutants-mutant.sh", "  GM_DEFER_VERDICT=$GM_VERDICT\n  GM_DEFER_REQ=${GM_M_REQUIRED[$1]}\n", "  GM_DEFER_VERDICT=$GM_VERDICT\n  rm -f \"$GM_GITDIR/$GM_MARKER_NAME\"\n  GM_DEFER_REQ=${GM_M_REQUIRED[$1]}\n"),
 "deferral: deferred row recorded at once": ("group-mutants-run.sh", "      if [ \"$GM_DEFER_FROM\" != \"$_gm_i\" ]; then gm_record_row \"$_gm_i\"; fi", "      gm_record_row \"$_gm_i\""),
 "deferral: deferred row recorded with the verdict of the next row": ("group-mutants-mutant.sh", "  GM_VERDICT=$GM_DEFER_VERDICT\n  gm_record_row \"$GM_DEFER_FROM\"\n", "  gm_record_row \"$GM_DEFER_FROM\"\n"),
 "deferral: settled after a failed rebuild": ("group-mutants-mutant.sh", "    if [ \"$GM_REVERT_BAD\" = 0 ]; then gm_defer_settle; fi", "    gm_defer_settle"),
 "deferral: pending deferral not checked": ("group-mutants-mutant.sh", "  if [ -n \"$GM_DEFER_FROM\" ]; then\n    gm_die \"$GM_EX_REVERT_NOT_REBUILT\" REVERT-NOT-REBUILT \"${GM_M_ID[$GM_DEFER_FROM]}: its rebuild", "  if false; then\n    gm_die \"$GM_EX_REVERT_NOT_REBUILT\" REVERT-NOT-REBUILT \"${GM_M_ID[$GM_DEFER_FROM]}: its rebuild"),
 "deferral: two deferrals at once": ("group-mutants-mutant.sh", "  if [ -n \"$GM_DEFER_FROM\" ]; then\n    gm_die \"$GM_EX_REVERT_NOT_REBUILT\" REVERT-NOT-REBUILT \"${GM_M_ID[$1]}: a deferral", "  if false; then\n    gm_die \"$GM_EX_REVERT_NOT_REBUILT\" REVERT-NOT-REBUILT \"${GM_M_ID[$1]}: a deferral"),
 "deferral: a row that builds nothing proves a deferral": ("group-mutants-mutant.sh", "  if [ \"${GM_M_KIND[$1]}\" = just ]; then\n    gm_report \"mutant $_gm_defer_id", "  if false; then\n    gm_report \"mutant $_gm_defer_id"),
 "rebuild field dropped from the report line": ("group-mutants-run.sh", "$GM_VERDICT free-kib-before $GM_LAST_FREE_KIB revert-ok build2=$GM_BUILD2\"", "$GM_VERDICT free-kib-before $GM_LAST_FREE_KIB revert-ok\""),
 "deferral: checked packages not reported": ("group-mutants-mutant.sh", "checked: $(gm_required_with_deferred \"$1\" | tr '\''\\n'\'' '\'' '\'' | sed '\''s/ $//'\'')\"", "checked\""),
 # The in-flight marker and the workspace sweep (PS-1170). The cases that guard them are in group-mutants-selftest-marker.sh.
 "marker rewrite dropped": ("group-mutants-run.sh", "        gm_marker_write clean || gm_report \"marker-rewrite-failed: the marker of ${GM_M_ID[$_gm_i]} stays in flight (the next run cleans the workspace output)\"\n", "        :\n"),
 "marker rewrite before the revert-not-rebuilt check": ("group-mutants-run.sh", "    if [ \"$GM_REVERT_BAD\" = 1 ]; then", "    gm_marker_write clean\n      if [ \"$GM_REVERT_BAD\" = 1 ]; then"),
 "marker rewrite before the tree check of the revert": ("group-mutants-mutant.sh", "  gm_verify_tree \"after the revert of $_gm_id\"\n", "  gm_marker_write clean\n  gm_verify_tree \"after the revert of $_gm_id\"\n"),
 "marker rewritten after a deferred row": ("group-mutants-run.sh", "      if [ \"$GM_BUILD2\" = run ] && [ -z \"$GM_DEFER_FROM\" ]; then\n", "      if true; then\n"),
 "marker rewrite without the idle check": ("group-mutants-run.sh", "        gm_volume_idle\n", "        :\n"),
 "mutant marker write status ignored": ("group-mutants-mutant.sh", "  gm_marker_write inflight \"$_gm_i\" || gm_die \"$GM_EX_PATCH_REFUSED\" PATCH-REFUSED \"$_gm_id: the in-flight marker could not be written", "  gm_marker_write inflight \"$_gm_i\" || true # \"$GM_EX_PATCH_REFUSED\" PATCH-REFUSED \"$_gm_id: the in-flight marker could not be written"),
 "clean marker write at h0 status ignored": ("group-mutants-run.sh", "  gm_marker_write clean || gm_die \"$GM_EX_PATCH_REFUSED\" PATCH-REFUSED \"the in-flight marker could not be written", "  gm_marker_write clean || true # \"$GM_EX_PATCH_REFUSED\" PATCH-REFUSED \"the in-flight marker could not be written"),
 "mutant marker written after the apply": ("group-mutants-mutant.sh", "  gm_marker_write inflight \"$_gm_i\" || gm_die \"$GM_EX_PATCH_REFUSED\" PATCH-REFUSED \"$_gm_id: the in-flight marker could not be written (a field outside its charset, or the marker or its temp file is a link or a folder): nothing was applied\"\n  gm_apply || gm_die \"$GM_EX_PATCH_REFUSED\" PATCH-REFUSED \"$_gm_id: git apply failed on the tree that just passed --check\"\n", "  gm_apply || gm_die \"$GM_EX_PATCH_REFUSED\" PATCH-REFUSED \"$_gm_id: git apply failed on the tree that just passed --check\"\n  gm_marker_write inflight \"$_gm_i\" || gm_die \"$GM_EX_PATCH_REFUSED\" PATCH-REFUSED \"$_gm_id: the in-flight marker could not be written (a field outside its charset, or the marker or its temp file is a link or a folder): nothing was applied\"\n"),
 "marker written in place": ("group-mutants-preflight.sh", "  mv -f \"$_gm_mw_tmp\" \"$_gm_mw_final\" || { rm -f \"$_gm_mw_tmp\"; return 1; }\n", "  rm -f \"$_gm_mw_tmp\"\n  printf '\''%s\\n'\'' \"$_gm_mw_text\" >\"$_gm_mw_final\" || return 1\n"),
 "marker parse without the canonical compare": ("group-mutants-marker.py", "    need(render(form, values) == text, \"the marker is not in its one canonical text\")\n", "    pass\n"),
 "inflight form starts with the clean lines": ("group-mutants-marker.py", "INFLIGHT_KEYS = (\"mutant\", \"patch\", \"files\", \"packages\") + CLEAN_KEYS", "INFLIGHT_KEYS = CLEAN_KEYS + (\"mutant\", \"patch\", \"files\", \"packages\")"),
 "inflight form written as the clean form": ("group-mutants-marker.py", "    return lines_of(INFLIGHT_KEYS, values)\n", "    return lines_of(CLEAN_KEYS, values)\n"),
 "marker volume not compared": ("group-mutants-preflight.sh", "  if [ \"$GM_MARKER_VOLUME\" != \"$GM_VOLUME\" ]; then\n", "  if false; then\n"),
 "marker tree check dropped": ("group-mutants-preflight.sh", "  if [ \"$GM_MARKER_FORM\" = inflight ]; then gm_marker_tree_check; fi\n", "  :\n"),
 "marker forward check dropped": ("group-mutants-preflight.sh", "  if ! gm_git apply --check -- \"$_gm_ps_path\" 2>\"$GM_WORK/marker-apply.err\"; then\n", "  if false; then\n"),
 "marker reverse check dropped": ("group-mutants-preflight.sh", "  if gm_git apply -R --check -- \"$_gm_ps_path\" 2>\"$GM_WORK/marker-apply.err\"; then\n", "  if false; then\n"),
 "marker patch sha not compared": ("group-mutants-preflight.sh", "  if [ \"$_gm_ps_sha\" != \"$GM_MARKER_PATCH_SHA\" ]; then\n", "  if false; then\n"),
 "marker scope refuses nothing": ("group-mutants-preflight.sh", "  if gm_marker_scope; then\n", "  if true; then\n"),
 "marker scope as a denylist": ("group-mutants-preflight.sh", "    case \"$_gm_sc_path\" in\n      crates/* | apps/*) ;;\n      *)\n        GM_MARKER_WHY=\"the file $_gm_sc_path is not under crates/ or apps/\"\n        return 1\n        ;;\n    esac\n    if [ -L \"$GM_WORKTREE/$_gm_sc_path\" ] || [ ! -f \"$GM_WORKTREE/$_gm_sc_path\" ]; then\n      GM_MARKER_WHY=\"the file $_gm_sc_path is not a regular file of the tree\"\n      return 1\n    fi\n    _gm_sc_real=$(cd \"$GM_WORKTREE/$(dirname \"$_gm_sc_path\")\" 2>/dev/null && pwd -P) || _gm_sc_real='\'''\''\n    case \"$_gm_sc_real/\" in\n      \"$GM_WORKTREE\"/crates/* | \"$GM_WORKTREE\"/apps/*) ;;\n      *)\n        GM_MARKER_WHY=\"the folder of $_gm_sc_path does not resolve under crates/ or apps/\"\n        return 1\n        ;;\n    esac\n", "    case \"$_gm_sc_path\" in\n      tools/*)\n        GM_MARKER_WHY=\"the file $_gm_sc_path is not under crates/ or apps/\"\n        return 1\n        ;;\n    esac\n    if [ -L \"$GM_WORKTREE/$_gm_sc_path\" ] || [ ! -f \"$GM_WORKTREE/$_gm_sc_path\" ]; then\n      GM_MARKER_WHY=\"the file $_gm_sc_path is not a regular file of the tree\"\n      return 1\n    fi\n"),
 "marker scope link not refused": ("group-mutants-preflight.sh", "    if [ -L \"$GM_WORKTREE/$_gm_sc_path\" ] || [ ! -f \"$GM_WORKTREE/$_gm_sc_path\" ]; then\n", "    if [ ! -f \"$GM_WORKTREE/$_gm_sc_path\" ]; then\n"),
 "marker scope parent folder not resolved": ("group-mutants-preflight.sh", "      \"$GM_WORKTREE\"/crates/* | \"$GM_WORKTREE\"/apps/*) ;;\n", "      *) ;;\n      \"$GM_WORKTREE\"/crates/* | \"$GM_WORKTREE\"/apps/*) ;;\n"),
 "marker scope packages not compared": ("group-mutants-preflight.sh", "  if [ \"$_gm_sc_now\" != \"$GM_MARKER_PACKAGES\" ]; then\n", "  if false; then\n"),
 "workspace sweep not run": ("group-mutants-run.sh", "  gm_workspace_sweep\n  gm_start_disk_check\n", "  gm_start_disk_check\n"),
 "workspace sweep after the card tier": ("group-mutants-run.sh", "  gm_workspace_sweep\n  gm_start_disk_check\n  gm_facts\n  gm_card_tier\n", "  gm_start_disk_check\n  gm_facts\n  gm_card_tier\n  gm_workspace_sweep\n"),
 "workspace sweep before the marker check": ("group-mutants-run.sh", "  gm_marker_check\n  gm_workspace_sweep\n", "  gm_workspace_sweep\n  gm_marker_check\n"),
 "workspace sweep without --prebuilt": ("group-mutants-preflight.sh", "    _gm_ws_argv+=(--prebuilt)\n", "    :\n"),
 "clean-only exit 3 not a fallback": ("group-mutants-preflight.sh", "  if [ \"$_gm_ws_rc\" = 3 ] && [ \"$GM_MARKER_STATE\" = packages ]; then\n", "  if false; then\n"),
 "workspace sweep status ignored": ("group-mutants-preflight.sh", "  if [ \"$_gm_ws_rc\" != 0 ]; then\n", "  if false; then\n"),
 "workspace sweep summary not required": ("group-mutants-preflight.sh", "  if [ -z \"$_gm_ws_summary\" ]; then\n", "  if false; then\n"),
 "marker removed before the workspace sweep": ("group-mutants-preflight.sh", "  gm_dev_plain \"${_gm_ws_argv[@]}\" >\"$_gm_ws_log\" 2>&1\n", "  rm -f \"$GM_GITDIR/$GM_MARKER_NAME\"\n  gm_dev_plain \"${_gm_ws_argv[@]}\" >\"$_gm_ws_log\" 2>&1\n"),
 "marker.py dropped from GM_PARTS": ("group-mutants-lib.sh", "  group-mutants-marker.py\n)\n", ")\n"),
 # The wait before a patch, the margin of the start check, the diagnostic logs and the lines of the container check (the cases are
 # at the end of the cases of the main file, case_a_disk_below_the_floor_waits_and_then_stops and the ones that follow it).
 "margin left out of the start need": ("group-mutants-mutant.sh", "DISK-REFUSED \"$((GM_STOP_EXTRA_GB + GM_TIER_MARGIN_GB))\"", "DISK-REFUSED \"$GM_STOP_EXTRA_GB\""),
 "no wait before the disk stop": ("group-mutants-mutant.sh", "DISK-STOP \"$GM_STOP_EXTRA_GB\" || { _gm_dc_df=$GM_LAST_DF; gm_disk_wait; }\n", "DISK-STOP \"$GM_STOP_EXTRA_GB\" || gm_free_disk_check \"$GM_EX_DISK_STOP\" DISK-STOP \"$GM_STOP_EXTRA_GB\" \"the run stops before the next patch\"\n"),
 "wait longer than the cap": ("group-mutants-mutant.sh", "  while [ \"$_gm_dw_waited\" -lt \"$GM_DISK_WAIT_CAP_SECONDS\" ]; do\n", "  while [ \"$_gm_dw_waited\" -lt $((GM_DISK_WAIT_CAP_SECONDS * 2)) ]; do\n"),
 "pause is not the poll interval": ("group-mutants-mutant.sh", "    gm_wait_pause \"$GM_DISK_WAIT_POLL_SECONDS\"\n", "    gm_wait_pause 1\n"),
 "volume not rechecked after the wait": ("group-mutants-mutant.sh", "  done\n  gm_volume_idle\n  gm_free_disk_check", "  done\n  gm_free_disk_check"),
 "disk not read again after a rise": ("group-mutants-mutant.sh", "  gm_volume_idle\n  gm_free_disk_check \"$GM_EX_DISK_STOP\" DISK-STOP \"$GM_STOP_EXTRA_GB\" \"the run stops before the next patch\"\n}\n", "  gm_volume_idle\n  [ \"${_gm_dw_ok-0}\" = 1 ] || gm_free_disk_check \"$GM_EX_DISK_STOP\" DISK-STOP \"$GM_STOP_EXTRA_GB\" \"the run stops before the next patch\"\n}\n"),
 "the wait rewrites the marker to clean": ("group-mutants-mutant.sh", "    gm_wait_pause \"$GM_DISK_WAIT_POLL_SECONDS\"\n", "    gm_marker_write clean\n    gm_wait_pause \"$GM_DISK_WAIT_POLL_SECONDS\"\n"),
 "unreadable df read as below the floor": ("group-mutants-mutant.sh", "||\n    gm_die \"$1\" \"$2\" \"unreadable df output\"\n  GM_LAST_FREE_KIB", "||\n    return 1\n  GM_LAST_FREE_KIB"),
 "docker error read as below the floor": ("group-mutants-mutant.sh", "    gm_die \"$1\" \"$2\" \"could not read the free disk space of $GM_VOLUME\"\n", "    return 1\n"),
 "wait poll not reported": ("group-mutants-mutant.sh", "    gm_report \"disk-wait free-kib $GM_LAST_FREE_KIB", "    : \"disk-wait free-kib $GM_LAST_FREE_KIB"),
 "diagnostic decides the disk check": ("group-mutants-mutant.sh", "|| echo \"docker system df -v failed\"\n", "|| gm_die \"$GM_EX_DISK_STOP\" DISK-STOP \"docker system df -v failed\"\n"),
 "diagnostic written into the worktree": ("group-mutants-mutant.sh", "  } >>\"$GM_RUN_DIR/disk-diag.log\" 2>&1\n", "  } >>\"$GM_WORKTREE/disk-diag.log\" 2>&1\n"),
 "diagnostic of the start dropped": ("group-mutants-mutant.sh", "  gm_disk_diag tier-start\n", "  :\n"),
 "diagnostic of the first reading dropped": ("group-mutants-mutant.sh", "  if [ \"$GM_DISK_ROWS\" = 1 ]; then gm_disk_diag tier-end \"$_gm_dc_df\"; _gm_dc_diag=1; fi\n", "  :\n"),
 "diagnostic of every 25th row dropped": ("group-mutants-mutant.sh", "  if [ $((GM_DISK_ROWS % 25)) = 0 ]; then gm_disk_diag \"row-$GM_DISK_ROWS\" \"$_gm_dc_df\"; _gm_dc_diag=1; fi\n", "  :\n"),
 "volume not rechecked after the diagnostic": ("group-mutants-mutant.sh", "  if [ \"$_gm_dc_diag\" = 1 ]; then gm_volume_idle; fi\n", "  :\n"),
 "volume not rechecked after the row diagnostic": ("group-mutants-mutant.sh", "gm_disk_diag \"row-$GM_DISK_ROWS\" \"$_gm_dc_df\"; _gm_dc_diag=1; fi\n", "gm_disk_diag \"row-$GM_DISK_ROWS\" \"$_gm_dc_df\"; fi\n"),
 "diagnostic logs the reading after the wait": ("group-mutants-mutant.sh", "gm_disk_diag tier-end \"$_gm_dc_df\"; _gm_dc_diag=1; fi\n", "gm_disk_diag tier-end \"$GM_LAST_DF\"; _gm_dc_diag=1; fi\n"),
 "container mismatch lines dropped": ("group-mutants-lib.sh", "  echo \"$path want ${spec%%:*}:${rest%%:*}", "  : \"$path want ${spec%%:*}:${rest%%:*}"),
 "container reads line dropped": ("group-mutants-lib.sh", "echo \"reads $n of $tries\"\n", ":\n"),
 "container success line dropped": ("group-mutants-lib.sh", "then echo \"seen after $((n + 1)) of $tries reads\"; exit 0; fi", "then exit 0; fi"),
 "margin read from the environment": ("group-mutants-lib.sh", "GM_TIER_MARGIN_GB=0\n", "GM_TIER_MARGIN_GB=${GM_TIER_MARGIN_GB-0}\n"),
 "wait literals read from the environment": ("group-mutants-lib.sh", "GM_DISK_WAIT_CAP_SECONDS=1200\n", "GM_DISK_WAIT_CAP_SECONDS=${GM_DISK_WAIT_CAP_SECONDS-1200}\n"),
}
file, old, new = P[name]
path = os.path.join(where, file)
text = open(path).read()
if text.count(old) != 1:
    sys.stderr.write("plant %r: the text occurs %d times in %s, wanted once\n" % (name, text.count(old), file))
    sys.exit(2)
open(path, "w").write(text.replace(old, new))
'

# plant name -> the cases that guard it.
PLANTS=(
  "M0 no-op copy"
  "revert hash check dropped"
  "any nonzero rc counted as a kill"
  "build rc ignored"
  "any build failure counted as unviable"
  "killer list check dropped"
  "touch dropped"
  "post-revert rebuild dropped"
  "node-prebuild after revert dropped"
  "mutants run after a red tier"
  "review before mutants"
  "DEV_MIN_FREE_GB=0 accepted"
  "--exclude-standard in the hash"
  "ignored untracked file accepted"
  "untracked symlink accepted"
  "--exclude-standard in the untracked set of the patch check"
  "trap dropped"
  "non-Rust file adds no requirement"
  "post-revert failure does not stop the run"
  "INT trap dropped"
  "HUP trap dropped"
  "just baseline key without expect-line"
  "volume not rechecked before a patch"
  "baseline done-list matched as a substring"
  "marker ignored"
  "TIMEOUT mapped to a kill"
  "visibility check after the apply dropped"
  "visibility check after the revert dropped"
  "container hash never compared"
  "stale clean leaves entries unchecked"
  "stale clean exit status ignored"
  "stale clean removes the mount point"
  "container mtime never compared"
  "container absent branch dropped"
  "missing patched file counted as unviable"
  "part check dropped"
  "tree hash length check dropped"
  "tree hash hex check dropped"
  "skipped prebuild2 with prebuild1 kept"
  "prebuild1 kept on a skipped row"
  "killer run of a skipped row keeps the export form"
  "PIGEON_NODE_BIN still exported in a skipped row"
  "skipped baseline keeps the export form"
  "prebuild gate defaults to skip"
  "refusal counted as KILLED"
  "refusal checked after the KILLED path"
  "derivation error read as an empty set"
  "killers checked against another key's list output"
  "list key without the filter"
  "list key matched as a substring"
  "list failure names one row"
  "carried row lists"
  "manifest row treated as a non-reader"
  "unknown package word is a non-reader"
  "list binary of a reader package ignored"
  "empty reader set accepted"
  "cut-short derivation output accepted"
  "derivation reads the start dir"
  "reader set always empty"
  "dependents closure dropped"
  "src-only hit ignored"
  "mod-following dropped"
  "non-member owner accepted"
  "readers.py dropped from GM_PARTS"
  "refusal text of the classifier changed"
)
plant_cases() {
  case "$1" in
    "revert hash check dropped") echo tree_mismatch_untracked ;;
    "any nonzero rc counted as a kill") echo compile_in_the_run_is_an_error ;;
    "build rc ignored") echo unviable_hand_patch_is_reported_apart ;;
    "any build failure counted as unviable") echo only_a_compile_error_is_unviable ;;
    "killer list check dropped") echo killer_unlisted ;;
    "touch dropped") echo green_run_kills ;;
    "post-revert rebuild dropped") echo call_order ;;
    "node-prebuild after revert dropped") echo call_order reader_rows_run_both_prebuilds ;;
    "mutants run after a red tier") echo tier_red ;;
    "review before mutants") echo call_order ;;
    "DEV_MIN_FREE_GB=0 accepted") echo disk_refused ;;
    "--exclude-standard in the hash") echo tree_hash_covers_untracked ;;
    "ignored untracked file accepted" | "untracked symlink accepted" | "--exclude-standard in the untracked set of the patch check") echo untracked_patch_rules ;;
    "trap dropped") echo interrupted a_signal_during_the_wait_goes_out_through_the_trap ;;
    "non-Rust file adds no requirement") echo non_rust_file_needs_the_compiling_line ;;
    "post-revert failure does not stop the run") echo revert_not_rebuilt_stops_the_run ;;
    "INT trap dropped" | "HUP trap dropped") echo interrupted ;;
    "just baseline key without expect-line") echo just_expect_line_is_checked_in_the_baseline ;;
    "volume not rechecked before a patch") echo volume_busy_before_a_patch ;;
    "baseline done-list matched as a substring") echo just_baseline_keys_are_whole_lines ;;
    "marker ignored") echo stale_marker ;;
    "TIMEOUT mapped to a kill") echo timeout_is_never_a_kill ;;
    "visibility check after the apply dropped") echo container_never_sees_the_applied_files ;;
    "visibility check after the revert dropped") echo container_never_sees_the_reverted_files ;;
    "container mtime never compared") echo container_sees_the_host_mtime_late container_never_sees_the_host_mtime ;;
    "container absent branch dropped") echo container_must_not_see_a_file_the_host_lacks ;;
    "stale clean leaves entries unchecked") echo stale_clean_that_leaves_an_entry_stops_the_run ;;
    "stale clean exit status ignored") echo stale_clean_with_a_failing_listing_stops_the_run ;;
    "stale clean removes the mount point") echo stale_marker stale_clean_that_leaves_an_entry_stops_the_run ;;
    "container hash never compared") echo container_never_sees_the_applied_files container_sees_the_files_after_a_lag ;;
    "missing patched file counted as unviable") echo a_compile_error_naming_a_missing_patched_file_is_an_error ;;
    "part check dropped") echo part_check_refuses_an_empty_sh_part part_check_refuses_a_truncated_sh_part part_check_refuses_an_empty_py_part part_check_refuses_a_linked_part ;;
    "tree hash length check dropped" | "tree hash hex check dropped") echo tree_hash_must_be_64_lowercase_hex ;;
    "per-patch disk check removed") echo disk_stop ;;
    "skipped prebuild2 with prebuild1 kept") echo reader_rows_run_both_prebuilds call_order ;;
    "prebuild1 kept on a skipped row") echo non_reader_rows_run_none node_only_break_on_a_non_reader_row_is_no_unviable ;;
    "killer run of a skipped row keeps the export form" | "PIGEON_NODE_BIN still exported in a skipped row") echo skipped_row_runs_with_the_node_variable_unset ;;
    "skipped baseline keeps the export form") echo skipped_row_runs_with_the_node_variable_unset skipped_key_baseline_red_on_a_missed_reader ;;
    "prebuild gate defaults to skip") echo reader_rows_run_both_prebuilds ;;
    "refusal counted as KILLED" | "refusal checked after the KILLED path") echo not_set_refusal_is_an_error ;;
    "derivation error read as an empty set") echo derivation_fails_closed ;;
    "refusal text of the classifier changed") echo not_set_refusal_is_an_error refusal_text_is_the_text_the_node_tests_print ;;
    "killers checked against another key's list output") echo a_row_is_checked_against_its_own_key ;;
    "list key without the filter" | "list key matched as a substring") echo list_once_per_key ;;
    "list failure names one row") echo list_failure_names_every_row ;;
    "carried row lists") echo carried_row_does_not_seed_a_list_key ;;
    "manifest row treated as a non-reader") echo manifest_row_is_a_reader ;;
    "unknown package word is a non-reader") echo unknown_package_word_is_a_reader ;;
    "list binary of a reader package ignored") echo list_binary_of_a_reader_package_makes_a_row_a_reader ;;
    "empty reader set accepted" | "cut-short derivation output accepted" | "non-member owner accepted") echo derivation_fails_closed ;;
    "derivation reads the start dir") echo readers_run_on_the_worktree_not_the_start_dir ;;
    "reader set always empty") echo non_reader_rows_run_none readers_cover_the_whole_tree ;;
    "dependents closure dropped" | "src-only hit ignored" | "mod-following dropped") echo readers_cover_the_whole_tree ;;
    "readers.py dropped from GM_PARTS") echo part_check_refuses_an_empty_readers_part runner_end_to_end resume_runs_the_tier_when_the_readers_script_differs ;;
    *)
      # The plants of the rebuild after the revert (group-mutants-selftest-defer.sh), then those of the resume record.
      _plant_cases=$(wait_plant_cases "$1")
      if [ -z "$_plant_cases" ]; then _plant_cases=$(defer_plant_cases "$1"); fi
      if [ -z "$_plant_cases" ]; then _plant_cases=$(marker_plant_cases "$1"); fi
      if [ -n "$_plant_cases" ]; then echo "$_plant_cases"; else resume_plant_cases "$1"; fi
      ;;
  esac
}

ALL_CASES=(
  green_run_kills survive_is_red unviable_hand_patch_is_reported_apart unviable_generated_is_allowed
  only_a_compile_error_is_unviable every_named_killer_must_fail
  timeout_is_never_a_kill a_passing_killer_beside_another_failure_is_no_kill compile_in_the_run_is_an_error
  just_recipe_verdicts missing_touch_is_not_rebuilt repeat_three_needs_every_run generated_kill
  killer_unlisted baseline_red env_preflight tier_red patch_refused patch_no_op disk_stop
  tree_mismatch_untracked interrupted stale_marker review_red call_order tree_hash_covers_untracked
  index_refused worktree_refused volume_refused disk_refused manifest_strict runner_end_to_end
  runner_refuses_a_foreign_self_dir just_baseline_keys_are_whole_lines non_rust_file_needs_the_compiling_line
  revert_not_rebuilt_stops_the_run just_expect_line_is_checked_in_the_baseline volume_busy_before_a_patch
  untracked_patch_rules
  part_check_refuses_an_empty_sh_part part_check_refuses_a_truncated_sh_part part_check_refuses_an_empty_py_part
  part_check_refuses_a_linked_part tree_hash_must_be_64_lowercase_hex
  container_sees_the_files_after_a_lag container_never_sees_the_applied_files
  container_never_sees_the_reverted_files a_compile_error_naming_a_missing_patched_file_is_an_error
  container_sees_the_host_mtime_late container_never_sees_the_host_mtime container_must_not_see_a_file_the_host_lacks
  stale_clean_that_leaves_an_entry_stops_the_run stale_clean_with_a_failing_listing_stops_the_run
  readers_cover_the_whole_tree derivation_fails_closed manifest_row_is_a_reader unknown_package_word_is_a_reader
  readers_run_on_the_worktree_not_the_start_dir reader_report_names_the_file
  list_binary_of_a_reader_package_makes_a_row_a_reader reader_rows_run_both_prebuilds non_reader_rows_run_none
  a_reader_row_and_a_non_reader_row_in_one_run skipped_row_runs_with_the_node_variable_unset
  skipped_key_baseline_red_on_a_missed_reader not_set_refusal_is_an_error
  node_only_break_on_a_non_reader_row_is_no_unviable
  list_once_per_key a_row_is_checked_against_its_own_key list_failure_names_every_row
  part_check_refuses_an_empty_readers_part refusal_text_is_the_text_the_node_tests_print
)

# The wait before a patch, the margin of the start check, the diagnostic logs and the lines of the container check: their
# cases (case_a_disk_below_the_floor_waits_and_then_stops and the ones after it), their plants (PLANT_PY) and the plant ->
# cases map.
ALL_CASES+=(
  a_disk_below_the_floor_waits_and_then_stops a_disk_that_rises_during_the_wait_lets_the_run_go_on
  a_wait_after_a_deferred_row_keeps_the_in_flight_marker a_signal_during_the_wait_goes_out_through_the_trap
  a_df_that_cannot_be_read_stops_at_once_even_in_the_wait
  the_start_disk_check_adds_the_tier_margin the_diagnostic_logs_are_written_between_rows_and_never_decide
  the_diagnostic_logs_the_tier_the_first_patch_and_every_25th_row
  a_volume_that_turns_busy_after_the_diagnostic_stops_the_run the_diagnostic_after_a_wait_logs_the_reading_taken_before_it
  the_container_log_names_the_unmatched_file_with_want_and_have the_container_log_says_after_how_many_reads_it_saw_the_files
)
PLANTS+=(
  "margin left out of the start need" "no wait before the disk stop" "wait longer than the cap" "pause is not the poll interval"
  "volume not rechecked after the wait" "disk not read again after a rise" "the wait rewrites the marker to clean"
  "unreadable df read as below the floor" "docker error read as below the floor" "wait poll not reported"
  "diagnostic decides the disk check" "diagnostic written into the worktree" "diagnostic of the start dropped"
  "diagnostic of the first reading dropped" "diagnostic of every 25th row dropped" "container mismatch lines dropped"
  "container reads line dropped" "container success line dropped" "margin read from the environment"
  "wait literals read from the environment" "volume not rechecked after the diagnostic" "volume not rechecked after the row diagnostic"
  "diagnostic logs the reading after the wait"
)
wait_plant_cases() {
  case "$1" in
    "margin left out of the start need" | "margin read from the environment" | "wait literals read from the environment") echo the_start_disk_check_adds_the_tier_margin ;;
    "no wait before the disk stop") echo a_disk_that_rises_during_the_wait_lets_the_run_go_on ;;
    "wait longer than the cap" | "pause is not the poll interval" | "wait poll not reported") echo a_disk_below_the_floor_waits_and_then_stops ;;
    "volume not rechecked after the wait" | "disk not read again after a rise") echo a_disk_that_rises_during_the_wait_lets_the_run_go_on ;;
    "the wait rewrites the marker to clean") echo a_wait_after_a_deferred_row_keeps_the_in_flight_marker a_disk_below_the_floor_waits_and_then_stops ;;
    "unreadable df read as below the floor" | "docker error read as below the floor") echo a_df_that_cannot_be_read_stops_at_once_even_in_the_wait ;;
    "diagnostic decides the disk check" | "diagnostic written into the worktree") echo the_diagnostic_logs_are_written_between_rows_and_never_decide ;;
    "diagnostic of the start dropped" | "diagnostic of the first reading dropped" | "diagnostic of every 25th row dropped") echo the_diagnostic_logs_the_tier_the_first_patch_and_every_25th_row ;;
    "volume not rechecked after the diagnostic") echo a_volume_that_turns_busy_after_the_diagnostic_stops_the_run the_diagnostic_logs_the_tier_the_first_patch_and_every_25th_row ;;
    "volume not rechecked after the row diagnostic") echo the_diagnostic_logs_the_tier_the_first_patch_and_every_25th_row ;;
    "diagnostic logs the reading after the wait") echo the_diagnostic_after_a_wait_logs_the_reading_taken_before_it ;;
    "container mismatch lines dropped" | "container reads line dropped") echo the_container_log_names_the_unmatched_file_with_want_and_have ;;
    "container success line dropped") echo the_container_log_says_after_how_many_reads_it_saw_the_files ;;
    *) echo '' ;;
  esac
}

# --- the harness ------------------------------------------------------------------------------

QUIET=0
CASES_RUN=0
CASES_FAIL=0
CASE_BAD=0
CUR=''

note() { if [ "$QUIET" = 0 ]; then echo "$*"; fi; }
fail() {
  CASE_BAD=1
  if [ "$QUIET" = 0 ]; then
    echo "  FAIL [$CUR]: $*"
    if [ -f "${FX-/nonexistent}/run.out" ]; then tail -n 14 "$FX/run.out" | sed 's/^/    | /'; fi
  fi
}
expect_rc() { [ "$RC" = "$1" ] || fail "exit $RC, wanted $1"; }
expect_out() { grep -qF -- "$1" "$FX/run.out" || fail "the output lacks: $1"; }
expect_no_out() { if grep -qF -- "$1" "$FX/run.out"; then fail "the output has: $1"; fi; }
expect_call() { grep -qF -- "$1" "$FK/calls.log" || fail "no dev call: $1"; }
expect_no_call() { if grep -qF -- "$1" "$FK/calls.log" 2>/dev/null; then fail "unexpected dev call: $1"; fi; }
expect_tree() { [ "$(th)" = "$H_BEFORE" ] || fail "the tree differs from its state before the run"; }

run_case() {
  CUR=$1
  CASE_BAD=0
  case "$1" in
    green_run_kills) case_green_run_kills ;;
    a_disk_below_the_floor_waits_and_then_stops) case_a_disk_below_the_floor_waits_and_then_stops ;;
    a_disk_that_rises_during_the_wait_lets_the_run_go_on) case_a_disk_that_rises_during_the_wait_lets_the_run_go_on ;;
    a_wait_after_a_deferred_row_keeps_the_in_flight_marker) case_a_wait_after_a_deferred_row_keeps_the_in_flight_marker ;;
    a_signal_during_the_wait_goes_out_through_the_trap) case_a_signal_during_the_wait_goes_out_through_the_trap ;;
    a_df_that_cannot_be_read_stops_at_once_even_in_the_wait) case_a_df_that_cannot_be_read_stops_at_once_even_in_the_wait ;;
    the_start_disk_check_adds_the_tier_margin) case_the_start_disk_check_adds_the_tier_margin ;;
    the_diagnostic_logs_are_written_between_rows_and_never_decide) case_the_diagnostic_logs_are_written_between_rows_and_never_decide ;;
    the_diagnostic_logs_the_tier_the_first_patch_and_every_25th_row) case_the_diagnostic_logs_the_tier_the_first_patch_and_every_25th_row ;;
    a_volume_that_turns_busy_after_the_diagnostic_stops_the_run) case_a_volume_that_turns_busy_after_the_diagnostic_stops_the_run ;;
    the_diagnostic_after_a_wait_logs_the_reading_taken_before_it) case_the_diagnostic_after_a_wait_logs_the_reading_taken_before_it ;;
    the_container_log_names_the_unmatched_file_with_want_and_have) case_the_container_log_names_the_unmatched_file_with_want_and_have ;;
    the_container_log_says_after_how_many_reads_it_saw_the_files) case_the_container_log_says_after_how_many_reads_it_saw_the_files ;;
    survive_is_red) case_survive_is_red ;;
    unviable_hand_patch_is_reported_apart) case_unviable_hand_patch_is_reported_apart ;;
    unviable_generated_is_allowed) case_unviable_generated_is_allowed ;;
    only_a_compile_error_is_unviable) case_only_a_compile_error_is_unviable ;;
    every_named_killer_must_fail) case_every_named_killer_must_fail ;;
    timeout_is_never_a_kill) case_timeout_is_never_a_kill ;;
    a_passing_killer_beside_another_failure_is_no_kill) case_a_passing_killer_beside_another_failure_is_no_kill ;;
    compile_in_the_run_is_an_error) case_compile_in_the_run_is_an_error ;;
    just_recipe_verdicts) case_just_recipe_verdicts ;;
    missing_touch_is_not_rebuilt) case_missing_touch_is_not_rebuilt ;;
    repeat_three_needs_every_run) case_repeat_three_needs_every_run ;;
    generated_kill) case_generated_kill ;;
    killer_unlisted) case_killer_unlisted ;;
    baseline_red) case_baseline_red ;;
    env_preflight) case_env_preflight ;;
    tier_red) case_tier_red ;;
    patch_refused) case_patch_refused ;;
    patch_no_op) case_patch_no_op ;;
    disk_stop) case_disk_stop ;;
    tree_mismatch_untracked) case_tree_mismatch_untracked ;;
    interrupted) case_interrupted ;;
    stale_marker) case_stale_marker ;;
    review_red) case_review_red ;;
    call_order) case_call_order ;;
    tree_hash_covers_untracked) case_tree_hash_covers_untracked ;;
    untracked_patch_rules) case_untracked_patch_rules ;;
    index_refused) case_index_refused ;;
    worktree_refused) case_worktree_refused ;;
    volume_refused) case_volume_refused ;;
    disk_refused) case_disk_refused ;;
    manifest_strict) case_manifest_strict ;;
    runner_end_to_end) case_runner_end_to_end ;;
    runner_refuses_a_foreign_self_dir) case_runner_refuses_a_foreign_self_dir ;;
    just_baseline_keys_are_whole_lines) case_just_baseline_keys_are_whole_lines ;;
    non_rust_file_needs_the_compiling_line) case_non_rust_file_needs_the_compiling_line ;;
    revert_not_rebuilt_stops_the_run) case_revert_not_rebuilt_stops_the_run ;;
    just_expect_line_is_checked_in_the_baseline) case_just_expect_line_is_checked_in_the_baseline ;;
    volume_busy_before_a_patch) case_volume_busy_before_a_patch ;;
    part_check_refuses_an_empty_sh_part) case_part_check_refuses_an_empty_sh_part ;;
    part_check_refuses_a_truncated_sh_part) case_part_check_refuses_a_truncated_sh_part ;;
    part_check_refuses_an_empty_py_part) case_part_check_refuses_an_empty_py_part ;;
    part_check_refuses_a_linked_part) case_part_check_refuses_a_linked_part ;;
    tree_hash_must_be_64_lowercase_hex) case_tree_hash_must_be_64_lowercase_hex ;;
    container_sees_the_files_after_a_lag) case_container_sees_the_files_after_a_lag ;;
    container_never_sees_the_applied_files) case_container_never_sees_the_applied_files ;;
    container_never_sees_the_reverted_files) case_container_never_sees_the_reverted_files ;;
    a_compile_error_naming_a_missing_patched_file_is_an_error) case_a_compile_error_naming_a_missing_patched_file_is_an_error ;;
    container_sees_the_host_mtime_late) case_container_sees_the_host_mtime_late ;;
    container_never_sees_the_host_mtime) case_container_never_sees_the_host_mtime ;;
    container_must_not_see_a_file_the_host_lacks) case_container_must_not_see_a_file_the_host_lacks ;;
    stale_clean_that_leaves_an_entry_stops_the_run) case_stale_clean_that_leaves_an_entry_stops_the_run ;;
    stale_clean_with_a_failing_listing_stops_the_run) case_stale_clean_with_a_failing_listing_stops_the_run ;;
    readers_cover_the_whole_tree) case_readers_cover_the_whole_tree ;;
    derivation_fails_closed) case_derivation_fails_closed ;;
    manifest_row_is_a_reader) case_manifest_row_is_a_reader ;;
    unknown_package_word_is_a_reader) case_unknown_package_word_is_a_reader ;;
    readers_run_on_the_worktree_not_the_start_dir) case_readers_run_on_the_worktree_not_the_start_dir ;;
    reader_report_names_the_file) case_reader_report_names_the_file ;;
    list_binary_of_a_reader_package_makes_a_row_a_reader) case_list_binary_of_a_reader_package_makes_a_row_a_reader ;;
    reader_rows_run_both_prebuilds) case_reader_rows_run_both_prebuilds ;;
    non_reader_rows_run_none) case_non_reader_rows_run_none ;;
    a_reader_row_and_a_non_reader_row_in_one_run) case_a_reader_row_and_a_non_reader_row_in_one_run ;;
    skipped_row_runs_with_the_node_variable_unset) case_skipped_row_runs_with_the_node_variable_unset ;;
    skipped_key_baseline_red_on_a_missed_reader) case_skipped_key_baseline_red_on_a_missed_reader ;;
    not_set_refusal_is_an_error) case_not_set_refusal_is_an_error ;;
    node_only_break_on_a_non_reader_row_is_no_unviable) case_node_only_break_on_a_non_reader_row_is_no_unviable ;;
    refusal_text_is_the_text_the_node_tests_print) case_refusal_text_is_the_text_the_node_tests_print ;;
    list_once_per_key) case_list_once_per_key ;;
    a_row_is_checked_against_its_own_key) case_a_row_is_checked_against_its_own_key ;;
    list_failure_names_every_row) case_list_failure_names_every_row ;;
    part_check_refuses_an_empty_readers_part) case_part_check_refuses_an_empty_readers_part ;;
    *)
      # The cases of the resume record (group-mutants-selftest-resume.sh) are functions named case_<name>.
      if declare -F "case_$1" >/dev/null; then "case_$1"; else echo "unknown case: $1" >&2; exit 2; fi
      ;;
  esac
  if [ "$CASE_BAD" = 0 ]; then note "ok   $1"; else CASES_FAIL=$((CASES_FAIL + 1)); echo "FAIL $1"; fi
  CASES_RUN=$((CASES_RUN + 1))
}

# --- canned output ----------------------------------------------------------------------------

# Canned output. The three blocks marked verbatim are the logs of the producer's group run of the
# card that this runner replaces (the `###` marker lines of that hand script are left out); the
# timeout block is the nextest output of the probe run for a test killed by slow-timeout; the other
# blocks are derived from them by changing a status word and say so.

# Verbatim: a mutant killed by one test (exit 100, a FAIL line below the Summary line).
canned_kill() {
  cat <<'CANNED'
   Compiling pigeon-store v0.0.0 (/w/crates/store)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 4.27s
────────────
 Nextest run ID b6e8a264-be1a-49b8-b140-09703fbad5b6 with nextest profile: default
    Starting 3 tests across 1 binary (29 tests and 15 binaries skipped)
        PASS [   0.423s] (1/3) pigeon-store::database a_short_wal_frame_for_a_data_page_is_refused_and_never_returns_a_row
        PASS [   0.424s] (2/3) pigeon-store::database a_short_wal_frame_next_to_a_sqlcipher_database_is_refused_by_the_page_hmac
        FAIL [   0.338s] (3/3) pigeon-store::database the_linked_sqlcipher_is_the_pinned_one_on_openssl_with_the_page_hmac
  stdout ───

    running 1 test
    test the_linked_sqlcipher_is_the_pinned_one_on_openssl_with_the_page_hmac ... FAILED

    failures:

    failures:
        the_linked_sqlcipher_is_the_pinned_one_on_openssl_with_the_page_hmac

    test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 31 filtered out; finished in 0.34s

  stderr ───

    thread 'the_linked_sqlcipher_is_the_pinned_one_on_openssl_with_the_page_hmac' (2054) panicked at crates/store/tests/database.rs:1474:9:
    cipher_use_hmac reads "0", expected "1"
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

────────────
     Summary [   0.761s] 3 tests run: 2 passed, 1 failed, 29 skipped
        FAIL [   0.338s] (3/3) pigeon-store::database the_linked_sqlcipher_is_the_pinned_one_on_openssl_with_the_page_hmac
error: test run failed
CANNED
}
# Verbatim: a mutant killed by two tests of two binaries (both on FAIL lines).
canned_guards() {
  cat <<'CANNED'
   Compiling pigeon-guards v0.0.0 (/w/tools/guards)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 3.78s
────────────
 Nextest run ID 7b8d2dcb-ed23-425b-95ac-f7b05b09862e with nextest profile: default
    Starting 2 tests across 23 binaries (756 tests skipped)
        FAIL [   0.002s] (1/2) pigeon-guards rules::tests::every_transitive_pattern_is_literally_a_direct_pattern_and_matches_its_toolkits
  stdout ───

    running 1 test
    test rules::tests::every_transitive_pattern_is_literally_a_direct_pattern_and_matches_its_toolkits ... FAILED

    failures:

    failures:
        rules::tests::every_transitive_pattern_is_literally_a_direct_pattern_and_matches_its_toolkits

    test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 543 filtered out; finished in 0.00s

  stderr ───

    thread 'rules::tests::every_transitive_pattern_is_literally_a_direct_pattern_and_matches_its_toolkits' (2247) panicked at src/rules.rs:1115:13:
    sqlcipher-src
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

        FAIL [   0.011s] (2/2) pigeon-guards::fixtures another_crate_reaching_sqlcipher_src_or_libtomcrypt_fails_and_the_store_chain_stays_allowed
  stdout ───

    running 1 test
    test another_crate_reaching_sqlcipher_src_or_libtomcrypt_fails_and_the_store_chain_stays_allowed ... FAILED

    failures:

    failures:
        another_crate_reaching_sqlcipher_src_or_libtomcrypt_fails_and_the_store_chain_stays_allowed

    test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 36 filtered out; finished in 0.01s

  stderr ───

    thread 'another_crate_reaching_sqlcipher_src_or_libtomcrypt_fails_and_the_store_chain_stays_allowed' (2245) panicked at tests/fixtures.rs:847:5:
    assertion `left == right` failed: [transitive-crypto] pigeon-node: Cargo.lock: native cryptographic toolkit libtomcrypt-sys 1.18.2 is in the dependency closure (pigeon-node -> tomhelper -> libtomcrypt-sys); only pigeon-crypto may have one, apart from the entries of tools/guards/crypto-exceptions.txt (ADR 0004 section 6)
    [transitive-crypto] pigeon-store: Cargo.lock: native cryptographic toolkit openssl-sys 0.9.117 is in the dependency closure (pigeon-store -> rusqlite -> libsqlite3-sys -> openssl-sys); only pigeon-crypto may have one, apart from the entries of tools/guards/crypto-exceptions.txt (ADR 0004 section 6)
      left: [(TransitiveCrypto, "pigeon-node"), (TransitiveCrypto, "pigeon-store")]
     right: [(TransitiveCrypto, "pigeon-node"), (TransitiveCrypto, "pigeon-node")]
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

────────────
     Summary [   0.012s] 2 tests run: 0 passed, 2 failed, 756 skipped
        FAIL [   0.002s] (1/2) pigeon-guards rules::tests::every_transitive_pattern_is_literally_a_direct_pattern_and_matches_its_toolkits
        FAIL [   0.011s] (2/2) pigeon-guards::fixtures another_crate_reaching_sqlcipher_src_or_libtomcrypt_fails_and_the_store_chain_stays_allowed
error: test run failed
CANNED
}
# Derived from the block above: the first test fails, the second passes.
canned_guards_half() {
  cat <<'CANNED'
        FAIL [   0.002s] (1/2) pigeon-guards rules::tests::every_transitive_pattern_is_literally_a_direct_pattern_and_matches_its_toolkits
        PASS [   0.011s] (2/2) pigeon-guards::fixtures another_crate_reaching_sqlcipher_src_or_libtomcrypt_fails_and_the_store_chain_stays_allowed
────────────
     Summary [   0.012s] 2 tests run: 1 passed, 1 failed, 756 skipped
        FAIL [   0.002s] (1/2) pigeon-guards rules::tests::every_transitive_pattern_is_literally_a_direct_pattern_and_matches_its_toolkits
error: test run failed
CANNED
}
# Derived from the first block: no test fails.
canned_pass() {
  cat <<'CANNED'
────────────
    Starting 3 tests across 1 binary (29 tests and 15 binaries skipped)
        PASS [   0.423s] (1/3) pigeon-store::database a_short_wal_frame_for_a_data_page_is_refused_and_never_returns_a_row
        PASS [   0.424s] (2/3) pigeon-store::database a_short_wal_frame_next_to_a_sqlcipher_database_is_refused_by_the_page_hmac
        PASS [   0.338s] (3/3) pigeon-store::database the_linked_sqlcipher_is_the_pinned_one_on_openssl_with_the_page_hmac
────────────
     Summary [   0.761s] 3 tests run: 3 passed, 29 skipped
CANNED
}
# Derived from the first block: the killer passes and another test of the same run fails (exit 100).
canned_other_fail() {
  cat <<'CANNED'
        PASS [   0.338s] (1/2) pigeon-store::database the_linked_sqlcipher_is_the_pinned_one_on_openssl_with_the_page_hmac
        FAIL [   0.011s] (2/2) pigeon-store::database the_linked_sqlite_meets_the_residual_floor
────────────
     Summary [   0.761s] 2 tests run: 1 passed, 1 failed, 30 skipped
        FAIL [   0.011s] (2/2) pigeon-store::database the_linked_sqlite_meets_the_residual_floor
error: test run failed
CANNED
}
# Verbatim from the probe run (nextest 0.9.149): one test fails and one is killed by slow-timeout;
# the exit code is 100 for both.
canned_timeout() {
  cat <<'CANNED'
     Summary [   2.003s] 3 tests run: 1 passed, 1 failed, 1 timed out, 0 skipped
        FAIL [   0.001s] (2/3) r3 tests::fails_on_purpose
     TIMEOUT [   2.003s] (3/3) r3 tests::sleeps_past_the_timeout
error: test run failed
CANNED
}
# Derived from the first block: the node tests of the fixture, one test of the node binary fails.
canned_nodekill() {
  cat <<'CANNED'
────────────
    Starting 1 test across 1 binary (1 test skipped)
        FAIL [   0.010s] (1/1) pigeon-node::wire a_client_reaches_the_node
────────────
     Summary [   0.010s] 1 test run: 0 passed, 1 failed, 1 skipped
        FAIL [   0.010s] (1/1) pigeon-node::wire a_client_reaches_the_node
error: test run failed
CANNED
}
# The same run when the tests find no node. The panic text is the Display text of `NodeBinaryError::Unset` in
# crates/sdk/tests/support/node_process.rs and crates/cli/tests/notice_support/node_process.rs (panic!("{error}")),
# with the variable name filled in; the case `refusal_text_is_the_text_the_node_tests_print` ties it to both.
canned_noderefusal() {
  cat <<'CANNED'
────────────
    Starting 1 test across 1 binary (1 test skipped)
        FAIL [   0.010s] (1/1) pigeon-node::wire a_client_reaches_the_node
  stdout ───

    running 1 test
    test a_client_reaches_the_node ... FAILED

  stderr ───

    thread 'a_client_reaches_the_node' (2054) panicked at crates/sdk/tests/support/node_process.rs:114:36:
    PIGEON_NODE_BIN is not set: run the tests through `just test` or `just node-prebuild` first
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

────────────
     Summary [   0.010s] 1 test run: 0 passed, 1 failed, 1 skipped
        FAIL [   0.010s] (1/1) pigeon-node::wire a_client_reaches_the_node
error: test run failed
CANNED
}
# Verbatim: the list line format (`<binary-id> <test>`).
canned_list() {
  cat <<'CANNED'
pigeon-store::database a_database_written_by_sqlcipher_4_14_0_opens_and_reads_under_the_pinned_library
pigeon-store::database a_short_wal_frame_for_a_data_page_is_refused_and_never_returns_a_row
pigeon-store::database a_short_wal_frame_next_to_a_sqlcipher_database_is_refused_by_the_page_hmac
pigeon-store::database the_linked_sqlcipher_is_the_pinned_one_on_openssl_with_the_page_hmac
pigeon-store::database the_linked_sqlite_meets_the_residual_floor
CANNED
}
# Verbatim: `just deny` refusing a license (exit 4).
canned_deny_fail() {
  cat <<'CANNED'
# Unmatched skips/git allowances are an error: stale exceptions must go.
cargo deny --locked check -D unmatched-skip -D unmatched-source
error[rejected]: failed to satisfy license requirements
   ┌─ /usr/local/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/sqlcipher-src-419.0.6+sqlcipher-4.19.0-sqlite-3.53.4-libtomcrypt-1.18.2/Cargo.toml:43:37
   │
43 │ license = "MIT AND BSD-3-Clause AND blessing AND WTFPL"
   │            ─────────────────────────━━━━━━━━─────━━━━━
   │                                     │            │
   │                                     │            rejected: license is not explicitly allowed
   │                                     rejected: license is not explicitly allowed
   │
   ├ blessing - SQLite Blessing:
   ├   - No additional metadata available for license
   ├ WTFPL - Do What The F*ck You Want To Public License:
   ├   - FSF Free/Libre
   ├ sqlcipher-src v419.0.6+sqlcipher-4.19.0-sqlite-3.53.4-libtomcrypt-1.18.2
     └── (build) libsqlite3-sys v0.39.1
         └── rusqlite v0.41.1
             ├── pigeon-node v0.0.0
             └── pigeon-store v0.0.0
                 └── pigeon-sdk v0.0.0
                     └── pigeon-cli v0.0.0

advisories ok, bans ok, licenses FAILED, sources ok
error: recipe `deny` failed on line 249 with exit code 4
CANNED
}

# --- the fakes --------------------------------------------------------------------------------

# The fake ./dev: logs every call (sequence, volume, cache switch, extra docker args, argv) and
# answers from the canned output by the argv and by the `scenario:` line of the (patched) tree.
emit_fake_dev() {
  {
    printf '#!/usr/bin/env bash\nFK=%q\n' "$FK"
    cat <<'FAKE'
set -u
# The image tag of the resume facts: ./dev answers it without a docker call, so it is not logged.
if [ "${1-}" = @image ]; then cat "$FK/image-tag" 2>/dev/null || echo pigeon-dev:fixture; exit 0; fi
n=$(cat "$FK/seq" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" >"$FK/seq"
flat=$(printf '%s ' "$@" | tr '\n' ' ')
printf '%s vol=%s sccache=%s dargs=%s :: %s\n' "$n" "${DEV_VOL_TARGET-}" "${DEV_SCCACHE-}" "${DEV_DOCKER_ARGS-}" "${flat% }" >>"$FK/calls.log"
rc_of() { cat "$FK/rc.$1" 2>/dev/null || echo 0; }
bump() { c=$(cat "$FK/count.$1" 2>/dev/null || echo 0); c=$((c + 1)); echo "$c" >"$FK/count.$1"; echo "$c"; }
scenario() { grep -h 'scenario: ' crates/store/src/lib.rs deny.toml crates/store/data.txt crates/node/src/lib.rs crates/node/src/other.rs | sed 's/.*scenario: //' | grep -v '^none$' | head -n1; }
stage() {
  echo "$1 ran"
  # A card-tier stage that writes into the tree (the tier is then not green for the tree it started on).
  if [ "$1" = ci-crate ] && [ -e "$FK/tier-dirties" ]; then echo changed >crates/store/tier-made.rs; fi
  exit "$(rc_of "$1")"
}
case "$*" in
  "df -Pk /target")
    c=$(bump df)
    # From the call number in df-fail-from the read fails (docker or ./dev), from the one in df-garbage-from it prints text that is no df output.
    if [ "$c" -ge "$(cat "$FK/df-fail-from" 2>/dev/null || echo 999999)" ]; then echo 'fake dev: the df call failed' >&2; exit 1; fi
    if [ "$c" -ge "$(cat "$FK/df-garbage-from" 2>/dev/null || echo 999999)" ]; then echo 'this is not df output'; exit 0; fi
    avail=$(sed -n "${c}p" "$FK/disk" 2>/dev/null); [ -n "$avail" ] || avail=$(tail -n1 "$FK/disk" 2>/dev/null)
    [ -n "$avail" ] || avail=104857600
    # The disk is full while the stale volume still holds entries and has room once it is emptied.
    if [ -e "$FK/df-low-until-clean" ] && [ -n "$(ls -A "$FK/target-dir")" ]; then avail=1048576; fi
    printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/vda1 209715200 104857600 %s 50%% /target\n' "$avail" ;;
  "just flows") stage flows ;;
  "just reuse") stage reuse ;;
  "just doc") stage doc ;;
  "just ci-crate-review "*) stage review ;;
  "just ci-crate "*) stage ci-crate ;;
  "bash tools/dev/ci-crate.sh --clean-only /target"*)
    # The clean-only entry of ci-crate.sh: the workspace sweep (W) and, with --prebuilt, the dirty path of a marker (K). It removes
    # the workspace output of the fixture volume (libpigeon_* anywhere), with --prebuilt the prebuilt node too, and keeps every
    # third-party entry. rc.sweep.<n> (the n-th call) or rc.sweep sets the exit code; a failed call removes nothing.
    c=$(bump sweep)
    rc=$(cat "$FK/rc.sweep.$c" 2>/dev/null || cat "$FK/rc.sweep" 2>/dev/null || echo 0)
    # sweep-prints: a failing call still prints its sweep line (the exit status alone must stop the run); sweep-silent: an
    # exit 0 that prints no sweep line (the run must not take it for a sweep).
    if [ "$rc" != 0 ]; then
      if [ -e "$FK/sweep-prints" ]; then echo "ci-crate: sweep: 5 .fingerprint folders under /target, 0 entries removed"; fi
      echo "ci-crate: clean-only: the fake sweep exits $rc" >&2
      exit "$rc"
    fi
    if [ -e "$FK/sweep-silent" ]; then exit 0; fi
    removed=$(find "$FK/target-dir" -name 'libpigeon_*' | grep -c .)
    find "$FK/target-dir" -name 'libpigeon_*' -exec /bin/rm -rf {} +
    case "$*" in *" --prebuilt"*) /bin/rm -rf "$FK/target-dir/prebuilt" ;; esac
    echo "ci-crate: sweep: 5 .fingerprint folders under /target, $removed entries removed"
    echo "ci-crate: check: 5 .fingerprint folders under /target, 0 entries removed"
    exit 0 ;;
  "sh -c gm_clean_target=1"*)
    # The real clean text, run on a folder of the fixture instead of /target (the last argument).
    args=("$@")
    args[$(($# - 1))]=$FK/target-dir
    exec env PATH="$FK/shim:$PATH" "${args[@]}" ;;
  "just node-prebuild")
    k=$(bump nodecall)
    if [ "$(cat "$FK/fail-node-call" 2>/dev/null)" = "$k" ]; then echo 'error: the node build failed'; exit 1; fi
    case "$(scenario)" in
      nodeunv) echo 'error: could not compile `pigeon-node` (bin "pigeon-node") due to 1 previous error'; exit 101 ;;
      noderefuse) echo 'dev: the Docker disk is nearly full: 3 GiB free, at least 10 GiB needed.'; exit 1 ;;
    esac
    exit "$(rc_of node-prebuild)" ;;
  "cargo nextest list "*)
    # One output for every call (list.out), or one per call number (list.<n>.out); fail-list-call names the call that fails.
    c=$(bump list)
    if [ -f "$FK/list.$c.out" ]; then cat "$FK/list.$c.out"; else cat "$FK/list.out"; fi
    if [ "$(cat "$FK/fail-list-call" 2>/dev/null)" = "$c" ]; then echo 'error: the list failed' >&2; exit 1; fi
    exit "$(rc_of list)" ;;
  "cargo test --no-run "*)
    sc=$(scenario)
    k=$(bump buildcall)
    if [ "$(cat "$FK/fail-build-call" 2>/dev/null)" = "$k" ]; then echo 'dev: the Docker disk is nearly full: 3 GiB free, at least 10 GiB needed.'; exit 1; fi
    if [ -s "$FK/touched" ]; then
      sort -u "$FK/touched" | while IFS= read -r f; do
        case "$f" in
          */crates/store/*) echo '   Compiling pigeon-store v0.0.0 (/w/crates/store)' ;;
          */crates/node/*) echo '   Compiling pigeon-node v0.0.0 (/w/crates/node)' ;;
        esac
      done | sort -u | { if [ -s "$FK/omit.$k" ]; then grep -vF -f "$FK/omit.$k"; else cat; fi; }
      : >"$FK/touched"
    fi
    if [ "$sc" = missingfile ]; then echo "error: couldn't find file \`crates/store/src/lib.rs\`"; echo 'error: could not compile `pigeon-store` (lib test) due to 1 previous error'; exit 101; fi
    if [ "$sc" = unviable ]; then echo 'error[E0308]: mismatched types'; echo 'error: could not compile `pigeon-store` (lib test) due to 1 previous error'; exit 101; fi
    if [ "$sc" = refuse ]; then echo 'dev: the Docker disk is nearly full: 3 GiB free, at least 10 GiB needed.'; exit 1; fi
    echo '    Finished `test` profile [unoptimized + debuginfo] target(s) in 4.27s' ;;
  "sh -c gm_visible_check=1"*)
    # The real container text, run here from the worktree root. The hasher it calls is a shim that
    # shows a wrong hash for the first stale-per-call reads of each call (from call number stale-from
    # on), and its stat shim an old time for the first stale-mtime-per-call reads: the loop of the
    # runner is what passes or fails, not this fake.
    v=$(bump visible)
    from=$(cat "$FK/stale-from" 2>/dev/null || echo 1)
    if [ "$v" -ge "$from" ]; then
      cp "$FK/stale-per-call" "$FK/stale-left" 2>/dev/null || echo 0 >"$FK/stale-left"
      cp "$FK/stale-mtime-per-call" "$FK/stale-mtime-left" 2>/dev/null || echo 0 >"$FK/stale-mtime-left"
    else
      echo 0 >"$FK/stale-left"
      echo 0 >"$FK/stale-mtime-left"
    fi
    # A container root other than the worktree: a tree the host does not have (the absent branch).
    if [ -s "$FK/container-root" ]; then cd "$(cat "$FK/container-root")" || exit 99; fi
    exec env PATH="$FK/shim:$PATH" "$@" ;;
  "sh -c test "*)
    if [ -e "$FK/env-broken" ] || [ "${DEV_DOCKER_ARGS-}" != '-e CARGO_INCREMENTAL=0' ] || [ "${DEV_SCCACHE-}" != 0 ]; then echo 'CARGO_INCREMENTAL is not 0'; exit 1; fi ;;
  "sh -c export PIGEON_NODE_BIN="* | "sh -c unset PIGEON_NODE_BIN"*)
    # What the tests of this call see: the runner's own sh text runs here, with a stale value of the variable in
    # the environment (as a leftover of an earlier row would be) and a cargo shim that reports it. Only a text
    # that unsets the variable shows `node=unset`; $FK/node-needed makes every run that sees no node refuse.
    seen=$(env -u CARGO_TARGET_DIR PIGEON_NODE_BIN=/stale/prebuilt/pigeon-node PATH="$FK/shim:$PATH" "$@" 2>/dev/null | grep '^node=' | head -n 1)
    echo "$seen" >>"$FK/node-seen.log"
    if [ "$seen" = node=unset ] && [ -e "$FK/node-needed" ]; then cat "$FK/canned/noderefusal"; exit 100; fi
    sc=$(scenario); k=$(bump "run.$sc")
    case "$sc" in
      nodekill) cat "$FK/canned/nodekill"; exit 100 ;;
      needsnode) if [ "$seen" = node=unset ]; then cat "$FK/canned/noderefusal"; exit 100; fi; cat "$FK/canned/pass" ;;
      kill) cat "$FK/canned/kill"; exit 100 ;;
      nodedirty) cat "$FK/canned/nodekill"; echo changed >>crates/store/new.rs; exit 100 ;;
      guards) cat "$FK/canned/guards"; exit 100 ;;
      guardshalf) cat "$FK/canned/guardshalf"; exit 100 ;;
      dirty) cat "$FK/canned/kill"; echo changed >>crates/store/new.rs; exit 100 ;;
      term) kill -TERM "$PPID"; cat "$FK/canned/kill"; exit 100 ;;
      int) kill -INT "$PPID"; cat "$FK/canned/kill"; exit 100 ;;
      hup) kill -HUP "$PPID"; cat "$FK/canned/kill"; exit 100 ;;
      flaky) if [ "$k" = 1 ]; then cat "$FK/canned/kill"; exit 100; fi; cat "$FK/canned/pass" ;;
      timeout) cat "$FK/canned/timeout"; exit 100 ;;
      otherfail) cat "$FK/canned/otherfail"; exit 100 ;;
      compile) echo 'error: could not compile `pigeon-store` (lib test)'; exit 101 ;;
      killgen) cat "$FK/canned/otherfail"; exit 100 ;;
      "") rc=$(rc_of baseline); if [ "$rc" != 0 ]; then cat "$FK/canned/otherfail"; exit "$rc"; fi; cat "$FK/canned/pass" ;;
      *) cat "$FK/canned/pass" ;;
    esac ;;
  "just deny")
    sc=$(scenario)
    case "$sc" in
      denyfail) cat "$FK/canned/deny"; exit 4 ;;
      denynoline) echo 'error: something else'; exit 4 ;;
      *) echo 'advisories ok, bans ok, licenses ok, sources ok' ;;
    esac ;;
  *) echo "fake dev: unknown call: $*" >&2; exit 99 ;;
esac
FAKE
  } >"$1"
  chmod +x "$1"
}

emit_fake_docker() {
  {
    printf '#!/usr/bin/env bash\nFK=%q\n' "$FK"
    cat <<'FAKE'
echo "$*" >>"$FK/docker.log"
case "${1-} ${2-}" in
  "volume inspect") if [ -e "$FK/no-volume" ]; then exit 1; fi; echo "$3" ;;
  "image inspect")
    # The id of an image: a file per repository (`image-id.<repo>`) when the case sets one, else the hash of the reference.
    if [ -e "$FK/no-image" ]; then exit 1; fi
    repo=${5%%:*}
    if [ -s "$FK/image-id.$repo" ]; then cat "$FK/image-id.$repo"; else printf 'sha256:%s\n' "$(printf '%s' "$5" | shasum -a 256 | cut -d' ' -f1)"; fi ;;
  "system df")
    # The diagnostic log of the disk (docker system df -v); $FK/docker-df-fails makes it fail, $FK/docker-df-empty makes it print nothing.
    if [ -e "$FK/docker-df-fails" ]; then echo 'fake docker: system df failed' >&2; exit 1; fi
    if [ -e "$FK/docker-df-empty" ]; then exit 0; fi
    # $FK/busy-after-diag holds the number of the call after which a container is on the volume (it starts while this slow
    # call runs), so the next docker ps sees it. Call 1 is the diagnostic of the tier start, call 2 the one of the first patch.
    dfc=$(cat "$FK/system-df-count" 2>/dev/null || echo 0); dfc=$((dfc + 1)); echo "$dfc" >"$FK/system-df-count"
    if [ "$dfc" = "$(cat "$FK/busy-after-diag" 2>/dev/null || echo 0)" ]; then echo $(($(cat "$FK/ps-count" 2>/dev/null || echo 0) + 1)) >"$FK/ps-busy-from"; fi
    printf 'Local Volumes space usage:\n\nVOLUME NAME   LINKS   SIZE\npigeon-target-ps-1   0   1.2GB\n' ;;
  "ps -q")
    c=$(cat "$FK/ps-count" 2>/dev/null || echo 0); c=$((c + 1)); echo "$c" >"$FK/ps-count"
    cat "$FK/ps-out" 2>/dev/null
    from=$(cat "$FK/ps-busy-from" 2>/dev/null || echo 0)
    if [ "$from" != 0 ] && [ "$c" -ge "$from" ]; then echo abc123; fi
    exit 0 ;;
  *) echo "fake docker: unexpected call: $*" >&2; exit 99 ;;
esac
FAKE
  } >"$1"
  chmod +x "$1"
}

# The hasher of the fake container: a wrong hash while $FK/stale-left is above zero (the host write is
# not visible yet), the real sha256 afterwards. macOS has no sha256sum: shasum does the work.
emit_fake_sha256sum() {
  {
    printf '#!/usr/bin/env bash\nFK=%q\n' "$FK"
    cat <<'FAKE'
if [ "${1-}" = -- ]; then shift; fi
left=$(cat "$FK/stale-left" 2>/dev/null || echo 0)
if [ "$left" -gt 0 ]; then
  echo $((left - 1)) >"$FK/stale-left"
  echo stale >>"$FK/stale-served"
  printf '%064d  %s\n' 0 "$1"
  exit 0
fi
exec shasum -a 256 "$@"
FAKE
  } >"$1"
  chmod +x "$1"
}

# The `stat -c %Y` of the fake container: an old time (0) while $FK/stale-mtime-left is above zero,
# the real time afterwards (GNU stat when there is one, BSD stat on the macOS host).
emit_fake_stat() {
  {
    printf '#!/usr/bin/env bash\nFK=%q\n' "$FK"
    cat <<'FAKE'
args=()
for a in "$@"; do
  case "$a" in -c | %Y | --) ;; *) args+=("$a") ;; esac
done
left=$(cat "$FK/stale-mtime-left" 2>/dev/null || echo 0)
if [ "$left" -gt 0 ]; then
  echo $((left - 1)) >"$FK/stale-mtime-left"
  echo stale >>"$FK/stale-mtime-served"
  echo 0
  exit 0
fi
/usr/bin/stat -c %Y "${args[@]}" 2>/dev/null || exec /usr/bin/stat -f %m "${args[@]}"
FAKE
  } >"$1"
  chmod +x "$1"
}

# The `rm` of the fake container: it deletes nothing while $FK/rm-noop exists (an entry that cannot be removed).
emit_fake_rm() {
  {
    printf '#!/usr/bin/env bash\nFK=%q\n' "$FK"
    cat <<'FAKE'
if [ -e "$FK/rm-noop" ]; then exit 0; fi
exec /bin/rm "$@"
FAKE
  } >"$1"
  chmod +x "$1"
}

# The `find` of the fake container: while $FK/find-fails exists, a listing (a call without -exec) fails
# with no output, as a find on a vanished folder does; every other call is the real find.
emit_fake_find() {
  {
    printf '#!/usr/bin/env bash\nFK=%q\n' "$FK"
    cat <<'FAKE'
if [ -e "$FK/find-fails" ]; then
  for a in "$@"; do
    if [ "$a" = -exec ]; then exec /usr/bin/find "$@"; fi
  done
  exit 1
fi
exec /usr/bin/find "$@"
FAKE
  } >"$1"
  chmod +x "$1"
}

# The `cargo` of the fake container for a nextest run: it shows the node variable the run was given.
emit_fake_cargo() {
  {
    printf '#!/usr/bin/env bash\n'
    cat <<'FAKE'
echo "node=${PIGEON_NODE_BIN-unset}"
FAKE
  } >"$1"
  chmod +x "$1"
}

emit_fake_touch() {
  {
    printf '#!/usr/bin/env bash\nFK=%q\n' "$FK"
    cat <<'FAKE'
if [ ! -e "$FK/touch-lost" ]; then
  for f in "$@"; do echo "$f" >>"$FK/touched"; done
fi
exec /usr/bin/touch "$@"
FAKE
  } >"$1"
  chmod +x "$1"
}

# --- the fixture ------------------------------------------------------------------------------

fx_git() { git -C "$WT" "$@"; }

# mk_scn <patch name> <file> <scenario>: a patch that changes the `scenario: none` line.
mk_scn() {
  python3 -I -c 'import sys
p, m = sys.argv[1:3]
t = open(p).read()
assert "scenario: none" in t
open(p, "w").write(t.replace("scenario: none", "scenario: " + m, 1))' "$WT/$2" "$3" || exit 2
  fx_git diff -- "$2" >"$PD/$1.patch"
  fx_git checkout -q -- "$2"
}

# mk_edit <patch name> <command...>: run a command in the worktree, keep its diff, reset it.
mk_edit() {
  _name=$1
  shift
  (cd "$WT" && "$@") || exit 2
  fx_git add -A
  fx_git diff --cached -M --binary >"$PD/$_name.patch"
  fx_git reset -q --hard
}

fx_new() {
  FX=$T/$1
  FK=$FX/fk
  PD=$FX/patches
  OUTD=$FX/out
  MAIN=$FX/main
  WT=$FX/wt
  MF=$FX/manifest
  mkdir -p "$FK/canned" "$FK/shim" "$FK/target-dir" "$PD" "$OUTD" "$FX/bin" "$FX/tmp" "$MAIN"
  : >"$FK/calls.log"
  canned_kill >"$FK/canned/kill"
  canned_guards >"$FK/canned/guards"
  canned_guards_half >"$FK/canned/guardshalf"
  canned_pass >"$FK/canned/pass"
  canned_other_fail >"$FK/canned/otherfail"
  canned_timeout >"$FK/canned/timeout"
  canned_deny_fail >"$FK/canned/deny"
  canned_list >"$FK/list.out"
  canned_nodekill >"$FK/canned/nodekill"
  canned_noderefusal >"$FK/canned/noderefusal"
  emit_fake_docker "$FX/bin/docker"
  emit_fake_touch "$FX/bin/touch"
  emit_fake_sha256sum "$FK/shim/sha256sum"
  emit_fake_stat "$FK/shim/stat"
  emit_fake_rm "$FK/shim/rm"
  emit_fake_find "$FK/shim/find"
  emit_fake_cargo "$FK/shim/cargo"
  git -C "$MAIN" init -q -b main || exit 2
  mkdir -p "$MAIN/crates/store/src" "$MAIN/crates/store/tests" "$MAIN/crates/node/src" "$MAIN/tools/dev"
  printf '[workspace]\nmembers = ["crates/store", "crates/node"]\nresolver = "2"\n' >"$MAIN/Cargo.toml"
  printf '[package]\nname = "pigeon-store"\nversion = "0.0.0"\n' >"$MAIN/crates/store/Cargo.toml"
  printf '[package]\nname = "pigeon-node"\nversion = "0.0.0"\n' >"$MAIN/crates/node/Cargo.toml"
  local body='// fixture crate
pub fn a() -> u32 { 1 }
pub fn b() -> u32 { 2 }
pub fn c() -> u32 { 3 }
// scenario: none
pub fn d() -> u32 { 4 }
pub fn e() -> u32 { 5 }
pub fn f() -> u32 { 6 }
pub fn g() -> u32 { 7 }
'
  # The one reader of the fixture: a test file of pigeon-store that names the prebuilt node (the shape of
  # crates/sdk/tests/support/node_process.rs). pigeon-node is no reader.
  printf '//! The node tests of the fixture read PIGEON_NODE_BIN.\n' >"$MAIN/crates/store/tests/node_process.rs"
  printf '%s' "$body" >"$MAIN/crates/store/src/lib.rs"
  printf '%s' "$body" >"$MAIN/crates/store/src/other.rs"
  printf '%s' "$body" >"$MAIN/crates/node/src/lib.rs"
  printf '%s' "$body" >"$MAIN/crates/node/src/other.rs"
  printf 'a\nb\nc\nd = 1\ne\nf\ng\nh\n' >"$MAIN/tools/dev/x.sh"
  printf 'one\ntwo\nthree\n# scenario: none\nfive\nsix\nseven\n' >"$MAIN/crates/store/data.txt"
  printf '# deny\n[licenses]\nallow = []\n# scenario: none\nconfirm = true\n[bans]\nmultiple = "deny"\n[sources]\nunknown = "deny"\n' >"$MAIN/deny.toml"
  printf 'recipe:\n\techo hi\n' >"$MAIN/justfile"
  printf '\000\001\002\003' >"$MAIN/blob.bin"
  printf 'target/\n' >"$MAIN/.gitignore"
  printf '# Cargo.lock\nversion = 4\n' >"$MAIN/Cargo.lock"
  emit_fake_dev "$MAIN/dev"
  git -C "$MAIN" add -A
  git -C "$MAIN" commit -q -m fixture || exit 2
  git -C "$MAIN" worktree add -q -b card/PS-1 "$WT" || exit 2
  WT=$(cd "$WT" && pwd -P)
  # The patches, cut from the clean tree.
  for s in kill survive timeout otherfail compile unviable dirty term flaky killgen guards guardshalf refuse nodeunv noderefuse int hup missingfile nodekill needsnode; do mk_scn "$s" crates/store/src/lib.rs "$s"; done
  for s in denyfail denynoline denyok; do mk_scn "$s" deny.toml "$s"; done
  mk_scn datakill crates/store/data.txt kill
  mk_scn datasurvive crates/store/data.txt survive
  mk_edit create sh -c 'printf "x\n" >crates/store/src/new_file.rs'
  mk_edit delete git rm -q crates/store/src/other.rs
  mk_edit rename git mv crates/store/src/other.rs crates/store/src/renamed.rs
  mk_edit mode chmod +x crates/store/src/other.rs
  mk_edit binary sh -c 'printf "\\377\\376" >blob.bin'
  mk_edit dev sh -c 'echo "# edit" >>dev'
  mk_edit justfile sh -c 'echo "# edit" >>justfile'
  mk_edit tooldev sh -c 'sed "s/^d = 1/d = 2/" tools/dev/x.sh >tools/dev/x.sh.new && mv tools/dev/x.sh.new tools/dev/x.sh'
  case "$1" in defer-*) defer_mk_patches ;; esac
  sed 's/^ pub fn c() -> u32 { 3 }/ pub fn c() -> u32 { 33 }/; s/^ pub fn d() -> u32 { 4 }/ pub fn d() -> u32 { 44 }/' "$PD/kill.patch" >"$PD/stale.patch"
  # A hunk that replaces a line by itself: it applies and changes nothing.
  python3 -I -c 'import sys
lines = open(sys.argv[1]).read().split("\n")
out = ["--- a/crates/store/src/lib.rs", "+++ b/crates/store/src/lib.rs", "@@ -2,7 +2,7 @@"]
out += [" " + l for l in lines[1:4]] + ["-" + lines[4], "+" + lines[4]] + [" " + l for l in lines[5:8]]
open(sys.argv[2], "w").write("\n".join(out) + "\n")' "$WT/crates/store/src/lib.rs" "$PD/noop.patch" || exit 2
  # A patch of a file that exists only untracked.
  printf 'one\ntwo\nthree\nfour\nfive\nsix\nseven\n' >"$WT/crates/store/new.rs"
  printf 'one\ntwo\nthree\nFOUR\nfive\nsix\nseven\n' >"$FX/new.rs.changed"
  (cd "$WT" && diff -u --label a/crates/store/new.rs --label b/crates/store/new.rs crates/store/new.rs "$FX/new.rs.changed") >"$PD/untracked.patch"
  # The group tree: a tracked edit not committed yet, and the untracked file above.
  echo 'pub fn extra() {}' >>"$WT/crates/store/src/other.rs"
  H_BEFORE=$(th)
  RC=''
}

th() { GM_WORKTREE=$WT gm_tree_hash "$FX/snap.tmp"; }

FILTER_STORE='binary(database)&test(/the_linked_sqlcipher_is_the_pinned|a_short_wal_frame/)'
KILLER1='pigeon-store::database/the_linked_sqlcipher_is_the_pinned_one_on_openssl_with_the_page_hmac'
mf_head() { printf 'worktree %s\nvolume pigeon-target-ps-1\noutdir %s\ncrates pigeon-store pigeon-node\n' "$WT" "$OUTD"; }
mf_nextest() { # <id> <patch name> [extra fields]
  printf 'mutant id=%s card=PS-1 patch=%s/%s.patch kind=nextest pkg=pigeon-store filter=%s killer=%s' "$1" "$PD" "$2" "$FILTER_STORE" "$KILLER1"
  shift 2
  for _f in "$@"; do printf ' %s' "$_f"; done
  printf '\n'
}
mf_raw() { # <id> <patch name> <selection words> <filter> <binary-id>/<test>...
  _id=$1
  _pn=$2
  _sel=$3
  _flt=$4
  shift 4
  printf 'mutant id=%s card=PS-1 patch=%s/%s.patch kind=nextest' "$_id" "$PD" "$_pn"
  for _w in $_sel; do
    case "$_w" in
      -p) printf ' pkg=' ;;
      --manifest-path) printf ' manifest=' ;;
      *) printf '%s' "$_w" ;;
    esac
  done
  printf ' filter=%s' "$_flt"
  for _k in "$@"; do printf ' killer=%s' "$_k"; done
  printf '\n'
}
# shellcheck disable=SC2329 # called by name through one()
mf_generated() { printf 'mutant id=%s card=PS-1 patch=%s/%s.patch kind=generated pkg=pigeon-store filter=%s\n' "$1" "$PD" "$2" "$FILTER_STORE"; }
# shellcheck disable=SC2329 # called by name through one()
mf_deny() { printf 'mutant id=%s card=PS-1 patch=%s/%s.patch kind=just recipe=deny expect-rc=4 expect-line=licenses%%20FAILED\n' "$1" "$PD" "$2"; }

# The node rows of the fixture: pigeon-node is no reader (no file of it holds the node path), its tests are
# listed by the binary pigeon-node::wire, and the scenario `nodekill` (or `needsnode`) is a kill (a refusal).
FILTER_NODE='binary(wire)'
NODE_KILLER='pigeon-node::wire/a_client_reaches_the_node'
node_list() { printf 'pigeon-node::wire a_client_reaches_the_node\npigeon-node::wire a_second_client_reaches_the_node\n' >"$FK/list.out"; }
mf_node_nextest() { # <id> <patch name> [extra fields]
  printf 'mutant id=%s card=PS-1 patch=%s/%s.patch kind=nextest pkg=pigeon-node filter=%s killer=%s' "$1" "$PD" "$2" "$FILTER_NODE" "$NODE_KILLER"
  shift 2
  for _f in "$@"; do printf ' %s' "$_f"; done
  printf '\n'
}
# shellcheck disable=SC2329 # called by name through one()
mf_node_generated() { printf 'mutant id=%s card=PS-1 patch=%s/%s.patch kind=generated pkg=pigeon-node filter=%s\n' "$1" "$PD" "$2" "$FILTER_NODE"; }

# run_gm: gm_main in a subshell from the worktree root, with the fakes bound.
run_gm() {
  ( cd "$WT" && GM_DEV=$WT/dev GM_DOCKER=$FX/bin/docker GM_TOUCH=$FX/bin/touch gm_main "$MF" ) >"$FX/run.out" 2>&1
  RC=$?
}
one() { { mf_head; "$@"; } >"$MF"; run_gm; }

# --- the cases --------------------------------------------------------------------------------

case_green_run_kills() {
  fx_new green
  one mf_nextest m1 kill
  expect_rc 0
  expect_out 'mutant m1 card PS-1 kind nextest KILLED'
  expect_out 'pigeon-store::database the_linked_sqlcipher_is_the_pinned_one_on_openssl_with_the_page_hmac'
  expect_out 'GREEN'
  expect_tree
  ls "$FX"/out/group-mutants-*/report.txt >/dev/null 2>&1 || fail "no report file in the outdir"
  grep -q '^tree-hash-h0 [0-9a-f]\{64\}$' "$FX"/out/group-mutants-*/report.txt || fail "the report lacks the full 64 hex tree hash"
  [ ! -e "$MAIN/.git/worktrees/wt/group-mutants-in-flight" ] || fail "the in-flight marker is left after a green run"
}

case_survive_is_red() {
  fx_new survive
  one mf_nextest m1 survive
  expect_rc 1
  expect_out 'SURVIVED'
  expect_no_out ' KILLED free-kib'
  expect_tree
}

case_unviable_hand_patch_is_reported_apart() {
  fx_new unviable
  one mf_nextest m1 unviable
  expect_rc 1
  expect_out 'UNVIABLE'
  expect_no_out ' KILLED free-kib'
  # Only the baseline runs the killer command: an unviable mutant is never tested.
  [ "$(grep -c 'cargo nextest run' "$FK/calls.log")" = 1 ] || fail "the killer command ran on an unviable mutant"
  expect_tree
}

case_unviable_generated_is_allowed() {
  fx_new unvgen
  one mf_generated g1 unviable
  expect_rc 0
  expect_out 'UNVIABLE'
  expect_tree
}

case_timeout_is_never_a_kill() {
  fx_new timeout
  # The probe run's output: r3 tests::fails_on_purpose fails, r3 tests::sleeps_past_the_timeout times out.
  printf 'r3 tests::fails_on_purpose\nr3 tests::sleeps_past_the_timeout\n' >"$FK/list.out"
  { mf_head; mf_raw m1 timeout '-p pigeon-store' 'binary(r3)' 'r3/tests::sleeps_past_the_timeout'; } >"$MF"
  run_gm
  expect_rc 1
  expect_out ' TIMEOUT free-kib'
  expect_no_out ' KILLED free-kib'
  { mf_head; mf_raw m1 timeout '-p pigeon-store' 'binary(r3)' 'r3/tests::fails_on_purpose' 'r3/tests::sleeps_past_the_timeout'; } >"$MF"
  run_gm
  expect_rc 1
  expect_out ' TIMEOUT free-kib'
  expect_no_out ' KILLED free-kib'
  # A FAIL line next to a TIMEOUT line still kills for the test that failed.
  { mf_head; mf_raw m1 timeout '-p pigeon-store' 'binary(r3)' 'r3/tests::fails_on_purpose'; } >"$MF"
  run_gm
  expect_rc 0
  expect_out ' KILLED free-kib'
}

case_only_a_compile_error_is_unviable() {
  fx_new compileonly
  # cargo's own failure (exit 101 and its message): UNVIABLE, allowed for a generated mutant.
  one mf_generated g1 unviable
  expect_rc 0
  expect_out ' UNVIABLE free-kib'
  # A disk refusal of ./dev in the build step is an ERROR, not an unviable mutant.
  one mf_generated g1 refuse
  expect_rc 1
  expect_out ' ERROR free-kib'
  expect_no_out ' UNVIABLE free-kib'
  # The same in the prebuilt node of the mutated tree.
  one mf_generated g1 nodeunv
  expect_rc 0
  expect_out ' UNVIABLE free-kib'
  one mf_generated g1 noderefuse
  expect_rc 1
  expect_out ' ERROR free-kib'
  expect_no_out ' UNVIABLE free-kib'
  expect_tree
}

# Two killers of two binaries (the guard fixtures of the producer's run): both must be on FAIL lines.
case_every_named_killer_must_fail() {
  fx_new twokillers
  printf 'pigeon-guards rules::tests::every_transitive_pattern_is_literally_a_direct_pattern_and_matches_its_toolkits\npigeon-guards::fixtures another_crate_reaching_sqlcipher_src_or_libtomcrypt_fails_and_the_store_chain_stays_allowed\n' >"$FK/list.out"
  _k1='pigeon-guards/rules::tests::every_transitive_pattern_is_literally_a_direct_pattern_and_matches_its_toolkits'
  _k2='pigeon-guards::fixtures/another_crate_reaching_sqlcipher_src_or_libtomcrypt_fails_and_the_store_chain_stays_allowed'
  { mf_head; mf_raw m4 guards '--manifest-path tools/guards/Cargo.toml' 'test(/every_transitive|another_crate/)' "$_k1" "$_k2"; } >"$MF"
  run_gm
  expect_rc 0
  expect_out ' KILLED free-kib'
  expect_out 'pigeon-guards::fixtures another_crate_reaching'
  { mf_head; mf_raw m4 guardshalf '--manifest-path tools/guards/Cargo.toml' 'test(/every_transitive|another_crate/)' "$_k1" "$_k2"; } >"$MF"
  run_gm
  expect_rc 1
  expect_no_out ' KILLED free-kib'
  expect_out ' ERROR free-kib'
  expect_tree
}

case_a_passing_killer_beside_another_failure_is_no_kill() {
  fx_new otherfail
  one mf_nextest m1 otherfail
  expect_rc 1
  expect_out ' ERROR free-kib'
  expect_no_out ' KILLED free-kib'
}

case_compile_in_the_run_is_an_error() {
  fx_new compile
  one mf_nextest m1 compile
  expect_rc 1
  expect_out 'ERROR'
  expect_no_out ' KILLED free-kib'
}

case_just_recipe_verdicts() {
  fx_new just
  one mf_deny d1 denyfail
  expect_rc 0
  expect_out 'mutant d1 card PS-1 kind just KILLED'
  expect_no_call '--no-run'
  one mf_deny d1 denynoline
  expect_rc 1
  expect_out 'ERROR'
  one mf_deny d1 denyok
  expect_rc 1
  expect_out 'SURVIVED'
}

case_missing_touch_is_not_rebuilt() {
  fx_new notouch
  : >"$FK/touch-lost"
  one mf_nextest m1 kill
  # No Compiling line after the revert either: the run stops (see revert_not_rebuilt_stops_the_run).
  expect_rc 93
  expect_out ' NOT-REBUILT free-kib'
  expect_no_out ' KILLED free-kib'
}

case_repeat_three_needs_every_run() {
  fx_new repeat
  one mf_nextest m1 kill repeat=3
  expect_rc 0
  expect_out 'm1 run 3/3: KILLED'
  fx_new repeatflaky
  one mf_nextest m1 flaky repeat=3
  expect_rc 1
  expect_out 'm1 run 3/3: SURVIVED'
  expect_no_out ' KILLED free-kib'
}

case_generated_kill() {
  fx_new gen
  one mf_generated g1 killgen
  expect_rc 0
  expect_out 'mutant g1 card PS-1 kind generated KILLED'
  expect_out 'the_linked_sqlite_meets_the_residual_floor'
  one mf_generated g1 survive
  expect_rc 1
  expect_out 'SURVIVED'
}

case_killer_unlisted() {
  fx_new unlisted
  grep -v 'the_linked_sqlcipher_is_the_pinned' "$FK/list.out" >"$FK/list.tmp"
  mv "$FK/list.tmp" "$FK/list.out"
  one mf_nextest m1 kill
  expect_rc 86
  expect_out 'KILLER-UNLISTED'
  expect_no_call '--no-run'
  expect_tree
  canned_list >"$FK/list.out"
  echo 1 >"$FK/rc.list"
  one mf_nextest m1 kill
  expect_rc 86
  rm -f "$FK/rc.list"
  : >"$FK/list.out"
  one mf_generated g1 killgen
  expect_rc 86
  expect_no_call '--no-run'
  # Two rows with one selection and filter share one list; each checks its own killers: the second row names
  # a killer the list lacks, so it is the second row that stops the run.
  fx_new unlistedsecond
  canned_list | grep -v 'a_short_wal_frame_for_a_data_page' >"$FK/list.out"
  { mf_head; mf_raw rowone kill '-p pigeon-store' "$FILTER_STORE" "$KILLER1"; mf_raw rowtwo kill '-p pigeon-store' "$FILTER_STORE" "$KILLER1" 'pigeon-store::database/a_short_wal_frame_for_a_data_page_is_refused_and_never_returns_a_row'; } >"$MF"
  run_gm
  expect_rc 86
  expect_out 'rowtwo: killer'
  expect_no_out 'rowone: killer'
  expect_no_call '--no-run'
  [ "$(grep -c 'cargo nextest list' "$FK/calls.log")" = 1 ] || fail "the two rows listed more than once"
}

case_baseline_red() {
  fx_new baseline
  echo 1 >"$FK/rc.baseline"
  one mf_nextest m1 kill
  expect_rc 87
  expect_out 'BASELINE-RED'
  expect_no_call '--no-run'
  expect_tree
  fx_new baselinenode
  echo 1 >"$FK/rc.node-prebuild"
  one mf_nextest m1 kill
  expect_rc 87
}

case_env_preflight() {
  fx_new env
  : >"$FK/env-broken"
  one mf_nextest m1 kill
  expect_rc 88
  expect_out 'ENV-PREFLIGHT'
  expect_no_call '--no-run'
  expect_tree
}

case_tier_red() {
  fx_new tier
  echo 1 >"$FK/rc.flows"
  one mf_nextest m1 kill
  expect_rc 84
  expect_out 'TIER-RED'
  expect_call 'just ci-crate pigeon-store pigeon-node'
  expect_no_call 'cargo nextest'
  expect_no_call '--no-run'
  expect_no_call 'ci-crate-review'
  expect_tree
  fx_new tierextra
  echo 1 >"$FK/rc.doc"
  { mf_head; printf 'extra docs just doc\n'; mf_nextest m1 kill; } >"$MF"
  run_gm
  expect_rc 84
  expect_call 'just doc'
  expect_no_call '--no-run'
}

case_patch_refused() {
  fx_new refused
  for p in stale create delete rename mode binary dev justfile tooldev; do
    : >"$FK/calls.log"
    one mf_nextest m1 "$p"
    expect_rc 85
    expect_out PATCH-REFUSED
    expect_no_call '--no-run'
    expect_no_call 'nextest'
    expect_tree
  done
  # A patch file inside the worktree would itself change the tree it is applied to.
  cp "$PD/kill.patch" "$WT/inside.patch"
  { mf_head; printf 'mutant id=m1 card=PS-1 patch=%s/inside.patch kind=nextest pkg=pigeon-store filter=%s killer=%s\n' "$WT" "$FILTER_STORE" "$KILLER1"; } >"$MF"
  run_gm
  expect_rc 85
  rm -f "$WT/inside.patch"
}

case_patch_no_op() {
  fx_new noop
  one mf_nextest m1 noop
  expect_rc 91
  expect_out 'PATCH-NO-OP'
  expect_tree
}

case_disk_stop() {
  fx_new diskstop
  # 100 GiB at the start and before patch 1, 10 GiB before patch 2 (the stop is at 10 + 5 GiB).
  printf '104857600\n104857600\n10485760\n' >"$FK/disk"
  { mf_head; mf_nextest m1 kill; mf_nextest m2 survive; } >"$MF"
  run_gm
  expect_rc 89
  expect_out 'DISK-STOP'
  expect_out 'mutant m1 card PS-1 kind nextest KILLED'
  # Mutant 1 built twice (patched, reverted); mutant 2 never reached a build.
  [ "$(grep -c -- '--no-run' "$FK/calls.log")" = 2 ] || fail "mutant 2 was built after the disk stop"
  expect_tree
}

case_tree_mismatch_untracked() {
  fx_new mismatch
  one mf_nextest m1 dirty
  expect_rc 90
  expect_out 'TREE-MISMATCH'
  [ -e "$MAIN/.git/worktrees/wt/group-mutants-in-flight" ] || fail "the in-flight marker is gone after a tree mismatch"
}

case_interrupted() {
  # A shell started in the background inherits an ignored INT and cannot trap it: say so.
  if [ -z "$(trap 'true' INT; trap -p INT)" ]; then fail "INT is ignored here (the self-test was started as a background job); run it in the foreground"; fi
  for sig in term int hup; do
    fx_new "sig$sig"
    one mf_nextest m1 "$sig"
    expect_rc 92
    expect_out 'interrupted'
    grep -q 'scenario: none' "$WT/crates/store/src/lib.rs" || fail "$sig: the patch is still applied after the signal"
    expect_tree
    [ -e "$MAIN/.git/worktrees/wt/group-mutants-in-flight" ] || fail "$sig: the in-flight marker is gone after an interruption"
  done
}

# A patched file that is not Rust (an include_str! input, a .proto) also needs the Compiling evidence.
case_non_rust_file_needs_the_compiling_line() {
  fx_new datafile
  { mf_head; mf_nextest m1 datakill; } >"$MF"
  run_gm
  expect_rc 0
  expect_out ' KILLED free-kib'
  : >"$FK/touch-lost"
  run_gm
  expect_out ' NOT-REBUILT free-kib'
  expect_no_out ' KILLED free-kib'
}

# A failed rebuild after the revert leaves the volume unproven: the run stops red, keeps the marker
# and runs no review.
case_revert_not_rebuilt_stops_the_run() {
  fx_new revertnode
  echo 3 >"$FK/fail-node-call"
  { mf_head; mf_nextest m1 kill; mf_nextest m2 survive; } >"$MF"
  run_gm
  expect_rc 93
  expect_out 'REVERT-NOT-REBUILT'
  expect_no_call 'ci-crate-review'
  [ "$(grep -c -- '--no-run' "$FK/calls.log")" = 2 ] || fail "a second mutant was built after the failed rebuild"
  [ -e "$MAIN/.git/worktrees/wt/group-mutants-in-flight" ] || fail "the marker is gone"
  expect_tree
  fx_new revertbuild
  echo 2 >"$FK/fail-build-call"
  { mf_head; mf_nextest m1 kill; mf_nextest m2 survive; } >"$MF"
  run_gm
  expect_rc 93
  expect_no_call 'ci-crate-review'
  expect_tree
}

# A second recipe mutant with another expect-line is checked against the baseline too.
case_just_expect_line_is_checked_in_the_baseline() {
  fx_new justline
  { mf_head; mf_deny d1 denyfail; printf 'mutant id=d2 card=PS-1 patch=%s/denyfail.patch kind=just recipe=deny expect-rc=4 expect-line=licenses%%20ok\n' "$PD"; } >"$MF"
  run_gm
  expect_rc 87
  expect_out 'BASELINE-RED'
  expect_tree
}

# An expect-line that is a prefix of an earlier one (`licenses` inside `licenses FAILED`) is its own
# baseline key: the green baseline output holds `licenses`, so the second mutant is refused.
case_just_baseline_keys_are_whole_lines() {
  fx_new justprefix
  { mf_head; mf_deny d1 denyfail; printf 'mutant id=d2 card=PS-1 patch=%s/denyfail.patch kind=just recipe=deny expect-rc=4 expect-line=licenses\n' "$PD"; } >"$MF"
  run_gm
  expect_rc 87
  expect_out 'BASELINE-RED'
  expect_out 'd2'
  expect_tree
}

# The volume is checked again before every patch.
case_volume_busy_before_a_patch() {
  fx_new busy
  # docker ps call 1 is the preflight, 2 the check before patch 1, 3 the check after the diagnostic of the first reading,
  # 4 the check before the marker rewrite after row 1, 5 the check before patch 2.
  echo 5 >"$FK/ps-busy-from"
  { mf_head; mf_nextest m1 kill; mf_nextest m2 survive; } >"$MF"
  run_gm
  expect_rc 81
  expect_out ' KILLED free-kib'
  [ "$(grep -c -- '--no-run' "$FK/calls.log")" = 2 ] || fail "mutant 2 was built on a busy volume"
  expect_tree
}

case_stale_marker() {
  fx_new stale
  # A valid INFLIGHT marker of a file outside crates/ and apps/ (its h0 is the tree hash of the fixture, so the tree
  # check passes): the full empty of the volume (X), then the workspace sweep (W).
  marker_inflight_text m1 kill tools/guards/src/lib.rs '*' >"$(marker_path)"
  # The volume of the fixture: entries at the top (one hidden) and below; the folder itself is the mount point.
  mkdir -p "$FK/target-dir/debug/deps"
  : >"$FK/target-dir/debug/deps/old"
  : >"$FK/target-dir/.hidden"
  one mf_nextest m1 kill
  expect_rc 0
  _first_call=$(sed -n '1p' "$FK/calls.log")
  grep -q 'gm_clean_target=1.* sh /target$' <<<"$_first_call" || fail "the first dev call is not the clean of /target"
  [ "$(call_tags | cut -c1-2)" = XW ] || fail "the full empty is not followed by the workspace sweep: $(call_tags)"
  [ -d "$FK/target-dir" ] || fail "the clean removed the target folder itself (the mount point)"
  [ -z "$(ls -A "$FK/target-dir")" ] || fail "the clean left entries: $(ls -A "$FK/target-dir")"
  [ ! -e "$MAIN/.git/worktrees/wt/group-mutants-in-flight" ] || fail "the marker is left"
  expect_out 'stale-state'
}

# A clean whose listing of the leftovers fails (the fake find exits 1, no output) must not read as an
# empty folder: the run stops, the marker stays.
case_stale_clean_with_a_failing_listing_stops_the_run() {
  fx_new stalelist
  marker_inflight_text m1 kill tools/guards/src/lib.rs '*' >"$(marker_path)"
  : >"$FK/find-fails"
  one mf_nextest m1 kill
  expect_rc 84
  expect_out 'TIER-RED'
  expect_no_call 'flows'
  [ -e "$MAIN/.git/worktrees/wt/group-mutants-in-flight" ] || fail "the marker is gone after a failed listing"
}

# A clean that leaves an entry (the fake rm deletes nothing) must stop the run before anything runs, with
# the marker still in place.
case_stale_clean_that_leaves_an_entry_stops_the_run() {
  fx_new staleleft
  marker_inflight_text m1 kill tools/guards/src/lib.rs '*' >"$(marker_path)"
  : >"$FK/target-dir/leftover"
  : >"$FK/rm-noop"
  one mf_nextest m1 kill
  expect_rc 84
  expect_out 'TIER-RED'
  expect_out 'left entries'
  expect_no_call 'flows'
  expect_no_call '--no-run'
  [ -e "$MAIN/.git/worktrees/wt/group-mutants-in-flight" ] || fail "the marker is gone after a clean that left entries"
}

case_review_red() {
  fx_new review
  echo 1 >"$FK/rc.review"
  one mf_nextest m1 kill
  expect_rc 1
  expect_out 'ci-crate-review failed'
  [ -e "$MAIN/.git/worktrees/wt/group-mutants-in-flight" ] || fail "the marker is gone after a red review"
}

# The whole call sequence, from the fake dev log.
case_call_order() {
  fx_new order
  { mf_head; mf_nextest m1 kill; mf_nextest m2 survive; } >"$MF"
  run_gm
  expect_rc 1
  python3 -I -c 'import re, sys
lines = open(sys.argv[1]).read().splitlines()
tags = []
for line in lines:
    head, _, argv = line.partition(" :: ")
    if " vol=pigeon-target-ps-1 " not in head + " ":
        print("a dev call without the group volume: " + line); sys.exit(1)
    cache = re.search(r"sccache=(\S*)", head).group(1)
    dargs = head.split("dargs=", 1)[1]
    mutant_env = (cache == "0" and dargs == "-e CARGO_INCREMENTAL=0")
    if argv.startswith("df -Pk"): tag = "D"
    elif argv == "just flows": tag = "f"
    elif argv == "just reuse": tag = "u"
    elif argv.startswith("just ci-crate-review"): tag = "V"
    elif argv.startswith("just ci-crate"): tag = "C"
    elif argv.startswith("cargo nextest list"): tag = "L"
    elif argv == "just node-prebuild": tag = "N"
    elif argv.startswith("cargo test --no-run"): tag = "B"
    elif argv.startswith("sh -c gm_visible_check=1"): tag = "S"
    elif argv.startswith("sh -c test"): tag = "E"
    elif argv.startswith("bash tools/dev/ci-crate.sh --clean-only /target --prebuilt "): tag = "K"
    elif argv == "bash tools/dev/ci-crate.sh --clean-only /target": tag = "W"
    elif "cargo nextest run" in argv: tag = "R"
    else: print("unclassified call: " + line); sys.exit(1)
    tags.append((tag, mutant_env, cache, dargs))
seq = "".join(t[0] for t in tags)
print(seq)
# The mutant containers: B, E, R and S after the preflight, N after the first mutant, nothing else.
phase = seq.index("E")
for index, (tag, mutant_env, cache, dargs) in enumerate(tags):
    in_mutants = index >= phase and tag in "BNERS"
    if tag == "N" and index < phase: in_mutants = False
    if in_mutants and not mutant_env:
        print("a mutant call without DEV_SCCACHE=0 and -e CARGO_INCREMENTAL=0: %d %s" % (index, tag)); sys.exit(1)
    if not in_mutants and mutant_env:
        print("a non-mutant call with the mutant environment: %d %s" % (index, tag)); sys.exit(1)
    if not in_mutants and (cache != "1" or dargs != ""):
        print("a non-mutant call without the cache on: %d %s" % (index, tag)); sys.exit(1)
' "$FK/calls.log" >"$FX/order.out" 2>&1 || fail "call order: $(cat "$FX/order.out")"
  # workspace sweep (W), start disk check (D), tier (f u C), the killer list (L: both rows have the same selection and filter, so one
  # list), baseline (N R: the node, once, for the reader row; the baseline of the second row is the same key),
  # preflight (E), per mutant D S B N R S N B (S: the container sees the patched files, after the apply and
  # after the revert; the two N are the prebuilt node of a reader row), review V.
  [ "$(sed -n '1p' "$FX/order.out")" = WDfuCLNREDSBNRSNBDSBNRSNBV ] || fail "call sequence: $(sed -n '1p' "$FX/order.out")"
  _extra=$(grep -vE '^(volume inspect|ps -q|image inspect|system df -v$)' "$FK/docker.log")
  if [ -n "$_extra" ]; then fail "docker was called for more than volume inspect, ps and the diagnostic system df: $(cat "$FK/docker.log")"; fi
}

# The runner accepts a patch of an untracked, not ignored, regular file (a new file of the group
# tree) and keeps every other refusal; the revert is checked byte for byte by the tree hash.
case_untracked_patch_rules() {
  fx_new untracked-patch
  local got
  # Accepted: the untracked file of the fixture, and one that only .git/info/exclude hides.
  got=$(gm_py "$GM_PY_PATCH_FILES" "$WT" "$PD/untracked.patch" 2>"$FX/pf.err") || fail "an untracked file is refused: $(cat "$FX/pf.err")"
  [ "$got" = crates/store/new.rs ] || fail "the untracked patch names $got"
  git -C "$WT" apply --check -- "$PD/untracked.patch" || fail "git does not accept the untracked patch"
  git -C "$WT" apply -- "$PD/untracked.patch" || fail "the untracked patch does not apply"
  [ "$(th)" != "$H_BEFORE" ] || fail "an applied untracked patch does not change the tree hash"
  grep -qx FOUR "$WT/crates/store/new.rs" || fail "the untracked patch did not change the file"
  git -C "$WT" apply -R -- "$PD/untracked.patch" || fail "the untracked patch does not revert"
  [ "$(th)" = "$H_BEFORE" ] || fail "the tree hash differs after the revert of an untracked patch"
  mkdir -p "$MAIN/.git/info"
  echo 'crates/store/hidden.rs' >>"$MAIN/.git/info/exclude"
  cp "$WT/crates/store/new.rs" "$WT/crates/store/hidden.rs"
  (cd "$WT" && diff -u --label a/crates/store/hidden.rs --label b/crates/store/hidden.rs crates/store/hidden.rs "$FX/new.rs.changed") >"$PD/hidden.patch"
  got=$(gm_py "$GM_PY_PATCH_FILES" "$WT" "$PD/hidden.patch" 2>"$FX/pf.err") || fail "a file hidden only by .git/info/exclude is refused: $(cat "$FX/pf.err")"
  [ "$got" = crates/store/hidden.rs ] || fail "the hidden-file patch names $got"
  # Refused: an ignored file (target/ is in .gitignore), a symlink, a path that does not exist.
  mkdir -p "$WT/target"
  cp "$WT/crates/store/new.rs" "$WT/target/ign.rs"
  (cd "$WT" && diff -u --label a/target/ign.rs --label b/target/ign.rs target/ign.rs "$FX/new.rs.changed") >"$PD/ignored.patch"
  gm_py "$GM_PY_PATCH_FILES" "$WT" "$PD/ignored.patch" >"$FX/pf.out" 2>"$FX/pf.err" && fail "an ignored file is accepted"
  grep -q 'neither a tracked file nor an untracked file' "$FX/pf.err" || fail "the refusal of an ignored file has another reason: $(cat "$FX/pf.err")"
  ln -s new.rs "$WT/crates/store/link.rs"
  (cd "$WT" && diff -u --label a/crates/store/link.rs --label b/crates/store/link.rs crates/store/new.rs "$FX/new.rs.changed") >"$PD/link.patch"
  gm_py "$GM_PY_PATCH_FILES" "$WT" "$PD/link.patch" >"$FX/pf.out" 2>"$FX/pf.err" && fail "an untracked symlink is accepted"
  grep -q 'not a regular file' "$FX/pf.err" || fail "the refusal of a symlink has another reason: $(cat "$FX/pf.err")"
  sed 's#^--- a/crates/store/new.rs#--- a/crates/store/absent.rs#; s#^+++ b/crates/store/new.rs#+++ b/crates/store/absent.rs#' "$PD/untracked.patch" >"$PD/absent.patch"
  gm_py "$GM_PY_PATCH_FILES" "$WT" "$PD/absent.patch" >"$FX/pf.out" 2>"$FX/pf.err" && fail "a patch of a path that does not exist is accepted"
}

case_tree_hash_covers_untracked() {
  fx_new hash
  local h1 h2 h3 h4 h5
  h1=$(th)
  [ "$(th)" = "$h1" ] || fail "the hash is not stable"
  [ "${#h1}" = 64 ] || fail "the hash is not the full sha256"
  echo more >>"$WT/crates/store/new.rs"
  h2=$(th)
  [ "$h2" != "$h1" ] || fail "a changed untracked file does not change the hash"
  mkdir -p "$MAIN/.git/info"
  echo 'hidden.txt' >>"$MAIN/.git/info/exclude"
  echo one >"$WT/hidden.txt"
  h3=$(th)
  echo two >"$WT/hidden.txt"
  h4=$(th)
  [ "$h3" != "$h4" ] || fail "a file hidden only by .git/info/exclude is not in the hash"
  mkdir -p "$WT/target"
  echo built >"$WT/target/x"
  h5=$(th)
  [ "$h5" = "$h4" ] || fail "a file under an ignored folder changed the hash"
  echo 'pub fn another() {}' >>"$WT/crates/store/src/other.rs"
  [ "$(th)" != "$h5" ] || fail "a changed tracked file does not change the hash"
}

case_index_refused() {
  fx_new index
  fx_git update-index --assume-unchanged crates/node/src/lib.rs
  one mf_nextest m1 kill
  expect_rc 82
  expect_out 'INDEX-REFUSED'
  fx_git update-index --no-assume-unchanged crates/node/src/lib.rs
  fx_git update-index --skip-worktree crates/node/src/lib.rs
  run_gm
  expect_rc 82
  fx_git update-index --no-skip-worktree crates/node/src/lib.rs
  run_gm
  expect_rc 0
}

case_worktree_refused() {
  fx_new worktree
  { printf 'worktree %s\nvolume pigeon-target-ps-1\noutdir %s\ncrates pigeon-store\n' "$MAIN" "$OUTD"; mf_nextest m1 kill; } >"$MF"
  ( cd "$MAIN" && GM_DEV=$WT/dev GM_DOCKER=$FX/bin/docker GM_TOUCH=$FX/bin/touch gm_main "$MF" ) >"$FX/run.out" 2>&1
  RC=$?
  expect_rc 80
  expect_out 'WORKTREE-REFUSED'
  # The manifest names another tree than the current directory.
  { printf 'worktree %s\nvolume pigeon-target-ps-1\noutdir %s\ncrates pigeon-store\n' "$MAIN" "$OUTD"; mf_nextest m1 kill; } >"$MF"
  run_gm
  expect_rc 80
  # A subdirectory of the worktree is not its root.
  mf_head >"$MF"
  mf_nextest m1 kill >>"$MF"
  ( cd "$WT/crates" && GM_DEV=$WT/dev GM_DOCKER=$FX/bin/docker GM_TOUCH=$FX/bin/touch gm_main "$MF" ) >"$FX/run.out" 2>&1
  RC=$?
  expect_rc 80
  # A worktree on a branch that is not a card branch.
  git -C "$MAIN" worktree add -q -b feature/x "$FX/other" || exit 2
  { printf 'worktree %s\nvolume pigeon-target-ps-1\noutdir %s\ncrates pigeon-store\n' "$FX/other" "$OUTD"; mf_nextest m1 kill; } >"$MF"
  ( cd "$FX/other" && GM_DEV=$WT/dev GM_DOCKER=$FX/bin/docker GM_TOUCH=$FX/bin/touch gm_main "$MF" ) >"$FX/run.out" 2>&1
  RC=$?
  expect_rc 80
  expect_no_call 'flows'
}

case_volume_refused() {
  fx_new volume
  { printf 'worktree %s\nvolume pigeon-target\noutdir %s\ncrates pigeon-store\n' "$WT" "$OUTD"; mf_nextest m1 kill; } >"$MF"
  run_gm
  expect_rc 81
  expect_out 'VOLUME-REFUSED'
  : >"$FK/no-volume"
  one mf_nextest m1 kill
  expect_rc 81
  rm -f "$FK/no-volume"
  echo abc123 >"$FK/ps-out"
  one mf_nextest m1 kill
  expect_rc 81
  expect_no_call 'flows'
  if grep -qE '^(volume create|run|cp)' "$FK/docker.log"; then fail "a volume was created or cloned"; fi
}

case_disk_refused() {
  fx_new diskrefused
  mf_head >"$MF"
  mf_nextest m1 kill >>"$MF"
  for v in 9 0 abc 1.5 ''; do
    ( cd "$WT" && DEV_MIN_FREE_GB=$v GM_DEV=$WT/dev GM_DOCKER=$FX/bin/docker GM_TOUCH=$FX/bin/touch gm_main "$MF" ) >"$FX/run.out" 2>&1
    RC=$?
    expect_rc 83
    expect_no_call 'flows'
  done
  ( cd "$WT" && DEV_MIN_FREE_GB=10 GM_DEV=$WT/dev GM_DOCKER=$FX/bin/docker GM_TOUCH=$FX/bin/touch gm_main "$MF" ) >"$FX/run.out" 2>&1
  RC=$?
  expect_rc 0
}

case_manifest_strict() {
  fx_new manifest
  local p=$PD/kill.patch bad
  mf_head >"$FX/base"
  while IFS= read -r bad; do
    { cat "$FX/base"; printf '%s\n' "$bad"; } >"$MF"
    run_gm
    expect_rc 2
  done <<EOF
bogus record
mutant id=m1 card=PS-1 patch=$p kind=nextest pkg=pigeon-store filter=x killer=a/b weird=1
mutant id=m1 card=PS-1 patch=$p kind=nextest pkg=pigeon-store filter=x killer=a/b filter=y
mutant id=m1 card=PS-1 patch=relative.patch kind=nextest pkg=pigeon-store filter=x killer=a/b
mutant id=m1 card=PS-1 patch=$p kind=nextest pkg=pigeon-store filter=x
mutant id=m1 card=PS-1 patch=$p kind=generated pkg=pigeon-store filter=x killer=a/b
mutant id=m1 card=PS-1 patch=$p kind=just recipe=deny expect-rc=0 expect-line=x
mutant id=m1 card=PS-1 patch=$p kind=just recipe=evil expect-rc=4 expect-line=x
mutant id=m1 card=PS-1 patch=$p kind=nextest pkg=pigeon-store manifest=a/Cargo.toml filter=x killer=a/b
mutant id=m1 card=PS-1 patch=$p kind=nextest pkg=pigeon-store filter=x;rm killer=a/b
mutant id=m1 card=PS-1 patch=$p kind=nextest pkg=pigeon-store filter=x killer=a/b repeat=2
extra x just doc;touch
extra x
EOF
  { cat "$FX/base"; } >"$MF"
  run_gm
  expect_rc 2
  : >"$MF"
  run_gm
  expect_rc 2
  { cat "$FX/base"; mf_nextest m1 kill; mf_nextest m1 survive; } >"$MF"
  run_gm
  expect_rc 2
  expect_no_call 'flows'
}

# The real runner, its self-copy and its literal bindings: a fake ./dev committed in the worktree,
# and a fake docker first on PATH. Bound-parameter variables in the environment are ignored.
case_runner_end_to_end() {
  local HEX64_E2E='[0-9a-f]\{64\}'
  fx_new e2e
  { mf_head; mf_nextest m1 kill; } >"$MF"
  ( cd "$WT" && TMPDIR=$FX/tmp PATH="$FX/bin:$PATH" GM_DEV=/bin/false GM_DOCKER=/bin/false GM_TOUCH=/bin/false \
    bash "$here/group-mutants.sh" "$MF" ) >"$FX/run.out" 2>&1
  RC=$?
  expect_rc 0
  expect_out 'GREEN'
  grep -q '^runner-sha256 [0-9a-f]\{64\} [0-9a-f]\{64\} [0-9a-f]\{64\}$' "$FX"/out/group-mutants-*/report.txt || fail "the report lacks the runner hashes"
  [ -z "$(ls "$FX/tmp")" ] || fail "the self-copy was not removed: $(ls "$FX/tmp")"
  local part
  for part in "${GM_PARTS[@]}"; do
    grep -q "^runner-part-sha256 $part [0-9a-f]\{64\}$" "$FX"/out/group-mutants-*/report.txt || fail "the report has no 64-hex hash line for the part $part"
  done
  [ "$(grep -c '^runner-part-sha256 ' "$FX"/out/group-mutants-*/report.txt)" = "${#GM_PARTS[@]}" ] || fail "the report does not hash exactly the listed parts"
  # The reader derivation is a part of the runner by name (not only by the list the library under test holds).
  grep -q "^runner-part-sha256 group-mutants-readers.py $HEX64_E2E\$" "$FX"/out/group-mutants-*/report.txt || fail "the report has no hash line for the readers script"
  grep -qx 'reader-set pigeon-store file crates/store/tests/node_process.rs' "$FX"/out/group-mutants-*/report.txt || fail "the report names no reader and its file"
  grep -q '^row m1 prebuild ran' "$FX"/out/group-mutants-*/report.txt || fail "the report has no prebuild line for the row"
  expect_tree
}

case_runner_refuses_a_foreign_self_dir() {
  fx_new foreign
  mkdir -p "$FX/tmp/group-mutants-self.fake"
  { mf_head; mf_nextest m1 kill; } >"$MF"
  ( cd "$WT" && bash "$here/group-mutants.sh" --self-copy "$FX/tmp/group-mutants-self.fake" "$MF" ) >"$FX/run.out" 2>&1
  RC=$?
  expect_rc 2
  [ -d "$FX/tmp/group-mutants-self.fake" ] || fail "a directory the runner did not make was removed"
  ( cd "$WT" && bash "$here/group-mutants.sh" --self-copy /tmp "$MF" ) >"$FX/run.out" 2>&1
  RC=$?
  expect_rc 2
}

# A library directory with one part broken is refused at load (an emptied verdicts part would book
# every mutant as KILLED). part_lib_copy makes a clean copy in $FX/lib; part_lib_load sources it in
# a fresh shell and leaves the exit code in RC and the output in run.out.
part_lib_copy() {
  local part
  mkdir -p "$FX/lib"
  cp "$libdir/group-mutants-lib.sh" "$libdir/disk-guard.sh" "$here/group-mutants.sh" "$FX/lib/"
  for part in "${GM_PARTS[@]}"; do cp "$libdir/$part" "$FX/lib/"; done
}
part_lib_load() {
  bash -c '. "$1"' _ "$FX/lib/group-mutants-lib.sh" >"$FX/run.out" 2>&1
  RC=$?
}
# The broken copy is refused with the part named.
part_lib_expect_refused() { # <part name>
  part_lib_load
  expect_rc 1
  expect_out "the part $1 is missing, a link, empty or truncated"
}
# The real runner copies the files, so it refuses an empty or truncated part too (it exits 2 and
# removes its private copy; a link is copied as the file it points to).
part_runner_expect_refused() {
  { mf_head; mf_nextest m1 kill; } >"$MF"
  ( cd "$WT" && TMPDIR=$FX/tmp PATH="$FX/bin:$PATH" bash "$FX/lib/group-mutants.sh" "$MF" ) >"$FX/run.out" 2>&1
  RC=$?
  expect_rc 2
  expect_out "could not load the library"
  [ -z "$(ls "$FX/tmp")" ] || fail "the self-copy was not removed: $(ls "$FX/tmp")"
}

case_part_check_refuses_an_empty_sh_part() {
  fx_new part-empty-sh
  part_lib_copy
  part_lib_load
  expect_rc 0
  : >"$FX/lib/group-mutants-verdicts.sh"
  part_lib_expect_refused group-mutants-verdicts.sh
  part_runner_expect_refused
}

case_part_check_refuses_a_truncated_sh_part() {
  fx_new part-truncated-sh
  part_lib_copy
  sed '$d' "$FX/lib/group-mutants-mutant.sh" >"$FX/lib/cut" && mv "$FX/lib/cut" "$FX/lib/group-mutants-mutant.sh"
  part_lib_expect_refused group-mutants-mutant.sh
  part_runner_expect_refused
}

case_part_check_refuses_an_empty_py_part() {
  fx_new part-empty-py
  part_lib_copy
  : >"$FX/lib/group-mutants-package-of.py"
  part_lib_expect_refused group-mutants-package-of.py
  part_runner_expect_refused
}

case_part_check_refuses_a_linked_part() {
  fx_new part-linked
  part_lib_copy
  mkdir -p "$FX/elsewhere"
  mv "$FX/lib/group-mutants-stray-paths.py" "$FX/elsewhere/"
  ln -s "$FX/elsewhere/group-mutants-stray-paths.py" "$FX/lib/group-mutants-stray-paths.py"
  part_lib_expect_refused group-mutants-stray-paths.py
}

# A tree hash is 64 lowercase hex characters: a script that prints nothing, a short or an upper case
# answer would make two hashes equal and the check of D6 empty.
case_tree_hash_must_be_64_lowercase_hex() {
  fx_new hash-format
  local answer out
  for answer in '' 'abc' 'ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789' \
    'abcdef0123456789abcdef0123456789abcdef0123456789abcdef01234567890'; do
    printf 'print("%s")\n' "$answer" >"$FX/hash-stub.py"
    out=$(GM_PY_TREE_HASH=$FX/hash-stub.py GM_WORKTREE=$WT gm_tree_hash "$FX/snap.tmp") && fail "the answer '$answer' is taken for a tree hash"
    [ -z "$out" ] || fail "a refused answer was printed: $out"
  done
  [ "${#H_BEFORE}" = 64 ] || fail "the real tree hash is not 64 characters"
}

# The bind mount of the worktree shows a host write late: the fake hasher gives a wrong hash for the
# first reads of each container check. After the wait the verdict is the right one, and the loop
# really read again (the shim counts the stale reads it served: 2 per check, 2 checks).
case_container_sees_the_files_after_a_lag() {
  fx_new lag
  echo 2 >"$FK/stale-per-call"
  one mf_nextest m1 kill
  expect_rc 0
  expect_out 'mutant m1 card PS-1 kind nextest KILLED'
  [ "$(grep -c 'gm_visible_check=1' "$FK/calls.log")" = 2 ] || fail "the container check did not run twice (after the apply and after the revert)"
  [ "$(grep -c stale "$FK/stale-served" 2>/dev/null)" = 4 ] || fail "the container loop did not read again after a stale hash"
  expect_tree
}

# Negative control, after the apply: the container never shows the patched file with the host's hash.
# The mutant is ERROR and the run stops INTERRUPTED, with no build, no killer run and no verdict word of
# a mutant; the host tree is reverted and the marker stays.
case_container_never_sees_the_applied_files() {
  fx_new neverapply
  echo 1000 >"$FK/stale-per-call"
  one mf_nextest m1 kill
  expect_rc 92
  expect_out 'INTERRUPTED'
  expect_out ' ERROR free-kib'
  expect_no_out 'revert-ok'
  expect_no_out ' KILLED free-kib'
  expect_no_out 'UNVIABLE'
  expect_no_call '--no-run'
  [ "$(grep -c 'cargo nextest run' "$FK/calls.log")" = 1 ] || fail "the killer command ran on a tree the container did not show"
  expect_no_call 'ci-crate-review'
  [ -e "$MAIN/.git/worktrees/wt/group-mutants-in-flight" ] || fail "the marker is gone"
  expect_tree
}

# Negative control, after the revert: the first container check passes, the second never does. No
# rebuild runs on the reverted tree, no second mutant starts and no review runs.
case_container_never_sees_the_reverted_files() {
  fx_new neverrevert
  echo 2 >"$FK/stale-from"
  echo 1000 >"$FK/stale-per-call"
  { mf_head; mf_nextest m1 kill; mf_nextest m2 survive; } >"$MF"
  run_gm
  expect_rc 92
  expect_out 'INTERRUPTED'
  expect_out ' ERROR free-kib'
  expect_no_out ' KILLED free-kib'
  [ "$(grep -c -- '--no-run' "$FK/calls.log")" = 1 ] || fail "the reverted tree was built, or a second mutant ran"
  expect_no_call 'ci-crate-review'
  [ -e "$MAIN/.git/worktrees/wt/group-mutants-in-flight" ] || fail "the marker is gone"
  expect_tree
}

# A compile error that names a missing file of the patch is the container reading a tree the host has
# already changed: it is an ERROR (the run is red), never UNVIABLE (which a generated mutant may be).
case_a_compile_error_naming_a_missing_patched_file_is_an_error() {
  fx_new missingfile
  one mf_generated g1 missingfile
  expect_rc 1
  expect_out ' ERROR free-kib'
  expect_no_out 'UNVIABLE'
  expect_tree
}

# The container shows the new content under an old time: cargo would keep the mutant's artifact (the
# prebuilt node too) as fresh. The loop waits for the host time as it waits for the host content.
case_container_sees_the_host_mtime_late() {
  fx_new mtimelag
  echo 2 >"$FK/stale-mtime-per-call"
  one mf_nextest m1 kill
  expect_rc 0
  expect_out 'mutant m1 card PS-1 kind nextest KILLED'
  [ "$(grep -c stale "$FK/stale-mtime-served" 2>/dev/null)" = 4 ] || fail "the container loop did not read the time again after a stale one"
  expect_tree
}

# Negative control: the content is there, the time never is. Same stop as for a missing content.
case_container_never_sees_the_host_mtime() {
  fx_new mtimenever
  echo 1000 >"$FK/stale-mtime-per-call"
  one mf_nextest m1 kill
  expect_rc 92
  expect_out 'INTERRUPTED'
  expect_out ' ERROR free-kib'
  expect_no_out ' KILLED free-kib'
  expect_no_call '--no-run'
  expect_tree
}

# The absent branch: a file the host does not have must not be there in the container. The container
# of the fake is rooted in another folder that holds a file the worktree lacks.
case_container_must_not_see_a_file_the_host_lacks() {
  fx_new absent
  mkdir -p "$FX/out/run/m1" "$FX/croot/crates/store/src"
  : >"$FX/croot/crates/store/src/ghost.rs"
  echo "$FX/croot" >"$FK/container-root"
  probe_container_sees crates/store/src/ghost.rs && fail "the container shows a file the host lacks and the check passes"
  rm -f "$FX/croot/crates/store/src/ghost.rs"
  probe_container_sees crates/store/src/ghost.rs || fail "a file that neither side has fails the check"
}

# probe_container_sees <patched path>: gm_container_sees on one path with the state of one mutant. The
# variables are local to this function (the library reads them by dynamic scope); no subshell.
probe_container_sees() {
  # shellcheck disable=SC2034 # read by gm_container_sees and gm_dev_mutant
  local GM_WORKTREE=$WT GM_VOLUME=pigeon-target-ps-1 GM_DEV=$WT/dev GM_RUN_DIR=$FX/out/run GM_APPLIED_FILES=$1 GM_M_ID _probe_back=$PWD _probe_rc
  # shellcheck disable=SC2034 # read by gm_container_sees
  GM_M_ID=(m1)
  cd "$WT" || return 2
  gm_container_sees 0 absent
  _probe_rc=$?
  cd "$_probe_back" || return 2
  return "$_probe_rc"
}

# --- the prebuilt node only for a row that reads it (PS-1162) -----------------------------------

# rd_new <name>: a small workspace without git, in $RD: pigeon-store (a test file that names the node, so a
# reader) and pigeon-node (no reader). $FX is the folder of the case, $FK its log folder, $FX/work the work folder.
rd_new() {
  FX=$T/$1
  FK=$FX/fk
  RD=$FX/ws
  mkdir -p "$FK" "$FX/work" "$RD/crates/store/tests" "$RD/crates/store/src" "$RD/crates/node/src"
  RD_MEMBERS='"crates/store", "crates/node"'
  RD_ROOT_EXTRA=''
  rd_root
  printf '[package]\nname = "pigeon-store"\nversion = "0.0.0"\n' >"$RD/crates/store/Cargo.toml"
  printf '[package]\nname = "pigeon-node"\nversion = "0.0.0"\n' >"$RD/crates/node/Cargo.toml"
  printf 'pub fn a() {}\n' >"$RD/crates/store/src/lib.rs"
  printf 'pub fn a() {}\n' >"$RD/crates/node/src/lib.rs"
  printf '// reads PIGEON_NODE_BIN\n' >"$RD/crates/store/tests/node_process.rs"
}
# rd_root: the root manifest from the member list and the extra tables of the case.
rd_root() { printf '[workspace]\nmembers = [%s]\nresolver = "2"\n%b' "$RD_MEMBERS" "$RD_ROOT_EXTRA" >"$RD/Cargo.toml"; }
# rd_add_member <folder> <package> <manifest lines after [package]>: a member under crates/.
rd_add_member() {
  mkdir -p "$RD/crates/$1/src"
  printf '[package]\nname = "%s"\nversion = "0.0.0"\n%b' "$2" "$3" >"$RD/crates/$1/Cargo.toml"
  printf 'pub fn a() {}\n' >"$RD/crates/$1/src/lib.rs"
  RD_MEMBERS="$RD_MEMBERS, \"crates/$1\""
  rd_root
}
rd_run() { gm_py "$GM_PY_READERS" "$RD" >"$FX/readers.out" 2>"$FX/readers.err"; }
rd_has() { grep -qxF -- "$1" "$FX/readers.out" || fail "the derivation lacks '$1': $(tr '\n' '|' <"$FX/readers.out")"; }
rd_has_not() { if grep -qF -- "$1" "$FX/readers.out"; then fail "the derivation has '$1': $(tr '\n' '|' <"$FX/readers.out")"; fi; }
# derive_run [<script>]: gm_derive_readers on $RD (or with another script) in a subshell, the state it sets in derive.out.
derive_run() {
  (
    exec 3>&1 4>&2
    GM_WORK=$FX/work
    GM_WORKTREE=$RD
    GM_REPORT=''
    if [ -n "${1-}" ]; then GM_PY_READERS=$1; fi
    gm_derive_readers
    printf 'ALL=%s\n' "$GM_READERS_ALL"
    printf 'READERS=%s\n' "$(printf '%s' "$GM_READER_PKGS" | tr '\n' ' ')"
  ) >"$FX/derive.out" 2>&1
}
derive_has() { grep -qF -- "$1" "$FX/derive.out" || fail "the derivation state lacks '$1': $(tr '\n' '|' <"$FX/derive.out")"; }
# stub_script <name> <python text>: a stand-in for the derivation script.
stub_script() { printf '%s\n' "$2" >"$FX/$1.py"; }

# The reader set covers every file of every member, not only tests/: a hit in src/, build.rs or examples/, a
# literal #[path] or include! that pulls a hit in (also from outside every member), the dependents of a reader
# through any dependency table, a rename, an inherited workspace entry and a path, and the dependents of those.
case_readers_cover_the_whole_tree() {
  rd_new rd-base
  rd_run
  rd_has 'member pigeon-node'
  rd_has 'member pigeon-store'
  rd_has 'reader pigeon-store file crates/store/tests/node_process.rs'
  rd_has_not 'reader pigeon-node'
  rd_has_not 'all '
  rd_has end
  rd_new rd-src
  printf '// the path prebuilt/pigeon-node\n' >"$RD/crates/node/src/spawn.rs"
  rd_run
  rd_has 'reader pigeon-node file crates/node/src/spawn.rs'
  rd_new rd-build
  printf 'fn main() { let _ = "PIGEON_NODE_BIN"; }\n' >"$RD/crates/node/build.rs"
  rd_run
  rd_has 'reader pigeon-node file crates/node/build.rs'
  rd_new rd-examples
  mkdir -p "$RD/crates/node/examples" "$RD/crates/node/benches"
  printf 'PIGEON_NODE_BIN\n' >"$RD/crates/node/benches/b.rs"
  rd_run
  rd_has 'reader pigeon-node file crates/node/benches/b.rs'
  rd_new rd-path
  printf '#[path = "../../store/tests/node_process.rs"]\nmod np;\n' >>"$RD/crates/node/src/lib.rs"
  rd_run
  rd_has 'reader pigeon-node includes crates/store/tests/node_process.rs'
  # The needle sits two files behind the #[path] target of another member, which holds none: it is reached through
  # the `mod name;` declarations of the pulled-in file (the shape of the cli notice support), a module root and a
  # file that is not one, and the package that includes it does not depend on the package that owns it.
  rd_new rd-mod-root
  rm "$RD/crates/store/tests/node_process.rs"
  mkdir -p "$RD/crates/store/tests/support"
  printf 'pub mod np;\n' >"$RD/crates/store/tests/support/mod.rs"
  printf '// PIGEON_NODE_BIN\n' >"$RD/crates/store/tests/support/np.rs"
  printf '#[path = "../../store/tests/support/mod.rs"]\nmod support;\n' >>"$RD/crates/node/src/lib.rs"
  rd_run
  rd_has 'reader pigeon-node includes crates/store/tests/support/mod.rs'
  rd_has 'reader pigeon-store file crates/store/tests/support/np.rs'
  rd_has_not 'depends-on'
  rd_new rd-mod-stem
  rm "$RD/crates/store/tests/node_process.rs"
  mkdir -p "$RD/crates/store/tests/helper"
  printf 'pub(crate) mod np;\n' >"$RD/crates/store/tests/helper.rs"
  printf '// PIGEON_NODE_BIN\n' >"$RD/crates/store/tests/helper/np.rs"
  printf '#[path = "../../store/tests/helper.rs"]\nmod helper;\n' >>"$RD/crates/node/src/lib.rs"
  rd_run
  rd_has 'reader pigeon-node includes crates/store/tests/helper.rs'
  # An inline module and a declaration with no file behind it pull nothing in.
  rd_new rd-mod-none
  rm "$RD/crates/store/tests/node_process.rs"
  printf '#[path = "../../store/tests/plain.rs"]\nmod plain;\n' >>"$RD/crates/node/src/lib.rs"
  printf 'mod absent;\nmod inline { pub fn f() {} }\n' >"$RD/crates/store/tests/plain.rs"
  rd_run
  rd_has_not 'reader '
  rd_has_not 'all '
  rd_new rd-include
  mkdir -p "$RD/shared"
  printf '// PIGEON_NODE_BIN\n' >"$RD/shared/support.rs"
  printf 'include!("../../../shared/support.rs");\n' >>"$RD/crates/node/src/lib.rs"
  rd_run
  rd_has 'reader pigeon-node includes shared/support.rs'
  # A target that does not exist cannot be compiled in: ignored.
  rd_new rd-missing
  printf '#[path = "no/such/file.rs"]\nmod z;\n' >>"$RD/crates/node/src/lib.rs"
  rd_run
  rd_has_not 'reader pigeon-node'
  rd_has_not 'all '
  rd_new rd-deps
  RD_ROOT_EXTRA='[workspace.dependencies]\npigeon-store = { path = "crates/store" }\n'
  rd_add_member app pigeon-app '[dependencies]\npigeon-store = { workspace = true }\n'
  rd_add_member renamed pigeon-renamed '[dependencies]\nstorage = { package = "pigeon-store", path = "../store" }\n'
  rd_add_member devonly pigeon-devonly '[dev-dependencies]\npigeon-store = { path = "../store" }\n'
  rd_add_member targeted pigeon-targeted "[target.'cfg(unix)'.dependencies]\npigeon-store = { path = \"../store\" }\n"
  rd_add_member top pigeon-top '[dependencies]\npigeon-app = { path = "../app" }\n'
  rd_add_member lone pigeon-lone ''
  rd_run
  rd_has 'reader pigeon-app depends-on pigeon-store'
  rd_has 'reader pigeon-renamed depends-on pigeon-store'
  rd_has 'reader pigeon-devonly depends-on pigeon-store'
  rd_has 'reader pigeon-targeted depends-on pigeon-store'
  rd_has 'reader pigeon-top depends-on pigeon-app'
  rd_has_not 'reader pigeon-lone'
  rd_has_not 'reader pigeon-node'
}

# Every doubt makes every row a reader: an empty set, a hit that maps to no workspace member or to a manifest
# that does not parse, a link under a member root, and any derivation script that fails, prints a line the
# runner does not know, or stops before its last line.
case_derivation_fails_closed() {
  rd_new rd-empty
  rm "$RD/crates/store/tests/node_process.rs"
  derive_run
  derive_has 'ALL=the reader set is empty'
  derive_has 'readers: every row is a reader: the reader set is empty'
  rd_new rd-badmanifest
  mkdir -p "$RD/crates/node/tests/bad"
  printf '[package\n' >"$RD/crates/node/tests/bad/Cargo.toml"
  printf '// PIGEON_NODE_BIN\n' >"$RD/crates/node/tests/bad/x.rs"
  derive_run
  derive_has 'ALL=the package of crates/node/tests/bad/x.rs could not be read'
  rd_new rd-nonmember
  mkdir -p "$RD/crates/node/tests/odd"
  printf '[package]\nname = "pigeon-odd"\nversion = "0.0.0"\n' >"$RD/crates/node/tests/odd/Cargo.toml"
  printf '// PIGEON_NODE_BIN\n' >"$RD/crates/node/tests/odd/x.rs"
  derive_run
  derive_has 'which is not a workspace member'
  rd_new rd-link
  ln -s ../../store/src/lib.rs "$RD/crates/node/src/link.rs"
  derive_run
  derive_has 'ALL=a symlink under the member root'
  rd_new rd-noworkspace
  printf '[package]\nname = "x"\nversion = "0.0.0"\n' >"$RD/Cargo.toml"
  derive_run
  derive_has 'ALL=Cargo.toml has no [workspace] table'
  rd_new rd-stubs
  stub_script ok 'print("member pigeon-store"); print("reader pigeon-store file crates/a.rs"); print("end")'
  derive_run "$FX/ok.py"
  grep -qx 'ALL=' "$FX/derive.out" || fail "a good script is refused: $(cat "$FX/derive.out")"
  derive_has 'READERS=pigeon-store '
  stub_script fails 'import sys; sys.exit(1)'
  derive_run "$FX/fails.py"
  derive_has 'ALL=the derivation script failed'
  stub_script garbage 'print("member pigeon-store"); print("reader pigeon-store file crates/a.rs"); print("bogus line"); print("end")'
  derive_run "$FX/garbage.py"
  derive_has 'ALL=the derivation printed a line the runner does not know'
  stub_script cut 'print("member pigeon-store"); print("reader pigeon-store file crates/a.rs")'
  derive_run "$FX/cut.py"
  derive_has 'ALL=the output of the derivation is cut short'
  stub_script nameless 'print("member pigeon-store"); print("reader pigeon-store"); print("end")'
  derive_run "$FX/nameless.py"
  derive_has 'ALL=the derivation printed a reader line that does not parse'
  stub_script reason 'print("all the test says so"); print("end")'
  derive_run "$FX/reason.py"
  derive_has 'ALL=the test says so'
  derive_has 'readers: every row is a reader: the test says so'
}

# A row selected by --manifest-path is a reader: its packages are not known to the derivation.
case_manifest_row_is_a_reader() {
  fx_new manifestrow
  node_list
  {
    mf_head
    mf_node_generated g1 nodekill
    printf 'mutant id=g2 card=PS-1 patch=%s/nodekill.patch kind=generated manifest=crates/node/Cargo.toml filter=%s\n' "$PD" "$FILTER_NODE"
  } >"$MF"
  run_gm
  expect_rc 0
  expect_out 'row g1 prebuild skipped'
  expect_out 'row g2 prebuild ran (selected by --manifest-path'
  [ ! -e "$(last_rd)/g1/prebuild1.log" ] || fail "the non-reader row built the node"
  [ -e "$(last_rd)/g2/prebuild1.log" ] || fail "the manifest row did not build the node after the patch"
  [ -e "$(last_rd)/g2/prebuild2.log" ] || fail "the manifest row did not build the node after the revert"
  expect_tree
}

# A package word that is not a workspace member is a reader.
case_unknown_package_word_is_a_reader() {
  fx_new unknownpkg
  node_list
  { mf_head; printf 'mutant id=g1 card=PS-1 patch=%s/nodekill.patch kind=generated pkg=pigeon-ghost filter=%s\n' "$PD" "$FILTER_NODE"; } >"$MF"
  run_gm
  expect_rc 0
  expect_out 'row g1 prebuild ran (package pigeon-ghost is not a workspace member)'
}

# The derivation runs on the group worktree, not on the directory the runner started in (here the main tree,
# which lacks the group tree's own file).
case_readers_run_on_the_worktree_not_the_start_dir() {
  fx_new onwt
  printf '// PIGEON_NODE_BIN only in the group tree\n' >"$WT/crates/node/src/wt_only.rs"
  mkdir -p "$FX/work"
  (
    cd "$MAIN" || exit 99
    exec 3>&1 4>&2
    # shellcheck disable=SC2030 # the subshell keeps the runner state out of the case
    GM_WORK=$FX/work
    GM_WORKTREE=$WT
    GM_REPORT=''
    gm_derive_readers
  ) >"$FX/derive.out" 2>&1
  grep -qxF 'reader-set pigeon-node file crates/node/src/wt_only.rs' "$FX/derive.out" || fail "the file of the group tree is not seen: $(cat "$FX/derive.out")"
  grep -qxF 'reader-set pigeon-store file crates/store/tests/node_process.rs' "$FX/derive.out" || fail "the reader of the committed tree is not seen"
}

# The report names the reader set with the file that made each package a reader, and one line per row.
case_reader_report_names_the_file() {
  fx_new readerreport
  { mf_head; mf_nextest m1 kill; mf_deny d1 denyfail; } >"$MF"
  run_gm
  expect_rc 0
  expect_out 'reader-set pigeon-store file crates/store/tests/node_process.rs'
  expect_out 'row m1 prebuild ran (package pigeon-store reads the prebuilt node)'
  expect_out 'row d1 prebuild skipped (kind just builds nothing)'
  grep -qxF 'reader-set pigeon-store file crates/store/tests/node_process.rs' "$(last_rd)/report.txt" || fail "the report file lacks the reader set"
  [ "$(grep -c '^row .* prebuild ' "$(last_rd)/report.txt")" = 2 ] || fail "the report has not one prebuild line per row"
}

# The list of a row can show a binary of a reader package: then the row is a reader whatever its selection says.
# A list line that does not parse is a reader too.
case_list_binary_of_a_reader_package_makes_a_row_a_reader() {
  fx_new listreader
  printf 'pigeon-store::database a_test\n' >"$FK/list.out"
  one mf_node_generated g1 nodekill
  expect_rc 0
  expect_out 'row g1 prebuild ran (the list holds a binary of the reader package pigeon-store)'
  printf '(odd) line\n' >"$FK/list.out"
  run_gm
  expect_rc 0
  expect_out 'row g1 prebuild ran (a list line does not parse: (odd) line)'
}

# A reader row builds the node twice, after the patch and after the revert, and exports the variable.
case_reader_rows_run_both_prebuilds() {
  fx_new bothpre
  one mf_nextest m1 kill
  expect_rc 0
  [ "$(call_tags)" = WDfuCLNREDSBNRSNBV ] || fail "call sequence: $(call_tags)"
  [ "$(grep -c 'just node-prebuild' "$FK/calls.log")" = 3 ] || fail "the node was not built three times (baseline, patched tree, reverted tree)"
  [ -e "$(last_rd)/m1/prebuild1.log" ] || fail "no node build after the patch"
  [ -e "$(last_rd)/m1/prebuild2.log" ] || fail "no node build after the revert"
  expect_out 'row m1 prebuild ran'
  [ "$(grep -c '^node=target/prebuilt/pigeon-node$' "$FK/node-seen.log")" = 2 ] || fail "the tests of a reader row did not see the prebuilt node path"
  expect_tree
}

# A row with no reader in its selection builds no node and runs its tests with the variable unset; the build of
# the selection after the revert, both visibility checks and the tree hash stay.
case_non_reader_rows_run_none() {
  fx_new nonreader
  node_list
  one mf_node_generated g1 nodekill
  expect_rc 0
  [ "$(call_tags)" = WDfuCLREDSBRSBV ] || fail "call sequence: $(call_tags)"
  expect_no_call 'just node-prebuild'
  expect_out 'row g1 prebuild skipped (no selected package reads the prebuilt node)'
  [ ! -e "$(last_rd)/g1/prebuild1.log" ] || fail "a node build after the patch"
  [ ! -e "$(last_rd)/g1/prebuild2.log" ] || fail "a node build after the revert"
  [ -e "$(last_rd)/g1/build2.log" ] || fail "no build of the selection after the revert"
  [ -e "$(last_rd)/g1/visible-after-revert.log" ] || fail "no visibility check after the revert"
  expect_out 'mutant g1 card PS-1 kind generated KILLED'
  expect_tree
}

# One run with a reader row and a non-reader row: the node is built for the first only.
case_a_reader_row_and_a_non_reader_row_in_one_run() {
  fx_new mixed
  canned_list >"$FK/list.1.out"
  printf 'pigeon-node::wire a_client_reaches_the_node\n' >"$FK/list.2.out"
  { mf_head; mf_nextest m1 kill; mf_node_generated g1 nodekill; } >"$MF"
  run_gm
  expect_rc 0
  [ "$(call_tags)" = WDfuCLLNRREDSBNRSNBDSBRSBV ] || fail "call sequence: $(call_tags)"
  expect_out 'row m1 prebuild ran'
  expect_out 'row g1 prebuild skipped'
  [ -e "$(last_rd)/m1/prebuild1.log" ] || fail "the reader row did not build the node after the patch"
  [ -e "$(last_rd)/m1/prebuild2.log" ] || fail "the reader row did not build the node after the revert"
  [ ! -e "$(last_rd)/g1/prebuild1.log" ] || fail "the non-reader row built the node after the patch"
  [ ! -e "$(last_rd)/g1/prebuild2.log" ] || fail "the non-reader row built the node after the revert"
  expect_tree
}

# The baseline, every killer run and every repeat of a row that builds no node run a fixed text that unsets the
# variable: the fake container runs that very text with a stale value in the environment and a cargo that reports it.
case_skipped_row_runs_with_the_node_variable_unset() {
  fx_new unsetrow
  canned_list >"$FK/list.1.out"
  printf 'pigeon-node::wire a_client_reaches_the_node\n' >"$FK/list.2.out"
  { mf_head; mf_nextest m1 kill; mf_node_nextest n1 nodekill repeat=3; } >"$MF"
  run_gm
  expect_rc 0
  [ "$(grep -cF 'sh -c unset PIGEON_NODE_BIN' "$FK/calls.log")" = 4 ] || fail "the skipped row did not run its baseline and 3 repeats with the variable unset"
  [ "$(grep -cF 'sh -c export PIGEON_NODE_BIN' "$FK/calls.log")" = 2 ] || fail "the reader row did not run its baseline and killer with the export form"
  [ "$(grep -c '^node=unset$' "$FK/node-seen.log")" = 4 ] || fail "a skipped run saw a node: $(tr '\n' ' ' <"$FK/node-seen.log")"
  [ "$(grep -c '^node=target/prebuilt/pigeon-node$' "$FK/node-seen.log")" = 2 ] || fail "a reader run did not see the node: $(tr '\n' ' ' <"$FK/node-seen.log")"
  expect_out 'n1 run 3/3: KILLED'
}

# A reader the derivation missed (here: the node's tests need the node, but no file says so): the baseline of the
# row, which runs with the variable unset, is red before any patch.
case_skipped_key_baseline_red_on_a_missed_reader() {
  fx_new missedreader
  node_list
  : >"$FK/node-needed"
  one mf_node_nextest n1 nodekill
  expect_rc 87
  expect_out 'BASELINE-RED'
  expect_out 'the reader derivation missed it'
  expect_no_call '--no-run'
  grep -qF 'PIGEON_NODE_BIN is not set' "$(last_rd)/baseline-n1.log" || fail "the baseline log does not hold the refusal"
  expect_tree
  # The control: the flag refuses only a run that sees no node, so a reader row is green.
  fx_new missedcontrol
  : >"$FK/node-needed"
  one mf_nextest m1 kill
  expect_rc 0
}

# The refusal of the node-spawning tests is an ERROR, never a kill, for a hand row and a generated row, though
# every named killer is on a FAIL line and the exit code is 100.
case_not_set_refusal_is_an_error() {
  fx_new notset
  node_list
  one mf_node_nextest n1 needsnode
  expect_rc 1
  expect_out ' ERROR free-kib'
  expect_no_out ' KILLED free-kib'
  expect_tree
  one mf_node_generated g1 needsnode
  expect_rc 1
  expect_out ' ERROR free-kib'
  expect_no_out ' KILLED free-kib'
  expect_tree
}

# A mutant that breaks only the build of the node, on a row that reads no node, gets a test verdict: the node is not
# built for that row, so the break is never an unviable mutant and prebuild is never run.
case_node_only_break_on_a_non_reader_row_is_no_unviable() {
  fx_new nodeonly
  node_list
  one mf_node_generated g1 nodeunv
  expect_rc 1
  expect_out 'mutant g1 card PS-1 kind generated SURVIVED'
  expect_no_out UNVIABLE
  expect_no_call 'just node-prebuild'
}

# The text the classifier looks for is the text the two node-spawning test supports print.
case_refusal_text_is_the_text_the_node_tests_print() {
  local f
  for f in crates/sdk/tests/support/node_process.rs crates/cli/tests/notice_support/node_process.rs; do
    if [ ! -f "$here/../../$f" ]; then fail "$f is not where the self-test looks for it"; continue; fi
    grep -qF 'const NODE_BINARY_VARIABLE: &str = "PIGEON_NODE_BIN";' "$here/../../$f" || fail "$f: the variable name changed"
    # shellcheck disable=SC2016 # the text holds literal backticks
    grep -qF '"{variable} is not set: run the tests through `just test` or `just node-prebuild` first"' "$here/../../$f" || fail "$f: the refusal text changed"
    grep -qF 'panic!("{error}")' "$here/../../$f" || fail "$f: the refusal is no longer printed as its Display text"
  done
  grep -qF "'PIGEON_NODE_BIN is not set'" "$libdir/group-mutants-verdicts.sh" || fail "the classifier does not look for the refusal text"
  # shellcheck disable=SC2016 # the text holds literal backticks
  grep -qF 'PIGEON_NODE_BIN is not set: run the tests through `just test` or `just node-prebuild` first' <<<"$(canned_noderefusal)" || fail "the canned refusal differs from the text of the sources"
}

# The list runs once per selection and filter: rows with equal key share it, and a key that only starts with
# another one is its own. Each row keeps its own copy of the output and error and its own report line.
case_list_once_per_key() {
  fx_new listonce
  local long="$FILTER_STORE|binary(extra)"
  { mf_head; mf_raw m1 kill '-p pigeon-store' "$long" "$KILLER1"; mf_raw m2 survive '-p pigeon-store' "$FILTER_STORE" "$KILLER1"; mf_raw m3 survive '-p pigeon-store' "$long" "$KILLER1"; } >"$MF"
  run_gm
  expect_rc 1
  [ "$(grep -c 'cargo nextest list' "$FK/calls.log")" = 2 ] || fail "the lists did not run once per key: $(grep -c 'cargo nextest list' "$FK/calls.log")"
  local id
  for id in m1 m2 m3; do
    [ -s "$(last_rd)/list-$id.out" ] || fail "no list-$id.out"
    [ -e "$(last_rd)/list-$id.err" ] || fail "no list-$id.err"
    expect_out "listed $id: every named killer"
  done
  cmp -s "$(last_rd)/list-m1.out" "$(last_rd)/list-m3.out" || fail "rows of one key do not hold the same list"
  expect_tree
}

# Each row checks its killers against the list of its own key: the second key's list lacks the killer of the
# second row, which the first key's list has.
case_a_row_is_checked_against_its_own_key() {
  fx_new ownkey
  canned_list >"$FK/list.1.out"
  canned_list | grep -v 'a_short_wal_frame_for_a_data_page' >"$FK/list.2.out"
  { mf_head; mf_raw m1 kill '-p pigeon-store' "$FILTER_STORE" "$KILLER1"; mf_raw m2 kill '-p pigeon-store' "$FILTER_STORE|binary(extra)" "$KILLER2"; } >"$MF"
  run_gm
  expect_rc 86
  expect_out 'm2: killer'
  expect_no_out 'm1: killer'
  expect_no_call '--no-run'
  cmp -s "$FK/list.2.out" "$(last_rd)/list-m2.out" || fail "the second row did not keep the list of its own key"
}

# One list fails for rows that share its key: the run stops naming every one of them, and each keeps its copy.
case_list_failure_names_every_row() {
  fx_new listfail
  echo 1 >"$FK/fail-list-call"
  { mf_head; mf_raw rowone kill '-p pigeon-store' "$FILTER_STORE" "$KILLER1"; mf_raw rowtwo kill '-p pigeon-store' "$FILTER_STORE" "$KILLER1"; mf_raw rowthree kill '-p pigeon-store' "$FILTER_STORE" "$KILLER1"; } >"$MF"
  run_gm
  expect_rc 86
  expect_out 'KILLER-UNLISTED'
  expect_out 'filter: rowone rowtwo rowthree'
  [ "$(grep -c 'cargo nextest list' "$FK/calls.log")" = 1 ] || fail "the failed list was run again for another row"
  [ -e "$(last_rd)/list-rowtwo.err" ] || fail "the second row has no copy of the error"
  [ -e "$(last_rd)/list-rowthree.out" ] || fail "the third row has no copy of the output"
  expect_no_call '--no-run'
}

# The reader derivation is a part of the library: an emptied script is refused at load, with the part named.
case_part_check_refuses_an_empty_readers_part() {
  fx_new part-empty-readers
  part_lib_copy
  cp "$libdir/group-mutants-readers.py" "$FX/lib/"
  : >"$FX/lib/group-mutants-readers.py"
  part_lib_expect_refused group-mutants-readers.py
  part_runner_expect_refused
}

# The cases and plants of the resume record and of the start disk check (PS-1161): they add their own
# entries to ALL_CASES and PLANTS and define resume_plant_cases.
# shellcheck source=tools/dev/group-mutants-selftest-resume.sh
. "$here/group-mutants-selftest-resume.sh" || exit 2
# The cases and plants of the rebuild after the revert, once per block of rows (PS-1163): they add their own entries to
# ALL_CASES and PLANTS and define defer_plant_cases and defer_mk_patches (called by fx_new for the defer-* fixtures).
# shellcheck source=tools/dev/group-mutants-selftest-defer.sh
. "$here/group-mutants-selftest-defer.sh" || exit 2

# The helpers, cases and planted bugs of the in-flight marker and of the workspace sweep (PS-1170): they add their own
# entries to ALL_CASES and PLANTS and define marker_plant_cases, marker_path, marker_inflight_text and marker_clean_text
# (used by the stale-marker cases above and by the resume cases).
# shellcheck source=tools/dev/group-mutants-selftest-marker.sh
. "$here/group-mutants-selftest-marker.sh" || exit 2

# --- the wait before a patch, the margin of the start check and the diagnostic logs -------------------------------------
#
# The fake pause (cases_mode) writes one line per pause into $FK/pauses and keeps the marker as it is at that moment in
# $FK/marker-at-pause.<n>. The disk the fake reports is $FK/disk, one value per read in order (the last one repeats).

# wait_report: the report file of the newest run directory of the case.
wait_report() { find "$OUTD" -maxdepth 2 -name report.txt | LC_ALL=C sort | tail -n 1; }
# wait_pauses: the number of pauses so far.
wait_pauses() { if [ -f "$FK/pauses" ]; then grep -c '' "$FK/pauses"; else echo 0; fi; }
# wait_marker_kept <number of pauses>: the run paused that many times and the marker at each pause is, byte for byte, the
# marker the run left after the wait (a wait never writes, rewrites or removes it).
wait_marker_kept() {
  local want=$1 i=1
  [ "$(wait_pauses)" = "$want" ] || fail "the wait paused $(wait_pauses) times, wanted $want"
  while [ "$i" -le "$want" ]; do
    [ -s "$FK/marker-at-pause.$i" ] || fail "no marker was kept at pause $i"
    cmp -s "$FK/marker-at-pause.$i" "$(marker_path)" || fail "the marker at pause $i is not the marker after the wait"
    i=$((i + 1))
  done
}

# A disk that never rises: 20 pauses of 60 seconds (the cap of 20 minutes), one report line with the free KiB per poll, then
# DISK-STOP (exit 89) with the text it always had. No patch is applied during the wait, and the marker (the CLEAN form of the
# verified first row) is the same bytes at every pause and after the stop; the next run reports that the volume was clean.
case_a_disk_below_the_floor_waits_and_then_stops() {
  fx_new diskwait
  printf '104857600\n104857600\n10485760\n' >"$FK/disk"
  { mf_head; mf_nextest m1 kill; mf_nextest m2 survive; } >"$MF"
  run_gm
  expect_rc 89
  expect_out 'DISK-STOP'
  expect_out 'is below 15 GiB (DEV_MIN_FREE_GB 10 + 5); the run stops before the next patch'
  expect_out 'mutant m1 card PS-1 kind nextest KILLED'
  [ "$(wait_pauses)" = 20 ] || fail "the wait did not pause 20 times: $(wait_pauses)"
  [ "$(sort -u "$FK/pauses")" = 60 ] || fail "a pause is not the 60 second poll interval: $(sort -u "$FK/pauses" | tr '\n' ' ')"
  local report
  report=$(wait_report)
  [ "$(grep -c '^disk-wait free-kib 10485760 need-gib 15 waited-seconds ' "$report")" = 20 ] || fail "not one report line per poll with the free KiB"
  grep -qx 'disk-wait free-kib 10485760 need-gib 15 waited-seconds 1200' "$report" || fail "the last poll is not at 1200 seconds"
  grep -qx 'disk-wait-start free-kib 10485760 need-gib 15' "$report" || fail "the wait start is not reported"
  [ "$(grep -c -- '--no-run' "$FK/calls.log")" = 2 ] || fail "mutant 2 was built after the wait"
  expect_tree
  expect_marker_form clean
  wait_marker_kept 20
  printf '104857600\n' >"$FK/disk"
  rm -f "$FK/count.df"
  one mf_nextest m1 kill
  expect_rc 0
  expect_out 'volume was clean at the stop, kept'
}

# A disk that rises during the wait lets the run go on. After the wait the volume is checked idle again and the disk is
# read and evaluated again, right before the patch: a busy volume stops the run (81), a disk that is low again stops it (89).
case_a_disk_that_rises_during_the_wait_lets_the_run_go_on() {
  fx_new diskrise
  # Reads: 1 start, 2 before patch 1, 3 before patch 2 (10 GiB, the wait starts), 4 first poll (10 GiB), 5 second poll
  # (100 GiB), 6 the read after the wait (100 GiB).
  printf '104857600\n104857600\n10485760\n10485760\n104857600\n' >"$FK/disk"
  { mf_head; mf_nextest m1 kill; mf_nextest m2 kill; } >"$MF"
  run_gm
  expect_rc 0
  expect_out 'GREEN'
  [ "$(wait_pauses)" = 2 ] || fail "the wait did not pause twice: $(wait_pauses)"
  grep -qx 'disk-wait free-kib 104857600 need-gib 15 waited-seconds 120' "$(wait_report)" || fail "the poll that saw room is not reported"
  [ "$(grep -c -- '--no-run' "$FK/calls.log")" = 4 ] || fail "mutant 2 did not build after the wait"
  expect_tree
  fx_new diskrise-busy
  printf '104857600\n104857600\n10485760\n10485760\n104857600\n' >"$FK/disk"
  # docker ps: 1 preflight, 2 before patch 1, 3 after the diagnostic of the first reading, 4 before the marker rewrite after
  # row 1, 5 before patch 2, 6 after the wait.
  echo 6 >"$FK/ps-busy-from"
  { mf_head; mf_nextest m1 kill; mf_nextest m2 kill; } >"$MF"
  run_gm
  expect_rc 81
  [ "$(grep -c -- '--no-run' "$FK/calls.log")" = 2 ] || fail "mutant 2 was built on a volume that got busy during the wait"
  fx_new diskrise-reread
  # The poll sees room, the read after the wait sees 10 GiB again: the run stops, it does not take the poll for the decision.
  printf '104857600\n104857600\n10485760\n104857600\n10485760\n' >"$FK/disk"
  { mf_head; mf_nextest m1 kill; mf_nextest m2 kill; } >"$MF"
  run_gm
  expect_rc 89
  expect_out 'DISK-STOP'
  [ "$(grep -c -- '--no-run' "$FK/calls.log")" = 2 ] || fail "mutant 2 was built on a disk that was low again after the wait"
  expect_tree
}

# A wait after a deferred row (the volume still holds that row's mutant output: docs/dev.md, "Group-run mutants in place", the
# deferred rebuild) leaves the INFLIGHT marker of the
# row as it was, at every pause and after the stop at the cap; the next run takes the dirty path.
case_a_wait_after_a_deferred_row_keeps_the_in_flight_marker() {
  fx_new defer-wait
  node_list
  set_disk 104857600 104857600 10485760
  defer_rows n1 d_nodekill n2 d_nodekill_other
  expect_rc 89
  expect_out 'build2=deferred-to-n2'
  expect_out 'DISK-STOP'
  expect_marker_form inflight n1
  wait_marker_kept 20
  mkdir -p "$FK/target-dir/debug"
  : >"$FK/target-dir/debug/third-party-dep"
  wait_a_second
  set_disk 104857600
  run_gm
  expect_rc 0
  expect_first_calls K
  expect_out 'stale-state: in-flight marker of n1'
  [ -e "$FK/target-dir/debug/third-party-dep" ] || fail "the third-party output of the kept volume was removed"
}

# A signal during the wait leaves through the existing trap: INTERRUPTED (92), the report says so, nothing was applied, the tree is
# the first hash and the marker is the same bytes it was at the first pause.
case_a_signal_during_the_wait_goes_out_through_the_trap() {
  fx_new diskwait-term
  printf '104857600\n104857600\n10485760\n' >"$FK/disk"
  echo 2 >"$FK/term-at-pause"
  { mf_head; mf_nextest m1 kill; mf_nextest m2 survive; } >"$MF"
  run_gm
  expect_rc 92
  expect_out 'interrupted by TERM'
  [ "$(wait_pauses)" = 2 ] || fail "the wait went on after the signal: $(wait_pauses) pauses"
  [ "$(grep -c -- '--no-run' "$FK/calls.log")" = 2 ] || fail "mutant 2 was built after the signal"
  expect_marker_form clean
  wait_marker_kept 2
  expect_tree
}

# Only "below the floor" waits. A df that prints no df text, or a docker or ./dev call that fails, is DISK-STOP at once: before
# the wait (the first read) and inside it (the first poll).
case_a_df_that_cannot_be_read_stops_at_once_even_in_the_wait() {
  local mode call
  for mode in garbage fail; do
    for call in 3 4; do
      fx_new "dfbad-$mode-$call"
      printf '104857600\n104857600\n10485760\n' >"$FK/disk"
      echo "$call" >"$FK/df-$mode-from"
      { mf_head; mf_nextest m1 kill; mf_nextest m2 survive; } >"$MF"
      run_gm
      expect_rc 89
      expect_out 'DISK-STOP'
      # Call 3 is the first read before patch 2, call 4 the first poll of its wait.
      [ "$(wait_pauses)" = "$((call - 3))" ] || fail "$mode from call $call: $(wait_pauses) pauses, wanted $((call - 3))"
      [ "$(grep -c -- '--no-run' "$FK/calls.log")" = 2 ] || fail "$mode from call $call: mutant 2 was built"
      expect_marker_form clean
      expect_tree
    done
  done
}

# The start check needs the floor plus 5 GiB plus GM_TIER_MARGIN_GB, and never waits. The margin and the wait literals are
# set by the library, never taken from the environment.
case_the_start_disk_check_adds_the_tier_margin() {
  fx_new margin
  { mf_head; mf_nextest m1 kill; } >"$MF"
  # 15 GiB and 1 KiB: enough without a margin, not with one of 1 GiB.
  printf '15728641\n' >"$FK/disk"
  GM_TIER_MARGIN_GB=1
  run_gm
  GM_TIER_MARGIN_GB=0
  expect_rc 83
  expect_out 'DISK-REFUSED'
  expect_out 'is below 16 GiB (DEV_MIN_FREE_GB 10 + 6)'
  expect_no_call flows
  [ "$(wait_pauses)" = 0 ] || fail "the start check waited"
  printf '16777216\n' >"$FK/disk"
  rm -f "$FK/count.df"
  GM_TIER_MARGIN_GB=1
  run_gm
  GM_TIER_MARGIN_GB=0
  expect_rc 0
  printf '15728641\n' >"$FK/disk"
  rm -f "$FK/count.df"
  run_gm
  expect_rc 0
  [ "$(GM_TIER_MARGIN_GB=9 GM_DISK_WAIT_POLL_SECONDS=1 GM_DISK_WAIT_CAP_SECONDS=1 bash -c '. "$1" && echo "$GM_TIER_MARGIN_GB $GM_DISK_WAIT_POLL_SECONDS $GM_DISK_WAIT_CAP_SECONDS"' _ "$libdir/group-mutants-lib.sh")" = '0 60 1200' ] ||
    fail "the margin or a wait literal was taken from the environment"
}

# The diagnostic logs (df text and `docker system df -v`) go to disk-diag.log in the run directory, outside the worktree.
# They neither pass nor fail a disk check: a failing or empty `docker system df -v` changes no exit code.
case_the_diagnostic_logs_are_written_between_rows_and_never_decide() {
  local log mode
  fx_new diag
  one mf_nextest m1 kill
  expect_rc 0
  log=$(find "$OUTD" -name disk-diag.log)
  [ "$(printf '%s\n' "$log" | grep -c .)" = 1 ] || fail "not exactly one disk-diag.log in the run directory: $log"
  grep -q '^== tier-start ' "$log" || fail "the start of the tier is not logged"
  grep -q '^== tier-end ' "$log" || fail "the first reading after the tier is not logged"
  grep -q '^/dev/vda1 ' "$log" || fail "the df text is not in the log"
  grep -q 'Local Volumes space usage' "$log" || fail "docker system df -v is not in the log"
  [ ! -e "$WT/disk-diag.log" ] || fail "the log is in the worktree"
  expect_tree
  for mode in fails empty; do
    fx_new "diag-$mode"
    : >"$FK/docker-df-$mode"
    one mf_nextest m1 kill
    expect_rc 0
    log=$(find "$OUTD" -name disk-diag.log)
    if [ "$mode" = fails ]; then grep -q 'docker system df -v failed' "$log" || fail "the failure of docker system df is not in the log"; fi
    # Nor does it turn a refusal or a stop into a pass: the floor decision stays on df -Pk /target.
    fx_new "diag-$mode-low"
    : >"$FK/docker-df-$mode"
    printf '104857600\n104857600\n10485760\n' >"$FK/disk"
    { mf_head; mf_nextest m1 kill; mf_nextest m2 survive; } >"$MF"
    run_gm
    expect_rc 89
  done
}

# The labels: the start of the tier, the first reading after it (the first patch), then every 25th row. Run on the two
# functions with the disk reading replaced, so 50 rows cost nothing.
case_the_diagnostic_logs_the_tier_the_first_patch_and_every_25th_row() {
  fx_new diaglabel
  (
    GM_RUN_DIR=$FX/run
    mkdir -p "$GM_RUN_DIR"
    # shellcheck disable=SC2030 # the subshell keeps these values and the stubs below away from the other cases
    GM_DOCKER=$FX/bin/docker
    GM_REPORT=''
    exec 3>/dev/null
    # Each idle check writes how many diagnostic entries the log held at that moment (the check after a diagnostic sees it).
    gm_volume_idle() { grep -c '^== ' "$GM_RUN_DIR/disk-diag.log" >>"$FX/idle-seen"; }
    gm_free_disk_read() { GM_LAST_DF='df text'; GM_LAST_FREE_KIB=1; GM_DISK_NEED=15; return 0; }
    GM_MIN_FREE_GB=10
    gm_start_disk_check
    GM_DISK_ROWS=0
    gm_disk_check
    gm_disk_check
    GM_DISK_ROWS=24
    gm_disk_check
    gm_disk_check
    GM_DISK_ROWS=49
    gm_disk_check
  )
  [ "$(grep '^== ' "$FX/run/disk-diag.log" | sed 's/^== \([^ ]*\) .*/\1/' | tr '\n' ' ')" = 'tier-start tier-end row-25 row-50 ' ] ||
    fail "the labels of the diagnostic log: $(grep '^== ' "$FX/run/disk-diag.log" | tr '\n' ' ')"
  # The idle checks of the six disk checks: one before each read and one more after each diagnostic (tier-end, row-25, row-50).
  [ "$(tr '\n' ' ' <"$FX/idle-seen")" = '1 2 2 2 3 3 3 4 ' ] ||
    fail "the idle checks around the diagnostics: $(tr '\n' ' ' <"$FX/idle-seen")"
}

# docker system df -v walks every volume and has no time limit: a container that starts on the volume while it runs must stop
# the run (81) before the patch is applied. The volume is checked idle once more after the diagnostic of the first reading.
case_a_volume_that_turns_busy_after_the_diagnostic_stops_the_run() {
  fx_new diag-busy
  # System df call 1 is the diagnostic of the tier start, call 2 the one of the first patch (tier-end).
  echo 2 >"$FK/busy-after-diag"
  { mf_head; mf_nextest m1 kill; mf_nextest m2 survive; } >"$MF"
  run_gm
  expect_rc 81
  expect_out 'VOLUME-REFUSED'
  expect_out 'a running container mounts'
  grep -q '^== tier-end ' "$(find "$OUTD" -name disk-diag.log)" || fail "the diagnostic of the first reading did not run"
  [ "$(grep -c -- '--no-run' "$FK/calls.log")" = 0 ] || fail "mutant 1 was built on a volume that got busy during the diagnostic"
  expect_tree
}

# The diagnostic of the first reading logs the df text read before the wait (10 GiB free), not the one after it (100 GiB free):
# after a wait the growth of the tier would else read too small.
case_the_diagnostic_after_a_wait_logs_the_reading_taken_before_it() {
  local log
  fx_new diag-wait
  # Reads: 1 start, 2 before patch 1 (10 GiB, the wait starts), 3 first poll (100 GiB), 4 the read after the wait (100 GiB).
  printf '104857600\n10485760\n104857600\n' >"$FK/disk"
  { mf_head; mf_nextest m1 kill; } >"$MF"
  run_gm
  expect_rc 0
  [ "$(wait_pauses)" = 1 ] || fail "the wait did not pause once: $(wait_pauses)"
  log=$(find "$OUTD" -name disk-diag.log)
  [ "$(sed -n '/^== tier-end /,/^== /p' "$log" | grep -c ' 104857600 10485760 50% /target$')" = 1 ] || fail "the tier-end entry has not the reading taken before the wait"
  [ "$(sed -n '/^== tier-end /,/^== /p' "$log" | grep -c ' 104857600 104857600 50% /target$')" = 0 ] || fail "the tier-end entry has the reading taken after the wait"
  expect_tree
}

# The container check says why it stopped: for each unmatched path the hash and time wanted and the ones the container shows,
# then the reads it used. Content that never arrives shows a wrong hash, a time that never arrives shows the old time.
case_the_container_log_names_the_unmatched_file_with_want_and_have() {
  local log
  fx_new visible-hash
  echo 1000 >"$FK/stale-per-call"
  one mf_nextest m1 kill
  expect_rc 92
  log=$(find "$OUTD" -name visible-after-apply.log)
  grep -q '^the container does not see these files with the host content and time: crates/store/src/lib.rs$' "$log" || fail "the first line changed: $(cat "$log")"
  grep -Eq '^crates/store/src/lib.rs want [0-9a-f]{64}:[0-9]+ have 0{64}:[0-9]+$' "$log" || fail "no want and have line for the file: $(cat "$log")"
  grep -qx 'reads 3 of 3' "$log" || fail "the reads are not reported: $(cat "$log")"
  fx_new visible-time
  echo 1000 >"$FK/stale-mtime-per-call"
  one mf_nextest m1 kill
  expect_rc 92
  log=$(find "$OUTD" -name visible-after-apply.log)
  grep -Eq '^crates/store/src/lib.rs want ([0-9a-f]{64}):[0-9]+ have [0-9a-f]{64}:0$' "$log" || fail "the old time is not shown: $(cat "$log")"
  grep -qx 'reads 3 of 3' "$log" || fail "the reads are not reported: $(cat "$log")"
}

# On a success the log says after how many reads the container showed the files.
case_the_container_log_says_after_how_many_reads_it_saw_the_files() {
  fx_new visible-seen
  one mf_nextest m1 kill
  expect_rc 0
  grep -qx 'seen after 1 of 3 reads' "$(find "$OUTD" -name visible-after-apply.log)" || fail "an immediate match is not reported"
  fx_new visible-late
  echo 2 >"$FK/stale-per-call"
  one mf_nextest m1 kill
  expect_rc 0
  grep -qx 'seen after 3 of 3 reads' "$(find "$OUTD" -name visible-after-apply.log)" || fail "a late match is not reported: $(cat "$(find "$OUTD" -name visible-after-apply.log)")"
  grep -qx 'seen after 3 of 3 reads' "$(find "$OUTD" -name visible-after-revert.log)" || fail "the check after the revert is not reported"
}

# --- modes ------------------------------------------------------------------------------------

cases_mode() {
  libdir=$1
  shift
  if [ "${1-}" = --quiet ]; then QUIET=1; shift; fi
  # shellcheck source=tools/dev/group-mutants-lib.sh
  . "$libdir/group-mutants-lib.sh" || exit 2
  unset DEV_MIN_FREE_GB DEV_SCCACHE DEV_DOCKER_ARGS DEV_VOL_TARGET
  # Three reads of the container, no pause: the lag cases and the never-visible controls stay fast.
  # shellcheck disable=SC2034 # read by gm_container_sees in the library
  GM_VISIBLE_TRIES=3
  # shellcheck disable=SC2034 # read by gm_container_sees in the library
  GM_VISIBLE_PAUSE=0
  # No real pause in the disk wait: each pause is one line (the seconds) in $FK/pauses, and the marker as it is at that moment is
  # kept in $FK/marker-at-pause.<n>, so a case can show that the wait never touched it.
  # $FK/term-at-pause holds the number of the pause at which the fake sends TERM to the runner (the process that runs this function).
  gm_wait_pause() {
    local number
    echo "$1" >>"$FK/pauses"
    number=$(grep -c '' "$FK/pauses")
    cp "$GM_GITDIR/$GM_MARKER_NAME" "$FK/marker-at-pause.$number" 2>/dev/null || true
    if [ "$(cat "$FK/term-at-pause" 2>/dev/null)" = "$number" ]; then
      # A child shell tells the pid of its parent, the runner: `$$` is the pid of the self-test in a subshell, and a command
      # substitution would make the child's parent a subshell of its own.
      sh -c 'echo $PPID' >"$FK/runner-pid"
      kill -TERM "$(cat "$FK/runner-pid")"
    fi
  }
  export GIT_AUTHOR_NAME=selftest GIT_AUTHOR_EMAIL=selftest@example.invalid GIT_COMMITTER_NAME=selftest GIT_COMMITTER_EMAIL=selftest@example.invalid
  T=$(mktemp -d "${TMPDIR:-/tmp}/group-mutants-selftest.XXXXXX") || exit 2
  T=$(cd "$T" && pwd -P)
  trap 'rm -rf "$T"' EXIT
  if [ "$#" -eq 0 ]; then set -- "${ALL_CASES[@]}"; fi
  for c in "$@"; do run_case "$c"; done
  note "cases: $CASES_RUN, red: $CASES_FAIL"
  [ "$CASES_FAIL" = 0 ]
}

full_mode() {
  work=$(mktemp -d "${TMPDIR:-/tmp}/group-mutants-plants.XXXXXX") || exit 2
  trap 'rm -rf "$work"' EXIT
  caught=0
  planted=0
  bad=0
  echo "== every case against the library as it is"
  bash "$0" --cases "$here" || bad=1
  for name in "${PLANTS[@]}"; do
    dir=$work/$(printf '%s' "$name" | tr -c 'A-Za-z0-9' '_')
    mkdir -p "$dir"
    cp "$here"/group-mutants.sh "$here"/group-mutants-lib.sh "$here"/group-mutants-verdicts.sh "$here"/group-mutants-patches.sh \
      "$here"/group-mutants-preflight.sh "$here"/group-mutants-mutant.sh "$here"/group-mutants-resume.sh \
      "$here"/group-mutants-skip.sh "$here"/group-mutants-run.sh "$here"/group-mutants-manifest.py "$here"/group-mutants-tree-hash.py \
      "$here"/group-mutants-patch-files.py "$here"/group-mutants-package-of.py "$here"/group-mutants-stray-paths.py \
      "$here"/group-mutants-sha256.py "$here"/group-mutants-env-digest.py "$here"/group-mutants-readers.py "$here"/group-mutants-marker.py \
      "$here/disk-guard.sh" "$dir/"
    python3 -I -c "$PLANT_PY" "$dir" "$name" || { echo "self-test broken: plant '$name' does not apply"; exit 2; }
    if [ "${name%% *}" = M0 ]; then
      if bash "$0" --cases "$dir" --quiet >"$dir/out" 2>&1; then
        echo "plant M0 (no-op copy): green, as it must be"
      else
        echo "plant M0 (no-op copy): RED, the copy itself is broken"
        cat "$dir/out"
        exit 2
      fi
      continue
    fi
    planted=$((planted + 1))
    # A plant with no guard case would run every case and be "caught" by any of them: refuse it.
    if [ -z "$(plant_cases "$name")" ]; then echo "self-test broken: plant '$name' names no guard case"; exit 2; fi
    # shellcheck disable=SC2046 # the case names are words
    if bash "$0" --cases "$dir" --quiet $(plant_cases "$name") >"$dir/out" 2>&1; then
      echo "plant '$name': SURVIVED (the cases $(plant_cases "$name") stayed green)"
      bad=1
    else
      echo "plant '$name': caught by $(plant_cases "$name")"
      caught=$((caught + 1))
    fi
  done
  echo "planted bugs: $planted, caught: $caught"
  [ "$bad" = 0 ] && [ "$caught" = "$planted" ]
}

case "${1-}" in
  --cases)
    shift
    [ "$#" -ge 1 ] || { echo "usage: --cases <library dir> [--quiet] [case ...]" >&2; exit 2; }
    cases_mode "$@"
    exit $?
    ;;
  --list)
    # The inventory: every case, then every plant with the cases that guard it. A plant without a guard case is refused.
    printf 'case %s\n' "${ALL_CASES[@]}"
    bad=0
    for name in "${PLANTS[@]}"; do
      printf 'plant %s :: %s\n' "$name" "$(plant_cases "$name")"
      if [ "${name%% *}" != M0 ] && [ -z "$(plant_cases "$name")" ]; then echo "plant '$name' names no guard case" >&2; bad=1; fi
    done
    exit "$bad"
    ;;
  '')
    full_mode
    exit $?
    ;;
  *)
    echo "usage: group-mutants-selftest.sh [--list | --cases <library dir> [--quiet] [case ...]]" >&2
    exit 2
    ;;
esac
