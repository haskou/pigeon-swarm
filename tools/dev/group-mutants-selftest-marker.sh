# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=bash
# The helpers, cases and planted bugs of the in-flight marker and of the workspace sweep of the in-place group mutant
# runner (tools/dev/group-mutants-preflight.sh, gm_marker_* and gm_workspace_sweep; tools/dev/group-mutants-marker.py;
# docs/dev.md, "Group-run mutants in place"). Sourced by tools/dev/group-mutants-selftest.sh, which holds the fixture, the
# fakes and the harness, and by no other file.
#
# The texts of a marker in a case are written by hand (marker_clean_text, marker_inflight_text), never by the renderer
# under test, except in the round-trip case that compares the two. The plants of this file are listed in PLANT_PY of the
# main file; marker_plant_cases names the cases that must turn red for each.

ALL_CASES+=(
  every_unusable_marker_refuses_before_any_dev_call no_prefix_of_an_in_flight_marker_parses_as_clean
  the_marker_renderer_and_parser_agree_with_the_hand_written_text
  an_out_of_charset_file_refuses_the_write_with_85 an_unwritable_marker_stops_before_the_patch
  every_marker_write_is_a_temp_file_and_a_rename
  disk_stop_after_a_verified_revert_leaves_the_clean_marker
  a_busy_volume_after_a_row_keeps_the_in_flight_marker
  marker_keeps_the_mutant_after_a_failed_rebuild_with_the_tree_at_h0
  marker_keeps_the_mutant_after_a_tree_mismatch_or_a_signal
  a_rerun_after_a_signal_cleans_the_packages_first
  files_outside_crates_and_apps_empty_the_volume files_inside_crates_clean_the_workspace_packages
  a_changed_package_or_a_missing_file_empties_the_volume a_link_in_a_patched_path_empties_the_volume
  clean_only_exit_3_falls_back_to_the_full_empty clean_only_failure_is_tier_red_with_the_marker_kept
  the_workspace_sweep_runs_on_every_run_before_the_disk_check_and_the_tier
  a_tree_left_patched_by_a_kill_is_refused a_partly_applied_patch_is_refused
  a_patch_file_that_changed_or_moved_is_refused a_patch_that_reverse_applies_is_refused
  a_tree_edited_after_the_stop_goes_on_when_the_patch_is_not_in_it
  a_mutant_missing_from_the_manifest_goes_on_when_the_tree_is_at_h0
  a_marker_of_another_volume_is_refused_before_any_dev_call
  part_check_refuses_an_empty_marker_part
)

PLANTS+=(
  "marker rewrite dropped" "marker rewrite before the revert-not-rebuilt check" "marker rewrite before the tree check of the revert"
  "marker rewritten after a deferred row" "marker rewrite without the idle check"
  "mutant marker write status ignored" "clean marker write at h0 status ignored" "mutant marker written after the apply"
  "marker written in place"
  "marker parse without the canonical compare" "inflight form starts with the clean lines" "inflight form written as the clean form"
  "marker volume not compared" "marker tree check dropped" "marker forward check dropped" "marker reverse check dropped"
  "marker patch sha not compared" "marker scope refuses nothing" "marker scope as a denylist" "marker scope link not refused"
  "marker scope parent folder not resolved" "marker scope packages not compared"
  "workspace sweep not run" "workspace sweep after the card tier" "workspace sweep before the marker check"
  "workspace sweep without --prebuilt" "clean-only exit 3 not a fallback" "workspace sweep status ignored"
  "workspace sweep summary not required" "marker removed before the workspace sweep"
  "marker.py dropped from GM_PARTS"
)

# plant name -> the cases that guard it (the texts of the plants are in PLANT_PY of the main file).
marker_plant_cases() {
  case "$1" in
    "marker rewrite dropped") echo disk_stop_after_a_verified_revert_leaves_the_clean_marker a_block_that_ends_with_build2_run_leaves_the_clean_marker ;;
    "marker rewrite before the revert-not-rebuilt check") echo marker_keeps_the_mutant_after_a_failed_rebuild_with_the_tree_at_h0 ;;
    "marker rewrite before the tree check of the revert") echo marker_keeps_the_mutant_after_a_tree_mismatch_or_a_signal ;;
    "marker rewritten after a deferred row") echo a_stop_after_a_deferred_row_keeps_the_in_flight_marker ;;
    "marker rewrite without the idle check") echo a_busy_volume_after_a_row_keeps_the_in_flight_marker ;;
    "mutant marker write status ignored") echo an_unwritable_marker_stops_before_the_patch ;;
    "clean marker write at h0 status ignored") echo an_unwritable_marker_stops_before_the_patch ;;
    "mutant marker written after the apply") echo an_unwritable_marker_stops_before_the_patch ;;
    "marker written in place") echo every_marker_write_is_a_temp_file_and_a_rename ;;
    "marker parse without the canonical compare") echo every_unusable_marker_refuses_before_any_dev_call ;;
    "inflight form starts with the clean lines") echo no_prefix_of_an_in_flight_marker_parses_as_clean ;;
    "inflight form written as the clean form") echo the_marker_renderer_and_parser_agree_with_the_hand_written_text marker_keeps_the_mutant_after_a_failed_rebuild_with_the_tree_at_h0 ;;
    "marker volume not compared") echo a_marker_of_another_volume_is_refused_before_any_dev_call ;;
    "marker tree check dropped") echo a_tree_left_patched_by_a_kill_is_refused a_partly_applied_patch_is_refused ;;
    "marker forward check dropped") echo a_partly_applied_patch_is_refused ;;
    "marker reverse check dropped") echo a_patch_that_reverse_applies_is_refused ;;
    "marker patch sha not compared") echo a_patch_file_that_changed_or_moved_is_refused ;;
    "marker scope refuses nothing") echo files_outside_crates_and_apps_empty_the_volume ;;
    "marker scope as a denylist") echo files_outside_crates_and_apps_empty_the_volume ;;
    "marker scope link not refused") echo a_link_in_a_patched_path_empties_the_volume ;;
    "marker scope parent folder not resolved") echo a_link_in_a_patched_path_empties_the_volume ;;
    "marker scope packages not compared") echo a_changed_package_or_a_missing_file_empties_the_volume ;;
    "workspace sweep not run") echo the_workspace_sweep_runs_on_every_run_before_the_disk_check_and_the_tier ;;
    "workspace sweep after the card tier") echo the_workspace_sweep_runs_on_every_run_before_the_disk_check_and_the_tier ;;
    "workspace sweep before the marker check") echo files_inside_crates_clean_the_workspace_packages every_unusable_marker_refuses_before_any_dev_call ;;
    "workspace sweep without --prebuilt") echo files_inside_crates_clean_the_workspace_packages marker_keeps_the_mutant_after_a_failed_rebuild_with_the_tree_at_h0 ;;
    "clean-only exit 3 not a fallback") echo clean_only_exit_3_falls_back_to_the_full_empty ;;
    "workspace sweep status ignored") echo clean_only_failure_is_tier_red_with_the_marker_kept ;;
    "workspace sweep summary not required") echo the_workspace_sweep_runs_on_every_run_before_the_disk_check_and_the_tier ;;
    "marker removed before the workspace sweep") echo clean_only_failure_is_tier_red_with_the_marker_kept ;;
    "marker.py dropped from GM_PARTS") echo part_check_refuses_an_empty_marker_part ;;
    *) echo '' ;;
  esac
}

# --- the helpers ------------------------------------------------------------------------------

# The marker of the fixture worktree (the git directory of the worktree `wt`, the one the runner uses).
marker_path() { printf '%s/.git/worktrees/wt/group-mutants-in-flight' "$MAIN"; }
marker_tmp_path() { printf '%s.tmp' "$(marker_path)"; }
marker_sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
# The run directory a marker of an earlier run names (it need not exist).
marker_old_run() { printf '%s/group-mutants-old-run' "$OUTD"; }

# marker_clean_text [h0 [volume [run]]]: the CLEAN form, written by hand: three lines, the tail of every marker.
marker_clean_text() {
  printf 'volume %s\nh0 %s\nrun %s\n' "${2-pigeon-target-ps-1}" "${1-$H_BEFORE}" "${3-$(marker_old_run)}"
}

# marker_inflight_text <mutant> <patch name> <files, TAB separated> <packages, TAB separated> [h0 [volume]]: the INFLIGHT
# form, written by hand: seven lines, the mutant first and the CLEAN form of the same run last. The patch is the file
# $PD/<patch name>.patch with its real sha256.
marker_inflight_text() {
  printf 'mutant %s\npatch %s %s/%s.patch\nfiles %s\npackages %s\n' "$1" "$(marker_sha "$PD/$2.patch")" "$PD" "$2" "$3" "$4"
  marker_clean_text "${5-$H_BEFORE}" "${6-pigeon-target-ps-1}"
}

marker_first() { sed -n 1p "$(marker_path)"; }
marker_lines() { grep -c '' "$(marker_path)"; }

# expect_marker_form clean | inflight [mutant]: the marker file is the CLEAN form (three lines, the volume first) or the
# INFLIGHT form (seven lines, the mutant first).
expect_marker_form() {
  if [ ! -f "$(marker_path)" ]; then fail "no marker file where the $1 form was wanted"; return; fi
  case "$1" in
    clean) { [ "$(marker_lines)" = 3 ] && [ "$(marker_first | cut -d' ' -f1)" = volume ]; } || fail "the marker is not the clean form (first line: $(marker_first))" ;;
    inflight) { [ "$(marker_lines)" = 7 ] && [ "$(marker_first)" = "mutant ${2-m1}" ]; } || fail "the marker is not the in-flight form of ${2-m1} (first line: $(marker_first), $(marker_lines) lines)" ;;
  esac
}

# expect_first_calls <call tags>: the first calls of the fake ./dev (call_tags of the resume file) are these.
expect_first_calls() {
  [ "$(call_tags | cut -c1-${#1})" = "$1" ] || fail "the first dev calls are $(call_tags | cut -c1-${#1}), wanted $1 (all: $(call_tags))"
}

# marker_refused <label> <rc> [text]: (the row of the manifest patches with $MARKER_ROW_PATCH, kill when unset) a run with the marker file as the case left it ends with this exit code before any
# ./dev call (the call log is empty), names the reason, and leaves the marker as it was (the bytes, a link or a folder).
marker_refused() {
  local label=$1 want=$2 before
  before=$FX/marker.before
  rm -f "$before"
  if [ -f "$(marker_path)" ] && [ ! -L "$(marker_path)" ]; then cp "$(marker_path)" "$before"; fi
  : >"$FK/calls.log"
  one mf_nextest m1 "${MARKER_ROW_PATCH:-kill}"
  [ "$RC" = "$want" ] || fail "$label: exit $RC, wanted $want"
  [ ! -s "$FK/calls.log" ] || fail "$label: a dev call ran before the refusal: $(call_tags)"
  if [ -f "$before" ]; then cmp -s "$before" "$(marker_path)" || fail "$label: the marker was changed by the refusal"; fi
  [ -e "$(marker_path)" ] || [ -L "$(marker_path)" ] || fail "$label: the marker is gone after the refusal"
  if [ -n "${3-}" ]; then grep -qF -- "$3" "$FX/run.out" || fail "$label: the output lacks: $3"; fi
}

# --- the marker grammar ----------------------------------------------------------------------

# Every text that is not exactly one marker ends the run with 90 before any ./dev call, and the marker stays: the forms
# of the PS-1163 era, short and long texts, every way to write one valid marker differently, a file that is no regular
# file, and a file over the size limit.
case_every_unusable_marker_refuses_before_any_dev_call() {
  fx_new marker-grammar
  local c i variant
  # The command substitution drops the line feed that ends each text: put the one back.
  c=$(marker_clean_text)$'\n'
  i=$(marker_inflight_text m1 kill crates/store/src/lib.rs pigeon-store)$'\n'
  while IFS='|' read -r label variant; do
    rm -rf "$(marker_path)"
    case "$variant" in
      empty) : >"$(marker_path)" ;;
      legacy2) printf 'h0 %s\nrun %s\n' "$H_BEFORE" "$(marker_old_run)" >"$(marker_path)" ;;
      legacy3) printf 'h0 %s\nrun %s\nvolume pigeon-target-ps-1\n' "$H_BEFORE" "$(marker_old_run)" >"$(marker_path)" ;;
      legacy-stale) printf 'h0 stale\nrun x\n' >"$(marker_path)" ;;
      clean4) printf '%sx 1\n' "$c" >"$(marker_path)" ;;
      inflight6) printf '%s' "${i#*$'\n'}" >"$(marker_path)" ;;
      inflight8) printf '%svolume pigeon-target-ps-1\n' "$i" >"$(marker_path)" ;;
      hex63) marker_clean_text "${H_BEFORE%?}" >"$(marker_path)" ;;
      hexupper) marker_clean_text "$(printf '%s' "$H_BEFORE" | tr '0-9a-f' '0-9A-F')" >"$(marker_path)" ;;
      runrelative) marker_clean_text "$H_BEFORE" pigeon-target-ps-1 out/old-run >"$(marker_path)" ;;
      shared) marker_clean_text "$H_BEFORE" pigeon-target >"$(marker_path)" ;;
      blank) printf '%s\n' "$c" >"$(marker_path)" ;;
      crlf) printf '%s' "${c//$'\n'/$'\r\n'}" >"$(marker_path)" ;;
      nolf) printf '%s' "${c%$'\n'}" >"$(marker_path)" ;;
      trailing) printf '%s' "${c/$'\n'/ $'\n'}" >"$(marker_path)" ;;
      double) printf '%s' "${c/volume /volume  }" >"$(marker_path)" ;;
      swapped) printf '%s' "$(sed -n 2p <<<"$c")"$'\n'"$(sed -n 1p <<<"$c")"$'\n'"$(sed -n 3p <<<"$c")"$'\n' >"$(marker_path)" ;;
      nul) { printf '%s' "${c%$'\n'}"; printf '\000\n'; } >"$(marker_path)" ;;
      nonascii) { printf '%s' "${c%$'\n'}"; printf '\303\251\n'; } >"$(marker_path)" ;;
      oversize) { printf '%s' "$c"; head -c 65537 /dev/zero | tr '\0' 'a'; } >"$(marker_path)" ;;
      link) printf '%s' "$c" >"$FX/marker.elsewhere"; ln -s "$FX/marker.elsewhere" "$(marker_path)" ;;
      folder) mkdir "$(marker_path)" ;;
    esac
    marker_refused "$label" 90 TREE-MISMATCH
  done <<'EOF'
an empty file|empty
the two-line PS-1163 form|legacy2
the three-line PS-1163 form|legacy3
the stale PS-1163 text|legacy-stale
four lines of the clean form|clean4
the in-flight form without its first line|inflight6
the in-flight form with an eighth line|inflight8
an h0 of 63 digits|hex63
an h0 in upper case|hexupper
a relative run directory|runrelative
the shared volume|shared
a blank line at the end|blank
CR LF line ends|crlf
no line feed at the end|nolf
a space at the end of a line|trailing
two spaces after a key|double
the lines in another order|swapped
a NUL byte|nul
a byte outside ASCII|nonascii
65 KiB and one byte|oversize
a link to a valid marker|link
a folder|folder
EOF
}

# No proper byte prefix of either form is a marker, and the INFLIGHT form never starts with the CLEAN lines: a stop in
# the middle of a write of the INFLIGHT form cannot read as a CLEAN marker. (The parser is imported, not run: one
# process for every prefix.)
case_no_prefix_of_an_in_flight_marker_parses_as_clean() {
  fx_new marker-prefix
  marker_clean_text >"$FX/text.clean"
  marker_inflight_text m1 kill $'crates/store/src/lib.rs\tcrates/store/src/other.rs' $'pigeon-store' >"$FX/text.inflight"
  # shellcheck disable=SC2154 # libdir is set by cases_mode in group-mutants-selftest.sh
  python3 -I -c 'import importlib.util, sys
spec = importlib.util.spec_from_file_location("marker", sys.argv[1])
marker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(marker)
bad = []
for name, form in (("clean", "clean"), ("inflight", "inflight")):
    data = open(sys.argv[2] + "/text." + name, "rb").read()
    if marker.parse(data)[0] != form:
        bad.append("the whole " + name + " text is not the " + form + " form")
    for cut in range(len(data)):
        try:
            marker.parse(data[:cut])
        except marker.Invalid:
            continue
        bad.append("the prefix of %d bytes of the %s text parses" % (cut, name))
if bad:
    print("\n".join(bad))' "$libdir/group-mutants-marker.py" "$FX" >"$FX/prefix.out" 2>&1 || fail "the parser could not be imported: $(cat "$FX/prefix.out")"
  [ ! -s "$FX/prefix.out" ] || fail "$(head -n 3 "$FX/prefix.out" | tr '\n' ' ')"
}

# The one renderer writes exactly the hand-written text, the one parser reads it back as it is, the tail of the INFLIGHT
# form is the CLEAN form, and the renderer refuses a field outside its charset with no output.
case_the_marker_renderer_and_parser_agree_with_the_hand_written_text() {
  fx_new marker-roundtrip
  # shellcheck disable=SC2154 # libdir is set by cases_mode in group-mutants-selftest.sh
  local py=$libdir/group-mutants-marker.py files=$'crates/store/src/lib.rs\tcrates/store/src/other.rs'
  marker_clean_text >"$FX/hand.clean"
  marker_inflight_text m1 kill "$files" pigeon-store >"$FX/hand.inflight"
  python3 -I "$py" render clean pigeon-target-ps-1 "$H_BEFORE" "$(marker_old_run)" >"$FX/made.clean" || fail "render clean failed"
  python3 -I "$py" render inflight m1 "$(marker_sha "$PD/kill.patch")" "$PD/kill.patch" "$files" pigeon-store pigeon-target-ps-1 "$H_BEFORE" "$(marker_old_run)" >"$FX/made.inflight" || fail "render inflight failed"
  cmp -s "$FX/hand.clean" "$FX/made.clean" || fail "the CLEAN form is not the hand-written text"
  cmp -s "$FX/hand.inflight" "$FX/made.inflight" || fail "the INFLIGHT form is not the hand-written text"
  [ "$(grep -c '' "$FX/made.inflight")" = 7 ] || fail "the INFLIGHT form has not 7 lines"
  tail -n 3 "$FX/made.inflight" | cmp -s - "$FX/made.clean" || fail "the last three lines of the INFLIGHT form are not the CLEAN form"
  { echo 'form clean'; cat "$FX/made.clean"; } >"$FX/want.parse.clean"
  { echo 'form inflight'; cat "$FX/made.inflight"; } >"$FX/want.parse.inflight"
  python3 -I "$py" parse "$FX/made.clean" >"$FX/got.parse.clean" 2>&1 || fail "parse of the CLEAN form failed"
  python3 -I "$py" parse "$FX/made.inflight" >"$FX/got.parse.inflight" 2>&1 || fail "parse of the INFLIGHT form failed"
  cmp -s "$FX/want.parse.clean" "$FX/got.parse.clean" || fail "parse of the CLEAN form printed another text"
  cmp -s "$FX/want.parse.inflight" "$FX/got.parse.inflight" || fail "parse of the INFLIGHT form printed another text"
  local out
  out=$(python3 -I "$py" render clean pigeon-target "$H_BEFORE" "$(marker_old_run)" 2>/dev/null) && fail "render took the shared volume"
  [ -z "$out" ] || fail "render printed a refused marker"
  python3 -I "$py" render clean pigeon-target-ps-1 "$H_BEFORE" out/run >/dev/null 2>&1 && fail "render took a relative run directory"
  python3 -I "$py" render inflight m1 "$(marker_sha "$PD/kill.patch")" "$PD/kill.patch" .hidden.rs pigeon-store pigeon-target-ps-1 "$H_BEFORE" "$(marker_old_run)" >/dev/null 2>&1 && fail "render took a hidden file name"
  python3 -I "$py" render inflight m1 "$(marker_sha "$PD/kill.patch")" "$PD/kill.patch" 'a.rs b.rs' pigeon-store pigeon-target-ps-1 "$H_BEFORE" "$(marker_old_run)" >/dev/null 2>&1 && fail "render took a file name with a space"
  python3 -I "$py" render >/dev/null 2>&1
  [ "$?" = 2 ] || fail "a call without a form is not a usage error"
}

# --- writing the marker ------------------------------------------------------------------------

# A patched file whose name is outside the marker's charset (a hidden file) cannot be written into a marker: the run
# stops with 85 before the patch is applied, and the marker stays the CLEAN form of the start.
case_an_out_of_charset_file_refuses_the_write_with_85() {
  fx_new marker-charset
  printf 'one\ntwo\nthree\nfour\nfive\nsix\nseven\n' >"$WT/crates/store/src/.dot.rs"
  printf 'one\ntwo\nthree\nFOUR\nfive\nsix\nseven\n' >"$FX/dot.changed"
  (cd "$WT" && diff -u --label a/crates/store/src/.dot.rs --label b/crates/store/src/.dot.rs crates/store/src/.dot.rs "$FX/dot.changed") >"$PD/dot.patch"
  H_BEFORE=$(th)
  one mf_nextest m1 dot
  expect_rc 85
  expect_out PATCH-REFUSED
  expect_no_call '--no-run'
  expect_tree
  expect_marker_form clean
}

# An mv in front of the real one logs and can fail the n-th rename of the marker (the last argument is the marker).
marker_mv_shim() {
  mkdir -p "$FX/mvbin"
  {
    printf '#!/usr/bin/env bash\nFK=%q\n' "$FK"
    cat <<'SHIM'
case "${!#}" in
  *group-mutants-in-flight)
    n=$(($(cat "$FK/mv.count" 2>/dev/null || echo 0) + 1))
    echo "$n" >"$FK/mv.count"
    echo "$*" >>"$FK/mv.log"
    if [ "$(cat "$FK/mv-fail" 2>/dev/null)" = "$n" ]; then exit 1; fi
    ;;
esac
exec /bin/mv "$@"
SHIM
  } >"$FX/mvbin/mv"
  chmod +x "$FX/mvbin/mv"
}

# A marker that cannot be written stops the run before the patch: the folder in the place of the temp file (the first
# write, the CLEAN form at h0, fails after one disk read), and a failed second rename (the INFLIGHT form of the first
# mutant: two disk reads, no build). A failed rewrite after a row is a report line, not a stop.
case_an_unwritable_marker_stops_before_the_patch() {
  fx_new marker-unwritable
  mkdir "$(marker_tmp_path)"
  one mf_nextest m1 kill
  expect_rc 85
  expect_out PATCH-REFUSED
  expect_no_call '--no-run'
  [ "$(grep -c ':: df -Pk' "$FK/calls.log")" = 1 ] || fail "the first write did not stop the run before the check of the first patch ($(call_tags))"
  [ ! -e "$(marker_path)" ] || fail "a marker was written through a folder"
  expect_tree
  fx_new marker-unwritable-second
  marker_mv_shim
  echo 2 >"$FK/mv-fail"
  local saved=$PATH
  PATH="$FX/mvbin:$PATH"
  one mf_nextest m1 kill
  PATH=$saved
  expect_rc 85
  expect_out PATCH-REFUSED
  expect_no_call '--no-run'
  [ "$(grep -c ':: df -Pk' "$FK/calls.log")" = 2 ] || fail "the second write did not stop the run at the first patch ($(call_tags))"
  expect_tree
  expect_marker_form clean
  # Nothing was applied: no file of the patch was touched (an apply that came first would touch it, and the exit path would
  # touch it again to revert it).
  [ ! -s "$FK/touched" ] || fail "the patch was applied before its marker was written (touched: $(sort -u "$FK/touched" | tr '\n' ' '))"
  [ ! -e "$(marker_tmp_path)" ] || fail "the temp file of the failed write is left"
  fx_new marker-rewrite-failed
  marker_mv_shim
  echo 3 >"$FK/mv-fail"
  PATH="$FX/mvbin:$PATH"
  one mf_nextest m1 kill
  PATH=$saved
  expect_rc 0
  expect_out 'marker-rewrite-failed'
  expect_out 'GREEN'
}

# Every write of the marker is a temp file next to it and one rename: two rows write five times (h0, then the
# INFLIGHT form and the CLEAN form of each row), and no temp file is left.
case_every_marker_write_is_a_temp_file_and_a_rename() {
  fx_new marker-renames
  marker_mv_shim
  local saved=$PATH
  PATH="$FX/mvbin:$PATH"
  { mf_head; mf_nextest m1 kill; mf_nextest m2 survive; } >"$MF"
  run_gm
  PATH=$saved
  expect_rc 1
  [ "$(grep -c '' "$FK/mv.log")" = 5 ] || fail "the marker was renamed $(grep -c '' "$FK/mv.log") times, wanted 5"
  [ "$(grep -c -- "^-f .*group-mutants-in-flight\.tmp .*group-mutants-in-flight\$" "$FK/mv.log")" = 5 ] || fail "a rename is not a temp file onto the marker: $(cat "$FK/mv.log")"
  [ ! -e "$(marker_tmp_path)" ] || fail "a temp file is left"
}

# --- what each stop leaves ---------------------------------------------------------------------

# A disk stop between two rows comes after a verified revert and a rebuild: the volume is clean, the marker is the CLEAN
# form, and the next run keeps the volume (the third-party output stays; only the workspace sweep runs).
case_disk_stop_after_a_verified_revert_leaves_the_clean_marker() {
  fx_new marker-diskstop
  printf '104857600\n104857600\n10485760\n' >"$FK/disk"
  { mf_head; mf_nextest m1 kill; mf_nextest m2 survive; } >"$MF"
  run_gm
  expect_rc 89
  expect_out DISK-STOP
  expect_marker_form clean
  expect_tree
  mkdir -p "$FK/target-dir/debug/deps"
  : >"$FK/target-dir/debug/deps/third-party-dep"
  : >"$FK/target-dir/debug/deps/libpigeon_store-abc.rlib"
  printf '104857600\n' >"$FK/disk"
  rm -f "$FK/count.df"
  : >"$FK/calls.log"
  one mf_nextest m1 kill
  expect_rc 0
  expect_out 'stale-state: marker without a mutant: volume was clean at the stop, kept'
  expect_first_calls W
  case "$(call_tags)" in *X* | *K*) fail "the volume was emptied or the prebuilt node cleaned after a clean stop: $(call_tags)" ;; esac
  [ -e "$FK/target-dir/debug/deps/third-party-dep" ] || fail "the third-party output of the kept volume was removed"
  [ ! -e "$FK/target-dir/debug/deps/libpigeon_store-abc.rlib" ] || fail "the workspace output was not swept"
  [ ! -e "$(marker_path)" ] || fail "the marker is left after the green run"
}

# The volume is checked once more before the CLEAN form replaces the INFLIGHT form: a container on the volume (docker ps
# call 4, the check after row 1; call 3 is the one after the diagnostic of the first reading) stops the run with 81 and the
# marker stays the INFLIGHT form of row 1.
case_a_busy_volume_after_a_row_keeps_the_in_flight_marker() {
  fx_new marker-busy
  echo 4 >"$FK/ps-busy-from"
  { mf_head; mf_nextest m1 kill; mf_nextest m2 survive; } >"$MF"
  run_gm
  expect_rc 81
  expect_out ' KILLED free-kib'
  expect_marker_form inflight m1
  [ "$(grep -c -- '--no-run' "$FK/calls.log")" = 2 ] || fail "mutant 2 was built on a busy volume"
  expect_tree
}

# A rebuild after the revert that failed leaves the volume unproven: the marker is the INFLIGHT form of the mutant (the
# tree is at h0), and the next run cleans the workspace packages and the prebuilt node (K), never the whole volume.
case_marker_keeps_the_mutant_after_a_failed_rebuild_with_the_tree_at_h0() {
  fx_new marker-93
  echo 3 >"$FK/fail-node-call"
  mkdir -p "$FK/target-dir/prebuilt" "$FK/target-dir/debug/deps"
  : >"$FK/target-dir/prebuilt/pigeon-node"
  : >"$FK/target-dir/debug/deps/third-party-dep"
  one mf_nextest m1 kill
  expect_rc 93
  expect_out REVERT-NOT-REBUILT
  expect_marker_form inflight m1
  expect_tree
  rm -f "$FK/fail-node-call"
  : >"$FK/calls.log"
  mkdir -p "$FK/target-dir/prebuilt"
  one mf_nextest m1 kill
  expect_rc 0
  expect_first_calls K
  grep -q ':: bash tools/dev/ci-crate.sh --clean-only /target --prebuilt pigeon-store$' "$FK/calls.log" || fail "the dirty path did not name the package of the marker: $(grep -F ci-crate.sh "$FK/calls.log")"
  case "$(call_tags)" in *X*) fail "the volume was emptied for a marker in scope: $(call_tags)" ;; esac
  [ -e "$FK/target-dir/debug/deps/third-party-dep" ] || fail "the third-party output was removed"
  expect_out 'stale-state: in-flight marker of m1'
  [ ! -e "$(marker_path)" ] || fail "the marker is left after the green run"
}

# A tree that the killer changed (exit 90) or a signal (exit 92) leaves the INFLIGHT form of the mutant.
case_marker_keeps_the_mutant_after_a_tree_mismatch_or_a_signal() {
  # A shell started in the background inherits an ignored INT and cannot trap it: only TERM is used here.
  local scenario want
  for scenario in dirty term; do
    want=90
    if [ "$scenario" = term ]; then want=92; fi
    fx_new "marker-$scenario"
    one mf_nextest m1 "$scenario"
    expect_rc "$want"
    expect_marker_form inflight m1
  done
}

# After a signal the tree is back at h0: the next run takes the dirty path (K) and then runs green.
case_a_rerun_after_a_signal_cleans_the_packages_first() {
  fx_new marker-rerun
  one mf_nextest m1 term
  expect_rc 92
  expect_marker_form inflight m1
  expect_tree
  : >"$FK/calls.log"
  one mf_nextest m1 kill
  expect_rc 0
  expect_first_calls K
  [ ! -e "$(marker_path)" ] || fail "the marker is left after the green run"
}

# --- the scope of the dirty path -----------------------------------------------------------------

# marker_scope_tree: untracked packages outside crates/ and apps/ (each with a manifest, so only the position of the
# file tells that its output is out of reach of a workspace clean), and a link into the tree. The tree hash changes.
marker_scope_tree() {
  local dir
  for dir in tools/guards:pigeon-guards tools/guards/keylint:pigeon-keylint fuzz:pigeon-fuzz spikes/s1:pigeon-s1 e2e:pigeon-e2e; do
    mkdir -p "$WT/${dir%%:*}/src"
    printf '[package]\nname = "%s"\nversion = "0.0.0"\n' "${dir##*:}" >"$WT/${dir%%:*}/Cargo.toml"
    printf '// fixture\n' >"$WT/${dir%%:*}/src/x.rs"
  done
  : >"$WT/tools/guards/src/lib.rs"
  H_BEFORE=$(th)
}

# marker_scope_run <K|X> <label> <files, TAB separated> <packages, TAB separated>: a run over a hand-written INFLIGHT
# marker of the mutant m1 (the tree is at h0, so the tree check passes). K: the dirty path took the packages only; X: the
# full empty of the volume, then the plain sweep.
marker_scope_run() {
  rm -rf "$(marker_path)"
  marker_inflight_text m1 kill "$3" "$4" "$(th)" >"$(marker_path)"
  : >"$FK/calls.log"
  one mf_nextest m1 kill
  [ "$RC" = 0 ] || fail "$2: exit $RC"
  if [ "$1" = K ]; then
    [ "$(call_tags | cut -c1-1)" = K ] || fail "$2: the dirty path was not taken: $(call_tags)"
    case "$(call_tags)" in *X*) fail "$2: the volume was emptied: $(call_tags)" ;; esac
  else
    [ "$(call_tags | cut -c1-2)" = XW ] || fail "$2: the volume was not emptied and swept: $(call_tags)"
    case "$(call_tags)" in *K*) fail "$2: the dirty path was taken: $(call_tags)" ;; esac
  fi
}

# A patched file outside crates/ and apps/ (guards, keylint, fuzz, spikes, e2e, a root file) may have left output that no
# workspace package clean reaches: the whole volume is emptied.
case_files_outside_crates_and_apps_empty_the_volume() {
  fx_new marker-scope-out
  marker_scope_tree
  marker_scope_run X 'tools/guards' tools/guards/src/lib.rs pigeon-guards
  marker_scope_run X 'tools/guards/keylint' tools/guards/keylint/src/x.rs pigeon-keylint
  marker_scope_run X 'fuzz' fuzz/src/x.rs pigeon-fuzz
  marker_scope_run X 'spikes' spikes/s1/src/x.rs pigeon-s1
  marker_scope_run X 'e2e' e2e/src/x.rs pigeon-e2e
  marker_scope_run X 'deny.toml' deny.toml '*'
  marker_scope_run X 'Cargo.lock' Cargo.lock '*'
  marker_scope_run X 'one file outside beside one inside' $'crates/store/src/lib.rs\ttools/guards/src/lib.rs' $'pigeon-guards\tpigeon-store'
  marker_scope_run X 'a star package' crates/store/src/lib.rs '*'
}

# Files of the workspace packages under crates/: the dirty path, naming every package of the marker.
case_files_inside_crates_clean_the_workspace_packages() {
  fx_new marker-scope-in
  marker_scope_run K 'one crate' crates/store/src/lib.rs pigeon-store
  marker_scope_run K 'a data file of a crate' crates/store/data.txt pigeon-store
  marker_scope_run K 'two crates' $'crates/node/src/lib.rs\tcrates/store/src/lib.rs' $'pigeon-node\tpigeon-store'
  grep -q ':: bash tools/dev/ci-crate.sh --clean-only /target --prebuilt pigeon-node pigeon-store$' "$FK/calls.log" || fail "the dirty path did not name both packages: $(grep -F ci-crate.sh "$FK/calls.log")"
}

# A package that was renamed, and a file that is no longer there, are no proof that the packages of the marker are the
# ones to clean: the whole volume is emptied.
case_a_changed_package_or_a_missing_file_empties_the_volume() {
  fx_new marker-scope-changed
  marker_scope_run X 'a renamed package' crates/store/src/lib.rs pigeon-store-old
  marker_scope_run X 'a removed crate' crates/gone/src/lib.rs pigeon-gone
  marker_scope_run X 'a removed file' crates/store/src/gone.rs pigeon-store
  marker_scope_run K 'the same crate again' crates/store/src/lib.rs pigeon-store
}

# A patched file that is a link, or lies behind a link that leaves crates/ and apps/, is out of scope.
case_a_link_in_a_patched_path_empties_the_volume() {
  fx_new marker-scope-link
  ln -s ../../../tools/dev/x.sh "$WT/crates/store/src/linked.rs"
  ln -s ../../tools/dev "$WT/crates/store/lnk"
  marker_scope_run X 'a link as the file' crates/store/src/linked.rs pigeon-store
  marker_scope_run X 'a link as the folder' crates/store/lnk/x.sh pigeon-store
}

# --- the workspace sweep ---------------------------------------------------------------------------

# A clean-only entry that refuses before removing anything (exit 3: unsafe metadata, a foreign target, a name that is no
# package) makes the run empty the whole volume and then sweep plainly: K X W.
case_clean_only_exit_3_falls_back_to_the_full_empty() {
  fx_new marker-exit3
  marker_inflight_text m1 kill crates/store/src/lib.rs pigeon-store >"$(marker_path)"
  echo 3 >"$FK/rc.sweep.1"
  : >"$FK/target-dir/leftover"
  one mf_nextest m1 kill
  expect_rc 0
  expect_first_calls KXW
  [ ! -e "$FK/target-dir/leftover" ] || fail "the volume was not emptied after the refusal"
  expect_out 'workspace-sweep refused before removing anything'
  [ ! -e "$(marker_path)" ] || fail "the marker is left after the green run"
  # Without a marker in scope there is nothing to fall back to: the refusal is a red tier.
  fx_new marker-exit3-none
  echo 3 >"$FK/rc.sweep"
  one mf_nextest m1 kill
  expect_rc 84
  expect_out TIER-RED
  [ "$(call_tags)" = W ] || fail "a refused plain sweep went on: $(call_tags)"
}

# Any other failure of the sweep, a sweep that prints no sweep line, and a failed fallback stop the run (TIER-RED, before
# any build) with the marker kept: the marker is removed only after a green sweep.
case_clean_only_failure_is_tier_red_with_the_marker_kept() {
  fx_new marker-sweep-red
  marker_inflight_text m1 kill crates/store/src/lib.rs pigeon-store >"$(marker_path)"
  echo 1 >"$FK/rc.sweep"
  : >"$FK/sweep-prints"
  one mf_nextest m1 kill
  expect_rc 84
  expect_out TIER-RED
  [ "$(call_tags)" = K ] || fail "the run went on after a failed sweep: $(call_tags)"
  expect_marker_form inflight m1
  fx_new marker-sweep-red-clean
  marker_clean_text >"$(marker_path)"
  echo 1 >"$FK/rc.sweep"
  : >"$FK/sweep-prints"
  one mf_nextest m1 kill
  expect_rc 84
  [ "$(call_tags)" = W ] || fail "the run went on after a failed plain sweep: $(call_tags)"
  expect_marker_form clean
  fx_new marker-sweep-fallback-red
  marker_inflight_text m1 kill crates/store/src/lib.rs pigeon-store >"$(marker_path)"
  echo 3 >"$FK/rc.sweep.1"
  echo 1 >"$FK/rc.sweep.2"
  one mf_nextest m1 kill
  expect_rc 84
  [ "$(call_tags)" = KXW ] || fail "the run went on after a failed fallback: $(call_tags)"
  expect_marker_form inflight m1
}

# The sweep runs on every run, before the start disk check and the card tier; one that prints no sweep line is no sweep.
case_the_workspace_sweep_runs_on_every_run_before_the_disk_check_and_the_tier() {
  fx_new marker-sweep-order
  mkdir -p "$FK/target-dir/debug/deps"
  : >"$FK/target-dir/debug/deps/libpigeon_store-abc.rlib"
  one mf_nextest m1 kill
  expect_rc 0
  expect_first_calls WDfuC
  expect_out 'workspace-sweep 5 1'
  [ ! -e "$FK/target-dir/debug/deps/libpigeon_store-abc.rlib" ] || fail "the workspace output was not swept on a run without a marker"
  fx_new marker-sweep-disk
  printf '5242880\n' >"$FK/disk"
  one mf_nextest m1 kill
  expect_rc 83
  [ "$(call_tags)" = WD ] || fail "the sweep did not come right before the start disk check: $(call_tags)"
  fx_new marker-sweep-tier
  echo 1 >"$FK/rc.flows"
  one mf_nextest m1 kill
  expect_rc 84
  expect_first_calls WDf
  fx_new marker-sweep-silent
  : >"$FK/sweep-silent"
  one mf_nextest m1 kill
  expect_rc 84
  expect_out 'printed no sweep line'
  [ "$(call_tags)" = W ] || fail "a sweep without a sweep line was taken for a sweep: $(call_tags)"
}

# --- the tree check (F1) and the volume (F2) --------------------------------------------------------

# A kill in the middle of a killer leaves the patch applied: the tree is not the one of the marker, the patch no longer
# applies forward, and the run stops with 90 naming the mutant, its files and the run, with no ./dev call. After the
# restore of the tree the next run goes on.
case_a_tree_left_patched_by_a_kill_is_refused() {
  fx_new marker-f1-kill
  marker_inflight_text m1 kill crates/store/src/lib.rs pigeon-store >"$(marker_path)"
  git -C "$WT" apply "$PD/kill.patch"
  marker_refused 'a patched tree' 90 'the in-flight marker names m1'
  expect_out 'crates/store/src/lib.rs'
  expect_out "run $(marker_old_run)"
  expect_out 'does not apply'
  git -C "$WT" apply -R "$PD/kill.patch"
  : >"$FK/calls.log"
  one mf_nextest m1 kill
  expect_rc 0
  expect_first_calls K
}

# A kill inside `git apply` can leave a part of a patch applied: the backward check alone would fail for it too, so the
# forward check is what refuses it.
case_a_partly_applied_patch_is_refused() {
  fx_new defer-partial
  marker_inflight_text m1 d_nodekill_other $'crates/node/src/lib.rs\tcrates/node/src/other.rs' pigeon-node >"$(marker_path)"
  git -C "$WT" apply --include=crates/node/src/lib.rs "$PD/d_nodekill_other.patch"
  marker_refused 'a partly applied patch' 90 'does not apply'
}

# The patch file named by the marker must be the one it was written for: another content, a missing file, a link and a
# file inside the worktree are refused (the tree differs from h0 here, so the check is not skipped).
case_a_patch_file_that_changed_or_moved_is_refused() {
  fx_new marker-f1-patchfile
  local MARKER_ROW_PATCH=survive
  marker_inflight_text m1 kill crates/store/src/lib.rs pigeon-store >"$(marker_path)"
  echo 'pub fn another() {}' >>"$WT/crates/store/src/other.rs"
  cp "$PD/kill.patch" "$FX/kill.patch.good"
  printf '\n' >>"$PD/kill.patch"
  marker_refused 'a changed patch file' 90 'changed since the marker was written'
  rm -f "$PD/kill.patch"
  marker_refused 'a missing patch file' 90 'missing or not a regular file'
  ln -s "$FX/kill.patch.good" "$PD/kill.patch"
  marker_refused 'a linked patch file' 90 'missing or not a regular file'
  rm -f "$PD/kill.patch"
  cp "$FX/kill.patch.good" "$WT/kill.patch"
  printf 'mutant m1\npatch %s %s/kill.patch\nfiles crates/store/src/lib.rs\npackages pigeon-store\n' "$(marker_sha "$WT/kill.patch")" "$WT" >"$(marker_path)"
  marker_clean_text "$H_BEFORE" >>"$(marker_path)"
  marker_refused 'a patch file inside the worktree' 90 'inside the worktree'
  rm -f "$WT/kill.patch"
}

# A patch that applies forward and backward alike (a hunk that replaces a line by itself) says nothing about the tree: the
# backward check refuses it.
case_a_patch_that_reverse_applies_is_refused() {
  fx_new marker-f1-reverse
  marker_inflight_text m1 noop crates/store/src/lib.rs pigeon-store >"$(marker_path)"
  echo 'pub fn another() {}' >>"$WT/crates/store/src/other.rs"
  marker_refused 'a patch that applies both ways' 90 'reverse-applies'
}

# The tree differs from h0 by an edit that is none of the patch (the user fixed something after the stop): the patch is
# not in the tree, so the run goes on.
case_a_tree_edited_after_the_stop_goes_on_when_the_patch_is_not_in_it() {
  fx_new marker-f1-edited
  marker_inflight_text m1 kill crates/store/src/lib.rs pigeon-store >"$(marker_path)"
  echo 'pub fn another() {}' >>"$WT/crates/store/src/other.rs"
  H_BEFORE=$(th)
  one mf_nextest m1 kill
  expect_rc 0
  expect_first_calls K
}

# Whether the mutant of the marker is still in the manifest plays no part: the tree is at h0, the run goes on.
case_a_mutant_missing_from_the_manifest_goes_on_when_the_tree_is_at_h0() {
  fx_new marker-f1-gone
  marker_inflight_text gone-mutant kill crates/store/src/lib.rs pigeon-store >"$(marker_path)"
  one mf_nextest m1 kill
  expect_rc 0
  expect_first_calls K
  expect_out 'in-flight marker of gone-mutant'
}

# A marker of another volume (either form) is refused with 81 after the tree check passed, before any ./dev call, and the
# marker stays.
case_a_marker_of_another_volume_is_refused_before_any_dev_call() {
  fx_new marker-volume
  marker_clean_text "$H_BEFORE" pigeon-target-ps-2 >"$(marker_path)"
  marker_refused 'a clean marker of another volume' 81 VOLUME-REFUSED
  marker_inflight_text m1 kill crates/store/src/lib.rs pigeon-store "$H_BEFORE" pigeon-target-ps-2 >"$(marker_path)"
  marker_refused 'an in-flight marker of another volume' 81 VOLUME-REFUSED
  expect_out 'same name'
}

# --- the parts of the library ----------------------------------------------------------------------

# The marker script is a part of the library: an emptied script is refused at load, with the part named.
case_part_check_refuses_an_empty_marker_part() {
  fx_new part-empty-marker
  part_lib_copy
  part_lib_load
  expect_rc 0
  : >"$FX/lib/group-mutants-marker.py"
  part_lib_expect_refused group-mutants-marker.py
}
# end of group-mutants-selftest-marker.sh
