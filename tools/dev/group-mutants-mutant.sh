#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=bash
# The in-place group mutant runner: one mutant: the disk check, the apply, the build evidence, the killer run, the revert.
# Sourced by tools/dev/group-mutants-lib.sh, which holds the state and the helpers every part uses
# (docs/dev.md, "Group-run mutants in place"). Bash 3.2 safe: the runner starts on the macOS host.


# The last disk reading, set by gm_free_disk_read: the free KiB, the `df -Pk` text it came from (the diagnostic
# log writes it again, so that log costs no extra read) and the floor in GiB it was compared with.
GM_LAST_FREE_KIB=''
GM_LAST_DF=''
GM_DISK_NEED=''
# The rows whose disk check has run (gm_disk_diag logs the first one and every 25th).
GM_DISK_ROWS=0

# gm_free_disk_read <exit code> <NAME> <extra GiB>: reads the free space on the disk of the group volume once and
# compares it with the guard floor (DEV_MIN_FREE_GB) plus the extra room. Returns 0 when there is enough and 1 when the
# free space is below it; sets GM_LAST_FREE_KIB, GM_LAST_DF and GM_DISK_NEED. Anything else (docker or ./dev fails, the
# df text cannot be read, the evaluation fails) is the named refusal at once: only "below the floor" can be waited out.
gm_free_disk_read() {
  _gm_dk_df=$(gm_dev_plain df -Pk /target 2>"$GM_WORK/df.err") ||
    gm_die "$1" "$2" "could not read the free disk space of $GM_VOLUME"
  GM_DISK_NEED=$((GM_MIN_FREE_GB + $3))
  _gm_dk_free=$(printf '%s\n' "$_gm_dk_df" | disk_guard_free_kib 2>>"$GM_WORK/df.err") ||
    gm_die "$1" "$2" "unreadable df output"
  GM_LAST_FREE_KIB=$_gm_dk_free
  GM_LAST_DF=$_gm_dk_df
  printf '%s\n' "$_gm_dk_df" | disk_guard_evaluate "$GM_DISK_NEED" "$GM_VOLUME" 2>"$GM_WORK/df.err"
  _gm_dk_rc=$?
  case "$_gm_dk_rc" in
    0) return 0 ;;
    1) return 1 ;;
    *) gm_die "$1" "$2" "unreadable df output" ;;
  esac
}

# gm_free_disk_check <exit code> <NAME> <extra GiB> <what follows>: the free space on the disk of the
# group volume is at least the guard floor (DEV_MIN_FREE_GB) plus the extra room, else the named
# refusal. Sets GM_LAST_FREE_KIB. The caller decides whether the volume must be idle too.
gm_free_disk_check() {
  gm_free_disk_read "$1" "$2" "$3" ||
    gm_die "$1" "$2" "free disk ${GM_LAST_FREE_KIB} KiB is below $GM_DISK_NEED GiB (DEV_MIN_FREE_GB $GM_MIN_FREE_GB + $3); $4"
}

# gm_disk_diag <label> [<df text>]: appends the `df -Pk` text (the one given, else the last reading) and `docker system df -v` to disk-diag.log in the run directory
# (under GM_OUTDIR, outside the worktree), so the growth of the tier and of the rows can be measured. Diagnostic only: it
# runs between rows, never while a mutant container runs, and a failure (no run directory, docker failing, nothing
# returned) is written into the file and changes no disk decision: the floor decision stays on df -Pk /target alone.
# Nothing leaves the machine.
gm_disk_diag() {
  [ -n "$GM_RUN_DIR" ] || return 0
  {
    printf '== %s %s\n' "$1" "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf '%s\n' "${2-$GM_LAST_DF}"
    "$GM_DOCKER" system df -v 2>&1 || echo "docker system df -v failed"
  } >>"$GM_RUN_DIR/disk-diag.log" 2>&1
  return 0
}

# gm_wait_pause <seconds>: the pause of the disk wait. In the background and waited for, so that a signal reaches the
# trap at once instead of after the sleep. The self-test replaces it.
gm_wait_pause() {
  sleep "$1" &
  wait $!
}

# gm_disk_wait: the free disk is below the floor plus the stop room before a patch. Waits (nothing is applied, the marker
# is not written, rewritten or removed) and reads the disk every GM_DISK_WAIT_POLL_SECONDS for at most
# GM_DISK_WAIT_CAP_SECONDS, one report line per read. Then, whether the disk rose or the cap came, the volume is checked
# idle again and the disk read and evaluated again: that one stops with DISK-STOP (exit 89) when the disk is still below
# the floor, and its reading is the one the apply follows. A df or docker failure inside the wait is DISK-STOP at once.
gm_disk_wait() {
  _gm_dw_waited=0
  gm_report "disk-wait-start free-kib $GM_LAST_FREE_KIB need-gib $GM_DISK_NEED"
  while [ "$_gm_dw_waited" -lt "$GM_DISK_WAIT_CAP_SECONDS" ]; do
    gm_wait_pause "$GM_DISK_WAIT_POLL_SECONDS"
    _gm_dw_waited=$((_gm_dw_waited + GM_DISK_WAIT_POLL_SECONDS))
    _gm_dw_ok=0
    gm_free_disk_read "$GM_EX_DISK_STOP" DISK-STOP "$GM_STOP_EXTRA_GB" && _gm_dw_ok=1
    gm_report "disk-wait free-kib $GM_LAST_FREE_KIB need-gib $GM_DISK_NEED waited-seconds $_gm_dw_waited"
    if [ "$_gm_dw_ok" = 1 ]; then break; fi
  done
  gm_volume_idle
  gm_free_disk_check "$GM_EX_DISK_STOP" DISK-STOP "$GM_STOP_EXTRA_GB" "the run stops before the next patch"
}

# gm_disk_check: the volume is still idle, and the free space on its disk stays at the guard floor
# plus 5 GiB; below it the run waits (gm_disk_wait) before it stops. Before every patch. The diagnostic (docker system
# df -v walks every volume and has no time limit) logs the reading taken before any wait, so the growth of the tier is not
# read too small, and the volume is checked idle once more after it: no docker call that can take long sits between the
# last idle check and the apply.
gm_disk_check() {
  gm_volume_idle
  _gm_dc_df=''
  gm_free_disk_read "$GM_EX_DISK_STOP" DISK-STOP "$GM_STOP_EXTRA_GB" || { _gm_dc_df=$GM_LAST_DF; gm_disk_wait; }
  [ -n "$_gm_dc_df" ] || _gm_dc_df=$GM_LAST_DF
  GM_DISK_ROWS=$((GM_DISK_ROWS + 1))
  _gm_dc_diag=0
  # The first reading after the card tier (the tier and the baselines come before it) and every 25th row.
  if [ "$GM_DISK_ROWS" = 1 ]; then gm_disk_diag tier-end "$_gm_dc_df"; _gm_dc_diag=1; fi
  if [ $((GM_DISK_ROWS % 25)) = 0 ]; then gm_disk_diag "row-$GM_DISK_ROWS" "$_gm_dc_df"; _gm_dc_diag=1; fi
  if [ "$_gm_dc_diag" = 1 ]; then gm_volume_idle; fi
}

# gm_start_disk_check: the same floor, plus GM_TIER_MARGIN_GB for the growth of the tier, before the card tier, so a run
# that would stop at its first patch is refused before 15 to 25 minutes of tier (the G-M13-3 r3 run passed its tier and
# stopped at 13 GiB). It never waits. It runs after the workspace sweep, which frees space when it removes workspace output (a
# kept volume frees nothing), and does not repeat the volume check of the preflight. The manifest always holds a mutant row (the parser refuses an empty run), so
# the check needs no condition. It also gives the first free-disk figure of the report and the first diagnostic reading.
gm_start_disk_check() {
  gm_free_disk_check "$GM_EX_DISK_REFUSED" DISK-REFUSED "$((GM_STOP_EXTRA_GB + GM_TIER_MARGIN_GB))" "refused before the card tier, which would end at the first patch"
  gm_report "free-kib-start $GM_LAST_FREE_KIB"
  gm_disk_diag tier-start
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
    # shellcheck disable=SC2153 # GM_M_FILTER is filled by gm_load_plan in group-mutants-lib.sh; GM_M_FILES is its neighbour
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

# --- the rebuild after the revert, once per block of rows ------------------------------------------------------
#
# After a row's revert the volume holds artifacts of the mutant until its packages are rebuilt from the reverted
# tree. A row normally proves that in its own build2 (`cargo test --no-run` again, `Compiling` line per patched
# package). A row may instead DEFER its build2 to the next row when the next row builds exactly the same selection
# and patches every file this row patched (gm_may_defer_build2): the next row's build1 then compiles those packages
# again from touched files, and it must show a `Compiling` line for every package of both rows, else the run stops
# (exit 93). The in-flight marker stays dirty throughout; only the green review removes it (gm_main). A deferred
# row goes into the resume record only after that proof (gm_defer_settle), so a stop inside a block reruns it.
# The last row never defers (no next row), so build2 always runs before `just ci-crate-review`.
GM_DEFER_FROM=''     # index of the row whose build2 is deferred and not yet proven, else empty
GM_DEFER_REQ=''      # the packages (one per line) of that row, to be added to the next build check
GM_DEFER_VERDICT=''  # the verdict of that row, for its record line
# shellcheck disable=SC2034 # read by gm_run_rows in group-mutants-run.sh
GM_BUILD2=run        # build2=run or build2=deferred-to-<id>, the field of the report line of the row

# gm_may_defer_build2 <index> <node flag of the row> <build rc of the row>: 0 only when EVERY term below holds,
# each its own test, else 1 (the row runs build2 as before). The terms read the plan arrays, which are fixed
# before the first patch, and the flags and the verdict of this row; nothing is read from a log. A missing or
# empty value fails closed. The next row is the adjacent index only, never one past a carried row.
gm_may_defer_build2() {
  _gm_dd_i=$1
  _gm_dd_n=$((_gm_dd_i + 1))
  # The row has a next row (the last row always rebuilds before the review).
  [ "$_gm_dd_n" -lt "${#GM_M_ID[@]}" ] || return 1
  # The next row runs: a row carried over by a resume builds nothing, so it could not prove this row's revert.
  [ "${GM_M_SKIP[$_gm_dd_n]}" = 0 ] || return 1
  # A recipe row builds nothing, so it can neither defer nor prove a deferral.
  [ "${GM_M_KIND[$_gm_dd_i]}" != just ] || return 1
  [ "${GM_M_KIND[$_gm_dd_n]}" != just ] || return 1
  # The same selection, byte for byte (not a package comparison): the same cargo invocation.
  [ -n "${GM_M_SELECT[$_gm_dd_i]}" ] || return 1
  [ "${GM_M_SELECT[$_gm_dd_i]}" = "${GM_M_SELECT[$_gm_dd_n]}" ] || return 1
  # Every file this row patched is a whole line of the next row's files (grep -F -x: no pattern, no substring).
  [ -n "${GM_M_FILES[$_gm_dd_i]}" ] || return 1
  while IFS= read -r _gm_dd_f; do
    [ -n "$_gm_dd_f" ] || continue
    grep -qxF -- "$_gm_dd_f" <<<"${GM_M_FILES[$_gm_dd_n]}" || return 1
  done <<EOF
${GM_M_FILES[$_gm_dd_i]}
EOF
  # The build and its Compiling proof held (a failed build or prebuild is no proof that the artifacts are sane).
  [ "$3" = 0 ] || return 1
  # Only a verdict of the tests: UNVIABLE, ERROR, TIMEOUT and NOT-REBUILT rebuild at once.
  case "$GM_VERDICT" in
    KILLED | SURVIVED) ;;
    *) return 1 ;;
  esac
  # No `*` requirement (a Cargo.lock patch has no package line to name), in this row or in the next.
  [ -n "${GM_M_REQUIRED[$_gm_dd_i]}" ] || return 1
  [ -n "${GM_M_REQUIRED[$_gm_dd_n]}" ] || return 1
  if grep -qxF '*' <<<"${GM_M_REQUIRED[$_gm_dd_i]}"; then return 1; fi
  if grep -qxF '*' <<<"${GM_M_REQUIRED[$_gm_dd_n]}"; then return 1; fi
  # A reader row keeps both node builds and build2, and no deferral goes into one: the flag of this row is the
  # decision of the prebuild gate (read before the patch), the flag of the next row its entry of the same array.
  [ "$2" = 0 ] || return 1
  [ "$(gm_row_node_flag "$_gm_dd_n")" = 0 ] || return 1
  return 0
}

# gm_required_with_deferred <index>: the packages a build of this row must show, one per line: its own and, while a
# deferral is pending, those of the deferred row too (sorted, each once).
gm_required_with_deferred() {
  if [ -z "$GM_DEFER_REQ" ]; then printf '%s' "${GM_M_REQUIRED[$1]}"; return 0; fi
  printf '%s\n%s\n' "${GM_M_REQUIRED[$1]}" "$GM_DEFER_REQ" | sort -u
}

# gm_defer_open <index>: the row defers its build2 to the next row; its revert is proven by that row's first
# build. Two rows never defer at once.
# shellcheck disable=SC2034 # GM_BUILD2 is read by gm_run_rows in group-mutants-run.sh
gm_defer_open() {
  if [ -n "$GM_DEFER_FROM" ]; then
    gm_die "$GM_EX_REVERT_NOT_REBUILT" REVERT-NOT-REBUILT "${GM_M_ID[$1]}: a deferral from ${GM_M_ID[$GM_DEFER_FROM]} is still unproven: the volume may hold its mutant (marker stays, no review)"
  fi
  GM_DEFER_FROM=$1
  GM_DEFER_VERDICT=$GM_VERDICT
  GM_DEFER_REQ=${GM_M_REQUIRED[$1]}
  GM_BUILD2=deferred-to-${GM_M_ID[$(($1 + 1))]}
}

# gm_defer_settle: the pending deferral is proven (a build that showed the Compiling line of every package of both
# rows, and whose tree is the next row's); its row is recorded now, with its own verdict, never earlier. Does
# nothing when none is pending.
gm_defer_settle() {
  [ -n "$GM_DEFER_FROM" ] || return 0
  _gm_defer_now=$GM_VERDICT
  GM_VERDICT=$GM_DEFER_VERDICT
  gm_record_row "$GM_DEFER_FROM"
  GM_VERDICT=$_gm_defer_now
  GM_DEFER_FROM=''
  GM_DEFER_REQ=''
  GM_DEFER_VERDICT=''
}

# gm_defer_assert_none <where>: no deferral may be pending here (a carried row, the end of the rows): its revert would
# never be proven. The run stops as for any rebuild that is missing (exit 93, marker stays, no review).
gm_defer_assert_none() {
  if [ -n "$GM_DEFER_FROM" ]; then
    gm_die "$GM_EX_REVERT_NOT_REBUILT" REVERT-NOT-REBUILT "${GM_M_ID[$GM_DEFER_FROM]}: its rebuild after the revert was deferred and no build proved it ($1): the volume may hold the mutant (marker stays, no review)"
  fi
}

# gm_defer_after_build1 <index> <build1 rc>: the first build of a row while a deferral is pending is the proof of
# the deferred row. rc 0 (every package of both rows shows its Compiling line, gm_build_check): proven, the deferred
# row is recorded. rc 2 (a Compiling line is missing): the volume may link an unrebuilt artifact, so this verdict
# would be false; the run stops now (exit 93, the EXIT trap reverts this row's patch, the marker stays, no killer
# runs, no review). rc 1 or 3 (the build failed): no proof here, the row's build2 runs (the row cannot defer) and
# checks the same packages. A row that builds nothing (kind just) never proves anything. The report names the
# packages that were checked.
gm_defer_after_build1() {
  [ -n "$GM_DEFER_FROM" ] || return 0
  _gm_defer_id=${GM_M_ID[$1]}
  _gm_defer_from_id=${GM_M_ID[$GM_DEFER_FROM]}
  if [ "${GM_M_KIND[$1]}" = just ]; then
    gm_report "mutant $_gm_defer_id card ${GM_M_CARD[$1]} kind ${GM_M_KIND[$1]} NOT-REBUILT free-kib-before $GM_LAST_FREE_KIB deferral-from-$_gm_defer_from_id-reached-a-row-that-builds-nothing"
    gm_die "$GM_EX_REVERT_NOT_REBUILT" REVERT-NOT-REBUILT "$_gm_defer_id: a deferral from $_gm_defer_from_id reached a row that builds nothing (marker stays, no review)"
  fi
  case "$2" in
    0)
      gm_report "  $_gm_defer_id build1 after deferral from $_gm_defer_from_id checked: $(gm_required_with_deferred "$1" | tr '\n' ' ' | sed 's/ $//')"
      gm_defer_settle
      ;;
    2)
      gm_report "mutant $_gm_defer_id card ${GM_M_CARD[$1]} kind ${GM_M_KIND[$1]} NOT-REBUILT free-kib-before $GM_LAST_FREE_KIB build1-after-deferral-from-$_gm_defer_from_id-lacks-a-compiling-line"
      gm_die "$GM_EX_REVERT_NOT_REBUILT" REVERT-NOT-REBUILT "$_gm_defer_id: build1 shows no Compiling line for every package of $_gm_defer_from_id and $_gm_defer_id ($(gm_required_with_deferred "$1" | tr '\n' ' ' | sed 's/ $//')): the artifacts of $_gm_defer_from_id were not rebuilt after its revert (marker stays, no review)"
      ;;
    *)
      gm_report "  $_gm_defer_id build1 after deferral from $_gm_defer_from_id rc $2: proof moves to build2"
      ;;
  esac
}

# gm_build_check <index> <step name>: `cargo test --no-run` of the selection on the current tree
# into its own log; 0 = built and every patched package shows its Compiling line, 1 = cargo could
# not compile it (rc 101 and its own message), 2 = built without the Compiling evidence, 3 = any
# other failure. While a deferral is pending the packages of the deferred row are required too.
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
  gm_check_compiling "$_gm_dir/$2.log" "$(gm_required_with_deferred "$_gm_i")" || return 2
  return 0
}

# gm_one_mutant <index>: the steps of the holder, section 3.3 item 5, with the two visibility checks. Sets GM_VERDICT
# and GM_FAILS (and GM_BUILD2, the rebuild field of the report line). A refusal inside exits the run with its named
# code. The prebuilt node is built twice, after the patch and after the revert, or not at all: one value
# (gm_row_node_flag, read once before the patch) decides both, so no path builds the mutated node without building
# it again from the reverted tree. The build after the revert (build2) runs unless gm_may_defer_build2 hands it to
# the next row.
# shellcheck disable=SC2034 # the verdict, the failing names and the applied patch are read by gm_main and gm_apply
gm_one_mutant() {
  _gm_i=$1
  _gm_id=${GM_M_ID[$_gm_i]}
  mkdir -p "$GM_RUN_DIR/$_gm_id" || gm_write_failed "$_gm_id: the folder of the row could not be created in $GM_RUN_DIR"
  GM_VERDICT=ERROR
  GM_FAILS=''
  GM_REVERT_BAD=0
  GM_BUILD2=run
  _gm_node=$(gm_row_node_flag "$_gm_i")
  gm_disk_check
  gm_verify_tree "before $_gm_id"
  cp "$GM_WORK/snap-now" "$GM_WORK/snap-before"
  GM_APPLIED_PATCH=${GM_M_PATCH[$_gm_i]}
  GM_APPLIED_FILES=${GM_M_FILES[$_gm_i]}
  gm_marker_write inflight "$_gm_i" || gm_die "$GM_EX_PATCH_REFUSED" PATCH-REFUSED "$_gm_id: the in-flight marker could not be written (a field outside its charset, or the marker or its temp file is a link or a folder): nothing was applied"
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
  gm_defer_after_build1 "$_gm_i" "$_gm_built"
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
  if [ "${GM_M_KIND[$_gm_i]}" != just ] && gm_may_defer_build2 "$_gm_i" "$_gm_node" "$_gm_built"; then
    # The next row proves this revert in its first build (see the section above); the checks of this row stay.
    gm_defer_open "$_gm_i"
  elif [ "${GM_M_KIND[$_gm_i]}" != just ]; then
    # Without both rebuilds the volume may still hold the mutant's artifacts: the run stops. The node build is the
    # one of the gate above; the build of the selection after the revert runs for every row that does not defer.
    if [ "$_gm_node" = 1 ] && ! gm_dev_mutant just node-prebuild >"$GM_RUN_DIR/$_gm_id/prebuild2.log" 2>&1; then
      GM_VERDICT=NOT-REBUILT
      GM_REVERT_BAD=1
    fi
    if ! gm_build_check "$_gm_i" build2; then
      GM_VERDICT=NOT-REBUILT
      GM_REVERT_BAD=1
    fi
    # A pending deferral of an earlier row is proven by this build too (it checked the packages of both rows).
    if [ "$GM_REVERT_BAD" = 0 ]; then gm_defer_settle; fi
  fi
  gm_verify_tree "after the revert of $_gm_id"
}
# end of group-mutants-mutant.sh
