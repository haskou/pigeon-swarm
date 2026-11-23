# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# The canary scan that F01, the skeleton flow and the CLI flows F04 to F09 share
# (cards PS-1493 and PS-1507; one implementation per rule): the check of one place, the
# control that the scan finds a planted copy, and the copy of one run's output
# into the directories the scan reads. Functions only, sourced by the flow's
# `flow.sh` before its `scan.sh`, after canary.sh. A flow keeps what is its own:
# which secrets it plants, which place gets which patterns, and which run goes to
# which directory. POSIX sh only.
#
# Needs `pass`, `fail`, the functions of canary.sh and F01_DIR (the artifacts
# directory) and F01_TMP (the scratch directory the scan reads). Two variables
# say how a flow scans; every flow sets both at the top of its scan entry, so a
# value left by another flow of the same process never applies:
#   SCAN_RAW_PATTERNS  a raw patterns file of canary.sh: every place is scanned
#                      by canary_scan_all (the text forms and the raw bytes), so
#                      a missing or empty file is a failed check. Empty: the
#                      text scan alone (canary_scan).
#   SCAN_EXTRA         the name of a function called with the paths of a place
#                      after a clean text scan and returning the exit codes of
#                      canary_scan (0 clean, 1 hit, 2 nothing proven). Empty:
#                      none. Controls never call it.

# scan_place <label> <name> <patterns file> <path>...: no pattern is in any path;
# a hit, and a scan that proved nothing, is a failed check. <label> names the flow
# in the verdict and <name> the result files, so it is a word.
scan_place() {
  spl_label=$1; spl_name=$2; spl_patterns=$3; shift 3
  spl_rc=0
  if [ -n "${SCAN_RAW_PATTERNS:-}" ]; then
    canary_scan_all "$spl_patterns" "$SCAN_RAW_PATTERNS" "$@" >"$F01_DIR/scan-$spl_name.txt" 2>"$F01_DIR/scan-$spl_name.err" || spl_rc=$?
  else
    canary_scan "$spl_patterns" "$@" >"$F01_DIR/scan-$spl_name.txt" 2>"$F01_DIR/scan-$spl_name.err" || spl_rc=$?
  fi
  if [ "$spl_rc" -eq 0 ] && [ -n "${SCAN_EXTRA:-}" ]; then
    "$SCAN_EXTRA" "$@" >>"$F01_DIR/scan-$spl_name.txt" 2>>"$F01_DIR/scan-$spl_name.err" || spl_rc=$?
  fi
  if [ "$spl_rc" -eq 0 ]; then pass "$spl_label canary: no secret in $spl_name"
  else cat "$F01_DIR/scan-$spl_name.txt" "$F01_DIR/scan-$spl_name.err" >&2; fail "$spl_label canary: scan of $spl_name returned $spl_rc (1 = a secret was found in the files above)"; fi
}

# scan_control <label> <name> <patterns file> <path>: the scan must find what was
# planted in <path> (exit 1); any other exit is a failed check, because a scan that
# finds nothing in a planted copy proves nothing. It scans as scan_place does
# (SCAN_RAW_PATTERNS), without SCAN_EXTRA.
scan_control() {
  scl_label=$1; scl_name=$2; scl_patterns=$3; scl_path=$4
  scl_rc=0
  if [ -n "${SCAN_RAW_PATTERNS:-}" ]; then
    canary_scan_all "$scl_patterns" "$SCAN_RAW_PATTERNS" "$scl_path" >"$F01_DIR/control-$scl_name.txt" 2>&1 || scl_rc=$?
  else
    canary_scan "$scl_patterns" "$scl_path" >"$F01_DIR/control-$scl_name.txt" 2>&1 || scl_rc=$?
  fi
  if [ "$scl_rc" -eq 1 ]; then pass "$scl_label canary control: the scan finds a planted secret in $scl_name"
  else fail "$scl_label canary control: the scan returned $scl_rc for a planted secret in $scl_name (expected 1): it cannot be trusted"; fi
}

# collect_run_output <run> <stdout place> <stderr place> [docker]: copies the
# standard output and error of the run <run> (a directory under $F01_DIR) into
# $F01_TMP/<stdout place>/ and $F01_TMP/<stderr place>/, so the scan reads plain
# files, one kind of place each. With `docker`, the `docker logs` of the run's CLI
# container (docker.stdout, docker.stderr) go along. A missing file returns 1: a
# clean scan of a place that lacks a run would prove nothing.
collect_run_output() {
  cro_run=$1; cro_out=$2; cro_err=$3; cro_docker=${4:-}
  mkdir -p "$F01_TMP/$cro_out" "$F01_TMP/$cro_err" || return 1
  cp "$F01_DIR/$cro_run/stdout" "$F01_TMP/$cro_out/$cro_run.stdout" || return 1
  cp "$F01_DIR/$cro_run/stderr" "$F01_TMP/$cro_err/$cro_run.stderr" || return 1
  if [ "$cro_docker" = docker ]; then
    cp "$F01_DIR/$cro_run/docker.stdout" "$F01_TMP/$cro_out/$cro_run.docker.stdout" || return 1
    cp "$F01_DIR/$cro_run/docker.stderr" "$F01_TMP/$cro_err/$cro_run.docker.stderr" || return 1
  fi
}
