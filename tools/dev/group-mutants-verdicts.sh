#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=bash
# The in-place group mutant runner: the verdict of a killer run (nextest and just logs).
# Sourced by tools/dev/group-mutants-lib.sh, which holds the state and the helpers every part uses
# (docs/dev.md, "Group-run mutants in place"). Bash 3.2 safe: the runner starts on the macOS host.

# gm_summary_status_lines <log> <status word>: the lines after the `Summary [` line that start
# with `<word> [` (nextest repeats the failing tests under the summary).
gm_summary_status_lines() {
  awk -v word="$2" '
    /^ *Summary \[/ { seen = 1; next }
    seen && $1 == word && substr($2, 1, 1) == "[" { print }
  ' "$1"
}

# gm_line_names <lines> <binary-id> <test>: 0 when one line ends with " <binary-id> <test>"
# (fixed text, no pattern built from a test name).
gm_line_names() {
  printf '%s\n' "$1" | awk -v want=" $2 $3" '
    { n = length($0); w = length(want); if (n >= w && substr($0, n - w + 1) == want) found = 1 }
    END { exit found ? 0 : 1 }
  '
}

# gm_classify_nextest <log> <rc> <kind> <killers: "binary<US>test" words>: prints
# KILLED, SURVIVED, TIMEOUT or ERROR and, for KILLED, the FAIL names on the next lines.
# KILLED: rc 100 and every named killer on a FAIL line (kind generated: at least one FAIL line).
# SURVIVED: rc 0. TIMEOUT: a killer, or for generated any test, timed out and none failed.
# Anything else is ERROR: a compile error (101), rc 100 with a named killer that did not fail,
# a signal, a docker or disk refusal. A log that holds the refusal of the node-spawning tests
# (`PIGEON_NODE_BIN is not set`) is ERROR first, whatever the exit code and the FAIL lines say:
# a row that runs its tests with the variable unset (no reader in its selection) must never get a
# kill from tests that failed only because they found no node, so a reader the derivation missed
# turns the run red instead of yielding a kill against the unmutated baseline node. The same
# function classifies the old logs of a resume, so a carried row is checked again.
gm_classify_nextest() {
  _gm_log=$1
  _gm_rc=$2
  _gm_kind=$3
  _gm_killers=$4
  if grep -qF 'PIGEON_NODE_BIN is not set' "$_gm_log" 2>/dev/null; then echo ERROR; return 0; fi
  case "$_gm_rc" in
    0) echo SURVIVED; return 0 ;;
    100) ;;
    *) echo ERROR; return 0 ;;
  esac
  _gm_fails=$(gm_summary_status_lines "$_gm_log" FAIL)
  _gm_timeouts=$(gm_summary_status_lines "$_gm_log" TIMEOUT)
  if [ "$_gm_kind" = generated ]; then
    if [ -n "$_gm_fails" ]; then echo KILLED; printf '%s\n' "$_gm_fails"; return 0; fi
    if [ -n "$_gm_timeouts" ]; then echo TIMEOUT; else echo ERROR; fi
    return 0
  fi
  _gm_ok=1
  _gm_timed_out=0
  _gm_names=''
  for _gm_word in $_gm_killers; do
    _gm_binary=${_gm_word%%$'\x1f'*}
    _gm_test=${_gm_word#*$'\x1f'}
    if gm_line_names "$_gm_fails" "$_gm_binary" "$_gm_test"; then
      _gm_names="$_gm_names$_gm_binary $_gm_test
"
    else
      _gm_ok=0
      if gm_line_names "$_gm_timeouts" "$_gm_binary" "$_gm_test"; then _gm_timed_out=1; fi
    fi
  done
  if [ "$_gm_ok" = 1 ]; then echo KILLED; printf '%s' "$_gm_names"; return 0; fi
  if [ "$_gm_timed_out" = 1 ]; then echo TIMEOUT; return 0; fi
  # A named killer that is neither failing nor timed out passed, or died of a signal or a leak,
  # while the run failed for another reason: no kill and no clean survive.
  echo ERROR
}

# gm_classify_just <log> <rc> <expect rc> <expect line>: KILLED when the recipe failed the way
# the mutant must make it fail (the exit code and a fixed line of its output), SURVIVED at rc 0,
# ERROR otherwise (a failure of another kind, or the right code without its line).
gm_classify_just() {
  if [ "$2" = 0 ]; then echo SURVIVED; return 0; fi
  if [ "$2" = "$3" ] && grep -qF -- "$4" "$1"; then echo KILLED; else echo ERROR; fi
}
# end of group-mutants-verdicts.sh
