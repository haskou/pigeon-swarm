# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F08a: the canary scan (PS-026, PS-692). Functions only, sourced by flow.sh
# after e2e/harness/flow_scan.sh (scan_place, scan_control, collect_run_output). The seed
# of the account (in every form of f01_seed_forms, the grid lines included), the
# seed with the typo and the profile password must be in none
# of the node's disk and logs, the CLI's standard output and error, the profile
# files and the captured traffic. Unlike F01, where every run's standard output is
# scanned for the password only because `create-identity` shows its seed by
# design, here the seed is also absent from the standard output of every run but
# the creation. A control plants a copy of the seed in each kind of place first,
# and the scan must find it (exit 1): a scan that finds nothing there proves
# nothing.

# f08_collect_run_output: copies the standard output and error of every run to
# one directory each, so the scan reads them as plain files. The creation run's
# standard output shows the seed by design and goes to its own directory.
f08_collect_run_output() {
  mkdir -p "$F01_TMP/cli-stdout" "$F01_TMP/cli-stderr" "$F01_TMP/create-stdout"
  collect_run_output run-create create-stdout cli-stderr docker || die "F08: cannot collect the output of run-create (reason above)"
  for cr8_run in $F08_RUNS; do
    collect_run_output "$cr8_run" cli-stdout cli-stderr || die "F08: cannot collect the output of $cr8_run (reason above)"
  done
}

# f08_scan: the whole scan, after f08_run.
f08_scan() {
  # shellcheck disable=SC2034 # read by flow_scan.sh
  SCAN_RAW_PATTERNS=""
  # shellcheck disable=SC2034 # read by flow_scan.sh
  SCAN_EXTRA=""
  f01_enabled || return 0
  if [ -z "$F01_TMP" ]; then return 0; fi
  if [ -z "$F01_SEED_ONE" ] || [ -z "$F08_TYPO_SEED" ]; then
    fail "F08 canary: the seed could not be read from standard output, nothing to scan for"
    return 0
  fi
  # Every form of the account's seed as the creation showed it
  # (f01_seed_forms): the 80 characters with the check letters, the groups with
  # their dashes, the 64 characters, in groups of four, and the grid lines.
  s8_forms=$(f01_seed_forms "$(cat "$F01_DIR/run-create/stdout")") || s8_forms=""
  if [ -z "$s8_forms" ]; then
    fail "F08 canary: the forms of the seed could not be read from standard output, nothing to scan for"
    return 0
  fi
  canary_patterns_file "$F01_TMP/patterns" "$F08_TYPO_SEED" "$(f01_spaced_seed "$F08_TYPO_SEED")" "$F01_PASSWORD" \
    || die "F08: cannot build the canary patterns (reason above)"
  f01_form_patterns "$F01_TMP/patterns" "$s8_forms" || die "F08: cannot build the seed patterns (reason above)"
  canary_patterns_file "$F01_TMP/password-patterns" "$F01_PASSWORD" \
    || die "F08: cannot build the password patterns (reason above)"
  f08_collect_run_output

  # The control: a planted copy in every kind of place the scan reads.
  mkdir -p "$F01_TMP/control/stdout" "$F01_TMP/control/stderr" "$F01_TMP/control/logs" "$F01_TMP/control/password"
  printf 'account-id x\ndevice-id 2 %s\n' "$F01_SEED_ONE" >"$F01_TMP/control/stdout/leaky.stdout"
  printf 'log line %s\n' "$(f01_spaced_seed "$F01_SEED_ONE")" >"$F01_TMP/control/stderr/leaky.stderr"
  printf 'log line %s\n' "$F08_TYPO_SEED" >"$F01_TMP/control/logs/leaky.log"
  printf 'log line %s\n' "$F01_PASSWORD" >"$F01_TMP/control/password/leaky.log"
  scan_control F08 stdout "$F01_TMP/patterns" "$F01_TMP/control/stdout"
  scan_control F08 stderr "$F01_TMP/patterns" "$F01_TMP/control/stderr"
  scan_control F08 log-typo-seed "$F01_TMP/patterns" "$F01_TMP/control/logs"
  scan_control F08 log-password "$F01_TMP/password-patterns" "$F01_TMP/control/password"
  # Every form of the seed alone: form n is line n of f01_seed_forms.
  f01_plant_forms "$F01_TMP/control/seed-forms" "$s8_forms" || die "F08: cannot plant the seed forms (reason above)"
  for s8_place in "$F01_TMP/control/seed-forms"/form-*; do
    scan_control F08 "seed-${s8_place##*/}" "$F01_TMP/patterns" "$s8_place"
  done
  if f01_plant_profile_copy "$F01_DIR/disk/profile" "$F01_TMP/control/profile" recovered.db "$F01_SEED_ONE" 2>"$F01_DIR/control-profile-copy.err"; then
    scan_control F08 profile-copy "$F01_TMP/patterns" "$F01_TMP/control/profile"
  else
    cat "$F01_DIR/control-profile-copy.err" >&2
    fail "F08 canary control: cannot make a profile copy for the planted seed (reason above)"
  fi
  if [ -n "$F01_PCAP" ]; then
    mkdir -p "$F01_TMP/control/traffic"
    cat "$F01_PCAP" >"$F01_TMP/control/traffic/capture.pcap"
    printf '%s' "$F01_SEED_ONE" >>"$F01_TMP/control/traffic/capture.pcap"
    scan_control F08 capture-copy "$F01_TMP/patterns" "$F01_TMP/control/traffic"
  else
    fail "F08 canary control: there is no valid capture to plant a seed in (see the capture checks above)"
  fi

  # The scan. The creation shows its seed on standard output by design: only the
  # password is looked for there.
  scan_place F08 create-stdout "$F01_TMP/password-patterns" "$F01_TMP/create-stdout"
  scan_place F08 cli-stdout "$F01_TMP/patterns" "$F01_TMP/cli-stdout"
  scan_place F08 cli-stderr "$F01_TMP/patterns" "$F01_TMP/cli-stderr"
  mkdir -p "$F01_TMP/node-logs"
  cp "$F01_DIR/node.stdout" "$F01_DIR/node.stderr" "$F01_TMP/node-logs/"
  scan_place F08 node-logs "$F01_TMP/patterns" "$F01_TMP/node-logs"
  scan_place F08 profile-files "$F01_TMP/patterns" "$F01_DIR/disk/profile"
  scan_place F08 node-disk "$F01_TMP/patterns" "$F01_DIR/disk/node"
  if [ -n "$F01_PCAP" ]; then
    scan_place F08 traffic "$F01_TMP/patterns" "$F01_PCAP"
  else
    fail "F08 canary: no valid capture, the traffic was not scanned"
  fi
}
