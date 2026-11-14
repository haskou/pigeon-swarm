# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flows F04 and F05: the canary scan (card PS-023, user decision 2026-11-03, finding
# F7: the F01 scan pattern, so a password or factor leak to a log or to disk fails
# the flows). Functions only, sourced by the flow.sh of both. The secrets are in
# none of the node's disk and logs, the CLI's standard output and error, the profile
# files and the captured traffic, after a control that finds a planted copy of each
# kind of place; the seed is on the creation run's standard output by design, so
# that place is scanned for the passwords and the T1 value only. F04 also scans for
# the T1 value, read through the oracle: its 32 raw bytes, found by a binary-safe
# search of every file (NUL and newline included), and its other spellings (holder S6).
#
# Needs `pass`, `fail`, `die`, the functions of e2e/harness/canary.sh and of F01,
# and F01_DIR, F01_TMP, F01_PCAP, F04_SEEDS (the seeds the creation runs showed, spaces between),
# F04_SHOWN_RUNS (the runs that showed them),
# F01_PASSWORD, F04_NEW_PASSWORD and F04_ITEM_VALUE (empty for F05).

# f04_scan_place <label> <name> <patterns file> <path>...: a hit is a failed
# check, and so is a scan that cannot run. Where there is a T1 value, its raw bytes
# are searched in every file too.
f04_scan_place() {
  sp4_label=$1; sp4_name=$2; sp4_patterns=$3; shift 3
  sp4_rc=0
  canary_scan "$sp4_patterns" "$@" >"$F01_DIR/scan-$sp4_name.txt" 2>"$F01_DIR/scan-$sp4_name.err" || sp4_rc=$?
  if [ "$sp4_rc" -eq 0 ] && [ -n "$F04_ITEM_VALUE" ]; then
    f04_raw_scan "$F04_ITEM_VALUE" "$@" >>"$F01_DIR/scan-$sp4_name.txt" 2>>"$F01_DIR/scan-$sp4_name.err" || sp4_rc=$?
  fi
  if [ "$sp4_rc" -eq 0 ]; then pass "$sp4_label canary: no secret in $sp4_name"
  else cat "$F01_DIR/scan-$sp4_name.txt" "$F01_DIR/scan-$sp4_name.err" >&2; fail "$sp4_label canary: scan of $sp4_name returned $sp4_rc (1 = a secret was found in the files above)"; fi
}

# f04_scan_control <label> <name> <patterns file> <path>: the scan must find what
# was planted in <path> (exit 1).
f04_scan_control() {
  sc4_label=$1; sc4_name=$2; sc4_patterns=$3; sc4_path=$4
  sc4_rc=0
  canary_scan "$sc4_patterns" "$sc4_path" >"$F01_DIR/control-$sc4_name.txt" 2>&1 || sc4_rc=$?
  if [ "$sc4_rc" -eq 1 ]; then pass "$sc4_label canary control: the scan finds a planted secret in $sc4_name"
  else fail "$sc4_label canary control: the scan returned $sc4_rc for a planted secret in $sc4_name (expected 1): it cannot be trusted"; fi
}

# f04_raw_control <label>: the raw scan must find the 32 raw bytes of the T1 value
# planted inside other bytes, and must not find a different value.
f04_raw_control() {
  rc4_label=$1
  mkdir -p "$F01_TMP/control/raw" "$F01_TMP/control/raw-near"
  { printf 'core dump\n\000\000'; f04_raw_bytes "$F04_ITEM_VALUE"; printf '\000tail\n'; } >"$F01_TMP/control/raw/leaky.bin" \
    || { fail "$rc4_label canary control: cannot plant the raw T1 value"; return 0; }
  rc4_rc=0
  f04_raw_scan "$F04_ITEM_VALUE" "$F01_TMP/control/raw" >"$F01_DIR/control-raw-value.txt" 2>&1 || rc4_rc=$?
  if [ "$rc4_rc" -eq 1 ]; then pass "$rc4_label canary control: the raw scan finds the planted raw bytes of the T1 value"
  else fail "$rc4_label canary control: the raw scan returned $rc4_rc for the planted raw T1 value (expected 1): it cannot be trusted"; fi
  rc4_near=$(f04_other_value "$F04_ITEM_VALUE") || { fail "$rc4_label canary control: cannot build a near value"; return 0; }
  f04_raw_bytes "$rc4_near" >"$F01_TMP/control/raw-near/near.bin" || { fail "$rc4_label canary control: cannot plant a near value"; return 0; }
  rc4_rc=0
  f04_raw_scan "$F04_ITEM_VALUE" "$F01_TMP/control/raw-near" >"$F01_DIR/control-raw-near.txt" 2>&1 || rc4_rc=$?
  if [ "$rc4_rc" -eq 0 ]; then pass "$rc4_label canary control: the raw scan does not find another value"
  else fail "$rc4_label canary control: the raw scan returned $rc4_rc for another value (expected 0): it matches too much"; fi
}

# f04_collect_run_output: copies the standard output and error of every run to
# one directory each. The runs that show the seed by design go to their own.
f04_collect_run_output() {
  mkdir -p "$F01_TMP/cli-stdout" "$F01_TMP/cli-stderr" "$F01_TMP/seed-stdout"
  for cr4_run in $F04_RUNS; do
    case "$F04_SEED_RUNS" in
      *" $cr4_run "*)
        cp "$F01_DIR/$cr4_run/stdout" "$F01_TMP/seed-stdout/$cr4_run.stdout"
        cp "$F01_DIR/$cr4_run/docker.stdout" "$F01_TMP/seed-stdout/$cr4_run.docker.stdout"
        ;;
      *)
        cp "$F01_DIR/$cr4_run/stdout" "$F01_TMP/cli-stdout/$cr4_run.stdout"
        cp "$F01_DIR/$cr4_run/docker.stdout" "$F01_TMP/cli-stdout/$cr4_run.docker.stdout"
        ;;
    esac
    cp "$F01_DIR/$cr4_run/stderr" "$F01_TMP/cli-stderr/$cr4_run.stderr"
    cp "$F01_DIR/$cr4_run/docker.stderr" "$F01_TMP/cli-stderr/$cr4_run.docker.stderr"
  done
}

# f04_secret_patterns: writes the pattern files of
# the scan to $F01_TMP: `patterns` (seed forms, passwords, T1 value) and
# `secret-patterns` (passwords and T1 value, for the places that show the seed by
# design). The raw bytes of the T1 value are not in them: f04_raw_scan looks for those.
f04_secret_patterns() {
  canary_patterns_file "$F01_TMP/secret-patterns" "$F01_PASSWORD" ${F04_NEW_PASSWORD:+"$F04_NEW_PASSWORD"} \
    || die "F04: cannot build the password patterns (reason above)"
  if [ -n "$F04_ITEM_VALUE" ]; then
    canary_patterns_file "$F01_TMP/value-patterns" "$F04_ITEM_VALUE" || die "F04: cannot build the T1 value patterns (reason above)"
    cat "$F01_TMP/value-patterns" >>"$F01_TMP/secret-patterns"
  fi
  cp "$F01_TMP/secret-patterns" "$F01_TMP/patterns"
  # Every form of each shown seed (f01_seed_forms): the 80 characters with the
  # check letters, the groups with their dashes, the 64 characters, in groups
  # of four, and the lines of the grid as the CLI printed them.
  for sp4_run in $F04_SHOWN_RUNS; do
    sp4_forms=$(f01_seed_forms "$(cat "$F01_DIR/$sp4_run/stdout")") \
      || die "F04: the seed forms of $sp4_run cannot be read from its standard output"
    f01_form_patterns "$F01_TMP/patterns" "$sp4_forms" || die "F04: cannot build the seed patterns (reason above)"
  done
}

# f04_forms_control <label>: every form of the first shown seed, planted alone
# (f01_plant_forms), must be found by the scan; form n is line n of
# f01_seed_forms, the grid lines included.
f04_forms_control() {
  fo4_label=$1
  fo4_run=${F04_SHOWN_RUNS# }
  fo4_run=${fo4_run%% *}
  if [ -z "$fo4_run" ]; then
    fail "$fo4_label canary control: no shown seed to plant its forms"
    return 0
  fi
  fo4_forms=$(f01_seed_forms "$(cat "$F01_DIR/$fo4_run/stdout")") \
    || die "F04: the seed forms of $fo4_run cannot be read from its standard output"
  f01_plant_forms "$F01_TMP/control/seed-forms" "$fo4_forms" || die "F04: cannot plant the seed forms (reason above)"
  for fo4_place in "$F01_TMP/control/seed-forms"/form-*; do
    f04_scan_control "$fo4_label" "seed-${fo4_place##*/}" "$F01_TMP/patterns" "$fo4_place"
  done
}

# f04_plant_controls <label> <profile file>: plants a copy of a secret in every kind
# of place the scan reads, and the scan of each must find it.
f04_plant_controls() {
  pc4_label=$1; pc4_profile=$2
  mkdir -p "$F01_TMP/control/stdout" "$F01_TMP/control/stderr" "$F01_TMP/control/logs" "$F01_TMP/control/password"
  printf 'account-id x\nleak %s\n' "$F01_PASSWORD" >"$F01_TMP/control/stdout/leaky.stdout"
  printf 'log line %s\n' "$F01_PASSWORD" >"$F01_TMP/control/password/leaky.log"
  if [ -n "$F04_NEW_PASSWORD" ]; then printf 'log line %s\n' "$F04_NEW_PASSWORD" >"$F01_TMP/control/stderr/leaky.stderr"; else printf 'log line %s\n' "$F01_PASSWORD" >"$F01_TMP/control/stderr/leaky.stderr"; fi
  if [ -n "$F04_ITEM_VALUE" ]; then
    printf 'log line %s\n' "$F04_ITEM_VALUE" >"$F01_TMP/control/logs/leaky.log"
    printf '%s' "$F04_ITEM_VALUE" | tr 'a-f' 'A-F' >"$F01_TMP/control/logs/leaky-upper.log"
  else
    printf 'log line %s\n' "$F01_PASSWORD" >"$F01_TMP/control/logs/leaky.log"
  fi
  f04_scan_control "$pc4_label" stdout "$F01_TMP/secret-patterns" "$F01_TMP/control/stdout"
  f04_scan_control "$pc4_label" stderr "$F01_TMP/secret-patterns" "$F01_TMP/control/stderr"
  f04_scan_control "$pc4_label" logs "$F01_TMP/secret-patterns" "$F01_TMP/control/logs"
  f04_scan_control "$pc4_label" password "$F01_TMP/secret-patterns" "$F01_TMP/control/password"
  pc4_seed=${F04_SEEDS# }
  pc4_seed=${pc4_seed%% *}
  if [ -n "$pc4_seed" ]; then
    printf 'log line %s\n' "$(f01_spaced_seed "$pc4_seed")" >"$F01_TMP/control/logs/leaky-seed.log"
    f04_scan_control "$pc4_label" seed-in-logs "$F01_TMP/patterns" "$F01_TMP/control/logs/leaky-seed.log"
  fi
  f04_forms_control "$pc4_label"
  # The raw bytes of the T1 value, as a store dump or a core would hold them: all
  # 32, whatever they are, so the control runs for every value.
  if [ -n "$F04_ITEM_VALUE" ]; then f04_raw_control "$pc4_label"; fi
  if f01_plant_profile_copy "$F01_DIR/disk-profile" "$F01_TMP/control/profile" "$pc4_profile" "${F04_ITEM_VALUE:-$F01_PASSWORD}" 2>"$F01_DIR/control-profile-copy.err"; then
    f04_scan_control "$pc4_label" profile-copy "$F01_TMP/secret-patterns" "$F01_TMP/control/profile"
  else
    cat "$F01_DIR/control-profile-copy.err" >&2
    fail "$pc4_label canary control: cannot make a profile copy for the planted secret (reason above)"
  fi
  if [ -n "$F01_PCAP" ]; then
    mkdir -p "$F01_TMP/control/traffic"
    cat "$F01_PCAP" >"$F01_TMP/control/traffic/capture.pcap"
    printf '%s' "${F04_ITEM_VALUE:-$F01_PASSWORD}" >>"$F01_TMP/control/traffic/capture.pcap"
    f04_scan_control "$pc4_label" capture-copy "$F01_TMP/secret-patterns" "$F01_TMP/control/traffic"
  else
    fail "$pc4_label canary control: there is no valid capture to plant a secret in (see the capture checks above)"
  fi
}

# f04_scan <label> <profile file>: the whole scan, after the run. <profile file> is
# a profile of the volume the plant control copies (its two files must be there).
f04_scan() {
  s4_label=$1; s4_profile=$2
  f01_enabled || return 0
  if [ -z "$F01_TMP" ]; then return 0; fi
  if [ -z "$F04_SEEDS" ]; then
    fail "$s4_label canary: no seed could be read from standard output, nothing to scan for"
    return 0
  fi
  if [ "$s4_label" = F04 ] && [ -z "$F04_ITEM_VALUE" ]; then
    fail "$s4_label canary: the T1 value was not read through the oracle, nothing to scan for"
    return 0
  fi
  f04_secret_patterns
  log "$s4_label: the scan looks for the raw bytes of the T1 value and for its other spellings"
  f04_collect_run_output
  mkdir -p "$F01_TMP/node-logs"
  cp "$F01_DIR/node.stdout" "$F01_DIR/node.stderr" "$F01_TMP/node-logs/"
  # The profile volume as it ends, for the scan and for the plant control.
  if ! f04_collect disk-profile; then return 0; fi
  if ck_profile_files_ok "$F01_DIR/disk-profile" "$s4_profile"; then
    pass "$s4_label canary: the profile files are collected and scanned with the disk"
  else
    fail "$s4_label canary: the collected profile lacks $s4_profile or $s4_profile.rootkey (a clean scan of it would prove nothing)"
  fi

  f04_plant_controls "$s4_label" "$s4_profile"

  f04_scan_place "$s4_label" seed-stdout "$F01_TMP/secret-patterns" "$F01_TMP/seed-stdout"
  f04_scan_place "$s4_label" cli-stdout "$F01_TMP/patterns" "$F01_TMP/cli-stdout"
  f04_scan_place "$s4_label" cli-stderr "$F01_TMP/patterns" "$F01_TMP/cli-stderr"
  f04_scan_place "$s4_label" node-logs "$F01_TMP/patterns" "$F01_TMP/node-logs"
  f04_scan_place "$s4_label" profile-files "$F01_TMP/patterns" "$F01_DIR/disk-profile"
  f04_scan_place "$s4_label" node-disk "$F01_TMP/patterns" "$F01_DIR/disk/node"
  if [ -n "$F01_PCAP" ]; then
    f04_scan_place "$s4_label" traffic "$F01_TMP/patterns" "$F01_PCAP"
  else
    fail "$s4_label canary: no valid capture, the traffic was not scanned"
  fi
}
