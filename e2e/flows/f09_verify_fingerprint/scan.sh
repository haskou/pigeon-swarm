# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F09: the canary scan (E5; PS-027, PS-1243). Functions only, sourced by
# flow.sh after e2e/harness/flow_scan.sh (scan_place, scan_control,
# collect_run_output). The three seeds (every form of f01_seed_forms), the three passwords
# and every message the flow sent must be in none of: the standard output and
# error of every cli and tool run, the logs of every container, the saved
# `docker inspect` (Args and Env) of every cli and tool container, the logs and
# the disk of both nodes, the profile files, the shared card volume and the
# captured traffic. The seed is on the standard output of the creation by design,
# so only the passwords are looked for there. The safety numbers the flow learned
# (spaced and bare) must be in no standard error, no log and no standard output
# but that of `add-contact`, which prints it by design. A control plants a copy in
# each kind of place first, and the scan must find it (exit 1): a scan that finds
# nothing there proves nothing.

# f09_collect_run_output: copies the streams, the logs and the saved inspect of
# every run into the directories the scan reads, one kind of place each.
f09_collect_run_output() {
  for co9_dir in create-stdout add-stdout cli-stdout streams-stderr inspect; do mkdir -p "$F01_TMP/$co9_dir"; done
  for co9_entry in $F09_RUNS; do
    co9_kind=${co9_entry%%:*}; co9_run=${co9_entry#*:}
    case "$co9_kind" in
      create) co9_out=create-stdout ;;
      add) co9_out=add-stdout ;;
      *) co9_out=cli-stdout ;;
    esac
    collect_run_output "$co9_run" "$co9_out" streams-stderr docker || die "F09: cannot collect the output of $co9_run (reason above)"
    cp "$F01_DIR/$co9_run/inspect.json" "$F01_TMP/inspect/$co9_run.json"
  done
  mkdir -p "$F01_TMP/node-logs"
  for co9_node in node1 node2; do
    for co9_stream in stdout stderr; do
      case "$co9_node" in node1) co9_container=$F01_NODE ;; *) co9_container=$F09_NODE2 ;; esac
      docker logs "$co9_container" >"$F01_TMP/node-logs/$co9_node.$co9_stream.tmp" 2>&1 || true
    done
    mv "$F01_TMP/node-logs/$co9_node.stdout.tmp" "$F01_TMP/node-logs/$co9_node.log"
    rm -f "$F01_TMP/node-logs/$co9_node.stderr.tmp"
  done
}

# f09_pattern_files: the pattern files of the scan under $F01_TMP: `patterns` (the
# seeds in every form, the passwords, the messages), `password-patterns` (the
# passwords and the messages: for the creation output) and `number-patterns`.
f09_pattern_files() {
  pf9_passwords="$F09_PW_ALICE $F09_PW_BOB $F09_PW_CAROL"
  # shellcheck disable=SC2086 # three passwords without white space
  canary_patterns_file "$F01_TMP/patterns" $pf9_passwords || die "F09: cannot build the canary patterns (reason above)"
  # shellcheck disable=SC2086 # three passwords without white space
  canary_patterns_file "$F01_TMP/password-patterns" $pf9_passwords || die "F09: cannot build the password patterns (reason above)"
  pf9_forms=$(printf '%s' "$F09_FORMS" | grep -v '^$') || pf9_forms=""
  [ -n "$pf9_forms" ] || { fail "F09 canary: no form of any seed was read, nothing to scan for"; return 1; }
  f01_form_patterns "$F01_TMP/patterns" "$pf9_forms" || die "F09: cannot build the seed patterns (reason above)"
  pf9_payloads=$(printf '%s' "$F09_PAYLOADS" | grep -v '^$') || pf9_payloads=""
  [ -n "$pf9_payloads" ] || { fail "F09 canary: no message was sent, nothing to scan for"; return 1; }
  f01_form_patterns "$F01_TMP/patterns" "$pf9_payloads" || die "F09: cannot build the message patterns (reason above)"
  f01_form_patterns "$F01_TMP/password-patterns" "$pf9_payloads" || die "F09: cannot build the message patterns (reason above)"
  pf9_numbers=$(printf '%s' "$F09_NUMBERS" | grep -v '^$') || pf9_numbers=""
  [ -n "$pf9_numbers" ] || { fail "F09 canary: no safety number was read, nothing to scan for"; return 1; }
  pf9_both=$(printf '%s\n' "$pf9_numbers"; printf '%s\n' "$pf9_numbers" | tr -d ' ')
  : >"$F01_TMP/number-patterns"
  f01_form_patterns "$F01_TMP/number-patterns" "$pf9_both" || die "F09: cannot build the number patterns (reason above)"
}

# f09_plant_controls: a planted copy in every kind of place the scan reads.
f09_plant_controls() {
  for pc9_dir in stdout stderr inspect password number; do mkdir -p "$F01_TMP/control/$pc9_dir"; done
  printf 'account-id x\nlog %s\n' "$F09_SEED_ALICE" >"$F01_TMP/control/stdout/leaky.stdout"
  printf 'log line %s\n' "$(f01_spaced_seed "$F09_SEED_BOB")" >"$F01_TMP/control/stderr/leaky.stderr"
  printf '{"Args":["send","%s"],"Env":["X=%s"]}\n' "$F09_PW_CAROL" "$F09_SEED_CAROL" >"$F01_TMP/control/inspect/leaky.json"
  printf 'log line %s\n' "$F09_PW_ALICE" >"$F01_TMP/control/password/leaky.log"
  printf 'log line %s\n' "$F09_MSG" >"$F01_TMP/control/password/leaky-message.log"
  printf 'log line %s\n' "$F09_N_AB" >"$F01_TMP/control/number/leaky-spaced.log"
  printf 'log line %s\n' "$(printf '%s' "$F09_N_AC" | tr -d ' ')" >"$F01_TMP/control/number/leaky-bare.log"
  scan_control F09 stdout "$F01_TMP/patterns" "$F01_TMP/control/stdout"
  scan_control F09 stderr "$F01_TMP/patterns" "$F01_TMP/control/stderr"
  scan_control F09 inspect "$F01_TMP/patterns" "$F01_TMP/control/inspect"
  scan_control F09 password "$F01_TMP/password-patterns" "$F01_TMP/control/password/leaky.log"
  scan_control F09 message "$F01_TMP/password-patterns" "$F01_TMP/control/password/leaky-message.log"
  scan_control F09 number-spaced "$F01_TMP/number-patterns" "$F01_TMP/control/number/leaky-spaced.log"
  scan_control F09 number-bare "$F01_TMP/number-patterns" "$F01_TMP/control/number/leaky-bare.log"
  f01_plant_forms "$F01_TMP/control/seed-forms" "$(printf '%s' "$F09_FORMS" | grep -v '^$')" || die "F09: cannot plant the seed forms (reason above)"
  for pc9_place in "$F01_TMP/control/seed-forms"/form-*; do
    scan_control F09 "seed-${pc9_place##*/}" "$F01_TMP/patterns" "$pc9_place"
  done
  if f01_plant_profile_copy "$F01_DIR/disk/profile" "$F01_TMP/control/profile" alice.db "$F09_SEED_ALICE" 2>"$F01_DIR/control-profile-copy.err"; then
    scan_control F09 profile-copy "$F01_TMP/patterns" "$F01_TMP/control/profile"
  else
    cat "$F01_DIR/control-profile-copy.err" >&2
    fail "F09 canary control: cannot make a profile copy for the planted seed (reason above)"
  fi
  if [ -n "$F01_PCAP" ]; then
    mkdir -p "$F01_TMP/control/traffic"
    cat "$F01_PCAP" >"$F01_TMP/control/traffic/capture.pcap"
    printf '%s' "$F09_SEED_ALICE" >>"$F01_TMP/control/traffic/capture.pcap"
    scan_control F09 capture-copy "$F01_TMP/patterns" "$F01_TMP/control/traffic"
  else
    fail "F09 canary control: there is no valid capture to plant a seed in (see the capture checks above)"
  fi
}

# f09_scan: the whole scan, after f09_run.
f09_scan() {
  # shellcheck disable=SC2034 # read by flow_scan.sh
  SCAN_RAW_PATTERNS=""
  # shellcheck disable=SC2034 # read by flow_scan.sh
  SCAN_EXTRA=""
  f01_enabled || return 0
  if [ -z "$F01_TMP" ]; then return 0; fi
  if [ -z "$F09_SEED_ALICE" ] || [ -z "$F09_SEED_BOB" ] || [ -z "$F09_SEED_CAROL" ]; then
    fail "F09 canary: a seed could not be read from standard output, nothing to scan for"
    return 0
  fi
  f09_pattern_files || return 0
  f09_collect_run_output
  f09_plant_controls

  # The creation shows its seed on standard output by design: only the passwords
  # (and the messages) are looked for there.
  scan_place F09 create-stdout "$F01_TMP/password-patterns" "$F01_TMP/create-stdout"
  scan_place F09 add-stdout "$F01_TMP/patterns" "$F01_TMP/add-stdout"
  scan_place F09 cli-stdout "$F01_TMP/patterns" "$F01_TMP/cli-stdout"
  scan_place F09 streams-stderr "$F01_TMP/patterns" "$F01_TMP/streams-stderr"
  scan_place F09 inspect "$F01_TMP/patterns" "$F01_TMP/inspect"
  scan_place F09 node-logs "$F01_TMP/patterns" "$F01_TMP/node-logs"
  scan_place F09 profile-files "$F01_TMP/patterns" "$F01_DIR/disk/profile"
  scan_place F09 share-files "$F01_TMP/patterns" "$F01_DIR/disk/share"
  scan_place F09 node1-disk "$F01_TMP/patterns" "$F01_DIR/disk/node1"
  scan_place F09 node2-disk "$F01_TMP/patterns" "$F01_DIR/disk/node2"
  if [ -n "$F01_PCAP" ]; then scan_place F09 traffic "$F01_TMP/patterns" "$F01_PCAP"
  else fail "F09 canary: no valid capture, the traffic was not scanned"; fi

  # The safety numbers: in no standard error, no log, no saved inspect and no
  # standard output but that of add-contact.
  scan_place F09 numbers-create-stdout "$F01_TMP/number-patterns" "$F01_TMP/create-stdout"
  scan_place F09 numbers-cli-stdout "$F01_TMP/number-patterns" "$F01_TMP/cli-stdout"
  scan_place F09 numbers-streams-stderr "$F01_TMP/number-patterns" "$F01_TMP/streams-stderr"
  scan_place F09 numbers-inspect "$F01_TMP/number-patterns" "$F01_TMP/inspect"
  scan_place F09 numbers-node-logs "$F01_TMP/number-patterns" "$F01_TMP/node-logs"
}
