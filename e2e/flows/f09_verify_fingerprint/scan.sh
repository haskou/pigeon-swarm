# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F09: the canary scan (E5; PS-027, PS-1243). Functions only, sourced by
# flow.sh. The three seeds (every form of f01_seed_forms), the three passwords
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

# f09_scan_place <name> <patterns file> <path>...: a hit is a failed check, and so
# is a scan that cannot run.
f09_scan_place() {
  sp9_name=$1; sp9_patterns=$2; shift 2
  sp9_rc=0
  canary_scan "$sp9_patterns" "$@" >"$F01_DIR/scan-$sp9_name.txt" 2>"$F01_DIR/scan-$sp9_name.err" || sp9_rc=$?
  if [ "$sp9_rc" -eq 0 ]; then pass "F09 canary: no secret in $sp9_name"
  else cat "$F01_DIR/scan-$sp9_name.txt" "$F01_DIR/scan-$sp9_name.err" >&2; fail "F09 canary: scan of $sp9_name returned $sp9_rc (1 = a secret was found in the files above)"; fi
}

# f09_scan_control <name> <patterns file> <path>: the scan must find what was
# planted in <path> (exit 1).
f09_scan_control() {
  sc9_name=$1; sc9_patterns=$2; sc9_path=$3
  sc9_rc=0
  canary_scan "$sc9_patterns" "$sc9_path" >"$F01_DIR/control-$sc9_name.txt" 2>&1 || sc9_rc=$?
  if [ "$sc9_rc" -eq 1 ]; then pass "F09 canary control: the scan finds a planted secret in $sc9_name"
  else fail "F09 canary control: the scan returned $sc9_rc for a planted secret in $sc9_name (expected 1): it cannot be trusted"; fi
}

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
    cp "$F01_DIR/$co9_run/stdout" "$F01_TMP/$co9_out/$co9_run.stdout"
    cp "$F01_DIR/$co9_run/docker.stdout" "$F01_TMP/$co9_out/$co9_run.docker.stdout"
    cp "$F01_DIR/$co9_run/stderr" "$F01_TMP/streams-stderr/$co9_run.stderr"
    cp "$F01_DIR/$co9_run/docker.stderr" "$F01_TMP/streams-stderr/$co9_run.docker.stderr"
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
  f09_scan_control stdout "$F01_TMP/patterns" "$F01_TMP/control/stdout"
  f09_scan_control stderr "$F01_TMP/patterns" "$F01_TMP/control/stderr"
  f09_scan_control inspect "$F01_TMP/patterns" "$F01_TMP/control/inspect"
  f09_scan_control password "$F01_TMP/password-patterns" "$F01_TMP/control/password/leaky.log"
  f09_scan_control message "$F01_TMP/password-patterns" "$F01_TMP/control/password/leaky-message.log"
  f09_scan_control number-spaced "$F01_TMP/number-patterns" "$F01_TMP/control/number/leaky-spaced.log"
  f09_scan_control number-bare "$F01_TMP/number-patterns" "$F01_TMP/control/number/leaky-bare.log"
  f01_plant_forms "$F01_TMP/control/seed-forms" "$(printf '%s' "$F09_FORMS" | grep -v '^$')" || die "F09: cannot plant the seed forms (reason above)"
  for pc9_place in "$F01_TMP/control/seed-forms"/form-*; do
    f09_scan_control "seed-${pc9_place##*/}" "$F01_TMP/patterns" "$pc9_place"
  done
  if f01_plant_profile_copy "$F01_DIR/disk/profile" "$F01_TMP/control/profile" alice.db "$F09_SEED_ALICE" 2>"$F01_DIR/control-profile-copy.err"; then
    f09_scan_control profile-copy "$F01_TMP/patterns" "$F01_TMP/control/profile"
  else
    cat "$F01_DIR/control-profile-copy.err" >&2
    fail "F09 canary control: cannot make a profile copy for the planted seed (reason above)"
  fi
  if [ -n "$F01_PCAP" ]; then
    mkdir -p "$F01_TMP/control/traffic"
    cat "$F01_PCAP" >"$F01_TMP/control/traffic/capture.pcap"
    printf '%s' "$F09_SEED_ALICE" >>"$F01_TMP/control/traffic/capture.pcap"
    f09_scan_control capture-copy "$F01_TMP/patterns" "$F01_TMP/control/traffic"
  else
    fail "F09 canary control: there is no valid capture to plant a seed in (see the capture checks above)"
  fi
}

# f09_scan: the whole scan, after f09_run.
f09_scan() {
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
  f09_scan_place create-stdout "$F01_TMP/password-patterns" "$F01_TMP/create-stdout"
  f09_scan_place add-stdout "$F01_TMP/patterns" "$F01_TMP/add-stdout"
  f09_scan_place cli-stdout "$F01_TMP/patterns" "$F01_TMP/cli-stdout"
  f09_scan_place streams-stderr "$F01_TMP/patterns" "$F01_TMP/streams-stderr"
  f09_scan_place inspect "$F01_TMP/patterns" "$F01_TMP/inspect"
  f09_scan_place node-logs "$F01_TMP/patterns" "$F01_TMP/node-logs"
  f09_scan_place profile-files "$F01_TMP/patterns" "$F01_DIR/disk/profile"
  f09_scan_place share-files "$F01_TMP/patterns" "$F01_DIR/disk/share"
  f09_scan_place node1-disk "$F01_TMP/patterns" "$F01_DIR/disk/node1"
  f09_scan_place node2-disk "$F01_TMP/patterns" "$F01_DIR/disk/node2"
  if [ -n "$F01_PCAP" ]; then f09_scan_place traffic "$F01_TMP/patterns" "$F01_PCAP"
  else fail "F09 canary: no valid capture, the traffic was not scanned"; fi

  # The safety numbers: in no standard error, no log, no saved inspect and no
  # standard output but that of add-contact.
  f09_scan_place numbers-create-stdout "$F01_TMP/number-patterns" "$F01_TMP/create-stdout"
  f09_scan_place numbers-cli-stdout "$F01_TMP/number-patterns" "$F01_TMP/cli-stdout"
  f09_scan_place numbers-streams-stderr "$F01_TMP/number-patterns" "$F01_TMP/streams-stderr"
  f09_scan_place numbers-inspect "$F01_TMP/number-patterns" "$F01_TMP/inspect"
  f09_scan_place numbers-node-logs "$F01_TMP/number-patterns" "$F01_TMP/node-logs"
}
