# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F01, collection and canary scan: the profile volume copied out through a
# created container, and the scan of the seeds and the password in the node's
# disk and logs, the CLI's output, the profile files and the captured traffic,
# after a control that finds planted copies. Sourced by flow.sh after
# e2e/harness/flow_scan.sh (scan_place, scan_control, collect_run_output);
# functions only. Needs the variables and helpers of flow.sh,
# e2e/harness/canary.sh, `pass`, `fail` and `die`.

# f01_collect_profiles <destination>: copies every file of the profile volume
# through a created (never started) container of the CLI image, which carries
# the same uid and mount point as the real CLI. Returns 1, with the docker
# message on stderr, when a docker call fails.
f01_collect_profiles() {
  fcp_dest=$1
  fcp_log="$F01_DIR/collect.log"
  docker create --name "$F01_COLLECT" -v "$F01_PROFILE_VOLUME:/profile:ro" "$F01_CLI_IMAGE" >"$fcp_log" 2>&1 \
    || { cat "$fcp_log" >&2; return 1; }
  fcp_rc=0
  docker cp "$F01_COLLECT:/profile/." "$fcp_dest" >>"$fcp_log" 2>&1 || fcp_rc=$?
  # -v: the image declares /share as a volume, which the created container
  # would leave behind as an anonymous one.
  docker rm -v "$F01_COLLECT" >>"$fcp_log" 2>&1 || fcp_rc=$?
  if [ "$fcp_rc" -ne 0 ]; then cat "$fcp_log" >&2; return 1; fi
  return 0
}

# f01_plant_profile_copy <source directory> <destination directory> <file name>
# <secret>: copies the collected profile files into <destination> and appends
# the secret to <file name>, so the canary scan of the copy must find it. The
# copy is checked with ck_profile_files_ok first, so a clean scan of it proves
# something. Returns 1, with the reason on stderr, when the copy is not a
# profile.
f01_plant_profile_copy() {
  fpc_src=$1; fpc_dest=$2; fpc_file=$3; fpc_secret=$4
  mkdir -p "$fpc_dest" || return 1
  cp -R "$fpc_src/." "$fpc_dest/" || return 1
  ck_profile_files_ok "$fpc_dest" "$fpc_file" || return 1
  printf '\n%s\n' "$fpc_secret" >>"$fpc_dest/$fpc_file"
}

# f01_scan: the canary. The seeds (in every form of f01_seed_forms), the
# substituted seed of step 4b and the password must be in none of the node's
# disk and logs, the CLI's standard error, the profile files and the captured
# traffic, and the password not on the CLI's standard output, after a control
# that finds planted copies (the traffic one is a copy of the real capture with
# a seed appended, and every form of a seed is planted alone).
f01_scan() {
  # shellcheck disable=SC2034 # read by flow_scan.sh
  SCAN_RAW_PATTERNS=""
  # shellcheck disable=SC2034 # read by flow_scan.sh
  SCAN_EXTRA=""
  f01_enabled || return 0
  [ -n "$F01_TMP" ] || return 0
  if [ -z "$F01_SEED_ONE" ] || [ -z "$F01_SEED_TWO" ]; then
    fail "F01 canary: a seed could not be read from standard output, nothing to scan for"
    return 0
  fi
  if [ -z "$F01_CHECKED_ONE" ] || [ -z "$F01_CHECKED_TWO" ]; then
    fail "F01 canary: a seed with its check letters could not be read from standard output, nothing to scan for"
    return 0
  fi
  if [ -z "$F01_SUBSTITUTED" ]; then
    fail "F01 canary: step 4b typed no substituted seed, nothing to scan for"
    return 0
  fi
  # The seeds in every form that reaches a person or a log (f01_seed_forms):
  # 80 characters with the check letters, the groups with their dashes, 64
  # characters, in groups of four, and each line of the grid as printed. The
  # substituted seed of step 4b is all but one character of the first seed:
  # its typed forms are canaries too.
  sc_forms_one=$(f01_seed_forms "$(cat "$F01_DIR/run-public/stdout")") || sc_forms_one=""
  sc_forms_two=$(f01_seed_forms "$(cat "$F01_DIR/run-other/stdout")") || sc_forms_two=""
  sc_forms_substituted=$(f01_typed_forms "$F01_SUBSTITUTED") || sc_forms_substituted=""
  if [ -z "$sc_forms_one" ] || [ -z "$sc_forms_two" ] || [ -z "$sc_forms_substituted" ]; then
    fail "F01 canary: the forms of a seed could not be read, nothing to scan for"
    return 0
  fi
  canary_patterns_file "$F01_TMP/patterns" "$F01_PASSWORD" \
    || die "F01: cannot build the canary patterns (reason above)"
  for sc_forms in "$sc_forms_one" "$sc_forms_two" "$sc_forms_substituted"; do
    f01_form_patterns "$F01_TMP/patterns" "$sc_forms" || die "F01: cannot build the seed patterns (reason above)"
  done
  canary_patterns_file "$F01_TMP/password-patterns" "$F01_PASSWORD" \
    || die "F01: cannot build the password patterns (reason above)"

  # The CLI's standard error: the files of both runs, without standard output.
  mkdir -p "$F01_TMP/node-logs"
  for run in run-public run-other; do
    collect_run_output "$run" cli-stdout cli-stderr docker || die "F01: cannot collect the output of $run (reason above)"
  done
  for run in probe-password-only probe-wrong-password probe-extra-line probe-absent probe-recovered run-recover run-recover-substituted run-recover-again; do
    collect_run_output "$run" cli-stdout cli-stderr || die "F01: cannot collect the output of $run (reason above)"
  done
  cp "$F01_DIR/node.stdout" "$F01_DIR/node.stderr" "$F01_TMP/node-logs/"

  # Control first: a planted copy in each place must be found.
  mkdir -p "$F01_TMP/control/logs" "$F01_TMP/control/disk" "$F01_TMP/control/substituted" "$F01_TMP/control/password"
  printf 'log line %s\n' "$F01_SEED_ONE" >"$F01_TMP/control/logs/leaky.log"
  printf '%s' "$F01_SEED_TWO" | od -An -v -tx1 | tr -d ' \n' >"$F01_TMP/control/disk/leaky.db"
  # The substituted seed as step 4b typed it: none of the real seed's patterns
  # holds it, so only its own patterns can find it.
  printf 'log line %s\n' "$F01_SUBSTITUTED" >"$F01_TMP/control/substituted/leaky.log"
  printf 'log line %s\n' "$F01_PASSWORD" >"$F01_TMP/control/password/leaky.log"
  for place in logs disk substituted; do
    scan_control F01 "$place" "$F01_TMP/patterns" "$F01_TMP/control/$place"
  done
  # Every form of the second seed alone, the grid lines included: form n is
  # line n of f01_seed_forms (1 the 80 characters, 2 the groups with their
  # dashes, 3 the 64 characters, 4 in groups of four, 5-8 the grid lines).
  f01_plant_forms "$F01_TMP/control/forms" "$sc_forms_two" || die "F01: cannot plant the seed forms (reason above)"
  for sc_place in "$F01_TMP/control/forms"/form-*; do
    sc_name=${sc_place##*/}
    scan_control F01 "$sc_name" "$F01_TMP/patterns" "$sc_place"
  done

  # The profile place: a copy of the collected profile files, with a seed
  # planted in the database. The copy is a real profile (both files with
  # content) and the same scan must find the seed, or the profile scan proves
  # nothing.
  if f01_plant_profile_copy "$F01_DIR/disk/profile" "$F01_TMP/control/profile" public.db "$F01_SEED_ONE" 2>"$F01_DIR/control-profile-copy.err"; then
    scan_control F01 profile "$F01_TMP/patterns" "$F01_TMP/control/profile"
  else
    cat "$F01_DIR/control-profile-copy.err" >&2
    fail "F01 canary control: cannot make a profile copy for the planted seed (reason above)"
  fi

  # The traffic place: the real capture (a valid one: f01_stop_capture checked
  # its magic and the packets to the node) with a seed appended must be found,
  # or a clean scan of the capture proves nothing.
  if [ -n "$F01_PCAP" ]; then
    mkdir -p "$F01_TMP/control/traffic"
    cat "$F01_PCAP" >"$F01_TMP/control/traffic/capture.pcap"
    printf '%s' "$F01_SEED_ONE" >>"$F01_TMP/control/traffic/capture.pcap"
    scan_control F01 traffic "$F01_TMP/patterns" "$F01_TMP/control/traffic"
  else
    fail "F01 canary control: there is no valid capture to plant a seed in (see the capture checks above)"
  fi

  # The password patterns alone, on a file that holds nothing else.
  scan_control F01 password "$F01_TMP/password-patterns" "$F01_TMP/control/password"

  # The seed is on the CLI's standard output by design, the password is not.
  scan_place F01 cli-stdout "$F01_TMP/password-patterns" "$F01_TMP/cli-stdout"

  # A clean scan of the profile copy is only worth something when the copy
  # holds the two profile files; the control above proves the scan can see a
  # seed planted in such a copy.
  if ck_profile_files_ok "$F01_DIR/disk/profile" public.db; then
    pass "F01 canary: the profile files are collected and scanned with the disk"
  else
    fail "F01 canary: the collected profile lacks public.db or public.db.rootkey (a clean scan of it would prove nothing)"
  fi

  if [ -n "$F01_PCAP" ]; then
    scan_place F01 traffic "$F01_TMP/patterns" "$F01_PCAP"
  else
    fail "F01 canary: no valid capture, the traffic was not scanned"
  fi

  for place in "cli-stderr:$F01_TMP/cli-stderr" "node-logs:$F01_TMP/node-logs" "profile:$F01_DIR/disk/profile" "disk:$F01_DIR/disk"; do
    name=${place%%:*}; path=${place#*:}
    scan_place F01 "$name" "$F01_TMP/patterns" "$path"
  done
}
