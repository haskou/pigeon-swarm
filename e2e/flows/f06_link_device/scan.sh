# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flows F06 and F07, CLI step (PS-1329): the canary scan and its planted
# controls. Functions only, sourced by `cli.sh` after `flow.sh`, whose variables
# and runners they use.

# f06_scan_patterns: writes the pattern files of the scan to $F01_TMP. `secret`:
# the passwords and the text forms of the keys the seeds derive (the oracle, seed
# on standard input); `raw`: the raw bytes of those keys; `seed`: every form of
# each shown seed; `all`: secret and seed; `codes`: the linking codes. A run that
# shows a seed by design is scanned with `secret` only. Returns 1 when a seed could
# not be read from a run that shows one.
f06_scan_patterns() {
  sp6_derived=""
  : >"$F01_TMP/seed"
  for sp6_run in $F06_SEED_RUNS; do
    sp6_forms=$(f01_seed_forms "$(cat "$F01_DIR/$sp6_run/stdout")") \
      || { fail "$F06_FLOW canary: no seed could be read from $sp6_run, nothing to scan for"; return 1; }
    f01_form_patterns "$F01_TMP/seed" "$sp6_forms" || die "$F06_FLOW: cannot build the seed patterns (reason above)"
    sp6_seed=$(f01_seed "$(cat "$F01_DIR/$sp6_run/stdout")") || die "$F06_FLOW: cannot read the seed of $sp6_run"
    sp6_keys=$(canary_derive_oracle "$sp6_seed") || die "$F06_FLOW: the oracle of the derived keys failed (reason above)"
    sp6_derived="$sp6_derived $(printf '%s' "$sp6_keys" | tr '\n' ' ')"
  done
  # shellcheck disable=SC2086 # F06_EXTRA_SECRETS is a list of words without a space
  canary_patterns_file "$F01_TMP/secret" "$F06_PW_A" "$F06_PW_B" "$F06_PW_W" $F06_EXTRA_SECRETS || die "$F06_FLOW: cannot build the password patterns (reason above)"
  # shellcheck disable=SC2086 # sp6_derived is a list of hexadecimal words
  canary_bytes_patterns_file "$F01_TMP/secret" "$F01_TMP/raw" $sp6_derived || die "$F06_FLOW: cannot build the key patterns (reason above)"
  cat "$F01_TMP/secret" "$F01_TMP/seed" >"$F01_TMP/all"
  # One call per code (a pattern holds no newline); a run has at least one code.
  : >"$F01_TMP/codes"
  for sp6_code in $F06_CODES; do
    canary_patterns_file "$F01_TMP/code-one" "$sp6_code" || die "$F06_FLOW: cannot build the code patterns (reason above)"
    cat "$F01_TMP/code-one" >>"$F01_TMP/codes"
  done
  [ -s "$F01_TMP/codes" ] || { fail "$F06_FLOW canary: the run printed no linking code, nothing to scan for"; return 1; }
}

# f06_gather_outputs: copies the output of every run to one directory per kind, so
# the scan names a place and not a list of runs: standard output (the seed shows on
# the runs of F06_SEED_RUNS by design, so those go apart), standard error, the saved
# inspects and the node's logs.
f06_gather_outputs() {
  for ga6_dir in cli-stdout seed-stdout cli-stderr cli-inspect node-logs; do mkdir -p "$F01_TMP/$ga6_dir"; done
  for ga6_run in $F06_RUNS; do
    case "$F06_SEED_RUNS" in
      *" $ga6_run "*) ga6_out=seed-stdout ;;
      *) ga6_out=cli-stdout ;;
    esac
    cp "$F01_DIR/$ga6_run/stdout" "$F01_TMP/$ga6_out/$ga6_run.stdout"
    cp "$F01_DIR/$ga6_run/docker.stdout" "$F01_TMP/$ga6_out/$ga6_run.docker.stdout"
    cp "$F01_DIR/$ga6_run/stderr" "$F01_TMP/cli-stderr/$ga6_run.stderr"
    cp "$F01_DIR/$ga6_run/docker.stderr" "$F01_TMP/cli-stderr/$ga6_run.docker.stderr"
    # The runs of f01_create keep no inspect.
    if [ -f "$F01_DIR/$ga6_run/inspect.json" ]; then cp "$F01_DIR/$ga6_run/inspect.json" "$F01_TMP/cli-inspect/$ga6_run.json"; fi
  done
  cp "$F01_DIR/node.stdout" "$F01_DIR/node.stderr" "$F01_TMP/node-logs/"
}

# f06_scan_place <name> <patterns file> <path>...: no pattern is in the path; a hit
# or a scan that proved nothing is a failed check.
f06_scan_place() {
  sc6_name=$1; sc6_patterns=$2; shift 2
  sc6_rc=0
  canary_scan_all "$sc6_patterns" "$F01_TMP/raw" "$@" >"$F01_DIR/scan-$sc6_name.txt" 2>"$F01_DIR/scan-$sc6_name.err" || sc6_rc=$?
  if [ "$sc6_rc" -eq 0 ]; then pass "$F06_FLOW canary: no secret in $sc6_name"
  else cat "$F01_DIR/scan-$sc6_name.txt" "$F01_DIR/scan-$sc6_name.err" >&2; fail "$F06_FLOW canary: scan of $sc6_name returned $sc6_rc (1 = a secret was found in the files above)"; fi
}

# f06_control <name> <patterns file> <place> <leak>: a copy of the place with the
# leak planted in it (a new file in a directory, appended to a copy of a file) must
# be found by the scan: no scan is trusted that was not seen to find a planted copy.
f06_control() {
  ct6_name=$1; ct6_patterns=$2; ct6_place=$3; ct6_leak=$4
  ct6_dir="$F01_TMP/control/$ct6_name"
  mkdir -p "$ct6_dir"
  if [ -d "$ct6_place" ]; then
    cp -R "$ct6_place/." "$ct6_dir/"
    printf 'planted %s\n' "$ct6_leak" >"$ct6_dir/planted-leak.txt"
  else
    cp "$ct6_place" "$ct6_dir/${ct6_place##*/}"
    printf '%s' "$ct6_leak" >>"$ct6_dir/${ct6_place##*/}"
  fi
  ct6_rc=0
  canary_scan_all "$ct6_patterns" "$F01_TMP/raw" "$ct6_dir" >"$F01_DIR/control-$ct6_name.txt" 2>&1 || ct6_rc=$?
  if [ "$ct6_rc" -eq 1 ]; then pass "$F06_FLOW canary control: the scan finds a planted secret in $ct6_name"
  else fail "$F06_FLOW canary control: the scan returned $ct6_rc for a planted secret in $ct6_name (expected 1): it cannot be trusted"; fi
}

# f06_control_raw <key hex>: the raw bytes of the key, as a store dump or a core
# would hold them (NUL and newline inside), planted in a file of their own, must be
# found by the raw scan; the text patterns cannot see them.
f06_control_raw() {
  cr6_dir="$F01_TMP/control/raw-key"
  mkdir -p "$cr6_dir"
  { printf 'core dump\n\000\000'; canary_hex_to_bytes "$1"; printf '\000tail\n'; } >"$cr6_dir/leaky.bin" \
    || { fail "$F06_FLOW canary control: cannot plant the raw key"; return 0; }
  cr6_rc=0
  canary_scan_all "$F01_TMP/all" "$F01_TMP/raw" "$cr6_dir" >"$F01_DIR/control-raw-key.txt" 2>&1 || cr6_rc=$?
  if [ "$cr6_rc" -eq 1 ]; then pass "$F06_FLOW canary control: the raw scan finds the raw bytes of a derived key"
  else fail "$F06_FLOW canary control: the scan returned $cr6_rc for the raw bytes of a derived key (expected 1): it cannot be trusted"; fi
}

# f06_controls: a planted secret in a copy of every place, of the family the place
# is scanned for: a password in the outputs and the inspects, the seed in every
# form alone, the code, the text and the raw bytes of a derived key, and the seed
# in a copy of the capture.
f06_controls() {
  co6_seed=$(f01_seed "$(cat "$F01_DIR/run-create/stdout")") || { fail "$F06_FLOW canary control: no seed to plant"; return 1; }
  co6_key=$(canary_derive_oracle "$co6_seed" | sed -n 2p) || { fail "$F06_FLOW canary control: no derived key to plant"; return 1; }
  co6_code=$(printf '%s' "$F06_CODES" | sed -n 1p)
  f06_control stdout-password "$F01_TMP/all" "$F01_TMP/cli-stdout" "$F06_PW_A"
  f06_control seed-stdout-password "$F01_TMP/secret" "$F01_TMP/seed-stdout" "$F06_PW_B"
  f06_control stderr-seed "$F01_TMP/all" "$F01_TMP/cli-stderr" "$(f01_spaced_seed "$co6_seed")"
  f06_control stderr-code "$F01_TMP/codes" "$F01_TMP/cli-stderr" "$co6_code"
  f06_control inspect-password "$F01_TMP/all" "$F01_TMP/cli-inspect" "$F06_PW_W"
  f06_control inspect-code "$F01_TMP/codes" "$F01_TMP/cli-inspect" "$co6_code"
  f06_control node-logs-seed "$F01_TMP/all" "$F01_TMP/node-logs" "$co6_seed"
  f06_control node-logs-code "$F01_TMP/codes" "$F01_TMP/node-logs" "$co6_code"
  f06_control profile-existing-seed "$F01_TMP/all" "$F01_DIR/disk/profile-existing" "$co6_seed"
  f06_control profile-new-password "$F01_TMP/all" "$F01_DIR/disk/profile-new" "$F06_PW_B"
  f06_control node-disk-key "$F01_TMP/all" "$F01_DIR/disk/node" "$co6_key"
  f06_control_raw "$co6_key"
  if [ -n "$F01_PCAP" ]; then f06_control traffic-seed "$F01_TMP/all" "$F01_PCAP" "$co6_seed"
  else fail "$F06_FLOW canary control: there is no valid capture to plant a secret in (see the capture checks above)"; fi
  co6_forms=$(f01_seed_forms "$(cat "$F01_DIR/run-create/stdout")") || { fail "$F06_FLOW canary control: no seed forms to plant"; return 1; }
  f01_plant_forms "$F01_TMP/control/seed-forms" "$co6_forms" || die "$F06_FLOW: cannot plant the seed forms (reason above)"
  for co6_place in "$F01_TMP/control/seed-forms"/form-*; do
    f06_control "seed-${co6_place##*/}" "$F01_TMP/all" "$co6_place" "planted form"
  done
}

# f06_scan: the whole canary scan, after the run: the controls first, then every
# place. The seed is in no output but the standard output of the creations (by
# design), the passwords and derived keys in no place at all, the linking code in
# no standard error, inspect or node log (it is on the standard output of the new
# device and goes to approve-link by standard input).
f06_scan() {
  f06_scan_patterns || return 0
  f06_gather_outputs
  f06_controls
  f06_scan_place seed-stdout "$F01_TMP/secret" "$F01_TMP/seed-stdout"
  f06_scan_place cli-stdout "$F01_TMP/all" "$F01_TMP/cli-stdout"
  f06_scan_place cli-stderr "$F01_TMP/all" "$F01_TMP/cli-stderr"
  f06_scan_place cli-inspect "$F01_TMP/all" "$F01_TMP/cli-inspect"
  f06_scan_place node-logs "$F01_TMP/all" "$F01_TMP/node-logs"
  f06_scan_place profile-existing "$F01_TMP/all" "$F01_DIR/disk/profile-existing"
  f06_scan_place profile-new "$F01_TMP/all" "$F01_DIR/disk/profile-new"
  f06_scan_place node-disk "$F01_TMP/all" "$F01_DIR/disk/node"
  f06_scan_place code-cli-stderr "$F01_TMP/codes" "$F01_TMP/cli-stderr"
  f06_scan_place code-cli-inspect "$F01_TMP/codes" "$F01_TMP/cli-inspect"
  f06_scan_place code-node-logs "$F01_TMP/codes" "$F01_TMP/node-logs"
  if [ -n "$F01_PCAP" ]; then f06_scan_place traffic "$F01_TMP/all" "$F01_PCAP"
  else fail "$F06_FLOW canary: no valid capture, the traffic was not scanned"; fi
}

# f06_collect_disks: stops the capture, collects the two profile volumes, the node's
# logs and its /data for the scan, and checks both profiles are there (a clean
# scan of an empty copy proves nothing).
f06_collect_disks() {
  f01_stop_capture
  mkdir -p "$F01_DIR/disk"
  if f06_collect "$F01_PROFILE_VOLUME" "$F01_DIR/disk/profile-existing"; then
    f06_check "the profile of the existing device is collected (account.db and its key file)" ck_profile_files_ok "$F01_DIR/disk/profile-existing" account.db
  else fail "$F06_FLOW: cannot collect the volume of the existing device"; fi
  if f06_collect "$F06_NEW_VOLUME" "$F01_DIR/disk/profile-new"; then
    f06_check "the profile of the new device is collected (phone.db and its key file)" ck_profile_files_ok "$F01_DIR/disk/profile-new" phone.db
  else fail "$F06_FLOW: cannot collect the volume of the new device"; fi
  docker logs "$F01_NODE" >"$F01_DIR/node.stdout" 2>"$F01_DIR/node.stderr" \
    || { cat "$F01_DIR/node.stderr" >&2; fail "$F06_FLOW: docker logs of the node failed"; }
  # After every step and before f01_cleanup removes the node.
  check_node_listen "$F06_FLOW node" "$F01_NODE" "$F01_DIR/listen" real
  docker cp "$F01_NODE:/data" "$F01_DIR/disk/node" >"$F01_DIR/cp-node.log" 2>&1 \
    || { cat "$F01_DIR/cp-node.log" >&2; fail "$F06_FLOW: cannot copy /data of the node"; }
}
