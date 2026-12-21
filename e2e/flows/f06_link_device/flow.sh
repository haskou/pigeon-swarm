# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flows F06 and F07, CLI step: the library both `cli.sh` files source,
# with `link.sh` and `scan.sh`. Functions and variables only, no run starts here:
# the runners of the CLI, the node and its cleanup, the account, the run
# begin and end, and `f06_flow`. The caller (`cli.sh`) sets E2E_F01_PREFIX,
# changes to the repository root and sets F06_FLOW to its own label before it
# sources this file. F01's functions come in through it: they name every container,
# volume and network after E2E_F01_PREFIX.

# shellcheck source=../../harness/checks.sh
. e2e/harness/checks.sh
# shellcheck source=../../harness/canary.sh
. e2e/harness/canary.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh
# shellcheck source=../../harness/selftest_gate.sh
. e2e/harness/selftest_gate.sh
# shellcheck source=../../harness/listen.sh
. e2e/harness/listen.sh
# shellcheck source=../f01_create_identity/parse.sh
. e2e/flows/f01_create_identity/parse.sh
# shellcheck source=../f01_create_identity/flow.sh
. e2e/flows/f01_create_identity/flow.sh
# shellcheck source=../../harness/stale.sh
. e2e/harness/stale.sh


MODE=real
FAILS=0
log() { echo "e2e: $*" >&2; }
die() { echo "e2e: $*" >&2; exit 2; }
pass() { echo "e2e: PASS $*" >&2; }
fail() { echo "e2e: FAIL $*" >&2; FAILS=$((FAILS + 1)); }

# The label of the flow in every message (F07 sets its own before it calls anything).
F06_FLOW="${F06_FLOW:-F06}"
# The second CLI container (the new device runs beside the existing one), the
# volume of the new device and the volume of the public contact cards.
F06_CLI2="$F01_PREFIX-cli2"
F06_NEW_VOLUME="$F01_PREFIX-newdev"
F06_SHARE="$F01_PREFIX-share"
# The runs the scan reads (names of directories under $F01_DIR, a space at both
# ends), and those whose standard output shows a seed by design.
F06_RUNS=" "
F06_SEED_RUNS=" "
# The passwords: A opens the profile of the existing device and is the password of
# the send (the gate), B is the password of the new device, W is a wrong one.
F06_PW_A=""
F06_PW_B=""
F06_PW_W=""
# The process ids of the two interactive runs (the existing and the new device).
F06_PID_OLD=""
F06_PID_NEW=""
# Further secrets of a flow that has more than F06 (a contact's password, message
# payloads), words without a space: each is a canary for every place.
F06_EXTRA_SECRETS=""
# The linking codes of the run, one per line: each is a canary for the places that
# must not hold it.
F06_CODES=""

# f06_note_run <name>: the scan reads this run's output.
f06_note_run() {
  F06_RUNS="$F06_RUNS$1 "
}

# f06_check <description> <command>...: the command succeeds. A failure is a
# failed check with the description, never an abort.
f06_check() {
  ck6_what=$1; shift
  if "$@"; then pass "$F06_FLOW: $ck6_what"; else fail "$F06_FLOW: $ck6_what"; fi
}

# f06_has <file> <text>: the file holds the text (a fixed string).
f06_has() {
  grep -q -F -- "$2" "$1"
}

# f06_lacks <file> <text>: the file does not hold the text.
f06_lacks() {
  ! grep -q -F -- "$2" "$1"
}

# f06_labelled <stderr file> <label>: the value of the last `<label>: XXXX XXXX
# XXXX XXXX` line (four groups of four, the check code or the account number).
# Exit 1 when there is none.
f06_labelled() {
  lb6_value=$(sed -n "s/^$2: //p" "$1" | tail -n 1)
  printf '%s\n' "$lb6_value" | grep -E -x '[0-9A-Za-z]{4}( [0-9A-Za-z]{4}){3}'
}

# f06_code_of <stdout file>: the one linking code line (`PSW1...`) of the new
# device. Exit 1 unless there is exactly one.
f06_code_of() {
  co6_lines=$(grep -E -x 'PSW1[0-9A-Za-z]+' "$1") || return 1
  [ "$(printf '%s\n' "$co6_lines" | wc -l | tr -d ' ')" -eq 1 ] || return 1
  printf '%s\n' "$co6_lines"
}

# f06_row <devices stdout file> <device id>: the line of the row of that device.
f06_row() {
  awk -v id="$2" '$1 == "device" && $2 == id { print }' "$1"
}

# f06_row_fingerprint <devices stdout file> <device id>: the fingerprint of the row.
f06_row_fingerprint() {
  f06_row "$1" "$2" | awk '{ print $4 }'
}

# f06_row_marked <devices stdout file> <device id>: the row of that device says
# `(this device)`.
f06_row_marked() {
  f06_row "$1" "$2" | grep -q -F '(this device)'
}

# f06_active_rows <devices stdout file>: how many rows say `active`.
f06_active_rows() {
  awk '$1 == "device" && $5 == "active" { n++ } END { print n + 0 }' "$1"
}

# f06_flags <profile volume>: every docker option of a CLI run but its name, its
# standard input and the image: the internal network, the F01 hardening, the
# profile volume and the share volume. Printed for word splitting (no name has a
# space, f01_prefix_ok).
f06_flags() {
  printf '%s' "--network $F01_NETWORK --read-only --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 128 --memory $F01_CLI_MEMORY -e PIGEON_ALLOW_INTERNAL_ADDRESSES=true -v $1:/profile -v $F06_SHARE:/share"
}

# f06_keep <container> <run directory>: the saved `docker inspect` (its arguments
# and environment are canary-scanned), the container's logs, then the container is
# removed with its anonymous volumes (the image declares /share and /profile).
f06_keep() {
  kp6_name=$1; kp6_dir=$2
  docker inspect "$kp6_name" >"$kp6_dir/inspect.json" 2>"$kp6_dir/inspect.err" \
    || { cat "$kp6_dir/inspect.err" >&2; fail "$F06_FLOW: docker inspect of $kp6_name failed"; }
  docker logs "$kp6_name" >"$kp6_dir/docker.stdout" 2>"$kp6_dir/docker.stderr" \
    || { cat "$kp6_dir/docker.stderr" >&2; fail "$F06_FLOW: docker logs of $kp6_name failed"; }
  docker rm -f -v "$kp6_name" >/dev/null || log "$F06_FLOW: could not remove $kp6_name"
}

# f06_cli <run> <profile volume> <standard input> <cli argument>...: one run of the
# CLI with <standard input> (a final newline is added) and the arguments as they
# are. Leaves stdout, stderr, the logs and the saved inspect in $F01_DIR/<run> and
# sets F01_RC. Passwords go in the pipe, never in an argument.
f06_cli() {
  cl6_run=$1; cl6_volume=$2; cl6_stdin=$3; shift 3
  cl6_dir="$F01_DIR/$cl6_run"
  mkdir -p "$cl6_dir"
  f06_note_run "$cl6_run"
  F01_RC=0
  # shellcheck disable=SC2046 # f06_flags prints the options of a run
  printf '%s\n' "$cl6_stdin" \
    | docker run -i --name "$F01_CLI" $(f06_flags "$cl6_volume") "$F01_CLI_IMAGE" "$@" 3>&- 4>&- \
      >"$cl6_dir/stdout" 2>"$cl6_dir/stderr" || F01_RC=$?
  f06_keep "$F01_CLI" "$cl6_dir"
}

# f06_launch <old|new> <run> <container> <profile volume> <cli argument>...: starts
# the CLI in the background with a fifo for standard input, held open on file
# descriptor 3 (old) or 4 (new): the script types into it with f06_say_old and
# f06_say_new, and reads what the CLI shows from the files of the run. The run
# ends with f06_finish.
f06_launch() {
  la6_side=$1; la6_run=$2; la6_container=$3; la6_volume=$4; shift 4
  la6_dir="$F01_DIR/$la6_run"
  mkdir -p "$la6_dir"
  f06_note_run "$la6_run"
  : >"$la6_dir/stderr"
  mkfifo "$la6_dir/stdin" || die "$F06_FLOW: cannot make a fifo in $la6_dir (reason above)"
  # The CLI gets neither write end of a fifo (3>&- 4>&-): only this script holds them.
  # shellcheck disable=SC2046 # f06_flags prints the options of a run
  docker run -i --name "$la6_container" $(f06_flags "$la6_volume") "$F01_CLI_IMAGE" "$@" \
    <"$la6_dir/stdin" >"$la6_dir/stdout" 2>"$la6_dir/stderr" 3>&- 4>&- &
  case "$la6_side" in
    old) F06_PID_OLD=$!; exec 3>"$la6_dir/stdin" ;;
    new) F06_PID_NEW=$!; exec 4>"$la6_dir/stdin" ;;
    *) die "$F06_FLOW: '$la6_side' is neither old nor new" ;;
  esac
}

# f06_say_old <line> / f06_say_new <line>: types one line to the existing or the
# new device. A device that already ended cannot read it: the write fails (the
# subshell ignores SIGPIPE, so the script is not killed) and is ignored, and the
# check of that run reports the end.
f06_say_old() { (trap '' PIPE; printf '%s\n' "$1" >&3) || true; }
f06_say_new() { (trap '' PIPE; printf '%s\n' "$1" >&4) || true; }

# f06_ended <container>: the container exists and is not running. A container
# that does not exist yet is not ended, and the inspect says so on stderr, which
# is why that one message is not shown.
f06_ended() {
  en6_state=$(docker inspect -f '{{.State.Status}}' "$1" 2>/dev/null) || return 1
  [ "$en6_state" != running ] && [ "$en6_state" != created ]
}

# f06_wait_text <container> <file> <text> <seconds>: polls the file every 0.2 s
# until it holds the text. Exit 1 when the container ended first (a last look is
# taken) or the time is up.
f06_wait_text() {
  wt6_container=$1; wt6_file=$2; wt6_text=$3; wt6_left=$(( $4 * 5 ))
  until f06_has "$wt6_file" "$wt6_text"; do
    if f06_ended "$wt6_container"; then f06_has "$wt6_file" "$wt6_text"; return $?; fi
    if [ "$wt6_left" -le 0 ]; then log "$F06_FLOW: timed out waiting for '$wt6_text' in $wt6_file"; return 1; fi
    sleep 0.2
    wt6_left=$((wt6_left - 1))
  done
}

# f06_interrupt <container>: Ctrl-C (SIGINT) to the CLI of that container.
f06_interrupt() {
  docker kill -s INT "$1" >/dev/null || fail "$F06_FLOW: could not send SIGINT to $1 (reason above)"
}

# f06_finish <old|new> <run> <container>: closes the standard input of the run (the
# end of input), waits for the CLI to end (a CLI that does not end in two minutes
# is removed and the check fails), sets F01_RC to its exit code and keeps its
# files.
f06_finish() {
  fi6_side=$1; fi6_run=$2; fi6_container=$3
  fi6_dir="$F01_DIR/$fi6_run"
  case "$fi6_side" in
    old) exec 3>&-; fi6_pid=$F06_PID_OLD ;;
    new) exec 4>&-; fi6_pid=$F06_PID_NEW ;;
    *) die "$F06_FLOW: '$fi6_side' is neither old nor new" ;;
  esac
  fi6_left=600
  until f06_ended "$fi6_container"; do
    if [ "$fi6_left" -le 0 ]; then
      fail "$F06_FLOW: $fi6_run did not end in two minutes after its input ended"
      docker rm -f -v "$fi6_container" >/dev/null || log "$F06_FLOW: could not remove $fi6_container"
      break
    fi
    sleep 0.2
    fi6_left=$((fi6_left - 1))
  done
  F01_RC=0
  wait "$fi6_pid" || F01_RC=$?
  rm -f "$fi6_dir/stdin"
  f06_keep "$fi6_container" "$fi6_dir"
}

# f06_collect <profile volume> <destination>: copies every file of the volume
# through a created, never started container of the CLI image (as
# f01_collect_profiles does for the volume of the existing device). Returns 1 with
# the docker message on stderr when a call fails.
f06_collect() {
  co6_log="$F01_DIR/collect-$(basename "$2").log"
  mkdir -p "$2"
  docker create --name "$F01_COLLECT" -v "$1:/profile:ro" "$F01_CLI_IMAGE" >"$co6_log" 2>&1 \
    || { cat "$co6_log" >&2; return 1; }
  co6_rc=0
  docker cp "$F01_COLLECT:/profile/." "$2" >>"$co6_log" 2>&1 || co6_rc=$?
  docker rm -v "$F01_COLLECT" >>"$co6_log" 2>&1 || co6_rc=$?
  if [ "$co6_rc" -ne 0 ]; then cat "$co6_log" >&2; return 1; fi
  return 0
}

# f06_preflight: none of the names this flow adds to F01's exists. Dies (exit 2)
# otherwise.
f06_preflight() {
  pf6_containers=$(docker ps -a --format '{{.Names}}') || die "$F06_FLOW: cannot list containers (reason above)"
  pf6_volumes=$(docker volume ls -q) || die "$F06_FLOW: cannot list volumes (reason above)"
  if f01_listed "$pf6_containers" "$F06_CLI2"; then die "$F06_FLOW: the container $F06_CLI2 exists (another run with prefix $F01_PREFIX? remove it, or pick another prefix)"; fi
  for pf6_name in "$F06_NEW_VOLUME" "$F06_SHARE"; do
    if f01_listed "$pf6_volumes" "$pf6_name"; then die "$F06_FLOW: the volume $pf6_name exists (another run with prefix $F01_PREFIX? remove it, or pick another prefix)"; fi
  done
}

# f06_cleanup_extra: removes what this flow added to F01's resources, only what
# this run created, before f01_cleanup. Returns 1 after trying everything when a
# removal failed.
f06_cleanup_extra() {
  ce6_rc=0
  if [ "$F01_OWNED" = " " ]; then return 0; fi
  ce6_names=$(docker ps -a --format '{{.Names}}') || { log "$F06_FLOW cleanup: cannot list containers (reason above)"; return 1; }
  if f01_listed "$ce6_names" "$F06_CLI2"; then
    if f01_owns_or_runs "$F06_CLI2"; then docker rm -f -v "$F06_CLI2" >/dev/null || { log "$F06_FLOW cleanup: could not remove container $F06_CLI2"; ce6_rc=1; }; fi
  fi
  ce6_volumes=$(docker volume ls -q) || { log "$F06_FLOW cleanup: cannot list volumes (reason above)"; return 1; }
  for ce6_v in "$F06_NEW_VOLUME" "$F06_SHARE"; do
    if f01_listed "$ce6_volumes" "$ce6_v"; then
      if f01_owns "$ce6_v"; then docker volume rm "$ce6_v" >/dev/null || { log "$F06_FLOW cleanup: could not remove volume $ce6_v"; ce6_rc=1; }; fi
    fi
  done
  return "$ce6_rc"
}

# f06_leftover_count: how many names of this run still exist, F01's count plus the
# ones this flow added. A failing docker call returns 2.
f06_leftover_count() {
  lc6_count=$(f01_leftover_count) || return 2
  lc6_containers=$(docker ps -a --format '{{.Names}}') || return 2
  lc6_volumes=$(docker volume ls -q) || return 2
  if f01_listed "$lc6_containers" "$F06_CLI2"; then lc6_count=$((lc6_count + 1)); fi
  for lc6_name in "$F06_NEW_VOLUME" "$F06_SHARE"; do
    if f01_listed "$lc6_volumes" "$lc6_name"; then lc6_count=$((lc6_count + 1)); fi
  done
  printf '%s\n' "$lc6_count"
}

# f06_start_node: the network, the four volumes, the capture and the node; sets
# F01_ADDR. The node takes new identities and mailboxes (the new device makes a
# mailbox when it links; the node owner opts in and sets a limit), for the network
# "public" only. The network is internal: no relay, no published port.
f06_start_node() {
  docker network create --internal "$F01_NETWORK" >"$F01_DIR/network-create.log" 2>&1 \
    || { cat "$F01_DIR/network-create.log" >&2; die "$F06_FLOW: cannot create the network"; }
  f01_own "$F01_NETWORK"
  for sn6_volume in "$F01_VOLUME" "$F01_PROFILE_VOLUME" "$F06_NEW_VOLUME" "$F06_SHARE"; do
    docker volume create --label "$E2E_VOLUME_LABEL" "$sn6_volume" >"$F01_DIR/volume-create-$sn6_volume.log" 2>&1 \
      || { cat "$F01_DIR/volume-create-$sn6_volume.log" >&2; die "$F06_FLOW: cannot create the volume $sn6_volume"; }
    f01_own "$sn6_volume"
  done
  # The capture starts before the node, so the first packet is in the pcap.
  f01_start_capture
  f01_make_node_key "$F01_VOLUME" "$F01_DIR"
  docker run -d --name "$F01_NODE" --network "$F01_NETWORK" -v "$F01_VOLUME:/data" \
    --mount "type=volume,src=$F01_VOLUME-key,dst=$F01_KEY_MOUNT,volume-subpath=operator-key,readonly" \
    -e "PIGEON_OPERATOR_KEY_FILE=$F01_KEY_MOUNT" \
    --init --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 256 --memory 256m \
    -e PIGEON_LISTEN="/ip4/0.0.0.0/tcp/$F01_PORT" \
    -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 \
    -e PIGEON_MAILBOX_ADMISSION=open -e PIGEON_MAX_MAILBOXES=16 \
    -e PIGEON_SERVED_NETWORKS="$F01_SERVED_HEX" \
    "$F01_NODE_IMAGE" >"$F01_DIR/node-run.log" 2>&1 \
    || { cat "$F01_DIR/node-run.log" >&2; die "$F06_FLOW: cannot start the node"; }
  f01_own "$F01_NODE"
  f01_wait_for "the node to be healthy" 180 f01_node_healthy || die "$F06_FLOW: the node never became healthy"
  docker logs "$F01_NODE" >"$F01_DIR/node-start.stdout" 2>"$F01_DIR/node-start.stderr" \
    || { cat "$F01_DIR/node-start.stderr" >&2; die "$F06_FLOW: docker logs of the node failed"; }
  F01_ADDR=$(node_listen_addr "$(cat "$F01_DIR/node-start.stdout")" "$F01_PORT") \
    || die "$F06_FLOW: the node printed no dialable LISTEN line"
  log "$F06_FLOW: node on $F01_ADDR"
}

# f06_create_account <run> <profile file> <password>: one `create-identity` on the
# volume of the existing device, driven like a user (f01_create), with the check
# of its output. The seed it shows is a canary (F06_SEED_RUNS). Returns 1 when it
# failed.
f06_create_account() {
  ca6_run=$1; ca6_file=$2
  F01_PASSWORD=$3
  f06_note_run "$ca6_run"
  F06_SEED_RUNS="$F06_SEED_RUNS$ca6_run "
  f01_create "$F01_DIR/$ca6_run" "$F01_SERVED_HEX" "$ca6_file"
  f01_check_created "$F01_DIR/$ca6_run"
  F01_PASSWORD=$F06_PW_A
  [ "$F01_RC" -eq 0 ]
}

# f06_setup: the run directory, the scratch directory, the passwords, the node
# and the account of the existing device (`account.db`, password A). Returns 1
# after a failed check when the account was not made.
f06_setup() {
  f01_enabled || return 1
  F01_DIR="$ART/$(printf '%s' "$F06_FLOW" | tr '[:upper:]' '[:lower:]')"
  mkdir "$F01_DIR" || die "$F06_FLOW: cannot create $F01_DIR (a run of the same id exists? set E2E_RUN_ID)"
  F01_TMP=$(mktemp -d "${TMPDIR:-/tmp}/e2e-f06.XXXXXX") || die "$F06_FLOW: mktemp failed (reason above)"
  F06_PW_A=$(f01_random 'A-Za-z0-9' 24)
  F06_PW_B=$(f01_random 'A-Za-z0-9' 24)
  F06_PW_W=$(f01_random 'A-Za-z0-9' 24)
  F01_PASSWORD=$F06_PW_A
  f06_start_node
  f06_create_account run-create account.db "$F06_PW_A"
}

# f06_teardown: the exit trap. A set -u abort reaches it as 0 in some shells: never
# re-raise that (trap_exit_status in checks.sh). Every normal end clears the trap
# first.
f06_teardown() {
  td6_rc=$?
  td6_rc=$(trap_exit_status "$td6_rc")
  f06_cleanup_extra || log "$F06_FLOW cleanup left resources (reason above)"
  f01_cleanup || log "F01 cleanup left resources (reason above)"
  stale_sweep - "$F01_PREFIX" || log "$F06_FLOW: the sweep left resources (reason above)"
  exit "$td6_rc"
}

# f06_begin: the self-tests, the checks of the prefix, the run directory and the
# exit trap; then the preflight and the images. Dies (exit 2) on a setup problem.
f06_begin() {
  harness_selftest_gate
  f01_selftests
  f01_prefix_ok "$F01_PREFIX" || die "$F06_FLOW: the prefix '$F01_PREFIX' is not usable (reason above)"
  docker info >/dev/null || die "cannot talk to the Docker daemon (reason above)"
  command -v python3 >/dev/null || die "$F06_FLOW: python3 is needed for the oracle of the canary keys"
  RUN_ID="${E2E_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-${F01_PREFIX#pigeon-}}"
  E2E_ARTIFACTS="${E2E_ARTIFACTS:-e2e/artifacts}"
  ART="$E2E_ARTIFACTS/$RUN_ID"
  mkdir -p "$E2E_ARTIFACTS"
  mkdir "$ART" || die "cannot create $ART (does a run of that id exist? set E2E_RUN_ID)"
  trap f06_teardown EXIT
  trap 'exit 130' INT TERM
  stale_sweep - "$F01_PREFIX" || die "$F06_FLOW: could not remove what an earlier run left (reason above)"
  f01_preflight
  f06_preflight
  f01_images_prepare
}

# f06_end: collects the disks, scans, removes everything the run created and
# checks nothing is left; exits 0 when no check failed, 1 otherwise.
f06_end() {
  f06_collect_disks
  f06_scan
  f06_cleanup_extra || fail "$F06_FLOW: cleanup could not remove everything the flow created"
  f01_cleanup || fail "$F06_FLOW: cleanup could not remove everything the flow created"
  en6_left=$(f06_leftover_count) || die "$F06_FLOW: cannot count leftovers (reason above)"
  if [ "$en6_left" -ne 0 ]; then fail "$F06_FLOW: $en6_left resources of the run are left behind"; fi
  trap - EXIT
  if [ "$FAILS" -gt 0 ]; then
    log "$F06_FLOW: $FAILS check(s) failed; artifacts in $ART"
    exit 1
  fi
  log "$F06_FLOW: all checks passed; artifacts in $ART"
}

# f06_flow: the account, the two refused linkings and the linking.
f06_flow() {
  if ! f06_setup; then fail "$F06_FLOW: the account was not made, the linking cannot run"; return 0; fi
  f06_link link-wrong-password wrong-password || log "$F06_FLOW: the wrong-password linking could not be driven"
  f06_link link-refused refused || log "$F06_FLOW: the refused linking could not be driven"
  if f06_link link success; then f06_after_link; else fail "$F06_FLOW: the linking did not complete"; fi
}
