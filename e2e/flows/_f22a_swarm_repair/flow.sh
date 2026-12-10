# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F22a: when a holder disappears, the swarm repairs the object after the
# grace. The Docker steps; the assertions are in assertions.sh. Sourced by red.sh
# of this directory (after the F01 files and e2e/flows/_m2_common/{contract,
# topology}.sh); it needs `log`, `pass`, `fail`, `die`, `ART`, `F01_DIR`,
# `F01_TMP` and the functions of F01.
#
# Who is who (the M2 topology of e2e/README.md): the swarm is pub1, pub2, pub3 and
# both, started again with the replication options of the test (threshold T,
# copies k, repair grace). alice is created through pub1 and writes one object
# through pub1; pub1 is the node the client reads and asks through for the whole
# flow, so it is never the node that is stopped. The stopped holder is the first of
# pub2, pub3 and both that holds a copy.
#
# Steps (the surface checks first, then the assertions):
#   S1 the CLI offers `put-object`, `get-object` and `copies`; the node offers
#      `--replication-threshold`, `--replication-k` and `--repair-grace-seconds`.
#   S2 the M2 topology starts; the four nodes of the swarm are started again with the
#      options of the test.
#   S3 alice is created; she writes one object; the flow waits for k copies. A1.
#   S4 one holder is stopped; right after, a read and the copies; a read inside the
#      grace and the repair counters. A2.
#   S5 the flow waits for k copies again. A3 and a read after the repair. A4.
#   S6 the canary scan.
# S2 to S6 have never run (red.sh header): the owning change may rewrite them.

# Test configuration: T = 2 and k = 3, so the four nodes of the swarm are above
# 1.25 T and the swarm is in k mode; a repair grace of 40 seconds; the flow reads
# 10 seconds after the stop, inside the grace. The assertions hold the rule of ADR
# 0033 section 2.7, never these numbers.
F22A_THRESHOLD=2
F22A_K=3
F22A_GRACE_SECONDS=40
F22A_INSIDE_GRACE_SECONDS=10
F22A_WAIT_SECONDS=90
F22A_OBJECT_BYTES=4096
F22A_NODES="pub1 pub2 pub3 both"
F22A_SHARE_VOLUME="$F01_PREFIX-share"
F22A_PASSWORD=""
F22A_MESSAGE=""
F22A_FORMS=""

# shellcheck source=assertions.sh
. e2e/flows/_f22a_swarm_repair/assertions.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh

# f22a_cli <run> <who> <standard input after the password> <command> [argument]...:
# one run of the CLI on the profile of <who>; the password is the first line of
# standard input. Leaves stdout and stderr in $F01_DIR/<run> and sets F01_RC.
f22a_cli() {
  fc_run=$1; fc_who=$2; fc_tail=$3; fc_command=$4; shift 4
  mkdir -p "$F01_DIR/$fc_run"
  F01_RC=0
  printf '%s\n%s' "$F22A_PASSWORD" "$fc_tail" \
    | docker run -i --name "$F01_CLI" --network "$F01_NETWORK" \
      --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --pids-limit 128 --memory "$F01_CLI_MEMORY" -v "$F01_PROFILE_VOLUME:/profile" -v "$F22A_SHARE_VOLUME:/share" "$F01_CLI_IMAGE" \
      "$fc_command" --profile "/profile/$fc_who.db" "$@" >"$F01_DIR/$fc_run/stdout" 2>"$F01_DIR/$fc_run/stderr" || F01_RC=$?
  docker rm -f -v "$F01_CLI" >/dev/null || log "F22a: could not remove $F01_CLI"
}

# f22a_copies_run <run> <object id>: the copies of the object through pub1; the answer is the stdout of the run.
f22a_copies_run() {
  f22a_cli "$1" alice "" copies --node "$(m2_addr pub1)" --network "$F01_SERVED_HEX" --object "$2"
  cat "$F01_DIR/$1/stdout"
}

# f22a_read_run <run> <object id>: a read of the object through pub1; the answer is the stdout of the run.
f22a_read_run() {
  f22a_cli "$1" alice "" get-object --node "$(m2_addr pub1)" --network "$F01_SERVED_HEX" --object "$2"
  cat "$F01_DIR/$1/stdout"
}

# f22a_repair_lines <short name>...: the lines `node=<name> repair_copies_made=<n>` of the nodes.
f22a_repair_lines() {
  for fl_short in "$@"; do
    fl_n=$(m2_counter "$(m2_node_status "$fl_short")" repair_copies_made) || die "F22a: the status of $fl_short has no repair_copies_made"
    printf 'node=%s repair_copies_made=%s\n' "$fl_short" "$fl_n"
  done
}

# f22a_has_k_copies <object id>: the swarm holds k live copies of the object.
f22a_has_k_copies() {
  fh_out=$(f22a_copies_run run-poll "$1")
  fh_n=$(f22a_copies "$fh_out" "$1") || return 1
  [ "$fh_n" = "$F22A_K" ]
}

# f22a_run: the surface checks, the topology, A1 to A4, the scan.
f22a_run() {
  f01_enabled || return 0
  F22A_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_PASSWORD=$F22A_PASSWORD
  F22A_MESSAGE="REPAIR-MSG-$(f01_random 'A-Za-z0-9' 24)"
  # S1: the surfaces come first. All of them are missing today.
  m2_assert_cli_has F22a put-object "the CLI has no 'put-object' command yet: a client cannot write an object to the swarm"
  m2_assert_cli_has F22a get-object "the CLI has no 'get-object' command yet: a client cannot read an object back"
  m2_assert_cli_has F22a copies "the CLI has no 'copies' command yet: nothing shows how many live copies an object has"
  m2_assert_node_has F22a --replication-threshold "the node has no '--replication-threshold' option yet: the mode switch cannot be set for a test"
  m2_assert_node_has F22a --replication-k "the node has no '--replication-k' option yet: the number of copies cannot be set"
  m2_assert_node_has F22a --repair-grace-seconds "the node has no '--repair-grace-seconds' option yet: the repair grace cannot be set"
  # S2
  m2_topology_up
  for fr_short in $F22A_NODES; do
    docker rm -f -v "$(m2_container "$fr_short")" >"$F01_DIR/rm-$fr_short.log" 2>&1 || { cat "$F01_DIR/rm-$fr_short.log" >&2; die "F22a: cannot stop $fr_short"; }
    m2_run_node "$(m2_container "$fr_short")" "$(m2_volume "$fr_short")" -e PIGEON_PEERS="$M2_DHT_ADDR" \
      -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 -e PIGEON_SERVED_NETWORKS="$F01_SERVED_HEX" \
      -e PIGEON_REPLICATION_THRESHOLD="$F22A_THRESHOLD" -e PIGEON_REPLICATION_K="$F22A_K" -e PIGEON_REPAIR_GRACE_SECONDS="$F22A_GRACE_SECONDS"
  done
  m2_volume_create F22a "$F22A_SHARE_VOLUME"
  # S3
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_ADDR=$(m2_addr pub1)
  f01_create "$F01_DIR/run-create-alice" "$F01_SERVED_HEX" alice.db
  fr_forms=$(f01_seed_forms "$(cat "$F01_DIR/run-create-alice/stdout")") || m2_red F22a A1 "the output of create-identity of alice holds no single seed grid"
  F22A_FORMS="$fr_forms
"
  f22a_cli run-put alice "$F22A_MESSAGE
" put-object --node "$(m2_addr pub1)" --network "$F01_SERVED_HEX" --bytes "$F22A_OBJECT_BYTES"
  fr_id=$(awk 'NF == 4 && $1 == "put" && $2 ~ /^object=/ { print substr($2, 8) }' "$F01_DIR/run-put/stdout")
  if [ -z "$fr_id" ]; then m2_red F22a A1 "the write of the object to pub1 stored nothing (exit $F01_RC, answer: $(m2_flat "$(cat "$F01_DIR/run-put/stdout")"))"; fi
  f01_wait_for "the object to have $F22A_K copies" "$F22A_WAIT_SECONDS" f22a_has_k_copies "$fr_id" || log "F22a: the object never reached $F22A_K copies"
  fr_copies=$(f22a_copies_run run-copies-1 "$fr_id")
  if f22a_a1_ok "$fr_copies" "$F22A_K" "$fr_id"; then pass "F22a A1: the object has $F22A_K holders"
  else m2_red F22a A1 "the object does not have $F22A_K holders in k mode (answer: $(m2_flat "$fr_copies"))"; fi
  # S4: stop the first holder that is not pub1.
  fr_stopped=""
  for fr_short in pub2 pub3 both; do
    if printf '%s\n' "$fr_copies" | grep -x -F -q -- "holder=$(m2_addr "$fr_short")"; then fr_stopped=$fr_short; break; fi
  done
  if [ -z "$fr_stopped" ]; then m2_red F22a A1 "none of pub2, pub3 and both is a holder of the object: the stop step has nothing to stop"; fi
  fr_remaining=$(for fr_short in $F22A_NODES; do if [ "$fr_short" != "$fr_stopped" ]; then echo "$fr_short"; fi; done)
  # shellcheck disable=SC2086
  fr_repair_before=$(f22a_repair_lines $fr_remaining)
  docker stop "$(m2_container "$fr_stopped")" >"$F01_DIR/stop-holder.log" 2>&1 || { cat "$F01_DIR/stop-holder.log" >&2; m2_red F22a A2 "cannot stop the holder $fr_stopped"; }
  fr_reads=$(f22a_read_run run-read-1 "$fr_id")
  sleep "$F22A_INSIDE_GRACE_SECONDS"
  fr_reads="$fr_reads
$(f22a_read_run run-read-2 "$fr_id")"
  fr_copies=$(f22a_copies_run run-copies-2 "$fr_id")
  # shellcheck disable=SC2086
  fr_repair_inside=$(f22a_repair_lines $fr_remaining)
  if f22a_a2_ok "$fr_copies" "$F22A_K" "$fr_id" "$fr_repair_before" "$fr_repair_inside"; then pass "F22a A2: no repair copy was made before the grace ended"
  else m2_red F22a A2 "a repair copy was made before the grace ended, or the stopped holder still counts (answer: $(m2_flat "$fr_copies"))"; fi
  # S5
  f01_wait_for "the repair to bring the object back to $F22A_K copies" "$((F22A_GRACE_SECONDS + F22A_WAIT_SECONDS))" f22a_has_k_copies "$fr_id" || log "F22a: the object never reached $F22A_K copies after the stop"
  fr_copies=$(f22a_copies_run run-copies-3 "$fr_id")
  # shellcheck disable=SC2086
  fr_repair_after=$(f22a_repair_lines $fr_remaining)
  fr_reads="$fr_reads
$(f22a_read_run run-read-3 "$fr_id")"
  if f22a_a3_ok "$fr_copies" "$F22A_K" "$fr_id" "$(m2_addr "$fr_stopped")" "$fr_repair_before" "$fr_repair_after"; then pass "F22a A3: after the grace the object has $F22A_K live copies on the remaining nodes"
  else m2_red F22a A3 "after the grace the object does not have $F22A_K live copies on the remaining nodes (answer: $(m2_flat "$fr_copies"))"; fi
  fr_reads=$(printf '%s\n' "$fr_reads" | sed '/^$/d')
  if f22a_a4_ok "$fr_reads" "$fr_id" "$F22A_OBJECT_BYTES" 3; then pass "F22a A4: the object was readable throughout"
  else m2_red F22a A4 "a read of the object failed during the stop, the grace or the repair (reads: $(m2_flat "$fr_reads"))"; fi
  # S6
  f22a_scan
}

# f22a_cleanup_extra: removes what F22a added to the topology, only what this run created.
f22a_cleanup_extra() {
  m2_cleanup_owned F22a "" "$F22A_SHARE_VOLUME"
}

# f22a_scan: the canary scan after the last assertion, with its planted-copy control first (m2_scan in
# e2e/flows/_m2_common/helpers.sh).
f22a_scan() {
  m2_scan F22a "$(m2_containers)" "$F22A_FORMS" "" "" "$F22A_PASSWORD" "$F22A_MESSAGE"
}
