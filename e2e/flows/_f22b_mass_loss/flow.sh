# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F22b: every holder of an object is lost; clients detect it and recover what
# they hold. The Docker steps; the assertions are in assertions.sh. Sourced by
# red.sh of this directory (after the F01 files and e2e/flows/_m2_common/{contract,
# topology}.sh); it needs `log`, `pass`, `fail`, `die`, `ART`, `F01_DIR`, `F01_TMP`
# and the functions of F01.
#
# Who is who (the M2 topology of e2e/README.md): the swarm is pub1, pub2, pub3 and
# both, started again with the replication options of the test (threshold T,
# copies k, a repair grace longer than the run). alice is created through pub1.
# The reader node R of an event is the first of the four that is not a holder of the
# object of that event; every client call after the loss goes through R.
#
# Steps (the surface checks first, then the assertions):
#   S1 the CLI offers `put-object`, `get-object`, `copies`, `outbox-state` and
#      `republish`; the node offers `--replication-threshold`, `--replication-k`
#      and `--repair-grace-seconds`.
#   S2 the M2 topology starts; the four nodes of the swarm are started again with
#      the options of the test.
#   S3 event 1, a history object: alice writes one object and the flow waits for k
#      copies; R reads it (control); every holder is stopped and no other node; R
#      reads again. ML1. Every live node answers a read of it. ML3.
#   S4 alice republishes the object under a new object id; the new id reads back,
#      the old one stays unavailable. ML2b.
#   S5 event 2, a message in flight: the stopped nodes start again (`docker start`,
#      so their logs of event 1 stay for the scan); bob registers an inbox and writes
#      his card; alice sends a text to it and its copy is taken and awaits its
#      acknowledgement; the digest of the stored blob is read from the nodes that
#      hold it; every holder of the copy is stopped and no other node; after the
#      re-seal wait alice sends again through R, bob registers again through R, and
#      the digest of the new blob is read from the nodes that hold it. ML2a.
#   S6 the canary scan.
# S2 to S6 have never run (red.sh header): the owning change may rewrite them.

# Test configuration: T = 2 and k = 2, so the four nodes of the swarm are above
# 1.25 T and the swarm is in k mode with two holders per object; a repair grace of
# 7200 seconds, longer than the run, so no repair copy is made between the two stops;
# the read deadline of 15 seconds. The wait before the re-seal is the validated
# `OutboxSettings` field of ADR 0021 section 2.6.2 (range 1 hour to 7 days): the
# test sets it to its floor, 3600 seconds, through the option of `resend` and never
# below it; the owning change may replace the real wait by the manual clock of the
# profile. The assertions hold the rules of ADR 0033 section 2.6 and ADR 0021
# section 2.6.2, never these numbers.
F22B_THRESHOLD=2
F22B_K=2
F22B_GRACE_SECONDS=7200
F22B_READ_DEADLINE_SECONDS=15
F22B_HANG_SECONDS=60
F22B_RESEAL_WAIT_SECONDS=3600
F22B_WAIT_SECONDS=90
F22B_OBJECT_BYTES=4096
F22B_NODES="pub1 pub2 pub3 both"
F22B_SHARE_VOLUME="$F01_PREFIX-share"
F22B_PASSWORD=""
F22B_MESSAGE=""
F22B_FORMS=""

# shellcheck source=assertions.sh
. e2e/flows/_f22b_mass_loss/assertions.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh

# f22b_cli <run> <who> <standard input after the password> <command> [argument]...:
# one run of the CLI on the profile of <who>; the password is the first line of
# standard input; a run that does not end inside the hang limit is killed. Leaves
# stdout and stderr in $F01_DIR/<run> and sets F01_RC.
f22b_cli() {
  fc_run=$1; fc_who=$2; fc_tail=$3; fc_command=$4; shift 4
  mkdir -p "$F01_DIR/$fc_run"
  F01_RC=0
  printf '%s\n%s' "$F22B_PASSWORD" "$fc_tail" \
    | timeout "$F22B_HANG_SECONDS" docker run -i --name "$F01_CLI" --network "$F01_NETWORK" \
      --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --pids-limit 128 --memory "$F01_CLI_MEMORY" -v "$F01_PROFILE_VOLUME:/profile" -v "$F22B_SHARE_VOLUME:/share" "$F01_CLI_IMAGE" \
      "$fc_command" --profile "/profile/$fc_who.db" "$@" >"$F01_DIR/$fc_run/stdout" 2>"$F01_DIR/$fc_run/stderr" || F01_RC=$?
  docker rm -f -v "$F01_CLI" >/dev/null || log "F22b: could not remove $F01_CLI"
}

# f22b_copies_run <run> <node> <object id>: the copies of the object through <node>; the answer is the stdout of the run.
f22b_copies_run() {
  f22b_cli "$1" alice "" copies --node "$(m2_addr "$2")" --network "$F01_SERVED_HEX" --object "$3"
  cat "$F01_DIR/$1/stdout"
}

# f22b_read_run <run> <node> <object id>: a read of the object through <node>; the answer is the stdout of the run.
f22b_read_run() {
  f22b_cli "$1" alice "" get-object --node "$(m2_addr "$2")" --network "$F01_SERVED_HEX" --object "$3"
  cat "$F01_DIR/$1/stdout"
}

# f22b_has_k_copies <node> <object id>: the swarm holds k live copies of the object.
f22b_has_k_copies() {
  fk_out=$(f22b_copies_run run-poll "$1" "$2")
  fk_n=$(f22b_copies "$fk_out" "$2") || return 1
  [ "$fk_n" = "$F22B_K" ]
}

# f22b_start_nodes <short name>...: removes the container of each node and starts it again on its
# own volume with the options of the test (a stopped holder keeps its disk).
f22b_start_nodes() {
  for fs_short in "$@"; do
    docker rm -f -v "$(m2_container "$fs_short")" >"$F01_DIR/rm-$fs_short.log" 2>&1 || { cat "$F01_DIR/rm-$fs_short.log" >&2; die "F22b: cannot remove $fs_short"; }
    m2_run_node "$(m2_container "$fs_short")" "$(m2_volume "$fs_short")" -e PIGEON_PEERS="$M2_DHT_ADDR" \
      -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 -e PIGEON_SERVED_NETWORKS="$F01_SERVED_HEX" \
      -e PIGEON_REPLICATION_THRESHOLD="$F22B_THRESHOLD" -e PIGEON_REPLICATION_K="$F22B_K" -e PIGEON_REPAIR_GRACE_SECONDS="$F22B_GRACE_SECONDS"
  done
}

# f22b_resume_nodes <short name>...: starts each stopped node again with `docker start`: same
# container, options and volume, and its logs of the earlier steps stay for the canary scan.
f22b_resume_nodes() {
  for fu_short in "$@"; do
    docker start "$(m2_container "$fu_short")" >"$F01_DIR/start-$fu_short.log" 2>&1 || { cat "$F01_DIR/start-$fu_short.log" >&2; die "F22b: cannot start $fu_short again"; }
    f01_wait_for "$fu_short to be healthy again" 90 m2_healthy "$(m2_container "$fu_short")" || die "F22b: $fu_short did not become healthy again"
  done
}

# f22b_holder_names <copies output>: the nodes of the swarm that hold a copy, one name per line.
f22b_holder_names() {
  for fn_short in $F22B_NODES; do
    if printf '%s\n' "$1" | grep -x -F -q -- "holder=$(m2_addr "$fn_short")"; then echo "$fn_short"; fi
  done
}

# f22b_running <short name>: the container of the node runs.
f22b_running() {
  [ "$(docker inspect -f '{{.State.Running}}' "$(m2_container "$1")")" = true ]
}

# f22b_live_names: the nodes of the swarm that run now, one name per line.
f22b_live_names() {
  for fl_short in $F22B_NODES; do
    if f22b_running "$fl_short"; then echo "$fl_short"; fi
  done
}

# f22b_stopped_addresses: the address of every node of the swarm that does not run now, one per line.
f22b_stopped_addresses() {
  for fa_short in $F22B_NODES; do
    if ! f22b_running "$fa_short"; then m2_addr "$fa_short"; fi
  done
}

# f22b_reader <holder names>: the first node of the swarm that is not in the list; exit 1 when every node holds.
f22b_reader() {
  for fr_short in $F22B_NODES; do
    if ! printf '%s\n' "$1" | grep -x -F -q -- "$fr_short"; then echo "$fr_short"; return 0; fi
  done
  return 1
}

# f22b_stop_holders <copies output> <assertion id>: stops every holder of the object and no other node.
# Red at <assertion id> when a holder is no node of the swarm or one cannot be stopped. Not for use in a
# command substitution: the red exit must leave the run.
f22b_stop_holders() {
  fh_names=$(f22b_holder_names "$1")
  fh_count=$(printf '%s\n' "$1" | grep -c '^holder=') || true
  if [ -z "$fh_names" ] || [ "$(printf '%s\n' "$fh_names" | grep -c .)" != "$fh_count" ]; then
    m2_red F22b "$2" "a holder of the object is not a node of the swarm (answer: $(m2_flat "$1"))"
  fi
  for fh_short in $fh_names; do
    docker stop "$(m2_container "$fh_short")" >"$F01_DIR/stop-$fh_short.log" 2>&1 || { cat "$F01_DIR/stop-$fh_short.log" >&2; m2_red F22b "$2" "cannot stop the holder $fh_short"; }
  done
}

# f22b_account <who> <node address>: create-identity of <who> on the node, in the public network; keeps the seed forms.
f22b_account() {
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_ADDR=$2
  f01_create "$F01_DIR/run-create-$1" "$F01_SERVED_HEX" "$1.db"
  fc_forms=$(f01_seed_forms "$(cat "$F01_DIR/run-create-$1/stdout")") || m2_red F22b ML1 "the output of create-identity of $1 holds no single seed grid"
  F22B_FORMS="$F22B_FORMS$fc_forms
"
}

# f22b_run: the surface checks, the topology, ML1, ML3, ML2b, ML2a, the scan.
f22b_run() {
  f01_enabled || return 0
  F22B_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_PASSWORD=$F22B_PASSWORD
  F22B_MESSAGE="LOSS-MSG-$(f01_random 'A-Za-z0-9' 24)"
  # S1: the surfaces come first. All of them are missing today.
  m2_assert_cli_has F22b put-object "the CLI has no 'put-object' command yet: a client cannot write an object to the swarm"
  m2_assert_cli_has F22b get-object "the CLI has no 'get-object' command yet: a client cannot read an object back"
  m2_assert_cli_has F22b copies "the CLI has no 'copies' command yet: nothing shows how many live copies an object has"
  m2_assert_cli_has F22b outbox-state "the CLI has no 'outbox-state' command yet: nothing shows whether a sent text awaits its acknowledgement"
  m2_assert_cli_has F22b republish "the CLI has no 'republish' command yet: a device cannot restore an object it holds under a new object id"
  m2_assert_node_has F22b --replication-threshold "the node has no '--replication-threshold' option yet: the mode switch cannot be set for a test"
  m2_assert_node_has F22b --replication-k "the node has no '--replication-k' option yet: the number of copies cannot be set"
  m2_assert_node_has F22b --repair-grace-seconds "the node has no '--repair-grace-seconds' option yet: the repair grace cannot be set"
  # S2
  m2_topology_up
  # shellcheck disable=SC2086
  f22b_start_nodes $F22B_NODES
  m2_volume_create F22b "$F22B_SHARE_VOLUME"
  # S3
  f22b_account alice "$(m2_addr pub1)"
  f22b_cli run-put alice "" put-object --node "$(m2_addr pub1)" --network "$F01_SERVED_HEX" --bytes "$F22B_OBJECT_BYTES"
  fx_id=$(awk 'NF == 4 && $1 == "put" && $2 ~ /^object=/ { print substr($2, 8) }' "$F01_DIR/run-put/stdout")
  if [ -z "$fx_id" ]; then m2_red F22b ML1 "the write of the object to pub1 stored nothing (exit $F01_RC, answer: $(m2_flat "$(cat "$F01_DIR/run-put/stdout")"))"; fi
  f01_wait_for "the object to have $F22B_K copies" "$F22B_WAIT_SECONDS" f22b_has_k_copies pub1 "$fx_id" || log "F22b: the object never reached $F22B_K copies"
  fx_copies=$(f22b_copies_run run-copies-1 pub1 "$fx_id")
  fx_holders=$(f22b_holder_names "$fx_copies")
  fx_reader=$(f22b_reader "$fx_holders") || m2_red F22b ML1 "every node of the swarm holds the object: no live node is left to read through (answer: $(m2_flat "$fx_copies"))"
  fx_control=$(f22b_read_run run-read-control "$fx_reader" "$fx_id")
  f22b_stop_holders "$fx_copies" ML1
  fx_t0=$(date +%s)
  fx_after=$(f22b_read_run run-read-lost "$fx_reader" "$fx_id")
  fx_elapsed=$(( $(date +%s) - fx_t0 ))
  fx_stopped=$(f22b_stopped_addresses)
  if f22b_ml1_ok "$fx_control" "$fx_copies" "$fx_stopped" "$fx_after" "$fx_elapsed" "$F22B_READ_DEADLINE_SECONDS" "$fx_id" "$F22B_OBJECT_BYTES"
  then pass "F22b ML1: the read through $fx_reader got ObjectUnavailable in $fx_elapsed s after every holder was stopped"
  else m2_red F22b ML1 "after the stop of every holder and no other node, the read did not end in ObjectUnavailable inside ${F22B_READ_DEADLINE_SECONDS}s (took ${fx_elapsed}s, answer: $(m2_flat "$fx_after"), stopped: $(m2_flat "$fx_stopped"))"; fi
  fx_answers=""
  for fx_short in $(f22b_live_names); do
    fx_answer=$(f22b_read_run "run-read-lost-$fx_short" "$fx_short" "$fx_id" | sed '/^$/d')
    fx_answers="$fx_answers
node=$fx_short $fx_answer"
  done
  if f22b_ml3_ok "$fx_answers" "$(f22b_live_names)" "$fx_id"; then pass "F22b ML3: every live node answered ObjectUnavailable"
  else m2_red F22b ML3 "a live node did not answer the read of the lost object with ObjectUnavailable (answers: $(m2_flat "$fx_answers"))"; fi
  # S4
  f22b_cli run-republish alice "" republish --node "$(m2_addr "$fx_reader")" --network "$F01_SERVED_HEX" --object "$fx_id"
  fx_republish=$(cat "$F01_DIR/run-republish/stdout")
  fx_new=$(printf '%s\n' "$fx_republish" | awk 'NF == 3 && $1 == "republished" && $3 ~ /^new=/ { print substr($3, 5) }')
  if [ -z "$fx_new" ]; then m2_red F22b ML2b "the republish of the object printed no new object id (exit $F01_RC, answer: $(m2_flat "$fx_republish"))"; fi
  fx_new_read=$(f22b_read_run run-read-new "$fx_reader" "$fx_new")
  fx_old_read=$(f22b_read_run run-read-old "$fx_reader" "$fx_id")
  if f22b_ml2b_ok "$fx_republish" "$fx_id" "$fx_old_read" "$fx_new_read" "$F22B_OBJECT_BYTES"
  then pass "F22b ML2b: the republish restored the object under a new id and the old id stays unavailable"
  else m2_red F22b ML2b "the republish did not restore the object under a new object id, or the old id is readable or not typed (new: $(m2_flat "$fx_new_read"), old: $(m2_flat "$fx_old_read"))"; fi
  # S5
  # shellcheck disable=SC2046
  f22b_resume_nodes $(for fx_short in $F22B_NODES; do if ! f22b_running "$fx_short"; then echo "$fx_short"; fi; done)
  f22b_message_event
  # S6
  f22b_scan
}

# f22b_message_event: event 2, the message in flight. ML2a.
f22b_message_event() {
  fe_pub1=$(m2_addr pub1)
  f22b_account bob "$fe_pub1"
  f22b_cli run-card-bob bob "" receive --node "$fe_pub1" --network "$F01_SERVED_HEX" --card-out /share/bob.card --timeout-secs 3
  f22b_cli run-send alice "$F22B_MESSAGE
" send --node "$fe_pub1" --network "$F01_SERVED_HEX" --to /share/bob.card
  f22b_cli run-outbox-1 alice "" outbox-state --node "$fe_pub1" --network "$F01_SERVED_HEX"
  fe_before=$(cat "$F01_DIR/run-outbox-1/stdout")
  fe_mid=$(printf '%s\n' "$fe_before" | awk 'NF == 3 && $1 ~ /^message=/ { print substr($1, 9) }')
  fe_object=$(printf '%s\n' "$fe_before" | awk 'NF == 3 && $3 ~ /^object=/ { print substr($3, 8) }')
  if [ -z "$fe_mid" ] || [ -z "$fe_object" ]; then m2_red F22b ML2a "outbox-state of alice shows no record of the sent text (exit $F01_RC, answer: $(m2_flat "$fe_before"))"; fi
  fe_copies=$(f22b_copies_run run-copies-msg pub1 "$fe_object")
  fe_reader=$(f22b_reader "$(f22b_holder_names "$fe_copies")") || m2_red F22b ML2a "every node of the swarm holds the copy of the text: no live node is left to send through (answer: $(m2_flat "$fe_copies"))"
  f22b_stop_holders "$fe_copies" ML2a
  sleep "$F22B_RESEAL_WAIT_SECONDS"
  f22b_cli run-resend alice "" resend --node "$(m2_addr "$fe_reader")" --network "$F01_SERVED_HEX" --reseal-wait-seconds "$F22B_RESEAL_WAIT_SECONDS"
  f22b_cli run-receive-bob bob "$F22B_MESSAGE
" receive --node "$(m2_addr "$fe_reader")" --network "$F01_SERVED_HEX" --card-out /share/bob-again.card --expect-stdin --timeout-secs 30
  fe_shown=$(cat "$F01_DIR/run-receive-bob/stdout")
  f22b_cli run-outbox-2 alice "" outbox-state --node "$(m2_addr "$fe_reader")" --network "$F01_SERVED_HEX"
  fe_after=$(cat "$F01_DIR/run-outbox-2/stdout")
  fe_object_after=$(printf '%s\n' "$fe_after" | awk 'NF == 3 && $3 ~ /^object=/ { print substr($3, 8) }')
  if [ -z "$fe_object_after" ]; then m2_red F22b ML2a "outbox-state of alice shows no record of the text after the recovery (answer: $(m2_flat "$fe_after"))"; fi
  fe_copies_after=$(f22b_copies_run run-copies-msg-after "$fe_reader" "$fe_object_after")
  if f22b_ml2a_ok "$fe_before" "$fe_after" "$fe_mid" "$(printf '%s\n' "$fe_shown" | grep '^received message=')" "$fe_copies" "$fe_copies_after"
  then pass "F22b ML2a: the text was sealed again once, shown once and acknowledged"
  else m2_red F22b ML2a "the lost text was not restored by one re-seal: same message id, another blob digest on the nodes, shown once, acknowledged (outbox now: $(m2_flat "$fe_after"), copies now: $(m2_flat "$fe_copies_after"), bob: $(m2_flat "$fe_shown"))"; fi
}

# f22b_cleanup_extra: removes what F22b added to the topology, only what this run created.
f22b_cleanup_extra() {
  m2_cleanup_owned F22b "" "$F22B_SHARE_VOLUME"
}

# f22b_scan: the canary scan after the last assertion, with its planted-copy control first (m2_scan in
# e2e/flows/_m2_common/helpers.sh).
f22b_scan() {
  m2_scan F22b "$(m2_containers)" "$F22B_FORMS" "" "" "$F22B_PASSWORD" "$F22B_MESSAGE"
}
