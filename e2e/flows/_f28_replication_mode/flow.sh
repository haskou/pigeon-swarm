# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F28: a swarm switches between full and k replication with hysteresis and
# loses nothing on the way. The Docker steps; the assertions are in assertions.sh.
# Sourced by red.sh of this directory (after the F01 files and e2e/flows/
# _m2_common/{contract,topology}.sh); it needs `log`, `pass`, `fail`, `die`, `ART`,
# `F01_DIR`, `F01_TMP` and the functions of F01.
#
# Who is who (the M2 topology of e2e/README.md): the swarm is pub1, pub2, pub3 and
# both, started again with the replication options of the test. `both` is stopped
# first, so the swarm starts with N = 3 (at most T); it is started again (N = 4,
# above 1.25 T); then `both` and pub3 are stopped one after the other (N = 2, below
# 0.75 T). alice is created through pub1 and writes the objects through pub1; pub1
# and pub2 are never stopped.
#
# Steps (the surface checks first, then the assertions):
#   S1 the CLI offers `put-object`, `get-object` and `copies`; the node offers
#      `--replication-threshold`, `--replication-k`, `--mode-dwell-seconds` and
#      `--repair-grace-seconds`.
#   S2 the M2 topology starts; the four nodes are started again with the options of
#      the test; `both` is stopped.
#   S3 alice is created and writes F28_OBJECTS objects; the flow waits until every
#      node holds all of them. A1.
#   S4 `both` is started again; the flow waits for k mode on every node. A2, A3.
#   S5 `both`, then pub3, are stopped, each after the swarm has k copies again; the
#      flow waits for full mode. A4.
#   S6 every object is read back. A5.
#   S7 the canary scan.
# S2 to S7 have never run (red.sh header): the owning change may rewrite them.

# Test configuration: T = 3 and k = 2, so N = 4 is above 1.25 T (3.75) and N = 2 is
# below 0.75 T (2.25); the dwell before the switch to full is 30 seconds, the repair
# grace 20 seconds. The assertions hold the rule of the replication design, never these
# numbers.
F28_THRESHOLD=3
F28_K=2
F28_DWELL_SECONDS=30
F28_GRACE_SECONDS=20
F28_OBJECTS=4
F28_OBJECT_BYTES=4096
F28_WAIT_SECONDS=120
F28_NODES="pub1 pub2 pub3 both"
F28_SHARE_VOLUME="$F01_PREFIX-share"
F28_PASSWORD=""
F28_MESSAGE=""
F28_FORMS=""

# shellcheck source=assertions.sh
. e2e/flows/_f28_replication_mode/assertions.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh

# f28_cli <run> <who> <standard input after the password> <command> [argument]...:
# one run of the CLI on the profile of <who>; the password is the first line of
# standard input. Leaves stdout and stderr in $F01_DIR/<run> and sets F01_RC.
f28_cli() {
  fc_run=$1; fc_who=$2; fc_tail=$3; fc_command=$4; shift 4
  mkdir -p "$F01_DIR/$fc_run"
  F01_RC=0
  printf '%s\n%s' "$F28_PASSWORD" "$fc_tail" \
    | docker run -i --name "$F01_CLI" --network "$F01_NETWORK" \
      --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --pids-limit 128 --memory "$F01_CLI_MEMORY" -v "$F01_PROFILE_VOLUME:/profile" -v "$F28_SHARE_VOLUME:/share" "$F01_CLI_IMAGE" \
      "$fc_command" --profile "/profile/$fc_who.db" "$@" >"$F01_DIR/$fc_run/stdout" 2>"$F01_DIR/$fc_run/stderr" || F01_RC=$?
  docker rm -f -v "$F01_CLI" >/dev/null || log "F28: could not remove $F01_CLI"
}

# f28_token <status text> <name>: prints <n> or the word of the one line `<name>=<value>`.
f28_token() {
  printf '%s\n' "${1:-}" | LC_ALL=C awk -v name="${2:-}" '
    BEGIN { prefix = name "=" }
    index($0, prefix) == 1 { n++; found = substr($0, length(prefix) + 1) }
    END { if (n != 1 || found == "") exit 1; print found }'
}

# f28_node_lines <short name>...: the lines `node=<name> mode=<m> objects_held=<n>`.
f28_node_lines() {
  for fl_short in "$@"; do
    fl_status=$(m2_node_status "$fl_short")
    fl_mode=$(f28_token "$fl_status" mode) || fl_mode=unreadable
    fl_held=$(f28_token "$fl_status" objects_held) || fl_held=unreadable
    printf 'node=%s mode=%s objects_held=%s\n' "$fl_short" "$fl_mode" "$fl_held"
  done
}

# f28_all_held <short name>...: every node holds all the objects, in full mode.
f28_all_held() {
  fah_lines=$(f28_node_lines "$@")
  f28_nodes "$fah_lines" full "$F28_OBJECTS" >/dev/null
}

# f28_all_in_k_mode <short name>...: every node reports k mode.
f28_all_in_k_mode() {
  fak_lines=$(f28_node_lines "$@")
  [ "$(printf '%s\n' "$fak_lines" | grep -c ' mode=k ')" = "$#" ]
}

# f28_delete_lines <short name>...: the lines `deleted object=<id> confirmed=<n>` of the status files.
f28_delete_lines() {
  for fd_short in "$@"; do
    m2_node_status "$fd_short" | grep '^deleted ' || true
  done
}

# f28_copy_lines: the line `object=<id> copies=<n>` of `copies` for every written object.
f28_copy_lines() {
  for fc_id in $F28_IDS; do
    f28_cli "run-copies-$fc_id" alice "" copies --node "$(m2_addr pub1)" --network "$F01_SERVED_HEX" --object "$fc_id"
    awk -v id="$fc_id" '$1 == "object=" id && $2 ~ /^copies=/ { print }' "$F01_DIR/run-copies-$fc_id/stdout"
  done
}

# f28_digest_lines: the line `object=<id> sha256=<hex>` of a read of every written object through pub1.
f28_digest_lines() {
  for fg_id in $F28_IDS; do
    f28_cli "run-get-$fg_id" alice "" get-object --node "$(m2_addr pub1)" --network "$F01_SERVED_HEX" --object "$fg_id" --print-digest
    awk -v id="$fg_id" '$1 == "object=" id && $2 ~ /^sha256=/ { print }' "$F01_DIR/run-get-$fg_id/stdout"
  done
}

# f28_restart <short name>: the node started again with the options of the test.
f28_restart() {
  docker rm -f -v "$(m2_container "$1")" >"$F01_DIR/rm-$1.log" 2>&1 || { cat "$F01_DIR/rm-$1.log" >&2; die "F28: cannot stop $1"; }
  m2_run_node "$(m2_container "$1")" "$(m2_volume "$1")" -e PIGEON_PEERS="$M2_DHT_ADDR" \
    -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 -e PIGEON_SERVED_NETWORKS="$F01_SERVED_HEX" \
    -e PIGEON_REPLICATION_THRESHOLD="$F28_THRESHOLD" -e PIGEON_REPLICATION_K="$F28_K" \
    -e PIGEON_MODE_DWELL_SECONDS="$F28_DWELL_SECONDS" -e PIGEON_REPAIR_GRACE_SECONDS="$F28_GRACE_SECONDS"
}

# f28_stop <short name>: the node is stopped (its volume stays).
f28_stop() {
  docker stop "$(m2_container "$1")" >"$F01_DIR/stop-$1.log" 2>&1 || { cat "$F01_DIR/stop-$1.log" >&2; die "F28: cannot stop $1"; }
}

# f28_run: the surface checks, the topology, A1 to A5, the scan.
f28_run() {
  f01_enabled || return 0
  F28_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_PASSWORD=$F28_PASSWORD
  F28_MESSAGE="MODE-MSG-$(f01_random 'A-Za-z0-9' 24)"
  # S1: the surfaces come first. All of them are missing today.
  m2_assert_cli_has F28 put-object "the CLI has no 'put-object' command yet: a client cannot write an object to the swarm"
  m2_assert_cli_has F28 get-object "the CLI has no 'get-object' command yet: a client cannot read an object back"
  m2_assert_cli_has F28 copies "the CLI has no 'copies' command yet: nothing shows how many copies an object has"
  m2_assert_node_has F28 --replication-threshold "the node has no '--replication-threshold' option yet: the mode switch cannot be set for a test"
  m2_assert_node_has F28 --replication-k "the node has no '--replication-k' option yet: the number of copies cannot be set"
  m2_assert_node_has F28 --mode-dwell-seconds "the node has no '--mode-dwell-seconds' option yet: the dwell before the switch to full cannot be set"
  m2_assert_node_has F28 --repair-grace-seconds "the node has no '--repair-grace-seconds' option yet: the repair grace cannot be set"
  # S2
  m2_topology_up
  for fr_short in $F28_NODES; do f28_restart "$fr_short"; done
  f28_stop both
  m2_volume_create F28 "$F28_SHARE_VOLUME"
  # S3
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_ADDR=$(m2_addr pub1)
  f01_create "$F01_DIR/run-create-alice" "$F01_SERVED_HEX" alice.db
  fr_forms=$(f01_seed_forms "$(cat "$F01_DIR/run-create-alice/stdout")") || m2_red F28 A1 "the output of create-identity of alice holds no single seed grid"
  F28_FORMS="$fr_forms
"
  F28_IDS=""
  F28_WRITTEN=""
  fr_n=0
  while [ "$fr_n" -lt "$F28_OBJECTS" ]; do
    fr_n=$((fr_n + 1))
    f28_cli "run-put-$fr_n" alice "$F28_MESSAGE $fr_n
" put-object --node "$(m2_addr pub1)" --network "$F01_SERVED_HEX" --bytes "$F28_OBJECT_BYTES" --print-digest
    fr_digest=$(awk 'NF == 2 && $1 ~ /^object=/ && $2 ~ /^sha256=/ { print }' "$F01_DIR/run-put-$fr_n/stdout")
    if [ -z "$fr_digest" ]; then m2_red F28 A1 "write $fr_n of the objects stored nothing at pub1 (exit $F01_RC, answer: $(m2_flat "$(cat "$F01_DIR/run-put-$fr_n/stdout")"))"; fi
    F28_WRITTEN="$F28_WRITTEN$fr_digest
"
    F28_IDS="$F28_IDS $(printf '%s' "$fr_digest" | awk '{ print substr($1, 8) }')"
  done
  f01_wait_for "every node to hold the $F28_OBJECTS objects" "$F28_WAIT_SECONDS" f28_all_held pub1 pub2 pub3 || log "F28: the nodes never held every object"
  if f28_a1_ok "$(f28_node_lines pub1 pub2 pub3)" "$F28_OBJECTS" 3 "$F28_THRESHOLD"; then pass "F28 A1: with N at most T every node holds every object"
  else m2_red F28 A1 "with N = 3 and T = $F28_THRESHOLD a node is not in full mode or does not hold every object ($(m2_flat "$(f28_node_lines pub1 pub2 pub3)"))"; fi
  # S4
  docker start "$(m2_container both)" >"$F01_DIR/start-both.log" 2>&1 || { cat "$F01_DIR/start-both.log" >&2; m2_red F28 A2 "cannot start both again"; }
  f01_wait_for "both to be healthy again" 90 m2_healthy "$(m2_container both)" || m2_red F28 A2 "both did not become healthy again"
  f01_wait_for "every node to report k mode" "$F28_WAIT_SECONDS" f28_all_in_k_mode pub1 pub2 pub3 both || log "F28: the nodes never all reported k mode"
  fr_copies=$(f28_copy_lines)
  if f28_a2_ok "$(f28_node_lines pub1 pub2 pub3 both)" "$fr_copies" "$F28_K" "$F28_OBJECTS" 4 "$F28_THRESHOLD"; then pass "F28 A2: after growth the nodes report k mode and every object has $F28_K confirmed copies"
  else m2_red F28 A2 "after growth to N = 4 the nodes do not all report k mode or an object has fewer than $F28_K copies ($(m2_flat "$(f28_node_lines pub1 pub2 pub3 both)"))"; fi
  if f28_a3_ok "$(f28_delete_lines pub1 pub2 pub3 both)" "$F28_K"; then pass "F28 A3: every delete came after $F28_K confirmed copies"
  else m2_red F28 A3 "a delete came before $F28_K copies were confirmed, or no delete was made ($(m2_flat "$(f28_delete_lines pub1 pub2 pub3 both)"))"; fi
  # S5: one node at a time, each after the swarm has k copies again.
  f28_stop both
  sleep "$F28_GRACE_SECONDS"
  f01_wait_for "k copies of every object after both left" "$F28_WAIT_SECONDS" f28_k_copies_back || log "F28: the objects never had $F28_K copies again after both left"
  f28_stop pub3
  f01_wait_for "pub1 and pub2 to hold everything in full mode" "$((F28_DWELL_SECONDS + F28_WAIT_SECONDS))" f28_all_held pub1 pub2 || log "F28: the nodes never returned to full mode"
  if f28_a4_ok "$(f28_node_lines pub1 pub2)" "$F28_OBJECTS" 2 "$F28_THRESHOLD"; then pass "F28 A4: after shrinking the mode is full and every remaining node holds everything"
  else m2_red F28 A4 "after shrinking to N = 2 a node is not in full mode or does not hold everything ($(m2_flat "$(f28_node_lines pub1 pub2)"))"; fi
  # S6
  fr_written=$(printf '%s' "$F28_WRITTEN" | sed '/^$/d')
  fr_read=$(f28_digest_lines)
  if f28_a5_ok "$fr_written" "$fr_read"; then pass "F28 A5: every object reads back byte-identical"
  else m2_red F28 A5 "an object read back differs from the one written, or is missing (read: $(m2_flat "$fr_read"))"; fi
  # S7
  f28_scan
}

# f28_k_copies_back: every object has at least k copies on the live nodes.
f28_k_copies_back() {
  fkb_lines=$(f28_copy_lines)
  printf '%s\n' "$fkb_lines" | LC_ALL=C awk -v k="$F28_K" -v want="$F28_OBJECTS" '
    NF == 2 && $2 ~ /^copies=[0-9]+$/ { n++; if (substr($2, 8) + 0 < k + 0) bad = 1 }
    END { exit (bad || n != want + 0) ? 1 : 0 }'
}

# f28_cleanup_extra: removes what F28 added to the topology, only what this run created.
f28_cleanup_extra() {
  m2_cleanup_owned F28 "" "$F28_SHARE_VOLUME"
}

# f28_scan: the canary scan after the last assertion, with its planted-copy control first (m2_scan in
# e2e/flows/_m2_common/helpers.sh).
f28_scan() {
  m2_scan F28 "$(m2_containers)" "$F28_FORMS" "" "" "$F28_PASSWORD" "$F28_MESSAGE"
}
