# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F21: a node that is full answers QUOTA_EXCEEDED and the client uses another
# node. The Docker steps; the assertions are in assertions.sh. Sourced by red.sh
# of this directory (after the F01 files and e2e/flows/_m2_common/{contract,
# topology}.sh); it needs `log`, `pass`, `fail`, `die`, `ART`, `F01_DIR`,
# `F01_TMP` and the functions of F01.
#
# Who is who (the M2 topology of e2e/README.md): pub1 is started again with a
# small quota (F21_QUOTA_BYTES) and the warning fractions of the test; pub2 is the
# node the client goes to when pub1 is full. alice is the writer and is created
# through pub2, which has no quota.
#
# Steps (the surface checks first, then the assertions):
#   S1 the CLI offers `put-object` and `get-object`; the node offers `--quota-bytes`
#      and `--quota-warnings`.
#   S2 the M2 topology starts; pub1 is started again with the quota.
#   S3 alice is created through pub2; she writes objects of F21_OBJECT_BYTES to pub1
#      until the first QUOTA_EXCEEDED, and after each write the flow records the fill
#      and the warning level of the status file (A4).
#   S4 A1 the write that was refused and a write with an invalid proof, both to the
#      full pub1; A2 the client writes with pub1 first and pub2 second; A3 reads of
#      every earlier object at pub1 and the used bytes before and after.
#   S5 A4 the observations.
#   S6 the canary scan.
# S2 to S6 have never run (red.sh header): the owning change may rewrite them.

# Test configuration: a quota of 8 MiB, objects of 1 MiB, warnings at 25, 50 and 75
# percent. The assertions hold the rule of ADR 0033 section 2.5, never these numbers.
F21_QUOTA_BYTES=8388608
F21_OBJECT_BYTES=1048576
F21_WARNINGS="25 50 75"
F21_MAX_WRITES=12
F21_SHARE_VOLUME="$F01_PREFIX-share"
F21_PASSWORD=""
F21_MESSAGE=""
F21_FORMS=""

# shellcheck source=assertions.sh
. e2e/flows/_f21_quota_full/assertions.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh

# f21_cli <run> <who> <standard input after the password> <command> [argument]...:
# one run of the CLI on the profile of <who>; the password is the first line of
# standard input. Leaves stdout and stderr in $F01_DIR/<run> and sets F01_RC.
f21_cli() {
  fc_run=$1; fc_who=$2; fc_tail=$3; fc_command=$4; shift 4
  mkdir -p "$F01_DIR/$fc_run"
  F01_RC=0
  printf '%s\n%s' "$F21_PASSWORD" "$fc_tail" \
    | docker run -i --name "$F01_CLI" --network "$F01_NETWORK" \
      --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --pids-limit 128 --memory "$F01_CLI_MEMORY" -v "$F01_PROFILE_VOLUME:/profile" -v "$F21_SHARE_VOLUME:/share" "$F01_CLI_IMAGE" \
      "$fc_command" --profile "/profile/$fc_who.db" "$@" >"$F01_DIR/$fc_run/stdout" 2>"$F01_DIR/$fc_run/stderr" || F01_RC=$?
  docker rm -f -v "$F01_CLI" >/dev/null || log "F21: could not remove $F01_CLI"
}

# f21_observe: one observation line of the status of pub1: the fill in percent and the warning level.
f21_observe() {
  fo_status=$(m2_node_status pub1)
  fo_used=$(m2_counter "$fo_status" quota_used_bytes) || die "F21: the status of pub1 has no quota_used_bytes"
  fo_level=$(m2_counter "$fo_status" quota_warning_level) || die "F21: the status of pub1 has no quota_warning_level"
  F21_OBSERVATIONS="$F21_OBSERVATIONS$(printf 'fill=%s level=%s' $((fo_used * 100 / F21_QUOTA_BYTES)) "$fo_level")
"
}

# f21_run: the surface checks, the topology, A1 to A4, the scan.
f21_run() {
  f01_enabled || return 0
  F21_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_PASSWORD=$F21_PASSWORD
  F21_MESSAGE="QUOTA-MSG-$(f01_random 'A-Za-z0-9' 24)"
  F21_OBSERVATIONS=""
  # S1: the surfaces come first. All of them are missing today.
  m2_assert_cli_has F21 put-object "the CLI has no 'put-object' command yet: a client cannot write an object to a node"
  m2_assert_cli_has F21 get-object "the CLI has no 'get-object' command yet: a client cannot read back an object it wrote"
  m2_assert_node_has F21 --quota-bytes "the node has no '--quota-bytes' option yet: a node cannot be given a quota"
  m2_assert_node_has F21 --quota-warnings "the node has no '--quota-warnings' option yet: the warning fractions cannot be set"
  # S2
  m2_topology_up
  docker rm -f -v "$(m2_container pub1)" >"$F01_DIR/rm-pub1.log" 2>&1 || { cat "$F01_DIR/rm-pub1.log" >&2; die "F21: cannot stop pub1"; }
  m2_run_node "$(m2_container pub1)" "$(m2_volume pub1)" -e PIGEON_PEERS="$M2_DHT_ADDR" \
    -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 -e PIGEON_SERVED_NETWORKS="$F01_SERVED_HEX" \
    -e PIGEON_QUOTA_BYTES="$F21_QUOTA_BYTES" -e PIGEON_QUOTA_WARNINGS="$(printf '%s' "$F21_WARNINGS" | tr ' ' ',')"
  m2_volume_create F21 "$F21_SHARE_VOLUME"
  # S3
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_ADDR=$(m2_addr pub2)
  f01_create "$F01_DIR/run-create-alice" "$F01_SERVED_HEX" alice.db
  fr_forms=$(f01_seed_forms "$(cat "$F01_DIR/run-create-alice/stdout")") || m2_red F21 A1 "the output of create-identity of alice holds no single seed grid"
  F21_FORMS="$fr_forms
"
  f21_observe
  fr_ids=""
  fr_full=0
  fr_n=0
  while [ "$fr_n" -lt "$F21_MAX_WRITES" ]; do
    fr_n=$((fr_n + 1))
    f21_cli "run-fill-$fr_n" alice "$F21_MESSAGE
" put-object --node "$(m2_addr pub1)" --network "$F01_SERVED_HEX" --bytes "$F21_OBJECT_BYTES"
    fr_answer=$(cat "$F01_DIR/run-fill-$fr_n/stdout")
    if [ "$fr_answer" = "error=QUOTA_EXCEEDED" ]; then fr_full=$fr_n; break; fi
    fr_id=$(printf '%s\n' "$fr_answer" | awk 'NF == 4 && $1 == "put" && $2 ~ /^object=/ { print substr($2, 8) }')
    if [ -z "$fr_id" ]; then m2_red F21 A1 "a write to pub1 before it was full got neither a stored object nor the typed refusal (exit $F01_RC, answer: $(m2_flat "$fr_answer"))"; fi
    fr_ids="$fr_ids$fr_id
"
    f21_observe
  done
  if [ "$fr_full" -eq 0 ]; then m2_red F21 A1 "pub1 never answered QUOTA_EXCEEDED in $F21_MAX_WRITES writes of $F21_OBJECT_BYTES bytes (quota $F21_QUOTA_BYTES)"; fi
  fr_status_before=$(m2_node_status pub1)
  # S4
  f21_cli run-invalid-proof alice "$F21_MESSAGE
" put-object --node "$(m2_addr pub1)" --network "$F01_SERVED_HEX" --bytes "$F21_OBJECT_BYTES" --invalid-proof
  if f21_a1_ok "$(cat "$F01_DIR/run-fill-$fr_full/stdout")" "$(cat "$F01_DIR/run-invalid-proof/stdout")" "$fr_status_before" "$F21_OBJECT_BYTES"; then pass "F21 A1: the full node answered QUOTA_EXCEEDED to a valid write and the proof refusal to an invalid one"
  else m2_red F21 A1 "the full node did not answer QUOTA_EXCEEDED to the valid write and the proof refusal to the invalid one (valid: $(m2_flat "$(cat "$F01_DIR/run-fill-$fr_full/stdout")"), invalid: $(m2_flat "$(cat "$F01_DIR/run-invalid-proof/stdout")"))"; fi
  f21_cli run-retry alice "$F21_MESSAGE
" put-object --node "$(m2_addr pub1)" --node "$(m2_addr pub2)" --network "$F01_SERVED_HEX" --bytes "$F21_OBJECT_BYTES"
  if f21_a2_ok "$(cat "$F01_DIR/run-retry/stdout")" "$(m2_addr pub1)" "$(m2_addr pub2)" "$F21_OBJECT_BYTES"; then pass "F21 A2: the client retried on pub2 and stored the object"
  else m2_red F21 A2 "the client did not store the object on another node after the refusal (answer: $(m2_flat "$(cat "$F01_DIR/run-retry/stdout")"))"; fi
  fr_reads=""
  for fr_id in $fr_ids; do
    f21_cli "run-get-$fr_id" alice "" get-object --node "$(m2_addr pub1)" --network "$F01_SERVED_HEX" --object "$fr_id"
    fr_reads="$fr_reads$(cat "$F01_DIR/run-get-$fr_id/stdout")
"
  done
  fr_reads=$(printf '%s' "$fr_reads" | sed '/^$/d')
  fr_ids=$(printf '%s' "$fr_ids" | sed '/^$/d')
  if f21_a3_ok "$fr_ids" "$F21_OBJECT_BYTES" "$fr_reads" "$fr_status_before" "$(m2_node_status pub1)"; then pass "F21 A3: the full node served every earlier object and evicted nothing"
  else m2_red F21 A3 "the full node did not serve every earlier object, or its stored bytes went down (reads: $(m2_flat "$fr_reads"))"; fi
  # S5
  fr_observations=$(printf '%s' "$F21_OBSERVATIONS" | sed '/^$/d')
  if f21_a4_ok "$F21_WARNINGS" "$fr_observations"; then pass "F21 A4: the warning levels of the status file followed the fractions of the test"
  else m2_red F21 A4 "the warning levels did not follow the fractions $F21_WARNINGS (observations: $(m2_flat "$fr_observations"))"; fi
  # S6
  f21_scan
}

# f21_cleanup_extra: removes what F21 added to the topology, only what this run created.
f21_cleanup_extra() {
  m2_cleanup_owned F21 "" "$F21_SHARE_VOLUME"
}

# f21_scan: the canary scan after the last assertion, with its planted-copy control first (m2_scan in
# e2e/flows/_m2_common/helpers.sh).
f21_scan() {
  m2_scan F21 "$(m2_containers)" "$F21_FORMS" "" "" "$F21_PASSWORD" "$F21_MESSAGE"
}
