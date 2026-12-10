# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F19: propagation between networks by the client: a device that connects to
# a node of a network publishes the newer identity records and the seal that
# node lacks, with no node-side bridge. The Docker steps; the assertions are in
# assertions.sh. Sourced by red.sh of this directory (after the F01 files and
# e2e/flows/_m2_common/{contract,topology}.sh); it needs `log`, `pass`, `fail`,
# `die`, `ART`, `F01_DIR`, `F01_TMP` and the functions of F01.
#
# Who is who (the M2 topology of e2e/README.md): network X is "public", served by
# pub1 (and pub2, both); network Y is "other" (F19_Y_HEX), served by pub3, which
# the flow starts again with that network. alice is an identity in X and Y; bob
# is the reader: a second account that fetches the records of alice without being
# a device of hers, so a read of a node never makes a device of alice connect.
#
# Steps (the surface checks first, then the assertions):
#   S1 the CLI offers `fetch-records`, `join-network` and `seal-account`.
#   S2 the M2 topology starts; pub3 is started again as the node of Y.
#   S3 alice is created through pub1 (X) and joins Y through pub3; bob is created.
#   S4 A1 a second device of alice (recover) lists itself in X only, and bob reads
#      the older DeviceList at pub3 with no bridge configured; A2 that device
#      connects to pub3 with `resend`, no other action; A3 pub3 then holds the
#      newer DeviceList.
#   S5 A4 pub3 is stopped and alice is sealed through pub1; A5 pub3 starts again
#      and alice's device connects to it with `resend`, the bridge still off; A6
#      bob reads the sealed account at pub3.
#   S6 the canary scan.
# S2 to S6 have never run (red.sh header): the owning change may rewrite them.

F19_Y_HEX=6f74686572
F19_SHARE_VOLUME="$F01_PREFIX-share"
F19_PASSWORD=""
F19_FORMS=""
F19_ACCOUNT=""

# shellcheck source=assertions.sh
. e2e/flows/_f19_client_propagation/assertions.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh

# f19_cli <run> <who> <standard input after the password> <command> [argument]...:
# one run of the CLI on the profile of <who> and the share volume; the password is
# the first line of standard input. Leaves stdout and stderr in $F01_DIR/<run> and
# sets F01_RC.
f19_cli() {
  fc_run=$1; fc_who=$2; fc_tail=$3; fc_command=$4; shift 4
  mkdir -p "$F01_DIR/$fc_run"
  F01_RC=0
  printf '%s\n%s' "$F19_PASSWORD" "$fc_tail" \
    | docker run -i --name "$F01_CLI" --network "$F01_NETWORK" \
      --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --pids-limit 128 --memory "$F01_CLI_MEMORY" -v "$F01_PROFILE_VOLUME:/profile" -v "$F19_SHARE_VOLUME:/share" "$F01_CLI_IMAGE" \
      "$fc_command" --profile "/profile/$fc_who.db" "$@" >"$F01_DIR/$fc_run/stdout" 2>"$F01_DIR/$fc_run/stderr" || F01_RC=$?
  docker rm -f -v "$F01_CLI" >/dev/null || log "F19: could not remove $F01_CLI"
}

# f19_account <who> <node address>: create-identity of <who> on the node, in X; keeps the seed forms.
f19_account() {
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_ADDR=$2
  f01_create "$F01_DIR/run-create-$1" "$F01_SERVED_HEX" "$1.db"
  fa_forms=$(f01_seed_forms "$(cat "$F01_DIR/run-create-$1/stdout")") || m2_red F19 A1 "the output of create-identity of $1 holds no single seed grid"
  F19_FORMS="$F19_FORMS$fa_forms
"
}

# f19_read <run> <node address> <network hex>: bob fetches the records of alice at the node.
f19_read() {
  f19_cli "$1" bob "" fetch-records --account "$F19_ACCOUNT" --node "$2" --network "$3"
}

# f19_env <short name>: the environment of the container of a node, one variable per line.
f19_env() {
  docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$(m2_container "$1")"
}

# f19_run: the surface checks, the topology, A1 to A6, the scan.
f19_run() {
  f01_enabled || return 0
  F19_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_PASSWORD=$F19_PASSWORD
  # S1: the surfaces come first. All three are missing today.
  m2_assert_cli_has F19 fetch-records "the CLI has no 'fetch-records' command yet: nothing can show which records a node serves for an account"
  m2_assert_cli_has F19 join-network "the CLI has no 'join-network' command yet: an identity cannot enter a second network"
  m2_assert_cli_has F19 seal-account "the CLI has no 'seal-account' command yet: an account cannot be sealed"
  # S2
  m2_topology_up
  docker rm -f -v "$(m2_container pub3)" >"$F01_DIR/rm-pub3.log" 2>&1 || { cat "$F01_DIR/rm-pub3.log" >&2; die "F19: cannot stop pub3"; }
  m2_run_node "$(m2_container pub3)" "$(m2_volume pub3)" -e PIGEON_PEERS="$M2_DHT_ADDR" \
    -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 -e PIGEON_SERVED_NETWORKS="$F19_Y_HEX"
  m2_volume_create F19 "$F19_SHARE_VOLUME"
  # S3
  f19_account alice "$(m2_addr pub1)"
  F19_ACCOUNT=$(f01_account_id "$(cat "$F01_DIR/run-create-alice/stdout")") || m2_red F19 A1 "create-identity of alice printed no account id"
  f19_account bob "$(m2_addr pub1)"
  f19_cli run-join alice "" join-network --node "$(m2_addr pub3)" --network "$F19_Y_HEX"
  if [ "$F01_RC" -ne 0 ]; then m2_red F19 A1 "alice could not enter the network Y (exit $F01_RC, stderr: $(m2_flat_tail "$(cat "$F01_DIR/run-join/stderr")"))"; fi
  # S4: a second device of alice lists itself in X only.
  fr_seed=$(f01_checked_seed "$(cat "$F01_DIR/run-create-alice/stdout")") || m2_red F19 A1 "no seed to recover a second device with"
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_ADDR=$(m2_addr pub1)
  f01_recover "$F01_DIR/run-device2" alice2.db "$fr_seed"
  if [ "$F01_RC" -ne 0 ]; then m2_red F19 A1 "the second device of alice could not list itself in X (exit $F01_RC)"; fi
  f19_read run-read-x bob "$(m2_addr pub1)" "$F01_SERVED_HEX"
  f19_read run-read-y-before bob "$(m2_addr pub3)" "$F19_Y_HEX"
  if f19_a1_ok "$(cat "$F01_DIR/run-read-y-before/stdout")" "$(cat "$F01_DIR/run-read-x/stdout")" "$(f19_env pub3)"; then pass "F19 A1: pub3 holds an older DeviceList than pub1, with no bridge configured"
  else m2_red F19 A1 "control: pub3 does not hold an older DeviceList than pub1 with the bridge unconfigured (Y: $(m2_flat "$(cat "$F01_DIR/run-read-y-before/stdout")"))"; fi
  f19_cli run-connect-y alice2 "" resend --node "$(m2_addr pub3)" --network "$F19_Y_HEX"
  if f19_a2_ok "$F01_RC" "$(cat "$F01_DIR/run-connect-y/stderr")" "$F19_Y_HEX"; then pass "F19 A2: the second device connected to pub3 and did nothing else"
  else m2_red F19 A2 "the second device did not connect to the node of Y with no other action (exit $F01_RC, stderr: $(m2_flat_tail "$(cat "$F01_DIR/run-connect-y/stderr")"))"; fi
  f19_read run-read-y-after bob "$(m2_addr pub3)" "$F19_Y_HEX"
  if f19_a3_ok "$(cat "$F01_DIR/run-read-y-after/stdout")" "$(cat "$F01_DIR/run-read-x/stdout")"; then pass "F19 A3: pub3 now holds the newer DeviceList"
  else m2_red F19 A3 "pub3 does not hold the newer DeviceList after the connection (Y: $(m2_flat "$(cat "$F01_DIR/run-read-y-after/stdout")"))"; fi
  # S5: the seal.
  docker stop "$(m2_container pub3)" >"$F01_DIR/stop-pub3.log" 2>&1 || { cat "$F01_DIR/stop-pub3.log" >&2; m2_red F19 A4 "cannot stop pub3"; }
  f19_cli run-seal alice "" seal-account --node "$(m2_addr pub1)" --network "$F01_SERVED_HEX"
  if f19_a4_ok "$F01_RC" "$(cat "$F01_DIR/run-seal/stdout")" "$F19_ACCOUNT"; then pass "F19 A4: alice was sealed through pub1 while pub3 was stopped"
  else m2_red F19 A4 "the seal command did not seal alice through pub1 (exit $F01_RC, stderr: $(m2_flat_tail "$(cat "$F01_DIR/run-seal/stderr")"))"; fi
  docker start "$(m2_container pub3)" >"$F01_DIR/start-pub3.log" 2>&1 || { cat "$F01_DIR/start-pub3.log" >&2; m2_red F19 A5 "cannot start pub3 again"; }
  f01_wait_for "pub3 to be healthy again" 90 m2_healthy "$(m2_container pub3)" || m2_red F19 A5 "pub3 did not become healthy again"
  f19_cli run-connect-y-sealed alice "" resend --node "$(m2_addr pub3)" --network "$F19_Y_HEX"
  if f19_a5_ok "$F01_RC" "$(cat "$F01_DIR/run-connect-y-sealed/stderr")" "$F19_Y_HEX" "$(f19_env pub3)"; then pass "F19 A5: the sealing device connected to pub3 with the bridge still off"
  else m2_red F19 A5 "the sealing device did not connect to the node of Y with no other action and the bridge off (exit $F01_RC, stderr: $(m2_flat_tail "$(cat "$F01_DIR/run-connect-y-sealed/stderr")"))"; fi
  f19_read run-read-sealed bob "$(m2_addr pub3)" "$F19_Y_HEX"
  if f19_a6_ok "$(cat "$F01_DIR/run-read-sealed/stdout")"; then pass "F19 A6: pub3 serves the frozen IdentityDoc, a verifying seal and an empty DeviceList"
  else m2_red F19 A6 "pub3 does not serve the frozen IdentityDoc with a verifying seal and an empty DeviceList (answer: $(m2_flat "$(cat "$F01_DIR/run-read-sealed/stdout")"))"; fi
  # S6
  f19_scan
}

# f19_cleanup_extra: removes what F19 added to the topology, only what this run created.
f19_cleanup_extra() {
  m2_cleanup_owned F19 "" "$F19_SHARE_VOLUME"
}

# f19_scan: the canary scan after the last assertion, with its planted-copy control first (m2_scan in
# e2e/flows/_m2_common/helpers.sh).
f19_scan() {
  m2_scan F19 "$(m2_containers)" "$F19_FORMS" "" "" "$F19_PASSWORD"
}
