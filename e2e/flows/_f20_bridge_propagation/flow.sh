# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F20: propagation by bridge node; with the bridge disabled, nothing
# propagates. The Docker steps; the assertions are in assertions.sh. Sourced by
# red.sh of this directory (after the F01 files and e2e/flows/_m2_common/
# {contract,topology}.sh); it needs `log`, `pass`, `fail`, `die`, `ART`,
# `F01_DIR`, `F01_TMP` and the functions of F01.
#
# Who is who (the M2 topology of e2e/README.md): network X is "public", served by
# pub1 and pub2; network Y is "other" (F20_Y_HEX), served by pub3, which the flow
# starts again with that network only. The bridge is `both`, started again as a
# node of X and Y: first with PIGEON_BRIDGE_PAIR=<X>,<Y> (phase 1), then without
# it (phase 2). pub3 is "a node of Y other than the bridge".
# The client is kept from every node of Y by the commands: after the setup (the
# accounts join Y once, through pub3), every command of the clients names a node
# of X only, and each run of a client that publishes or seals is checked for
# the line `connected network=<Y>`. bob only reads: it fetches records of an
# account with --account at nodes of X and Y, so it never makes a device of an
# account connect.
#
# Accounts: ann (X and Y; A1 and A4), xo (X only; A2), sue (X and Y, sealed with
# the pair enabled; A5), dee (X and Y, sealed with the pair disabled; A6), bob
# (the reader). A3 needs one encrypted object in X: bob sends ann a message.
#
# Steps (the surface checks first, then the assertions):
#   S1 the CLI offers `fetch-records`, `join-network` and `seal-account`; the
#      node offers `--bridge-pair`.
#   S2 the M2 topology starts; pub3 serves Y; both serves X and Y with the pair.
#   S3 the accounts are created through pub1 (ann, xo, sue) and pub2 (dee, bob);
#      ann, sue and dee join Y through pub3.
#   S4 phase 1, the pair enabled: A1, A2, A3 and A5.
#   S5 phase 2, `both` started again without the pair: A4 and A6.
#   S6 the canary scan.
# S2 to S6 have never run (red.sh header): the owning change may rewrite them.

F20_Y_HEX=6f74686572
F20_SHARE_VOLUME="$F01_PREFIX-share"
# How long a record has to travel through the bridge, and how long a negative
# assertion waits before it reads (the polling of the bridge is the owning
# change's value; these are test-configuration values).
F20_PROPAGATE_SECONDS=90
F20_QUIET_SECONDS=30
F20_PASSWORD=""
F20_FORMS=""
F20_MESSAGE="bridge-control-message"

# shellcheck source=assertions.sh
. e2e/flows/_f20_bridge_propagation/assertions.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh

# f20_cli <run> <who> <standard input after the password> <command> [argument]...:
# one run of the CLI on the profile of <who> with the share volume; the password
# is the first line of standard input. Leaves stdout and stderr in $F01_DIR/<run>
# and sets F01_RC.
f20_cli() {
  fc_run=$1; fc_who=$2; fc_tail=$3; fc_command=$4; shift 4
  mkdir -p "$F01_DIR/$fc_run"
  F01_RC=0
  printf '%s\n%s' "$F20_PASSWORD" "$fc_tail" \
    | docker run -i --name "$F01_CLI" --network "$F01_NETWORK" \
      --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --pids-limit 128 --memory "$F01_CLI_MEMORY" -v "$F01_PROFILE_VOLUME:/profile" -v "$F20_SHARE_VOLUME:/share" "$F01_CLI_IMAGE" \
      "$fc_command" --profile "/profile/$fc_who.db" "$@" >"$F01_DIR/$fc_run/stdout" 2>"$F01_DIR/$fc_run/stderr" || F01_RC=$?
  docker rm -f -v "$F01_CLI" >/dev/null || log "F20: could not remove $F01_CLI"
}

# f20_account <who> <node address>: create-identity of <who> on the node, in X; keeps the seed forms.
f20_account() {
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_ADDR=$2
  f01_create "$F01_DIR/run-create-$1" "$F01_SERVED_HEX" "$1.db"
  fa_forms=$(f01_seed_forms "$(cat "$F01_DIR/run-create-$1/stdout")") || m2_red F20 A1 "the output of create-identity of $1 holds no single seed grid"
  F20_FORMS="$F20_FORMS$fa_forms
"
}

# f20_id <who>: the account id printed by create-identity of <who>.
f20_id() {
  f01_account_id "$(cat "$F01_DIR/run-create-$1/stdout")"
}

# f20_read <run> <account id> <short name of the node> <network hex>: bob fetches
# the records of the account at the node (stdout of the run is the answer).
f20_read() {
  f20_cli "$1" bob "" fetch-records --account "$2" --node "$(m2_addr "$3")" --network "$4"
}

# f20_answer <run>: the standard output of a run.
f20_answer() {
  cat "$F01_DIR/$1/stdout"
}

# f20_env <short name>: the environment of the container of a node, one variable per line.
f20_env() {
  docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$(m2_container "$1")"
}

# f20_restart_bridge <pair or none>: `both` started again as a node of X and Y,
# with the pair (the value of PIGEON_BRIDGE_PAIR) or with no bridge variable.
f20_restart_bridge() {
  docker rm -f -v "$(m2_container both)" >"$F01_DIR/rm-both.log" 2>&1 || { cat "$F01_DIR/rm-both.log" >&2; die "F20: cannot stop the bridge"; }
  if [ "$1" = none ]; then
    m2_run_node "$(m2_container both)" "$(m2_volume both)" -e PIGEON_PEERS="$M2_DHT_ADDR" \
      -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 -e PIGEON_SERVED_NETWORKS="$F01_SERVED_HEX,$F20_Y_HEX"
  else
    m2_run_node "$(m2_container both)" "$(m2_volume both)" -e PIGEON_PEERS="$M2_DHT_ADDR" \
      -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 -e PIGEON_SERVED_NETWORKS="$F01_SERVED_HEX,$F20_Y_HEX" \
      -e PIGEON_BRIDGE_PAIR="$1"
  fi
}

# f20_y_caught_up <account id>: pub3 serves the DeviceList version that pub1 serves.
f20_y_caught_up() {
  f20_read run-poll-y "$1" pub3 "$F20_Y_HEX"
  f20_read run-poll-x "$1" pub1 "$F01_SERVED_HEX"
  fyc_y=$(m2_list_version "$(f20_answer run-poll-y)") || return 1
  fyc_x=$(m2_list_version "$(f20_answer run-poll-x)") || return 1
  [ "$fyc_y" = "$fyc_x" ]
}

# f20_y_sealed <account id>: pub3 serves a seal of the account.
f20_y_sealed() {
  f20_read run-poll-seal "$1" pub3 "$F20_Y_HEX"
  m2_hex_line "$(f20_answer run-poll-seal)" Seal >/dev/null
}

# f20_run: the surface checks, the topology, A1 to A6, the scan.
f20_run() {
  f01_enabled || return 0
  F20_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_PASSWORD=$F20_PASSWORD
  # S1: the surfaces come first. All of them are missing today.
  m2_assert_cli_has F20 fetch-records "the CLI has no 'fetch-records' command yet: nothing can show which records a node serves for an account"
  m2_assert_cli_has F20 join-network "the CLI has no 'join-network' command yet: an identity cannot enter a second network"
  m2_assert_cli_has F20 seal-account "the CLI has no 'seal-account' command yet: an account cannot be sealed"
  m2_assert_node_has F20 --bridge-pair "the node has no '--bridge-pair' option yet: no node can bridge two networks"
  # S2
  m2_topology_up
  docker rm -f -v "$(m2_container pub3)" >"$F01_DIR/rm-pub3.log" 2>&1 || { cat "$F01_DIR/rm-pub3.log" >&2; die "F20: cannot stop pub3"; }
  m2_run_node "$(m2_container pub3)" "$(m2_volume pub3)" -e PIGEON_PEERS="$M2_DHT_ADDR" \
    -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 -e PIGEON_SERVED_NETWORKS="$F20_Y_HEX"
  f20_restart_bridge "$F01_SERVED_HEX,$F20_Y_HEX"
  m2_volume_create F20 "$F20_SHARE_VOLUME"
  # S3
  for fr_who in ann xo sue; do f20_account "$fr_who" "$(m2_addr pub1)"; done
  for fr_who in dee bob; do f20_account "$fr_who" "$(m2_addr pub2)"; done
  fr_ann=$(f20_id ann) || m2_red F20 A1 "create-identity of ann printed no account id"
  fr_xo=$(f20_id xo) || m2_red F20 A2 "create-identity of xo printed no account id"
  fr_sue=$(f20_id sue) || m2_red F20 A5 "create-identity of sue printed no account id"
  fr_dee=$(f20_id dee) || m2_red F20 A6 "create-identity of dee printed no account id"
  for fr_who in ann sue dee; do
    f20_cli "run-join-$fr_who" "$fr_who" "" join-network --node "$(m2_addr pub3)" --network "$F20_Y_HEX"
    if [ "$F01_RC" -ne 0 ]; then m2_red F20 A1 "$fr_who could not enter the network Y (exit $F01_RC, stderr: $(m2_flat_tail "$(cat "$F01_DIR/run-join-$fr_who/stderr")"))"; fi
  done
  # A mailbox blob in X for A3: bob writes to ann's card.
  f20_cli run-card ann "" receive --node "$(m2_addr pub1)" --network "$F01_SERVED_HEX" --card-out /share/ann.card --timeout-secs 3
  f20_cli run-send bob "$F20_MESSAGE" send --node "$(m2_addr pub1)" --network "$F01_SERVED_HEX" --to /share/ann.card
  if [ "$F01_RC" -ne 0 ]; then m2_red F20 A3 "control: bob could not put a message in a mailbox of X (exit $F01_RC)"; fi
  # S4, phase 1: the pair is enabled.
  f20_read run-ann-y-before "$fr_ann" pub3 "$F20_Y_HEX"
  fr_seed=$(f01_checked_seed "$(f20_answer run-create-ann)") || m2_red F20 A1 "no seed to recover a second device of ann with"
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_ADDR=$(m2_addr pub1)
  f01_recover "$F01_DIR/run-device2" ann2.db "$fr_seed"
  if [ "$F01_RC" -ne 0 ]; then m2_red F20 A1 "the second device of ann could not list itself in X (exit $F01_RC)"; fi
  f01_wait_for "the bridge to copy the newer DeviceList into Y" "$F20_PROPAGATE_SECONDS" f20_y_caught_up "$fr_ann" || log "F20: the newer DeviceList never reached Y"
  f20_read run-ann-x "$fr_ann" pub1 "$F01_SERVED_HEX"
  f20_read run-ann-y-after "$fr_ann" pub3 "$F20_Y_HEX"
  if f20_a1_ok "$(f20_answer run-ann-y-before)" "$(f20_answer run-ann-y-after)" "$(f20_answer run-ann-x)" "$(cat "$F01_DIR/run-device2/stderr")" "$F20_Y_HEX" "$(f20_env both)" "$F01_SERVED_HEX"; then pass "F20 A1: the newer DeviceList of X reached Y through the bridge"
  else m2_red F20 A1 "the newer DeviceList of X did not reach Y with the pair enabled and no client connection to Y (Y: $(m2_flat "$(f20_answer run-ann-y-after)"))"; fi
  f20_read run-xo-x "$fr_xo" pub1 "$F01_SERVED_HEX"
  f20_read run-xo-y "$fr_xo" pub3 "$F20_Y_HEX"
  if f20_a2_ok "$(f20_answer run-xo-x)" "$(f20_answer run-xo-y)"; then pass "F20 A2: the record of an identity only in X was not copied to Y"
  else m2_red F20 A2 "Y does not answer not-found for the identity that is only in X (Y: $(m2_flat "$(f20_answer run-xo-y)"))"; fi
  if f20_a3_ok "$(m2_node_status pub3)" "$(m2_node_status pub1)"; then pass "F20 A3: pub3 holds no encrypted object while pub1 holds one"
  else m2_red F20 A3 "pub3 holds an encrypted object, or pub1 holds none to compare with (pub3: $(m2_flat "$(m2_node_status pub3)"))"; fi
  f20_cli run-seal-sue sue "" seal-account --node "$(m2_addr pub1)" --network "$F01_SERVED_HEX"
  fr_seal_rc=$F01_RC
  f01_wait_for "the bridge to copy the seal of sue into Y" "$F20_PROPAGATE_SECONDS" f20_y_sealed "$fr_sue" || log "F20: the seal of sue never reached Y"
  f20_read run-sue-y "$fr_sue" pub3 "$F20_Y_HEX"
  if f20_a5_ok "$fr_seal_rc" "$(f20_answer run-seal-sue)" "$(cat "$F01_DIR/run-seal-sue/stderr")" "$F20_Y_HEX" "$fr_sue" "$(f20_answer run-sue-y)" "$(f20_env both)" "$F01_SERVED_HEX"; then pass "F20 A5: pub3 serves the seal of sue with the frozen IdentityDoc"
  else m2_red F20 A5 "pub3 does not serve the seal of sue with the frozen IdentityDoc while the pair is enabled (exit $fr_seal_rc, Y: $(m2_flat "$(f20_answer run-sue-y)"))"; fi
  # S5, phase 2: the bridge starts again with no pair.
  f20_restart_bridge none
  f20_read run-ann-y-before-4 "$fr_ann" pub3 "$F20_Y_HEX"
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_ADDR=$(m2_addr pub1)
  f01_recover "$F01_DIR/run-device3" ann3.db "$fr_seed"
  if [ "$F01_RC" -ne 0 ]; then m2_red F20 A4 "the third device of ann could not list itself in X (exit $F01_RC)"; fi
  sleep "$F20_QUIET_SECONDS"
  f20_read run-ann-x-4 "$fr_ann" pub1 "$F01_SERVED_HEX"
  f20_read run-ann-y-after-4 "$fr_ann" pub3 "$F20_Y_HEX"
  if f20_a4_ok "$(f20_answer run-ann-y-before-4)" "$(f20_answer run-ann-y-after-4)" "$(f20_answer run-ann-x-4)" "$(cat "$F01_DIR/run-device3/stderr")" "$F20_Y_HEX" "$(f20_env both)"; then pass "F20 A4: with no pair a still newer record stayed in X"
  else m2_red F20 A4 "a still newer record reached Y with no pair enabled, or never reached X (Y: $(m2_flat "$(f20_answer run-ann-y-after-4)"))"; fi
  f20_cli run-seal-dee dee "" seal-account --node "$(m2_addr pub2)" --network "$F01_SERVED_HEX"
  fr_seal_rc=$F01_RC
  sleep "$F20_QUIET_SECONDS"
  f20_read run-dee-y "$fr_dee" pub3 "$F20_Y_HEX"
  if f20_a6_ok "$fr_seal_rc" "$(f20_answer run-seal-dee)" "$(cat "$F01_DIR/run-seal-dee/stderr")" "$F20_Y_HEX" "$fr_dee" "$(f20_answer run-dee-y)" "$(f20_env both)"; then pass "F20 A6: with no pair pub3 serves no seal of dee"
  else m2_red F20 A6 "pub3 serves a seal of dee although no pair is enabled, or the seal failed (exit $fr_seal_rc, Y: $(m2_flat "$(f20_answer run-dee-y)"))"; fi
  # S6
  f20_scan
}

# f20_cleanup_extra: removes what F20 added to the topology, only what this run created.
f20_cleanup_extra() {
  m2_cleanup_owned F20 "" "$F20_SHARE_VOLUME"
}

# f20_scan: the canary scan after the last assertion, with its planted-copy control first (m2_scan in
# e2e/flows/_m2_common/helpers.sh).
f20_scan() {
  m2_scan F20 "$(m2_containers)" "$F20_FORMS" "" "" "$F20_PASSWORD"
}
