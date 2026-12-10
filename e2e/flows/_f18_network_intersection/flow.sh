# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F18: a client sees only the node-and-identity intersection of networks,
# with a notice of the networks that are not available from this node. The
# Docker steps; the assertions are in assertions.sh. Sourced by red.sh of this
# directory (after the F01 files and e2e/flows/_m2_common/{contract,topology}.sh);
# it needs `log`, `pass`, `fail`, `die`, `ART`, `F01_DIR`, `F01_TMP` and the
# functions of F01.
#
# Who is who (the M2 topology of e2e/README.md): the public network is "public"
# (F01_SERVED_HEX); the private network is F18_PRIVATE_HEX. pub1, pub2 and pub3
# serve the public network only, `both` serves both, priv1 and priv2 serve the
# private one only. alice is an identity in both networks; bob is in the public
# network only.
#
# Steps (the surface checks first, then the assertions):
#   S1 the CLI offers `list-networks` and `join-network`; the node offers
#      `--network-key-file` and `--private-listen` (surface checks).
#   S2 the M2 topology starts; both, priv1 and priv2 are started again as
#      private-network nodes (the key, the private listen port 4002).
#   S3 alice and bob are created on `both` in the public network; alice joins
#      the private network.
#   S4 A1 alice through `both`, A2 alice through pub1, A3 bob through `both`.
#   S5 the capture is stopped: A4.
#   S6 the canary scan.
# S2 to S6 have never run (red.sh header): the owning change may rewrite them.

F18_KEY_VOLUME="$F01_PREFIX-key"
F18_PUT="$F01_PREFIX-put"
F18_PRIVATE_HEX=70726976617465
F18_PRIVATE_PORT=4002
F18_PASSWORD=""
F18_NETWORK_KEY=""
F18_FORMS=""
F18_LIST=""

# shellcheck source=assertions.sh
. e2e/flows/_f18_network_intersection/assertions.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh

# f18_private_nodes: both, priv1 and priv2 again, as private-network nodes. `both`
# first, so priv1 and priv2 get its private address as their first peer.
f18_private_nodes() {
  for fpn_short in both priv1 priv2; do
    docker rm -f -v "$(m2_container "$fpn_short")" >"$F01_DIR/rm-$fpn_short.log" 2>&1 || { cat "$F01_DIR/rm-$fpn_short.log" >&2; die "F18: cannot stop $fpn_short"; }
  done
  m2_run_node "$(m2_container both)" "$(m2_volume both)" -v "$F18_KEY_VOLUME:/keys:ro" -e PIGEON_NETWORK_KEY_FILE=/keys/network.key \
    -e PIGEON_PRIVATE_LISTEN="/ip4/0.0.0.0/tcp/$F18_PRIVATE_PORT" -e PIGEON_PEERS="$M2_DHT_ADDR" \
    -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 -e PIGEON_SERVED_NETWORKS="$F01_SERVED_HEX,$F18_PRIVATE_HEX"
  fpn_both_private=$(m2_addr both "$F18_PRIVATE_PORT") || m2_red F18 A1 "the node in both networks printed no private listen address"
  for fpn_short in priv1 priv2; do
    m2_run_node "$(m2_container "$fpn_short")" "$(m2_volume "$fpn_short")" -v "$F18_KEY_VOLUME:/keys:ro" -e PIGEON_NETWORK_KEY_FILE=/keys/network.key \
      -e PIGEON_PRIVATE_LISTEN="/ip4/0.0.0.0/tcp/$F18_PRIVATE_PORT" -e PIGEON_PRIVATE_PEERS="$fpn_both_private" \
      -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 -e PIGEON_SERVED_NETWORKS="$F18_PRIVATE_HEX"
  done
}

# f18_cli <run> <profile> <command> [argument]...: one run of the CLI on a profile of the
# profile volume; the password is the first line of standard input. Leaves
# stdout and stderr in $F01_DIR/<run> and sets F01_RC.
f18_cli() {
  fc_run=$1; fc_profile=$2; fc_command=$3; shift 3
  mkdir -p "$F01_DIR/$fc_run"
  F01_RC=0
  printf '%s\n' "$F18_PASSWORD" \
    | docker run -i --name "$F01_CLI" --network "$F01_NETWORK" \
      --read-only --cap-drop ALL --security-opt no-new-privileges:true \
      --pids-limit 128 --memory "$F01_CLI_MEMORY" -v "$F01_PROFILE_VOLUME:/profile" "$F01_CLI_IMAGE" \
      "$fc_command" --profile "/profile/$fc_profile" "$@" >"$F01_DIR/$fc_run/stdout" 2>"$F01_DIR/$fc_run/stderr" || F01_RC=$?
  docker rm -f -v "$F01_CLI" >/dev/null || log "F18: could not remove $F01_CLI"
}

# f18_account <who> <node address>: create-identity of <who> on the node, in the public network.
f18_account() {
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_ADDR=$2
  f01_create "$F01_DIR/run-create-$1" "$F01_SERVED_HEX" "$1.db"
  if [ "$F01_RC" -ne 0 ]; then m2_red F18 A1 "create-identity of $1 exited $F01_RC ($F01_DIR/run-create-$1/stderr)"; fi
  fa_forms=$(f01_seed_forms "$(cat "$F01_DIR/run-create-$1/stdout")") || m2_red F18 A1 "the output of create-identity of $1 holds no single seed grid"
  F18_FORMS="$F18_FORMS$fa_forms
"
}

# f18_list <run> <profile> <node address> <network id>...: the output of list-networks in F18_LIST.
f18_list() {
  fl_run=$1; fl_profile=$2; fl_node=$3
  f18_cli "$fl_run" "$fl_profile" list-networks --node "$fl_node"
  F18_LIST=$(cat "$F01_DIR/$fl_run/stdout")
}

# f18_run: the surface checks, the topology, A1 to A4, the scan.
f18_run() {
  f01_enabled || return 0
  F18_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_PASSWORD=$F18_PASSWORD
  F18_NETWORK_KEY=$(f01_random 'a-f0-9' 64)
  # S1: the surfaces come first. All four are missing today.
  m2_assert_cli_has F18 list-networks "the CLI has no 'list-networks' command yet: a client cannot see which of its networks a node offers"
  m2_assert_cli_has F18 join-network "the CLI has no 'join-network' command yet: an identity cannot enter a second network"
  m2_assert_node_has F18 --network-key-file "the node has no '--network-key-file' option yet: it cannot serve a private network"
  m2_assert_node_has F18 --private-listen "the node has no '--private-listen' option yet: a private network has no listen port of its own"
  # S2
  m2_topology_up
  m2_volume_create F18 "$F18_KEY_VOLUME"
  printf '%s\n' "$F18_NETWORK_KEY" >"$F01_TMP/network.key"
  chmod 600 "$F01_TMP/network.key"
  m2_put_file F18 "$F18_PUT" "$F01_NODE_IMAGE" "$F18_KEY_VOLUME" /mnt network.key "$F01_TMP/network.key"
  f18_private_nodes
  # S3
  both_public=$(m2_addr both "$F01_PORT") || m2_red F18 A1 "the node in both networks printed no public listen address"
  f18_account alice "$both_public"
  f18_account bob "$both_public"
  f18_cli run-join alice.db join-network --node "$both_public" --network "$F18_PRIVATE_HEX"
  if [ "$F01_RC" -ne 0 ]; then m2_red F18 A1 "alice could not join the private network (exit $F01_RC, $F01_DIR/run-join/stderr)"; fi
  # S4
  f18_list run-list-both-alice alice.db "$both_public"
  if f18_a1_ok "$F18_LIST" "$F01_SERVED_HEX" "$F18_PRIVATE_HEX"; then pass "F18 A1: alice sees both networks as available through the node in both"
  else m2_red F18 A1 "through the node in both networks alice does not see both networks as available (list: $(m2_flat "$F18_LIST"))"; fi
  f18_list run-list-pub1-alice alice.db "$(m2_addr pub1 "$F01_PORT")"
  if f18_a2_ok "$F18_LIST" "$F01_SERVED_HEX" "$F18_PRIVATE_HEX"; then pass "F18 A2: through a public-only node the private network is not available from this node, with how to reach it"
  else m2_red F18 A2 "through a public-only node alice does not see the public network available and the private one not available from this node with a way to reach it (list: $(m2_flat "$F18_LIST"))"; fi
  f18_list run-list-both-bob bob.db "$both_public"
  if f18_a3_ok "$F18_LIST" "$F01_SERVED_HEX" "$F18_PRIVATE_HEX"; then pass "F18 A3: bob, who is not in the private network, sees none of it"
  else m2_red F18 A3 "bob, who is not in the private network, sees it at the node in both networks (list: $(m2_flat "$F18_LIST"))"; fi
  # S5
  f01_stop_capture
  if [ -z "$F01_PCAP" ]; then m2_red F18 A4 "there is no valid capture to read (see the capture checks above)"; fi
  fa4_pubs="$(m2_ip pub1) $(m2_ip pub2) $(m2_ip pub3)"
  fa4_privs="$(m2_ip both) $(m2_ip priv1) $(m2_ip priv2)"
  if f18_a4_ok "$(cat "$F01_DIR/pcap-tcp.txt")" "$fa4_pubs" "$fa4_privs" "$(m2_ip both)" "$(m2_ip priv1)" "$F18_PRIVATE_PORT"; then
    pass "F18 A4: no TCP packet between a public-only node and a private listen port; the control holds"
  else
    m2_red F18 A4 "a public-only node exchanged TCP packets with a private listen port, or the capture holds none between both and priv1 on port $F18_PRIVATE_PORT"
  fi
  # S6
  f18_scan
}

# f18_cleanup_extra: removes what F18 added to the topology, only what this run created.
f18_cleanup_extra() {
  m2_cleanup_owned F18 "$F18_PUT" "$F18_KEY_VOLUME"
}

# f18_scan: the canary scan after the last assertion, with its planted-copy control first (m2_scan in
# e2e/flows/_m2_common/helpers.sh).
f18_scan() {
  m2_scan F18 "$(m2_containers)" "$F18_FORMS" "$F18_NETWORK_KEY" "$(m2_container pub1) $(m2_container pub2) $(m2_container pub3)" "$F18_PASSWORD"
}
