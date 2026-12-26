# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F18: a client sees only the node-and-identity intersection of networks,
# with a notice of the networks that are not available from this node. The
# Docker steps; the assertions are in assertions.sh. Sourced by run.sh of this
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
#      `--private-network` and `--private-listen` (surface checks).
#   S2 the M2 topology starts, with the private network on both, priv1 and priv2.
#   S3 alice and bob are created on `both` in the public network; alice joins
#      the private network, and the owner of `both` lets her in with her file.
#   S4 A1 alice through `both`, A2 alice through pub1, A3 bob through `both`.
#   S5 the capture is stopped: A4.
#   S6 the canary scan.

F18_PRIVATE_HEX=70726976617465
# How many lists of alice `both` may take to serve the member that its owner added.
F18_MEMBER_TRIES=10
F18_PASSWORD=""
F18_NETWORK_KEY=""
F18_FORMS=""
F18_LIST=""

# shellcheck source=assertions.sh
. e2e/flows/f18_network_intersection/assertions.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh

# f18_join: alice joins the private network at `both`, and the owner of `both` takes her file. The
# owner compares the account id that both commands print, as the two persons would.
f18_join() {
  m2_cli F18 "$F18_PASSWORD" - "$F01_NETWORK" run-join alice.db "" join-network --node "$1" --network "$F18_PRIVATE_HEX" --member-file /profile/alice.member
  if [ "$F01_RC" -ne 0 ]; then m2_red F18 A1 "alice could not join the private network (exit $F01_RC, $F01_DIR/run-join/stderr)"; fi
  m2_add_member F18 both "$F18_PRIVATE_HEX" alice.member
  if [ "$F01_RC" -ne 0 ]; then m2_red F18 A1 "the owner of the node in both networks could not add alice: $(m2_flat_tail "$(cat "$F01_DIR/member-both/stderr")")"; fi
  fj_joined=$(sed -n 's/^account-id //p' "$F01_DIR/run-join/stdout")
  fj_added=$(sed -n 's/^added //p' "$F01_DIR/member-both/stdout")
  if [ -z "$fj_joined" ] || [ "$fj_joined" != "$fj_added" ]; then
    m2_red F18 A1 "join-network and network-member add print different account ids ('$fj_joined' and '$fj_added')"
  fi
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
  m2_cli F18 "$F18_PASSWORD" - "$F01_NETWORK" "$fl_run" "$fl_profile" "" list-networks --node "$fl_node"
  F18_LIST=$(cat "$F01_DIR/$fl_run/stdout")
}

# f18_run: the surface checks, the topology, A1 to A4, the scan.
f18_run() {
  f01_enabled || return 0
  F18_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  # shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
  F01_PASSWORD=$F18_PASSWORD
  # The key in the clear is only what the scan looks for.
  F18_NETWORK_KEY=$(canary_hex_to_bytes "$(m2_pnet_row pnet-key)")
  # S1: the surfaces come first.
  m2_assert_cli_has F18 list-networks "the CLI has no 'list-networks' command: a client cannot see which of its networks a node offers"
  m2_assert_cli_has F18 join-network "the CLI has no 'join-network' command: an identity cannot enter a second network"
  m2_assert_node_has F18 --private-network "the node has no '--private-network' option: it cannot serve a private network"
  m2_assert_node_has F18 --private-listen "the node has no '--private-listen' option: a private network has no listen port of its own"
  # S2
  # shellcheck disable=SC2034 # read by m2_topology_up
  M2_PRIVATE_NETWORK=$F18_PRIVATE_HEX
  m2_topology_up
  # S3
  both_public=$(m2_addr both "$F01_PORT") || m2_red F18 A1 "the node in both networks printed no public listen address"
  f18_account alice "$both_public"
  f18_account bob "$both_public"
  f18_join "$both_public"
  # S4
  fr_try=1
  while :; do
    f18_list "run-list-both-alice-$fr_try" alice.db "$both_public"
    if f18_a1_ok "$F18_LIST" "$F01_SERVED_HEX" "$F18_PRIVATE_HEX" || [ "$fr_try" -ge "$F18_MEMBER_TRIES" ]; then break; fi
    sleep 1
    fr_try=$((fr_try + 1))
  done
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
  if f18_a4_ok "$(cat "$F01_DIR/pcap-tcp.txt")" "$fa4_pubs" "$fa4_privs" "$(m2_ip both)" "$(m2_ip priv1)" "$M2_PRIVATE_PORT"; then
    pass "F18 A4: no TCP packet between a public-only node and a private listen port; the control holds"
  else
    m2_red F18 A4 "a public-only node exchanged TCP packets with a private listen port, or the capture holds none between both and priv1 on port $M2_PRIVATE_PORT"
  fi
  # S6
  f18_scan
}

# f18_cleanup_extra: removes what F18 added to the topology, only what this run created.
f18_cleanup_extra() {
  m2_cleanup_owned F18 "$(m2_container member)" ""
}

# f18_scan: the canary scan after the last assertion, with its planted-copy control first (m2_scan in
# e2e/flows/_m2_common/helpers.sh).
f18_scan() {
  m2_scan F18 "$(m2_containers)" "$F18_FORMS" "$F18_NETWORK_KEY" "$(m2_container pub1) $(m2_container pub2) $(m2_container pub3)" "$F18_PASSWORD"
}
