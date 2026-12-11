# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F27: the nodes of a private network find each other through the derived
# rendezvous point on the Kademlia stand-in, and a node without the network
# secret cannot enumerate them. The Docker steps; the assertions are in
# assertions.sh. Sourced by red.sh of this directory (after the F01 files and
# e2e/flows/_m2_common/{contract,topology}.sh); it needs `log`, `pass`, `fail`,
# `die`, `ART`, `F01_DIR`, `F01_TMP` and the functions of F01.
#
# Steps (the surface checks first, then the assertions):
#   S1 the node offers `--network-key-file` and `--no-rendezvous-publish`.
#   S2 the M2 topology starts: the stand-in `dht` and the six nodes. The six
#      stay idle for F27: the private nodes below are the flow's own.
#   S3 three private nodes rv1..rv3 start with the network key and only the
#      stand-in address (never each other's), publication on.             A1
#   S4 the outsider starts on the same stand-in without the key; its status
#      lists providers of the public network (the control of A2) and none of
#      the private PeerIds, its logs hold none of their ids or addresses.  A2
#   S5 three private nodes off1..off3 with the same key and publication off
#      do not find each other.                                            A3
#   S6 the canary scan.
# S3 to S6 have never run (red.sh header): the owning change may rewrite them.

F27_KEY_VOLUME="$F01_PREFIX-key"
F27_PUT="$F01_PREFIX-put"
F27_OUTSIDER="$F01_PREFIX-out"
F27_OUTSIDER_VOLUME="$F01_PREFIX-out-data"
# Test configuration (red.sh header): how long a node may take to list the
# others (the rendezvous publish and read intervals of the test), and how long
# the publication-off control runs before it is read.
F27_WAIT_SECS=120
F27_OFF_SECS=60
F27_PASSWORD=""
F27_SEED=""
F27_NETWORK_KEY=""
F27_STATUS=""
F27_ID1=""; F27_ID2=""; F27_ID3=""
F27_IP1=""; F27_IP2=""; F27_IP3=""

# shellcheck source=assertions.sh
. e2e/flows/_f27_private_rendezvous/assertions.sh
# shellcheck source=../../harness/flow_scan.sh
. e2e/harness/flow_scan.sh

# f27_name <role> <number>: the container or volume of one flow node.
f27_name() {
  echo "$F01_PREFIX-$1$2"
}

# f27_peer_id <multiaddr>: the PeerId after the last /p2p/ of an address.
f27_peer_id() {
  echo "${1##*/p2p/}"
}

# f27_addr <container>: the dialable address the node printed at its start.
f27_addr() {
  node_listen_addr "$(cat "$F01_DIR/$1-start.stdout")" "$F01_PORT"
}

# f27_ip <container>: its address on the network of the run.
f27_ip() {
  docker inspect -f '{{(index .NetworkSettings.Networks "'"$F01_NETWORK"'").IPAddress}}' "$1"
}

# f27_status <container>: the status file of the node, in F27_STATUS ("" when it is not there).
f27_status() {
  F27_STATUS=""
  if docker cp "$1:/data/node-status.txt" "$F01_TMP/status.txt" >"$F01_TMP/status.log" 2>&1; then F27_STATUS=$(cat "$F01_TMP/status.txt"); fi
}

# f27_member <role> <number> [docker run argument]...: a private node with the
# network key and only the stand-in address; sets M2_NODE_ADDR (m2_run_node).
f27_member() {
  fm_role=$1; fm_n=$2; shift 2
  m2_volume_create F27 "$(f27_name "$fm_role" "$fm_n")-data"
  m2_run_node "$(f27_name "$fm_role" "$fm_n")" "$(f27_name "$fm_role" "$fm_n")-data" \
    -v "$F27_KEY_VOLUME:/keys:ro" -e PIGEON_NETWORK_KEY_FILE=/keys/network.key -e PIGEON_PEERS="$M2_DHT_ADDR" "$@"
}

# f27_wait_found <container> <seconds> <id> <id>: reads the status once a second
# until the node lists both ids (A1). The last status is left in F27_STATUS.
f27_wait_found() {
  fwf_n=0
  while :; do
    f27_status "$1"
    if f27_a1_ok "$F27_STATUS" "$3" "$4"; then return 0; fi
    if [ "$fwf_n" -ge "$2" ]; then return 1; fi
    sleep 1
    fwf_n=$((fwf_n + 1))
  done
}

# f27_run: the surface checks, the topology, A1 to A3, the scan.
f27_run() {
  f01_enabled || return 0
  F27_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
  F27_SEED=$(f01_random 'A-Za-z0-9' 64)
  F27_NETWORK_KEY=$(f01_random 'a-f0-9' 64)
  # S1: the surfaces come first. Both are missing today.
  m2_assert_node_has F27 --network-key-file "the node has no '--network-key-file' option yet: it cannot serve a private network"
  m2_assert_node_has F27 --no-rendezvous-publish "the node has no '--no-rendezvous-publish' option yet: the control of A3 cannot turn the publication off"
  # S2
  m2_topology_up
  m2_volume_create F27 "$F27_KEY_VOLUME"
  printf '%s\n' "$F27_NETWORK_KEY" >"$F01_TMP/network.key"
  chmod 600 "$F01_TMP/network.key"
  m2_put_file F27 "$F27_PUT" "$F01_NODE_IMAGE" "$F27_KEY_VOLUME" /mnt network.key "$F01_TMP/network.key"
  # S3
  for fr_n in 1 2 3; do f27_member rv "$fr_n"; done
  F27_ID1=$(f27_peer_id "$(f27_addr "$(f27_name rv 1)")")
  F27_ID2=$(f27_peer_id "$(f27_addr "$(f27_name rv 2)")")
  F27_ID3=$(f27_peer_id "$(f27_addr "$(f27_name rv 3)")")
  F27_IP1=$(f27_ip "$(f27_name rv 1)"); F27_IP2=$(f27_ip "$(f27_name rv 2)"); F27_IP3=$(f27_ip "$(f27_name rv 3)")
  if f27_wait_found "$(f27_name rv 1)" "$F27_WAIT_SECS" "$F27_ID2" "$F27_ID3" \
    && f27_wait_found "$(f27_name rv 2)" "$F27_WAIT_SECS" "$F27_ID1" "$F27_ID3" \
    && f27_wait_found "$(f27_name rv 3)" "$F27_WAIT_SECS" "$F27_ID1" "$F27_ID2"; then
    pass "F27 A1: each private node found the other two through the rendezvous point"
  else
    m2_red F27 A1 "a private node did not list the other two after ${F27_WAIT_SECS}s (status: $(m2_flat "$F27_STATUS"))"
  fi
  # S4
  m2_volume_create F27 "$F27_OUTSIDER_VOLUME"
  m2_run_node "$F27_OUTSIDER" "$F27_OUTSIDER_VOLUME" -e PIGEON_PEERS="$M2_DHT_ADDR"
  sleep "$F27_OFF_SECS"
  f27_status "$F27_OUTSIDER"
  docker logs "$F27_OUTSIDER" >"$F01_TMP/outsider.log" 2>&1 || m2_red F27 A2 "cannot read the logs of the outsider"
  if f27_a2_ok "$F27_STATUS" "$(cat "$F01_TMP/outsider.log")" "$F27_ID1 $F27_ID2 $F27_ID3" "$F27_IP1 $F27_IP2 $F27_IP3"; then
    pass "F27 A2: the outsider lists the public providers, none of the private nodes, and its logs hold none of them"
  else
    m2_red F27 A2 "the outsider lists a private node, logs one, or its public-provider control is empty (status: $(m2_flat "$F27_STATUS"))"
  fi
  # S5: the same key, publication off.
  for fo_n in 1 2 3; do f27_member off "$fo_n" -e PIGEON_NO_RENDEZVOUS_PUBLISH=true; done
  sleep "$F27_OFF_SECS"
  fo_ids="$(f27_peer_id "$(f27_addr "$(f27_name off 2)")") $(f27_peer_id "$(f27_addr "$(f27_name off 3)")")"
  f27_status "$(f27_name off 1)"
  if f27_a3_ok "$F27_STATUS" "$fo_ids"; then pass "F27 A3: with the publication off the private nodes do not find each other"
  else m2_red F27 A3 "with the publication off a private node lists another one, or reports no list (status: $(m2_flat "$F27_STATUS"))"; fi
  # S6
  f27_scan
}

# f27_cleanup_extra: removes what F27 added to the topology, only what this run created.
f27_cleanup_extra() {
  m2_cleanup_owned F27 "$(f27_name rv 1) $(f27_name rv 2) $(f27_name rv 3) $F27_OUTSIDER $(f27_name off 1) $(f27_name off 2) $(f27_name off 3) $F27_PUT" "$F27_KEY_VOLUME $F27_OUTSIDER_VOLUME $(f27_name rv 1)-data $(f27_name rv 2)-data $(f27_name rv 3)-data $(f27_name off 1)-data $(f27_name off 2)-data $(f27_name off 3)-data"
}

# f27_scan: the canary scan after the last assertion, with its planted-copy control first (m2_scan in
# e2e/flows/_m2_common/helpers.sh).
f27_scan() {
  m2_scan F27 "$(m2_containers "$(f27_name rv 1)" "$(f27_name rv 2)" "$(f27_name rv 3)" "$F27_OUTSIDER" "$(f27_name off 1)" "$(f27_name off 2)" "$(f27_name off 3)")" - "$F27_NETWORK_KEY" "$F27_OUTSIDER" "$F27_PASSWORD" "$F27_SEED"
}
