# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# The checks of `run.sh check` that need a client at the ALLOWED address: p1 (it connects and completes a libp2p
# handshake with each node's peer id), n6a (the cap) and n6b (the idle timeout). Only the rehearsal has
# such a client: a container on the edge network at the static client address. On a hardware run
# the client is the real Mac or VM, and p1 is checked from there. Sourced by run.sh after
# check.sh; functions only. POSIX sh only.

# check_p1: for each node, a throwaway node of the shipped image at the client address dials the node through
# the relay by its peer id (PIGEON_PEERS) and must log `connected peer_id=<that id>`; for the first node a
# twin dials a wrong id and must not connect (the handshake is what refuses a host that impersonates the
# relay address).
check_p1() {
  # The project label lets `down` remove the volume with those of the run.
  docker volume create --label "$E2E_VOLUME_LABEL" --label "com.docker.compose.project=$PREFIX" "${PREFIX}_p1-key" >"$ART/p1-key.log" 2>&1 \
    || { cat "$ART/p1-key.log" >&2; fail "p1: cannot create the key volume of the client"; return 0; }
  make_operator_key "${PREFIX}_p1-key" p1 || { fail "p1: cannot make the operator key of the client"; return 0; }
  cp_i=1
  while [ "$cp_i" -le "$NODES" ]; do
    cp_port=$((PORT_BASE + cp_i - 1))
    cp_id=$(node_peer_id "$PREFIX-node$cp_i") || { fail "p1: cannot read the peer id of node$cp_i"; cp_i=$((cp_i + 1)); continue; }
    if p1_dial "p1-node$cp_i" "$cp_port" "$cp_id" "$cp_id"; then pass "p1 node$cp_i: the client completed a libp2p handshake with peer id $cp_id through the relay"
    else fail "p1 node$cp_i: no 'connected' line for peer id $cp_id (log: $ART/p1-node$cp_i.log)"; fi
    cp_i=$((cp_i + 1))
  done
  cp_id=$(node_peer_id "$PREFIX-node1") || { fail "p1 twin: cannot read the peer id of node1"; return 0; }
  cp_wrong=$(pf_wrong_peer_id "$cp_id") || { fail "p1 twin: cannot derive a wrong peer id from '$cp_id'"; return 0; }
  if p1_dial "p1-twin" "$PORT_BASE" "$cp_wrong" "$cp_id" "$cp_wrong"; then fail "p1 twin: the client connected although it asked for the wrong peer id $cp_wrong"
  else pass "p1 twin: a dial that asks for another peer id does not connect (the handshake binds the peer id)"; fi
}

# node_peer_id <container>: the peer id that the node printed on its standard output.
node_peer_id() {
  np_out=$(docker logs "$1" 2>"$ART/$1-logs.err") || { cat "$ART/$1-logs.err" >&2; return 1; }
  pf_peer_id_from_logs "$np_out"
}

# p1_dial <name> <relay port> <peer id to ask for> <peer ids...>: runs the dialing node, waits up to 180 s until it
# listens (a new node first works out its node key), then up to 20 s for a `connected peer_id=<id>` line of any of the ids given after the third argument, and removes the container. Exit 0 = such a line appeared. The log goes to $ART/<name>.log.
p1_dial() {
  pd_name=$1; pd_port=$2; pd_ask=$3
  shift 3
  docker run -d --name "$PREFIX-$pd_name" --network "$PREFIX-edge" --ip "$CLIENT_EDGE_IP" \
    --init --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 256 --memory 256m \
    --tmpfs /data:rw,noexec,nosuid,size=64m,uid=65532,gid=65532 \
    -e PIGEON_LISTEN="/ip4/0.0.0.0/tcp/$PLATFORM_NODE_PORT" \
    -e PIGEON_PEERS="/ip4/$RELAY_EDGE_IP/tcp/$pd_port/p2p/$pd_ask" \
    -e PIGEON_OPERATOR_KEY_FILE=/run/secrets/pigeon-operator-key \
    --mount "type=volume,src=${PREFIX}_p1-key,dst=/run/secrets/pigeon-operator-key,volume-subpath=operator-key,readonly" \
    "$NODE_IMAGE" >"$ART/$pd_name-run.log" 2>&1 || { cat "$ART/$pd_name-run.log" >&2; return 1; }
  pd_found=1
  pd_n=0
  while [ "$pd_n" -lt 180 ] && ! docker logs "$PREFIX-$pd_name" 2>&1 | grep -q '^LISTEN '; do sleep 1; pd_n=$((pd_n + 1)); done
  if [ "$pd_n" -eq 180 ]; then fail "$pd_name: the dialing node does not listen after 180 s"; fi
  pd_n=0
  while [ "$pd_n" -lt 20 ]; do
    pd_log=$(docker logs "$PREFIX-$pd_name" 2>&1 | strip_ansi)
    for pd_id in "$@"; do
      if ck_connected_ok "$pd_log" "$pd_id"; then pd_found=0; fi
    done
    if [ "$pd_found" -eq 0 ]; then break; fi
    sleep 1
    pd_n=$((pd_n + 1))
  done
  printf '%s\n' "$pd_log" >"$ART/$pd_name.log"
  docker rm -f -v "$PREFIX-$pd_name" >/dev/null || fail "$pd_name: could not remove the container"
  return "$pd_found"
}

# ------------------------------------------------------------ cap and idle ----

# check_cap_idle: a silent echo sink on the internal network stands in for a node (a real node closes a connection
# that stalls in its handshake after 5 s, so it cannot hold the cap for ten). The relay listener in front
# of it is the node listeners' code path with the same cap, backlog, range and idle timeout. n6a: PLATFORM_CAP
# connections are held, the next one is not served for ten seconds, and is within two seconds after one
# closes. n6b: a connection with no traffic is closed at the idle timeout, one with a byte every 60 s
# stays open.
check_cap_idle() {
  if ! pf_n6b_plan_ok "$NODES" "$MODE"; then fail "n6a/n6b: $NODES nodes and the sink exceed the spawn cap of $PLATFORM_SPAWN_CAP containers, or this is no rehearsal"; return 0; fi
  docker run -d --name "$PREFIX-sink" --network "$PREFIX-int" --network-alias sink --read-only --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit "$PLATFORM_SINK_PIDS" --memory "$PLATFORM_SINK_MEM" --entrypoint socat "$RELAY_IMAGE" \
    "TCP4-LISTEN:$PLATFORM_NODE_PORT,fork,reuseaddr" PIPE >"$ART/sink-run.log" 2>&1 || { cat "$ART/sink-run.log" >&2; fail "n6: cannot start the sink"; return 0; }
  cci_port=$((PORT_BASE + PLATFORM_SINK_OFFSET))
  cci_a=$(probe n6a "$PREFIX-edge" "$CLIENT_EDGE_IP" n6a "$RELAY_EDGE_IP" "$cci_port" "$PLATFORM_CAP")
  if ck_n6a_ok "$cci_a"; then pass "n6a the cap: $PLATFORM_CAP connections held, the next one waited 10 s and was served within 2 s after one closed ($(printf '%s' "$cci_a" | tr '\n' ';'))"
  else fail "n6a the cap: $(printf '%s' "$cci_a" | tr '\n' ';')"; fi
  log "n6b: waiting about 190 s for the idle timeout of $PLATFORM_IDLE_SECS s"
  cci_b=$(probe n6b "$PREFIX-edge" "$CLIENT_EDGE_IP" n6b "$RELAY_EDGE_IP" "$cci_port")
  if ck_n6b_ok "$cci_b"; then pass "n6b the idle timeout: the idle connection closed at $PLATFORM_IDLE_SECS s, the kept-alive one is open at 185 s ($(printf '%s' "$cci_b" | tr '\n' ';'))"
  else fail "n6b the idle timeout: $(printf '%s' "$cci_b" | tr '\n' ';')"; fi
  docker rm -f -v "$PREFIX-sink" >/dev/null || fail "n6: could not remove the sink"
}
