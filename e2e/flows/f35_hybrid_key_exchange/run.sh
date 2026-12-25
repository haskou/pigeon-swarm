#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Flow F35: a peer without the hybrid key exchange is refused (ADR 0012 sections 2.1
# and 7). The peer is e2e/kad-dht/pq-peer, a go-libp2p peer that offers TLS alone,
# against the real node image. Eight cases: over TCP and over QUIC, with the node
# as listener and as dialer, the peer without the hybrid group (GODEBUG=tlsmlkem=0)
# is refused, and the same peer, with the same key at the same address, connects
# with the default groups of Go. The second half shows that the group alone is
# refused. It needs Docker, the node image of this tree and the image of e2e/kad-dht:
#
#   E2E_ARTIFACTS=<a folder outside the tree> e2e/flows/f35_hybrid_key_exchange/run.sh
#
# Environment: E2E_F35_PREFIX=pigeon-f35 (name prefix of everything the run makes),
# E2E_IMAGE, E2E_DHT_IMAGE, E2E_SKIP_BUILD and E2E_RUN_ID (e2e/README.md).
#
# The network is an internal Docker network with three containers beside the peer:
# the Kademlia server, whose network the peer shares so that every peer container
# has one address, and one node per transport, which dials that address every two
# seconds. Both nodes listen on TCP and QUIC; the peer has one transport only.
#
# Exit code: 0 the eight cases passed, 1 a case failed, 2 a setup problem.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; this flow hands them its own prefix.
E2E_F01_PREFIX="${E2E_F35_PREFIX:-pigeon-f35}"
export E2E_F01_PREFIX
# shellcheck source=../_m2_common/helpers.sh
. e2e/flows/_m2_common/helpers.sh
m2_load
# shellcheck source=verdict.sh
. e2e/flows/f35_hybrid_key_exchange/verdict.sh

FAILS=0
CASES=0
# The port of the peer (listenPort of pq-peer) and the longest wait for a verdict:
# a QUIC dial that finds no listener lasts 5 s, then the node dials again.
PEER_PORT=4002
VERDICT_SECS=60
# f01_cleanup removes the container of this name.
PEER_CONTAINER=$F01_CLI
log() { echo "e2e: $*" >&2; }
die() { echo "e2e: $*" >&2; exit 2; }
pass() { echo "e2e: PASS $*" >&2; }
fail() { echo "e2e: FAIL $*" >&2; FAILS=$((FAILS + 1)); }

# f35_peer <classical|default> <docker run option> <pq-peer argument>...: one run of
# the peer. The two kinds differ in GODEBUG and in nothing else. The log level makes
# Go print why it refused an incoming connection.
f35_peer() {
  fp_kind=$1; fp_option=$2; shift 2
  case "$fp_kind" in
    classical) fp_groups=GODEBUG=tlsmlkem=0 ;;
    default) fp_groups=GODEBUG= ;;
    *) die "F35: no kind of peer '$fp_kind'" ;;
  esac
  docker run "$fp_option" --name "$PEER_CONTAINER" --network "container:$F01_NODE" \
    --init --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --pids-limit 256 --memory 256m -v "$F01_PROFILE_VOLUME:/data" \
    -e "$fp_groups" -e GOLOG_LOG_LEVEL=upgrader=debug \
    --entrypoint /usr/local/bin/pq-peer "$E2E_DHT_IMAGE" "$@"
}

# f35_node_log <node container> <lines to skip>: the log of the node after them.
f35_node_log() {
  docker logs "$1" 2>&1 | tail -n "+$(($2 + 1))"
}

# f35_listen_text <node container> <lines to skip>: what both sides printed so far.
f35_listen_text() {
  docker logs "$PEER_CONTAINER" 2>&1
  f35_node_log "$1" "$2"
}

f35_listen_decided() {
  [ "$(f35_verdict listen "$1" "$(f35_listen_text "$2" "$3")")" != neither ]
}

f35_node_has_peer() {
  f35_node_connected "$(f35_node_log "$1" "$2")" "$E2E_DHT_PEER_ID"
}

# f35_case <tcp|quic> <dial|listen> <classical|default> <node container> <node address>:
# one case and its one line of result. The role is the role of the peer.
f35_case() {
  fc_transport=$1; fc_role=$2; fc_kind=$3; fc_node=$4; fc_address=$5
  fc_text="$F01_DIR/$fc_transport-$fc_role-$fc_kind.txt"
  fc_skip=$(docker logs "$fc_node" 2>&1 | wc -l)
  if [ "$fc_role" = dial ]; then
    fc_name="$fc_transport, node listens, $fc_kind peer"
    fc_rc=0
    f35_peer "$fc_kind" --rm dial "$fc_transport" "$fc_address" >"$fc_text" 2>&1 || fc_rc=$?
    # 0 connected, 1 not connected; anything else is no answer of the peer.
    if [ "$fc_rc" -gt 1 ]; then cat "$fc_text" >&2; die "F35: $fc_name: the peer exited with $fc_rc"; fi
  else
    fc_name="$fc_transport, node dials, $fc_kind peer"
    f35_peer "$fc_kind" -d listen "$fc_transport" >"$F01_DIR/peer-run.log" 2>&1 \
      || { cat "$F01_DIR/peer-run.log" >&2; die "F35: $fc_name: cannot start the peer"; }
    f01_wait_for "$fc_name" "$VERDICT_SECS" f35_listen_decided "$fc_transport" "$fc_node" "$fc_skip" || true
    f35_listen_text "$fc_node" "$fc_skip" >"$fc_text"
    docker rm -f -v "$PEER_CONTAINER" >/dev/null || die "F35: $fc_name: cannot remove the peer"
  fi

  CASES=$((CASES + 1))
  fc_verdict=$(f35_verdict "$fc_role" "$fc_transport" "$(cat "$fc_text")") || die "F35: no verdict for $fc_name"
  if ! fc_result=$(f35_result "$fc_kind" "$fc_verdict"); then
    fail "F35 $fc_name: $fc_result (output: $fc_text)"
  elif [ "$fc_kind" = default ] && ! f01_wait_for "the node to log the peer" 10 f35_node_has_peer "$fc_node" "$fc_skip"; then
    fail "F35 $fc_name: connected on the side of the peer only (output: $fc_text)"
  elif [ "$fc_kind" = classical ]; then
    pass "F35 $fc_name: $fc_result: $(f35_refusal_text "$fc_role" "$fc_transport")"
  else
    pass "F35 $fc_name: $fc_result"
  fi
}

# f35_transport <tcp|quic> <node name of the topology>: a node that dials the peer over
# the transport, and its four cases. The classical peer comes first in each pair, so
# the connection after it shows that the node still answers.
f35_transport() {
  ft_node=$(m2_container "$2")
  case "$1" in
    tcp) ft_peer=/ip4/$PEER_IP/tcp/$PEER_PORT ;;
    quic) ft_peer=/ip4/$PEER_IP/udp/$PEER_PORT/quic-v1 ;;
  esac
  m2_run_node "$ft_node" "$(m2_volume "$2")" \
    -e "PIGEON_LISTEN=/ip4/0.0.0.0/tcp/$F01_PORT,/ip4/0.0.0.0/udp/$F01_PORT/quic-v1" \
    -e "PIGEON_PEERS=$ft_peer/p2p/$E2E_DHT_PEER_ID" -e PIGEON_REDIAL_SECS=2 \
    -e RUST_LOG=info,pigeon_node=debug
  ft_address=$M2_NODE_ADDR
  if [ "$1" = quic ]; then
    ft_address=$(printf '%s\n' "$ft_address" | sed "s,/tcp/$F01_PORT/,/udp/$F01_PORT/quic-v1/,")
  fi
  for ft_role in dial listen; do
    for ft_kind in classical default; do
      f35_case "$1" "$ft_role" "$ft_kind" "$ft_node" "$ft_address"
    done
  done
}

cleanup_run() {
  cr_rc=0
  { m2_cleanup_extra || cr_rc=1; f01_cleanup || cr_rc=1; stale_sweep - "$F01_PREFIX" || cr_rc=1; } >>"$ART/teardown.log" 2>&1
  if [ "$cr_rc" -ne 0 ]; then log "F35: the cleanup left resources of this run (see $ART/teardown.log)"; fi
  return "$cr_rc"
}
# A set -u abort reaches this trap as 0 in some shells (trap_exit_status in checks.sh).
teardown() {
  rc=$?
  rc=$(trap_exit_status "$rc")
  cleanup_run || rc=2
  exit "$rc"
}

e2e/flows/f35_hybrid_key_exchange/selftest.sh || die "F35: the cases of the verdict failed"
f01_prefix_ok "$F01_PREFIX" || die "F35: E2E_F35_PREFIX='$F01_PREFIX' is not usable (reason above)"
docker info >/dev/null || die "cannot talk to the Docker daemon (reason above)"
RUN_ID="${E2E_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-${F01_PREFIX#pigeon-}}"
E2E_ARTIFACTS="${E2E_ARTIFACTS:-e2e/artifacts}"
ART="$E2E_ARTIFACTS/$RUN_ID"
mkdir -p "$E2E_ARTIFACTS"
mkdir "$ART" || die "cannot create $ART (does a run of that id exist? set E2E_RUN_ID)"
trap teardown EXIT
trap 'exit 130' INT TERM

stale_sweep - "$F01_PREFIX" || die "F35: could not remove what an earlier run left (reason above)"
m2_preflight
f01_images_prepare node-only
F01_DIR="$ART/f35"
mkdir "$F01_DIR" || die "F35: cannot create $F01_DIR"
m2_dht_image_prepare
docker network create --internal "$F01_NETWORK" >"$F01_DIR/network-create.log" 2>&1 \
  || { cat "$F01_DIR/network-create.log" >&2; die "F35: cannot create the network"; }
f01_own "$F01_NETWORK"
for volume in "$F01_VOLUME" "$F01_PROFILE_VOLUME" "$(m2_volume pub1)" "$(m2_volume pub2)"; do
  docker volume create --label "$E2E_VOLUME_LABEL" "$volume" >"$F01_DIR/volume-create.log" 2>&1 \
    || { cat "$F01_DIR/volume-create.log" >&2; die "F35: cannot create the volume $volume"; }
  f01_own "$volume"
done
m2_run_dht
PEER_IP=$(printf '%s\n' "$M2_NODE_ADDR" | cut -d/ -f3)

f35_transport tcp pub1
f35_transport quic pub2

[ "$CASES" -eq 8 ] || die "F35: $CASES cases ran, not 8"
trap - EXIT
cleanup_run || exit 2
if [ "$FAILS" -gt 0 ]; then
  log "F35: $FAILS of $CASES cases failed; artifacts in $ART"
  exit 1
fi
log "F35: $CASES cases passed; artifacts in $ART"
