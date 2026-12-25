#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# The platform run network (e2e/README.md, "Platform run"): the nodes of the shipped image on an
# internal network, and one TCP-only relay that publishes one port per node on ONE host address and
# accepts connections only from ONE client address. For the run only: `down` removes everything.
#
#   e2e/platform/run.sh up --prefix <pigeon-name> --lan-ip <address> --client-ip <address>
#                          [--mode hardware|rehearsal] [--nodes 1..4] [--port-base <port>]
#       Refuses before it starts anything (0.0.0.0, an address that is not on a host interface, a
#       missing or unfit client address, a plan above the spawn cap, names that exist), then starts the
#       capture, the nodes and the relay and prints the node address file on standard output: one
#       `/ip4/<lan-ip>/tcp/<port>/p2p/<peer id>` line per node, the peer id read from the node itself.
#       hardware (default): the client is a real machine: any unicast address that no Docker network
#       and no host interface holds. rehearsal (Linux only): the client is a container at the static
#       client address of the fixed edge subnet, which is the only address that is accepted.
#   e2e/platform/run.sh check --prefix <pigeon-name>      the checks n1 to n6 and p1, and the capture
#   e2e/platform/run.sh capture --prefix <pigeon-name>    stop the capture, require TCP packets to each node
#   e2e/platform/run.sh down --prefix <pigeon-name>       remove every container, network and volume of the
#                                                         prefix (n4: the ports are closed); exit 1 if one is left
#
# Exit code: 0 all well, 1 a check failed or something was left, 2 refusal or setup problem, 64 usage.
# The pure functions are in checks.sh and verdicts.sh, proven docker-free by selftest.sh and its --control.
# The address file holds LAN addresses: keep it off the board and out of the repository.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
cd "$ROOT"
# shellcheck source=../harness/checks.sh
. e2e/harness/checks.sh
# shellcheck source=../flows/f01_create_identity/parse.sh
. e2e/flows/f01_create_identity/parse.sh
# shellcheck source=../harness/stale.sh
. e2e/harness/stale.sh
# shellcheck source=checks.sh
. e2e/platform/checks.sh
# shellcheck source=verdicts.sh
. e2e/platform/verdicts.sh
# shellcheck source=check.sh
. e2e/platform/check.sh
# shellcheck source=check-client.sh
. e2e/platform/check-client.sh

FAILS=0
log() { echo "platform: $*" >&2; }
die() { echo "platform: $*" >&2; exit 2; }
pass() { echo "platform: PASS $*" >&2; }
fail() { echo "platform: FAIL $*" >&2; FAILS=$((FAILS + 1)); }
usage() {
  echo "usage: run.sh up --prefix <name> --lan-ip <address> --client-ip <address> [--mode hardware|rehearsal] [--nodes 1..$PLATFORM_MAX_NODES] [--port-base <port>]" >&2
  echo "       run.sh check|capture|down --prefix <name>" >&2
  echo "platform: $*" >&2
  exit 64
}

command=${1:-}
[ -n "$command" ] || usage "no command"
shift
PREFIX=""; BIND=""; CLIENT=""; MODE=hardware; NODES=$PLATFORM_DEFAULT_NODES; PORT_BASE=$PLATFORM_PORT_BASE_DEFAULT
while [ "$#" -gt 0 ]; do
  case "$1" in
    --prefix|--lan-ip|--client-ip|--mode|--nodes|--port-base)
      [ "$#" -ge 2 ] || usage "$1 needs a value"
      case "$1" in
        --prefix) PREFIX=$2 ;;
        --lan-ip) BIND=$2 ;;
        --client-ip) CLIENT=$2 ;;
        --mode) MODE=$2 ;;
        --nodes) NODES=$2 ;;
        --port-base) PORT_BASE=$2 ;;
      esac
      shift 2 ;;
    *) usage "unknown argument '$1'" ;;
  esac
done
ART="${E2E_ARTIFACTS:-e2e/artifacts}/platform-${PREFIX:-none}"
RELAY_IMAGE="${PLATFORM_RELAY_IMAGE:-pigeon-e2e-platform-relay:e2e}"
NODE_IMAGE="${PLATFORM_NODE_IMAGE:-${E2E_IMAGE:-pigeon-node:e2e}}"
# The capture image of this run: built from e2e/tcpdump under a tag of the run's own prefix, with `docker build`
# (never through `docker compose`, which labels the image with its project). A container inherits the labels of its
# image, so a shared tag built by compose would put this project's label on every container that anyone starts from it.
CAPTURE_IMAGE="${PREFIX:-none}-capture:e2e"

need_docker() {
  command -v docker >/dev/null || die "docker not found"
  docker info >/dev/null || die "cannot talk to the Docker daemon (reason above)"
  docker compose version >/dev/null || die "docker compose plugin not found (reason above)"
}

# plan: the addresses, ports and listeners that follow from the arguments.
plan() {
  INT_SUBNET=${PLATFORM_INT_SUBNET:-$PLATFORM_INT_SUBNET_DEFAULT}
  EDGE_SUBNET=${PLATFORM_EDGE_SUBNET:-$PLATFORM_EDGE_SUBNET_DEFAULT}
  pf_cidr_ok "$INT_SUBNET" || die "PLATFORM_INT_SUBNET '$INT_SUBNET' is not an IPv4 subnet"
  pf_cidr_ok "$EDGE_SUBNET" || die "PLATFORM_EDGE_SUBNET '$EDGE_SUBNET' is not an IPv4 subnet"
  if pf_cidr_overlap "$INT_SUBNET" "$EDGE_SUBNET"; then die "the internal and the edge subnet overlap"; fi
  RELAY_EDGE_IP=$(pf_nth "$EDGE_SUBNET" "$PLATFORM_RELAY_EDGE_OFFSET") || die "the edge subnet $EDGE_SUBNET has no address for the relay"
  CLIENT_EDGE_IP=$(pf_nth "$EDGE_SUBNET" "$PLATFORM_CLIENT_EDGE_OFFSET") || die "the edge subnet $EDGE_SUBNET has no address for the client"
  OTHER_EDGE_IP=$(pf_nth "$EDGE_SUBNET" "$PLATFORM_OTHER_EDGE_OFFSET") || die "the edge subnet $EDGE_SUBNET has no address for the second client"
  PORTS=$(pf_ports "$PORT_BASE" "$NODES" | tr '\n' ' ')
  PORTS=${PORTS% }
  P1=$PORT_BASE
  PROBE_SCRIPT=$(cat e2e/platform/probe.sh)
}

# export_env: everything compose.yml needs, from the one place of each value.
export_env() {
  export PLATFORM_PREFIX="$PREFIX" PLATFORM_MODE="$MODE" PLATFORM_NODES="$NODES" PLATFORM_PORT_BASE="$PORT_BASE"
  export PLATFORM_BIND_IP="$BIND" PLATFORM_CLIENT_IP="$CLIENT" PLATFORM_INT_SUBNET="$INT_SUBNET" PLATFORM_EDGE_SUBNET="$EDGE_SUBNET"
  export PLATFORM_RELAY_EDGE_IP="$RELAY_EDGE_IP" PLATFORM_NODE_IMAGE="$NODE_IMAGE" PLATFORM_RELAY_IMAGE="$RELAY_IMAGE"
  export PLATFORM_CAPTURE_IMAGE="$CAPTURE_IMAGE"
  export PLATFORM_NODE_PORT PLATFORM_MAX_IDENTITIES PLATFORM_SERVED_NETWORKS PLATFORM_CAP PLATFORM_BACKLOG PLATFORM_IDLE_SECS
  export PLATFORM_RUN_SECS PLATFORM_RELAY_PIDS PLATFORM_RELAY_MEM
  PLATFORM_LISTENERS=$(pf_listeners "$PORT_BASE" "$NODES" "$MODE")
  export PLATFORM_LISTENERS E2E_VOLUME_LABEL
}

dc() { docker compose -f e2e/platform/compose.yml -f "$ART/ports.yml" -p "$PREFIX" "$@"; }

# sweep_run: removes everything this run owns and nothing else. Containers and networks are selected by their name
# (`<prefix>-...`), never by the compose project label: a container inherits the labels of its image, so that label
# can sit on a container of another run. Volumes are selected by the project label (compose names them
# `<prefix>_...`, and only compose labels a volume). The capture image of the run goes last.
sweep_run() {
  stale_sweep - "$PREFIX" || return $?
  sr_ids=$(docker volume ls -q --filter "label=com.docker.compose.project=$PREFIX") || return 1
  # shellcheck disable=SC2086 # sr_ids is a list of volume names, split on purpose
  if [ -n "$sr_ids" ]; then log "sweep: removing volumes: $(printf '%s' "$sr_ids" | tr '\n' ' ')"; docker volume rm $sr_ids >/dev/null || return 1; fi
  sr_img=$(docker image ls -q "$CAPTURE_IMAGE") || return 1
  if [ -n "$sr_img" ]; then log "sweep: removing the image $CAPTURE_IMAGE"; docker image rm "$CAPTURE_IMAGE" >/dev/null || return 1; fi
  return 0
}

# ------------------------------------------------------------------- up ----

# up_refuse_host: what `up` refuses once it can ask the host: names that exist, a bind address that is on no
# interface, a client address that Docker or the host holds, a fixed subnet that another network holds.
up_refuse_host() {
  uh_c=$(docker ps -a --format '{{.Names}}')
  uh_v=$(docker volume ls -q)
  uh_n=$(docker network ls --format '{{.Name}}')
  uh_left=$(pf_leftovers "$uh_c
$uh_v
$uh_n" "$PREFIX")
  if [ -n "$uh_left" ]; then die "refused: names of the prefix exist ($(printf '%s' "$uh_left" | tr '\n' ' ')): run \`run.sh down --prefix $PREFIX\` first"; fi
  uh_ifaces=$(docker run --rm --name "$PREFIX-probe-interfaces" --network host --read-only --cap-drop ALL --security-opt no-new-privileges \
    --pids-limit 16 --memory 16m --entrypoint ip "$RELAY_IMAGE" -o -4 addr show) || die "cannot list the host interfaces (reason above)"
  HOST_ADDRS=$(pf_host_addrs "$uh_ifaces") || die "cannot read the host interface addresses (reason above)"
  pf_bind_host_ok "$BIND" "$HOST_ADDRS" || exit 2
  uh_ids=$(docker network ls -q)
  # shellcheck disable=SC2086 # the ids are words
  uh_raw=$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{"\n"}}{{end}}' $uh_ids)
  DOCKER_SUBNETS=$(pf_docker_subnets "$uh_raw") || die "cannot read the Docker subnets (reason above)"
  for uh_s in $DOCKER_SUBNETS; do
    if pf_cidr_overlap "$uh_s" "$INT_SUBNET"; then die "refused: the fixed internal subnet $INT_SUBNET overlaps the Docker network $uh_s (set PLATFORM_INT_SUBNET)"; fi
    if pf_cidr_overlap "$uh_s" "$EDGE_SUBNET"; then die "refused: the fixed edge subnet $EDGE_SUBNET overlaps the Docker network $uh_s (set PLATFORM_EDGE_SUBNET)"; fi
  done
  uh_all="$DOCKER_SUBNETS
$INT_SUBNET
$EDGE_SUBNET"
  pf_client_host_refusal "$MODE" "$CLIENT" "$HOST_ADDRS" "$uh_all" "$EDGE_SUBNET" "$RELAY_EDGE_IP" "$CLIENT_EDGE_IP" || exit 2
}

# up_node_image: the node image is built from this tree: it carries the digest of the build inputs (as the harness
# images do), or it is built now. An image of another tree is refused.
up_node_image() {
  un_digest=$(f01_inputs_digest "$ROOT") || die "cannot hash the image inputs (reason above)"
  if docker image inspect "$NODE_IMAGE" >/dev/null 2>"$ART/node-image-inspect.err"; then
    un_label=$(docker image inspect -f '{{with .Config.Labels}}{{index . "'"$PLATFORM_LABEL_KEY"'"}}{{end}}' "$NODE_IMAGE")
    f01_label_ok "$un_digest" "$un_label" || die "the node image $NODE_IMAGE was not built from this tree (label '$un_label', tree $un_digest): remove it so that \`up\` builds it, or build it with --label $PLATFORM_LABEL_KEY=$un_digest"
    return 0
  fi
  log "building $NODE_IMAGE (Dockerfile at the repo root; full log: $ART/build-node.log)"
  docker build --progress=plain --label "$PLATFORM_LABEL_KEY=$un_digest" -t "$NODE_IMAGE" . >"$ART/build-node.log" 2>&1 \
    || { tail -n 150 "$ART/build-node.log" >&2; die "node image build failed (last 150 lines above, full log $ART/build-node.log)"; }
}

# make_operator_key <key volume> <log stem>: the operator key file of one node, made by the host command `pigeon-node
# operator-key create` in a one-off container as the node's user, with no network and no data directory.
make_operator_key() {
  docker run --rm --name "$PREFIX-keygen-$2" --user 65532:65532 --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 64 --memory 64m -v "$1:/data" "$NODE_IMAGE" \
    --data-dir /run/no-data-here --operator-key-file /data/operator-key operator-key create >"$ART/keygen-$2.log" 2>&1 \
    || { cat "$ART/keygen-$2.log" >&2; return 1; }
}

# up_started: set once `up` has created something; the exit trap then removes it all on any failure, so a failed
# `up` never leaves a relay that admits the client.
UP_STARTED=0
up_cleanup() {
  uc_rc=$?
  if [ "$uc_rc" -ne 0 ] && [ "$UP_STARTED" -eq 1 ]; then
    log "up failed (exit $uc_rc): saving the logs and removing everything of $PREFIX"
    dc logs --no-color >"$ART/up-failure.log" 2>&1 || log "could not read the logs (see $ART/up-failure.log)"
    sweep_run || log "the cleanup left resources: run \`run.sh down --prefix $PREFIX\`"
  fi
  exit "$uc_rc"
}

cmd_up() {
  pf_up_refusal "$PREFIX" "$NODES" "$MODE" "$BIND" "$CLIENT" "$PORT_BASE" || exit 2
  plan
  need_docker
  mkdir -p "$ART"
  log "building the relay image $RELAY_IMAGE (full log: $ART/build-relay.log)"
  docker build --progress=plain -t "$RELAY_IMAGE" e2e/platform/relay >"$ART/build-relay.log" 2>&1 \
    || { tail -n 150 "$ART/build-relay.log" >&2; die "relay image build failed (last 150 lines above, full log $ART/build-relay.log)"; }
  up_refuse_host
  up_node_image
  export_env
  pf_ports_override "$BIND" "$PORT_BASE" "$NODES" >"$ART/ports.yml" || die "cannot write the port override"
  chmod 600 "$ART/ports.yml"
  trap up_cleanup EXIT
  UP_STARTED=1
  docker build --progress=plain -t "$CAPTURE_IMAGE" e2e/tcpdump >"$ART/build-capture.log" 2>&1 || { tail -n 150 "$ART/build-capture.log" >&2; die "capture image build failed (full log $ART/build-capture.log)"; }
  nodes=""
  i=1
  while [ "$i" -le "$NODES" ]; do nodes="$nodes node$i"; i=$((i + 1)); done
  # shellcheck disable=SC2086 # nodes is a list of service names
  dc up --no-start capture $nodes relay >"$ART/up.log" 2>&1 || { cat "$ART/up.log" >&2; die "compose create failed"; }
  for s in $nodes; do make_operator_key "${PREFIX}_$s-key" "$s" || die "cannot make the operator key of $s (reason above)"; done
  # The capture starts before the nodes and the relay, so the first packet is in the pcap.
  dc up -d --wait --no-deps capture >>"$ART/up.log" 2>&1 || { cat "$ART/up.log" >&2; die "the capture did not start"; }
  # shellcheck disable=SC2086
  dc up -d --wait --no-deps $nodes >>"$ART/up.log" 2>&1 || { cat "$ART/up.log" >&2; die "the nodes did not come up healthy"; }
  dc up -d --wait --no-deps relay >>"$ART/up.log" 2>&1 || { cat "$ART/up.log" >&2; die "the relay did not come up healthy"; }
  lines=""
  i=1
  while [ "$i" -le "$NODES" ]; do
    id=$(node_peer_id "$PREFIX-node$i") || die "cannot read the peer id of node$i (reason above)"
    line=$(pf_address_line "$BIND" $((PORT_BASE + i - 1)) "$id") || die "no address line for node$i"
    lines="$lines$line
"
    i=$((i + 1))
  done
  pf_address_file_ok "${lines%
}" "$BIND" "$PORT_BASE" "$NODES" || die "the address file is not what the plan says (one distinct peer id per node)"
  trap - EXIT
  log "up: $NODES node(s), relay and capture on prefix $PREFIX ($MODE); $(pf_container_count "$NODES" "$MODE") containers at the peak of the plan, cap $PLATFORM_SPAWN_CAP"
  log "the address file follows on standard output: it holds LAN addresses, keep it off the board and out of the repository"
  printf '%s' "$lines"
}

# ----------------------------------------------------------------- state ----

# load_relay: what `capture`, `check` and `down` read from the running relay (the labels compose.yml sets and
# its environment), never from an argument that could differ from the run. Exit 1, with the reason, when
# the relay is missing or describes no valid plan.
load_relay() {
  RELAY="$PREFIX-relay"
  docker inspect "$RELAY" >"$ART/relay-inspect.json" || { log "no relay $RELAY: \`run.sh up\` first (reason above)"; return 1; }
  MODE=$(insp "$RELAY" '{{index .Config.Labels "pigeon.platform.mode"}}')
  NODES=$(insp "$RELAY" '{{index .Config.Labels "pigeon.platform.nodes"}}')
  PORT_BASE=$(insp "$RELAY" '{{index .Config.Labels "pigeon.platform.port-base"}}')
  BIND=$(insp "$RELAY" '{{index .Config.Labels "pigeon.platform.bind"}}')
  CLIENT=$(insp "$RELAY" '{{range .Config.Env}}{{println .}}{{end}}' | awk -F= '$1 == "RELAY_CLIENT_IP" { print $2 }')
  RELAY_IMAGE=$(insp "$RELAY" '{{.Config.Image}}')
  pf_plan_ok "$NODES" "$MODE" || { log "the labels of the relay describe no valid plan (nodes '$NODES', mode '$MODE')"; return 1; }
  pf_port_base_ok "$PORT_BASE" "$NODES" || { log "the port-base label '$PORT_BASE' of the relay is not valid"; return 1; }
  pf_unicast_ok "$BIND" || { log "the bind label '$BIND' of the relay is not a unicast address"; return 1; }
  pf_unicast_ok "$CLIENT" || { log "the allowed client '$CLIENT' of the relay is not a unicast address"; return 1; }
  PORTS=$(pf_ports "$PORT_BASE" "$NODES" | tr '\n' ' ')
  PORTS=${PORTS% }
  P1=$PORT_BASE
  PROBE_SCRIPT=$(cat e2e/platform/probe.sh)
}

# load_state: load_relay, and the nodes' image and the edge addresses that `check` and `capture` need.
load_state() {
  load_relay || return 1
  NODE_IMAGE=$(insp "$PREFIX-node1" '{{.Config.Image}}')
  EDGE_SUBNET=$(docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}}{{end}}' "$PREFIX-edge")
  RELAY_EDGE_IP=$(insp "$RELAY" '{{(index .NetworkSettings.Networks "'"$PREFIX-edge"'").IPAddress}}')
  CLIENT_EDGE_IP=$CLIENT
  OTHER_EDGE_IP=$(pf_nth "$EDGE_SUBNET" "$PLATFORM_OTHER_EDGE_OFFSET") || { log "the edge subnet '$EDGE_SUBNET' has no address for the second client"; return 1; }
}

cmd_check() {
  need_docker
  load_state || exit 2
  log "check: $NODES node(s), mode $MODE, artifacts in $ART"
  check_shape
  check_n1
  check_n2
  check_n3
  check_n5
  if [ "$MODE" = rehearsal ]; then
    check_p1
    check_cap_idle
    check_capture
  else
    log "p1, n6a, n6b and the capture need the client container of the rehearsal: not run in hardware mode (p1 is checked from the real client; \`capture\` follows the flows)"
  fi
  relay_log >"$ART/relay.log"
  if [ "$FAILS" -ne 0 ]; then log "FAILED: $FAILS check(s)"; exit 1; fi
  log "OK: all checks passed"
}

cmd_capture() {
  need_docker
  load_state || exit 2
  check_capture
  if [ "$FAILS" -ne 0 ]; then log "FAILED: $FAILS check(s)"; exit 1; fi
  log "OK: the capture holds TCP packets to every node ($ART/capture.pcap)"
}

# ------------------------------------------------------------------ down ----

cmd_down() {
  need_docker
  mkdir -p "$ART"
  d_state=0
  if docker inspect "$PREFIX-relay" >/dev/null 2>"$ART/down-inspect.err"; then
    if load_relay; then
      d_state=1
      relay_log >"$ART/relay.log" || log "could not save the relay log"
    else log "the relay's plan could not be read: the port check n4 cannot run"; fi
  else
    log "no relay container $PREFIX-relay: the port check n4 cannot run"
  fi
  sweep_run || die "could not remove what the prefix holds (reason above)"
  d_left=$(down_leftovers) || die "could not list what is left (reason above)"
  if [ -n "$d_left" ]; then
    log "FAILED: left after down: $(printf '%s' "$d_left" | tr '\n' ' ')"
    exit 1
  fi
  pass "down: no container, network or volume of $PREFIX is left"
  if [ "$d_state" -eq 1 ]; then check_n4_closed; fi
  if [ "$FAILS" -ne 0 ]; then log "FAILED: $FAILS check(s)"; exit 1; fi
  log "OK: $PREFIX is down"
}

# down_leftovers: the names of the prefix that still exist, and the volumes and networks with its compose project label
# (not the containers: the label of a container can come from its image, see sweep_run).
down_leftovers() {
  dl_c=$(docker ps -a --format '{{.Names}}')
  dl_v=$(docker volume ls -q)
  dl_n=$(docker network ls --format '{{.Name}}')
  dl_lv=$(docker volume ls -q --filter "label=com.docker.compose.project=$PREFIX")
  dl_ln=$(docker network ls --filter "label=com.docker.compose.project=$PREFIX" --format '{{.Name}}')
  {
    pf_leftovers "$dl_c
$dl_v
$dl_n" "$PREFIX"
    printf '%s\n' "$dl_lv" "$dl_ln"
  } | sed '/^$/d' | sort -u
}

# check_n4_closed: after `down` the published ports have no TCP or UDP listener and a dial from the host is refused.
check_n4_closed() {
  # shellcheck disable=SC2086 # PROBE_FLAGS is a list of words
  docker run $PROBE_FLAGS --name "$PREFIX-probe-n4" --network host --entrypoint netstat "$RELAY_IMAGE" -tuln >"$ART/n4-netstat.txt" 2>"$ART/n4-netstat.err" \
    || { cat "$ART/n4-netstat.err" >&2; fail "n4: netstat in the host network failed (stderr above)"; return 0; }
  # shellcheck disable=SC2086 # PORTS is a list of numbers
  if ck_ports_closed "$(cat "$ART/n4-netstat.txt")" $PORTS; then pass "n4 after down: no TCP or UDP listener on $PORTS"; else fail "n4 after down: a listener is left on $PORTS: $ART/n4-netstat.txt"; fi
  cn4_out=$(probe n4 host - dial "$BIND" "$P1" 3 -)
  if ck_dial_no_listener "$cn4_out"; then pass "n4 after down: a dial to the published address is refused"; else fail "n4 after down: a dial to the published address found a listener: $cn4_out"; fi
}

# the three commands that only read a running relay take the prefix and nothing else
only_prefix() {
  [ -n "$PREFIX" ] || usage "--prefix is missing"
  f01_prefix_ok "$PREFIX" || exit 2
}

case "$command" in
  up) cmd_up ;;
  check) only_prefix; cmd_check ;;
  capture) only_prefix; cmd_capture ;;
  down) only_prefix; cmd_down ;;
  *) usage "unknown command '$command'" ;;
esac
