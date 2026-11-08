#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# e2e harness (PS-013): build the node image, bring up N nodes + local DHT +
# tcpdump sidecar, run the placeholder checks, collect the pcap, tear down.
#
#   e2e/harness/run.sh            from the host (recommended; Docker is on the host)
#   just e2e                      same script; only inside ./dev with the Docker
#                                 passthrough (see docs/dev.md, "Docker from ./dev")
#
# Environment:
#   E2E_NODES=4          number of node services, 1..6
#   E2E_DHT_IP=10.231.77.10  fixed address of the dht container (inside E2E_SUBNET)
#   E2E_NODE_MODE=real   real | stub. real (default): the shipped pigeon-node; a node
#                        that exits FAILS the run. stub: only when asked for, swaps
#                        in e2e/stub/idle.rs (extra runtime probes; does not run
#                        pigeon-node, so it never proves the node works).
#   E2E_SKIP_BUILD=1     reuse the existing $E2E_IMAGE and $E2E_CLI_IMAGE, but only when
#                        both carry the digest label of this tree's build inputs; an
#                        image from an older tree is refused (exit 2)
#   E2E_ALLOW_STALE_IMAGES=1  with E2E_SKIP_BUILD=1: run such images with a warning
#   E2E_F01_PREFIX=pigeon-f01  name prefix of the containers, volumes and network of
#                        the F01 flow (see e2e/flows/f01_create_identity/run.sh)
#   E2E_F08_PREFIX=pigeon-f08  the same for the F08a flow (see
#                        e2e/flows/f08a_recover_identity/run.sh); it must differ
#                        from the F01 prefix
#   E2E_KEEP=1           leave the stack up (and the volumes) for debugging
#   E2E_IMAGE=pigeon-node:e2e   tag of the node image
#   E2E_CLI_IMAGE=pigeon-cli:e2e  tag of the CLI image of the skeleton, F01 and F08a flows
#   E2E_ARTIFACTS=e2e/artifacts output dir; one subdirectory per run
#   E2E_NODE_MEM=256m    memory limit per node container
#   E2E_CAPTURE_GRACE=2  seconds to wait before stopping the capture (queued frames)
# Exit code: 0 all checks passed, 1 a check failed, 2 setup problem.
# The check functions live in checks.sh; selftest.sh (docker-free) proves each
# one fails on the silent-pass cases and runs first.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
cd "$ROOT"
# shellcheck source=checks.sh
. e2e/harness/checks.sh
# shellcheck source=canary.sh
. e2e/harness/canary.sh
# The skeleton flow (PS-016, docs/flows.yaml): two CLIs, a mailbox, a canary.
# shellcheck source=../flows/skeleton_two_cli_roundtrip/flow.sh
. e2e/flows/skeleton_two_cli_roundtrip/flow.sh
# Flow F01 (PS-022, PS-407): create an identity; its own node, network and
# capture sidecar, run after the skeleton flow. Its parsers are sourced above.
# shellcheck source=../flows/f01_create_identity/flow.sh
. e2e/flows/f01_create_identity/flow.sh
# Flow F08a (PS-026, PS-692): recover the identity from its seed with the CLI; it
# reuses the functions of F01 under its own prefix and runs after F01 (f08_use_prefix).
# shellcheck source=../flows/f08a_recover_identity/parse.sh
. e2e/flows/f08a_recover_identity/parse.sh
# shellcheck source=../flows/f08a_recover_identity/flow.sh
. e2e/flows/f08a_recover_identity/flow.sh

E2E_NODES="${E2E_NODES:-4}"
E2E_NODE_MODE="${E2E_NODE_MODE:-real}"
E2E_IMAGE="${E2E_IMAGE:-pigeon-node:e2e}"
E2E_DHT_IP="${E2E_DHT_IP:-10.231.77.10}"
E2E_ARTIFACTS="${E2E_ARTIFACTS:-e2e/artifacts}"
RUN_ID="${E2E_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
PROJECT="pigeon-e2e"
STUB_IMAGE="pigeon-node-idle:e2e"
CAP_IMAGE="pigeon-e2e-tcpdump:e2e"
NETWORK="pigeon-e2e-swarm"
TOKEN="PIGEON-E2E-CAPTURE-PROBE-$RUN_ID"   # public marker, not a secret

FAILS=0
log() { echo "e2e: $*" >&2; }
die() { echo "e2e: $*" >&2; exit 2; }
pass() { echo "e2e: PASS $*" >&2; }
fail() { echo "e2e: FAIL $*" >&2; FAILS=$((FAILS + 1)); }

# Guards never discard stderr: the real reason (socket permission, missing
# plugin, ...) is the whole point of the message.
command -v docker >/dev/null || die "docker not found (inside ./dev see docs/dev.md, 'Docker from ./dev')"
docker info >/dev/null || die "cannot talk to the Docker daemon (reason above)"
docker compose version >/dev/null || die "docker compose plugin not found (reason above)"
case "$E2E_NODES" in 1|2|3|4|5|6) ;; *) die "E2E_NODES must be 1..6, got '$E2E_NODES'" ;; esac
case "$E2E_NODE_MODE" in real|stub) ;; *) die "E2E_NODE_MODE must be real|stub, got '$E2E_NODE_MODE'" ;; esac

# Check self-test, then the planted-bug control. The control runs the same
# cases against deliberately buggy matchers and must FAIL with exit 1 (every
# planted bug caught); 0 = inert control, 3 = a bug slipped through, 2 = setup.
e2e/harness/selftest.sh || die "check self-test failed: the harness checks are broken"
CONTROL_TMP=$(mktemp "${TMPDIR:-/tmp}/e2e-control.XXXXXX") || die "mktemp failed (reason above)"
rc=0; e2e/harness/selftest.sh --control 2>"$CONTROL_TMP" || rc=$?
if [ "$rc" -ne 1 ]; then
  cat "$CONTROL_TMP" >&2; rm -f "$CONTROL_TMP"
  die "planted-bug control exited $rc, expected 1 (a buggy matcher passed the selftest cases: they are too weak)"
fi
CONTROL_LOG=$(cat "$CONTROL_TMP"); rm -f "$CONTROL_TMP"
log "$(printf '%s\n' "$CONTROL_LOG" | tail -n 1)"
# The parsers of flow F01: self-test, then its planted-bug control (by name).
f01_selftests
f01_prefix_ok "$F01_PREFIX" || die "F01: E2E_F01_PREFIX='$F01_PREFIX' is not usable (reason above)"
# The same for F08a: its parsers, and a prefix of its own that cannot be F01's.
e2e/flows/f08a_recover_identity/selftest.sh || die "F08a parser self-test failed"
F01_RUN_PREFIX=$F01_PREFIX
F08_RUN_PREFIX="${E2E_F08_PREFIX:-pigeon-f08}"
f01_prefix_ok "$F08_RUN_PREFIX" || die "F08a: E2E_F08_PREFIX='$F08_RUN_PREFIX' is not usable (reason above)"
if [ "$F08_RUN_PREFIX" = "$F01_RUN_PREFIX" ]; then die "F08a: E2E_F08_PREFIX and E2E_F01_PREFIX are both '$F01_RUN_PREFIX': the flows would collide"; fi

NODES=""
i=1
while [ "$i" -le "$E2E_NODES" ]; do NODES="$NODES node$i"; i=$((i + 1)); done
ALL="dht$NODES"

dc() { docker compose --profile '*' -f e2e/compose.yml -p "$PROJECT" "$@"; }
cid() { dc ps -a -q "$1" | head -n 1; }
insp() { docker inspect -f "$2" "$1"; }

# check_node_listen <label> <container> <file stem> <real|stub>: a node of the
# run listens on TCP only (QUIC is off until its owner turns it on, and
# no M1 flow does). Two checks, each on the container it names:
#   PIGEON_LISTEN from `docker inspect` is TCP only (real and stub mode);
#   the whole of its stdout, from `docker logs <container>` (never `dc logs`,
#   whose `node1 | ` prefix hides the LISTEN lines), holds only plain TCP LISTEN
#   lines. The stdout goes to <stem>.stdout and the stderr to <stem>.stderr; a
#   failed `docker logs` fails the check. Stub mode prints a log line, never a pass.
# Called when the node is up and again after the flows, before the node is
# removed, so a listener that reports late is seen too.
check_node_listen() {
  cnl_label=$1; cnl_container=$2; cnl_stem=$3; cnl_mode=$4
  if [ -z "$cnl_container" ]; then fail "$cnl_label: no container to read the listen settings of"; return 0; fi
  cnl_env=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$cnl_container") \
    || { fail "$cnl_label: docker inspect of the environment failed (reason above)"; return 0; }
  cnl_value=$(printf '%s\n' "$cnl_env" | awk '/^PIGEON_LISTEN=/ { value = substr($0, 15) } END { print value }')
  if ck_listen_env_tcp_ok "$cnl_value"; then pass "$cnl_label: PIGEON_LISTEN is TCP only ($cnl_value)"
  else fail "$cnl_label: PIGEON_LISTEN is unset, empty or not TCP only: '$cnl_value'"; fi
  if [ "$cnl_mode" = stub ]; then log "$cnl_label: ck_tcp_listen_ok skipped (stub): no pigeon-node runs, so there is no LISTEN line to read"; return 0; fi
  docker logs "$cnl_container" >"$cnl_stem.stdout" 2>"$cnl_stem.stderr" \
    || { cat "$cnl_stem.stderr" >&2; fail "$cnl_label: docker logs failed (stderr above, also in $cnl_stem.stderr)"; return 0; }
  if ck_tcp_listen_ok "$(cat "$cnl_stem.stdout")"; then pass "$cnl_label: ck_tcp_listen_ok: stdout holds only plain TCP LISTEN lines ($(wc -l <"$cnl_stem.stdout" | tr -d ' ') lines)"
  else fail "$cnl_label: ck_tcp_listen_ok: stdout is empty or holds a line that is not a plain TCP LISTEN line (QUIC?): $(tr '\n' '|' <"$cnl_stem.stdout")"; fi
}

if [ -n "$(docker ps -a -q --filter "label=com.docker.compose.project=$PROJECT")" ]; then
  die "project '$PROJECT' already exists; tear it down: docker compose -p $PROJECT -f e2e/compose.yml --profile '*' down -v"
fi

ART="$E2E_ARTIFACTS/$RUN_ID"
mkdir -p "$ART"
printf '%s\n' "$CONTROL_LOG" >"$ART/selftest-control.log"

# Baseline for the leak check: EVERY volume that exists now. A volume that is
# in use today but turns dangling during the run (another card's container
# exits on the shared daemon) is not ours and must not count as a leak; only a
# dangling volume that did not exist at all before the run does.
VOLUMES_BEFORE=$(docker volume ls -q)

teardown() {
  rc=$?
  # A set -u abort reaches this trap as 0 in some shells: never re-raise that
  # (trap_exit_status in checks.sh, proven by selftest group trap_status).
  rc=$(trap_exit_status "$rc")
  skeleton_cleanup
  f08_remove_late
  f01_cleanup || log "F01/F08a cleanup left resources (reason above)"
  if [ "${E2E_KEEP:-0}" = 1 ]; then
    log "E2E_KEEP=1: stack left up. Tear down: docker compose -p $PROJECT -f e2e/compose.yml --profile '*' down -v"
  else
    log "tearing down (containers, volumes, network)"
    dc down -v --remove-orphans -t 10 >"$ART/teardown.log" 2>&1 || log "teardown reported errors, see $ART/teardown.log"
  fi
  exit "$rc"
}
trap teardown EXIT
trap 'exit 130' INT TERM

# ---------------------------------------------------------------- build ----
# The images (f01_images_prepare, flow.sh of F01): built from this tree and
# labelled with the digest of its build inputs, or, with E2E_SKIP_BUILD=1, reused
# only when they carry that digest. Stub mode needs the node image only. The
# skeleton flow below then only finds its CLI image in place.
if [ "$E2E_NODE_MODE" = stub ]; then f01_images_prepare node-only; else f01_images_prepare; fi
E2E_SKIP_BUILD=1
IMAGE_ID=$(docker image inspect -f '{{.Id}}' "$E2E_IMAGE")
log "node image $E2E_IMAGE = $IMAGE_ID"

# --------------------------------------------------- real node or stub ----
# Default: the shipped image, as is. The idle stub is opt-in only: it replaces
# the node entrypoint, so a run in stub mode says nothing about pigeon-node.
MODE="$E2E_NODE_MODE"
if [ "$MODE" = stub ]; then
  log "E2E_NODE_MODE=stub: pigeon-node is NOT run, the e2e idle stub (e2e/stub) stands in for it"
  docker build --progress=plain -t "$STUB_IMAGE" --build-arg "NODE_IMAGE=$E2E_IMAGE" e2e/stub >"$ART/build-stub.log" 2>&1 \
    || { tail -n 150 "$ART/build-stub.log" >&2; die "stub image build failed (full log $ART/build-stub.log)"; }
  export PIGEON_NODE_IMAGE="$STUB_IMAGE"
  # The stub image runs pigeon-idle, not a node: `pigeon-node health` would
  # (rightly) fail, so the compose healthcheck is switched off for it.
  export E2E_HEALTH_DISABLE=true
  # ... and the nodes cannot wait for a healthy dht, only for a started one.
  export E2E_DHT_CONDITION=service_started
else
  export PIGEON_NODE_IMAGE="$E2E_IMAGE"
fi
export E2E_NODE_MEM="${E2E_NODE_MEM:-256m}"
export E2E_DHT_IP
log "mode=$MODE nodes=$E2E_NODES run=$RUN_ID"
skeleton_build

# ------------------------------------------------------------------- up ----
dc build --progress=plain tcpdump >"$ART/build-tcpdump.log" 2>&1 || { tail -n 150 "$ART/build-tcpdump.log" >&2; die "tcpdump image build failed (full log $ART/build-tcpdump.log)"; }
# Create network + containers first, start the capture, then the nodes, so the
# very first packets are in the pcap.
# shellcheck disable=SC2086 # ALL is a space-separated list of service names
dc up --no-start $ALL >"$ART/up.log" 2>&1 || { cat "$ART/up.log" >&2; die "compose create failed"; }
dc up -d --wait --no-deps tcpdump >>"$ART/up.log" 2>&1 || { cat "$ART/up.log" >&2; dc logs tcpdump >&2 || echo "e2e: (also: could not read the tcpdump logs)" >&2; die "capture sidecar did not start"; }
up_failed() {
  cat "$ART/up.log" >&2
  for s in $ALL; do dc logs --no-color "$s" >"$ART/$s.log" 2>&1 || log "could not read logs of $s (see $ART/$s.log)"; done
  fail "$1 (logs in $ART)"
}
# The dht goes first. A real node prints `LISTEN <multiaddr>` on stdout; its
# peer id is random per start, so the other nodes get it through PIGEON_PEERS.
dc up -d --wait dht >>"$ART/up.log" 2>&1 || up_failed "dht did not come up"
if [ "$MODE" = real ] && [ "$FAILS" = 0 ]; then
  DHT_IP="$E2E_DHT_IP"
  peer=""
  n=0
  while [ -z "$peer" ] && [ "$n" -lt 20 ]; do
    # `docker logs` replays the container's stdout on stdout (the LISTEN line)
    # and its stderr (tracing) on stderr: the tracing goes to a file, a docker
    # failure is reported.
    docker logs "$(cid dht)" >"$ART/dht-stdout.txt" 2>"$ART/dht-stderr.txt" \
      || { cat "$ART/dht-stderr.txt" >&2; fail "docker logs dht failed"; break; }
    peer=$(awk -v ip="/ip4/$DHT_IP/tcp/4001/p2p/" '$1 == "LISTEN" && index($2, ip) == 1 {print $2; exit}' "$ART/dht-stdout.txt")
    [ -n "$peer" ] || { sleep 1; n=$((n + 1)); }
  done
  if [ -n "$peer" ]; then export PIGEON_PEERS="$peer"; log "nodes will dial $PIGEON_PEERS"; else fail "dht printed no LISTEN line for $DHT_IP:4001"; fi
fi
if [ "$FAILS" = 0 ]; then
  # shellcheck disable=SC2086 # ALL is a space-separated list of service names
  if dc up -d --wait $ALL >>"$ART/up.log" 2>&1; then pass "stack up: $ALL"; else up_failed "stack did not come up"; fi
fi

# --------------------------------------------------------------- checks ----
check_container() {
  s=$1; c=$(cid "$s")
  [ -n "$c" ] || { fail "$s: no container"; return; }
  # Inspect first, assert after: each docker call stands alone, so a failing
  # inspect aborts the script with its message instead of reading as "false".
  running=$(insp "$c" '{{.State.Running}}')
  health=$(insp "$c" '{{if .State.Health}}{{.State.Health.Status}}{{end}}')
  healthcmd=$(insp "$c" '{{if .Config.Healthcheck}}{{json .Config.Healthcheck.Test}}{{end}}')
  user=$(insp "$c" '{{.Config.User}}')
  readonly_rootfs=$(insp "$c" '{{.HostConfig.ReadonlyRootfs}}')
  cap_drop=$(insp "$c" '{{range .HostConfig.CapDrop}}{{.}} {{end}}')
  cap_add=$(insp "$c" '{{range .HostConfig.CapAdd}}{{.}} {{end}}')
  secopt=$(insp "$c" '{{range .HostConfig.SecurityOpt}}{{.}} {{end}}')
  mounts=$(insp "$c" '{{range .Mounts}}{{.Type}}:{{.Destination}}:{{.RW}}:{{.Name}}{{"\n"}}{{end}}')
  # Compose `tmpfs:` is reported in HostConfig.Tmpfs and never in .Mounts.
  tmpfs=$(insp "$c" '{{json .HostConfig.Tmpfs}}')
  vol_names=$(insp "$c" '{{range .Mounts}}{{.Name}} {{end}}')
  # shellcheck disable=SC2016 # a Go template for docker inspect, not a shell expansion
  nets=$(insp "$c" '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}')

  if [ "$running" = true ]; then pass "$s: running"; else fail "$s: not running"; fi
  # Real mode: every node must report `healthy`; no healthcheck at all fails.
  if ck_health_ok "$health" "$MODE"; then pass "$s: healthy${health:+ (health=$health)}"
  else fail "$s: health='$health' (real mode needs 'healthy'; empty = no healthcheck defined)"; fi
  if [ "$MODE" = real ]; then
    if ck_healthcmd_ok "$healthcmd"; then pass "$s: healthcheck is 'pigeon-node health' (exec form)"
    else fail "$s: healthcheck is not exactly the exec form of 'pigeon-node health': $healthcmd"; fi
  fi
  if ck_user_ok "$user"; then pass "$s: non-root User=$user"; else fail "$s: User='$user' is empty, root or not numeric"; fi
  if [ "$readonly_rootfs" = true ]; then pass "$s: rootfs read-only"; else fail "$s: rootfs writable"; fi
  if ck_caps_ok "$cap_drop" "$cap_add"; then pass "$s: capabilities all dropped"; else fail "$s: capabilities not fully dropped"; fi
  if ck_secopt_ok "$secopt"; then pass "$s: no-new-privileges"; else fail "$s: no-new-privileges missing"; fi
  if ck_mounts_ok "$mounts"; then pass "$s: exactly one mount: volume /data (rw)"; else fail "$s: mounts are not exactly one volume on /data: $(echo "$mounts" | tr '\n' ' ')"; fi
  if ck_tmpfs_ok "$tmpfs"; then pass "$s: no tmpfs mount"; else fail "$s: HostConfig.Tmpfs is not empty: '$tmpfs'"; fi
  VOLS="$VOLS $vol_names"
  if ck_networks_ok "$nets" "$NETWORK"; then pass "$s: only on $NETWORK"; else fail "$s: networks: $nets"; fi
  # docker top: stdout and stderr both go to files in the artifacts dir; a failing
  # `docker top` is a failed check with its message shown, never an empty uid list.
  if docker top "$c" -eo uid,pid >"$ART/top-$s.txt" 2>"$ART/top-$s.err"; then
    [ ! -s "$ART/top-$s.err" ] || cat "$ART/top-$s.err" >&2
    top=$(awk 'NR > 1 {print $1}' "$ART/top-$s.txt" | sort -u | tr '\n' ' ')
    if ck_uids_ok "$top"; then pass "$s: every process uid != 0 ($top)"; else fail "$s: process uid(s) '$top' (empty, non-numeric or root)"; fi
  else
    cat "$ART/top-$s.err" >&2
    fail "$s: docker top failed (stderr above, also in $ART/top-$s.err)"
  fi
}
VOLS=""
for s in $ALL; do check_container "$s"; done
for s in $ALL; do check_node_listen "$s" "$(cid "$s")" "$ART/listen-$s" "$MODE"; done
if ck_no_shared_volumes "$VOLS"; then pass "no volume shared between containers"; else fail "a volume is shared between containers (or none collected): $VOLS"; fi
net_internal=$(docker network inspect -f '{{.Internal}}' "$NETWORK")
if [ "$net_internal" = true ]; then pass "$NETWORK is internal (no Internet route)"; else fail "$NETWORK is not internal"; fi

if [ "$MODE" = stub ]; then
  n1=$(cid node1); n2=$(cid node2)
  probe=$(docker exec "$n1" /usr/local/bin/pigeon-idle --probe 2>&1) || fail "node1 exec: pigeon-idle --probe exited non-zero"
  echo "$probe" >"$ART/probe-node1.txt"
  if echo "$probe" | grep -q '^uid=[1-9]'; then pass "node1 exec: uid != 0"; else fail "node1 exec: uid ($probe)"; fi
  if echo "$probe" | grep -q '^rootfs_write=EROFS$'; then pass "node1 exec: / is read-only"; else fail "node1 exec: / writable"; fi
  if echo "$probe" | grep -q '^etc_write=EROFS$'; then pass "node1 exec: /etc is read-only"; else fail "node1 exec: /etc writable"; fi
  if echo "$probe" | grep -q '^tmp_write=EROFS$'; then pass "node1 exec: /tmp is read-only"; else fail "node1 exec: /tmp writable"; fi
  if echo "$probe" | grep -q '^data_write=ok$'; then pass "node1 exec: /data is writable"; else fail "node1 exec: /data not writable"; fi
  if echo "$probe" | grep -q '^shell=absent$'; then pass "node1 exec: no shell in the image"; else fail "node1 exec: a shell exists"; fi
  if [ "$E2E_NODES" -ge 2 ] && [ -n "$n2" ]; then
    if docker exec "$n1" /usr/local/bin/pigeon-idle --ping node2:4001 "$TOKEN" >"$ART/ping.txt" 2>&1; then pass "node1 -> node2 TCP echo over the swarm network"
    else fail "node1 -> node2 echo failed"; fi
  fi
else
  # Negative control for the healthcheck: the same subcommand, pointed at an
  # empty directory where no node ever ran, must say unhealthy (exit 1, reason on
  # stderr). Without it a `health` that always exits 0 would pass every check above.
  n1=$(cid node1)
  neg_rc=0
  docker exec "$n1" /usr/local/bin/pigeon-node --data-dir /nonexistent health >"$ART/health-negative.out" 2>"$ART/health-negative.err" || neg_rc=$?
  if [ "$neg_rc" = 1 ] && grep -q 'unhealthy' "$ART/health-negative.err"; then pass "node1 exec: 'health' on a directory without a node exits 1 (negative control)"
  else fail "node1 exec: 'health' on an empty directory exited $neg_rc, expected 1 with 'unhealthy' on stderr: $(cat "$ART/health-negative.err")"; fi
  # Each node dialled the dht: its log must say `connected peer_id=<dht peer id>`
  # (tracing on stderr, ANSI stripped). Poll: the dial finishes after `up --wait`.
  if [ -n "${PIGEON_PEERS:-}" ]; then
    dht_id="${PIGEON_PEERS##*/p2p/}"
    for s in $NODES; do
      n=0; ok=0
      while [ "$n" -lt 20 ]; do
        if ck_connected_ok "$(dc logs --no-color "$s" 2>&1 | strip_ansi)" "$dht_id"; then ok=1; break; fi
        sleep 1; n=$((n + 1))
      done
      if [ "$ok" = 1 ]; then pass "$s: logged 'connected' to the dht peer id"; else fail "$s: no 'connected' log line for the dht peer id $dht_id"; fi
    done
  fi
fi
# The skeleton flow: two CLIs on different nodes exchange an encrypted payload
# (PS-016). Its canary scan runs after the capture is collected, below.
if [ "$FAILS" = 0 ]; then skeleton_run; else log "skeleton flow not run: earlier checks failed"; fi
# A real node must still be running now (a node that exits, even with code 0, fails the run).
for s in $ALL; do
  c=$(cid "$s")
  if [ -z "$c" ]; then fail "$s: no container after the checks"; continue; fi
  if [ "$(insp "$c" '{{.State.Running}}')" = true ]; then pass "$s: still running after the checks"
  else fail "$s: not running after the checks (exit code: $(insp "$c" '{{.State.ExitCode}}'))"; fi
done
for s in $ALL; do dc logs --no-color "$s" >"$ART/$s.log" 2>&1 || fail "could not read logs of $s (see $ART/$s.log)"; done

# -------------------------------------------------------------- capture ----
CAP=$(cid tcpdump)
# tcpdump stops at once on SIGINT and does not drain packets still queued in the
# kernel socket: give it a moment so the last frames of the checks are in the file.
sleep "${E2E_CAPTURE_GRACE:-2}"
dc kill -s INT tcpdump >"$ART/capture-stop.log" 2>&1 || { cat "$ART/capture-stop.log" >&2; fail "could not stop the capture (SIGINT to tcpdump failed)"; }
n=0
while [ "$(insp "$CAP" '{{.State.Running}}')" = true ] && [ "$n" -lt 20 ]; do sleep 1; n=$((n + 1)); done
dc logs --no-color tcpdump >"$ART/tcpdump.log" 2>&1 || fail "could not read the tcpdump logs (see $ART/tcpdump.log)"
docker cp "$CAP:/artifacts/capture.pcap" "$ART/capture.pcap" >"$ART/cp-pcap.log" 2>&1 \
  || { cat "$ART/cp-pcap.log" >&2; fail "could not copy capture.pcap (docker cp output above, tcpdump log: $ART/tcpdump.log)"; }
if [ -f "$ART/capture.pcap" ]; then
  magic=$(od -An -tx1 -N4 "$ART/capture.pcap" | tr -d ' \n')
  if ck_pcap_magic_ok "$magic"; then pass "capture.pcap valid ($(wc -c <"$ART/capture.pcap" | tr -d ' ') bytes)"; else fail "capture.pcap has bad magic '$magic'"; fi
  # Count IP packets with tcpdump from the sidecar image, reading the pcap through the stopped container's volume.
  # stdout (the packet lines) and stderr (tcpdump's own messages) are kept apart in
  # files of the artifacts dir; a failing tcpdump is a failed check, not "0 packets".
  if docker run --rm --name "pigeon-ps013-pcapread-$RUN_ID" --network none --memory 128m --read-only --cap-drop ALL --security-opt no-new-privileges \
       --volumes-from "$CAP" --entrypoint tcpdump "$CAP_IMAGE" -nn -r /artifacts/capture.pcap ip >"$ART/pcap-ip.txt" 2>"$ART/pcap-read.err"; then
    ip_pkts=$(wc -l <"$ART/pcap-ip.txt" | tr -d ' ')
    if [ "$ip_pkts" -gt 0 ]; then pass "pcap holds $ip_pkts IP packets between containers"; else fail "pcap holds no IP packets"; fi
  else
    cat "$ART/pcap-read.err" >&2
    fail "reading capture.pcap with tcpdump failed (stderr above, also in $ART/pcap-read.err)"
  fi
  if [ "$MODE" = stub ] && [ "$E2E_NODES" -ge 2 ]; then
    if grep -a -q -F "$TOKEN" "$ART/capture.pcap"; then pass "pcap contains the node1 -> node2 probe token (inter-container traffic is captured)"
    else fail "probe token not found in capture.pcap"; fi
  fi
fi
# Canary scan of the skeleton flow: disk, logs and the pcap just copied.
if [ "$FAILS" = 0 ]; then skeleton_scan; fi
skeleton_cleanup
# Flow F01 (PS-407): its own node, network and capture; scanned and removed here,
# before the teardown check looks for leftovers.
if [ "$FAILS" = 0 ]; then f01_run; f01_scan; else log "F01 flow not run: earlier checks failed"; fi
f01_cleanup || fail "F01: cleanup could not remove everything the flow created (reason above)"
# Flow F08a (PS-026, PS-692): its own node, network and capture under its own prefix, run
# after F01 has been cleaned up; scanned and removed here too.
if [ "$FAILS" = 0 ]; then
  f08_use_prefix "$F08_RUN_PREFIX" || fail "F08a: cannot start, F01 left resources behind (reason above)"
fi
if [ "$FAILS" = 0 ]; then f01_preflight; f08_run; f08_scan; else log "F08a flow not run: earlier checks failed"; fi
f08_remove_late
f01_cleanup || fail "F08a: cleanup could not remove everything the flow created (reason above)"
# The compose nodes once more, after every flow: a QUIC listener that reported
# after `up --wait` is in their stdout by now. (The flows read their own nodes
# before removing them.)
for s in $ALL; do check_node_listen "$s (after the flows)" "$(cid "$s")" "$ART/listen-late-$s" "$MODE"; done
mkdir -p "$E2E_ARTIFACTS"
rm -f "$E2E_ARTIFACTS/latest"
ln -s "$RUN_ID" "$E2E_ARTIFACTS/latest" || log "could not update $E2E_ARTIFACTS/latest"
log "artifacts: $ART (pcap: $ART/capture.pcap)"

# ------------------------------------------------------------- teardown ----
if [ "$FAILS" -ne 0 ]; then log "FAILED: $FAILS check(s)"; exit 1; fi
if [ "${E2E_KEEP:-0}" != 1 ]; then
  trap - EXIT
  dc down -v --remove-orphans -t 10 >"$ART/teardown.log" 2>&1 || { fail "teardown failed"; exit 1; }
  # Leaks are searched beyond the compose label: containers created from the
  # run's images or named after the project, the volumes the containers used,
  # and any dangling volume that did not exist at all when the run started.
  left=$(( $(docker ps -a -q --filter "label=com.docker.compose.project=$PROJECT" | wc -l) + $(docker ps -a -q --filter "name=$PROJECT" | wc -l) ))
  stray=0
  for img in "$E2E_IMAGE" "$STUB_IMAGE" "$CAP_IMAGE"; do
    stray=$((stray + $(docker ps -a -q --filter "ancestor=$img" | wc -l | tr -d ' ')))
  done
  vols=$(docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT" | wc -l | tr -d ' ')
  # Presence is read from full listings (a failing docker aborts the script with
  # its message) instead of probing `inspect` and treating any error as "gone".
  vols_now=$(docker volume ls -q)
  used=0
  for v in $VOLS; do
    printf '%s\n' "$vols_now" | grep -q -x -F -- "$v" && used=$((used + 1))
  done
  # The leak computation lives in checks.sh (volume_leaks, covered by selftest):
  # raw "all volumes before" against raw "dangling volumes now". A docker failure
  # aborts here with its message; volume_leaks exits 1 on leaks, 2 on malformed input.
  dangling_now=$(docker volume ls -q -f dangling=true)
  leak_rc=0
  newdangling=$(volume_leaks "$VOLUMES_BEFORE" "$dangling_now") || leak_rc=$?
  if [ "$leak_rc" -gt 1 ]; then die "volume leak check got malformed docker output (reason above)"; fi
  nd=0
  for v in $newdangling; do nd=$((nd + 1)); done
  # The F01 and F08a flows' own containers, volumes and network, looked up by name
  # (in subshells: only the names change, f08_set_names).
  f01_left=$( f08_set_names "$F01_RUN_PREFIX"; f08_leftover_count ) || die "F01 leftover check could not list docker resources (reason above)"
  f08_left=$( f08_set_names "$F08_RUN_PREFIX"; f08_leftover_count ) || die "F08a leftover check could not list docker resources (reason above)"
  f01_left=$((f01_left + f08_left))
  nets_now=$(docker network ls --format '{{.Name}}')
  net=$(printf '%s\n' "$nets_now" | grep -c -x -F -- "$NETWORK" || true)
  if ck_count_ok "$left" 0 && ck_count_ok "$stray" 0 && ck_count_ok "$vols" 0 && ck_count_ok "$used" 0 && ck_count_ok "$nd" 0 && ck_count_ok "$net" 0 && ck_count_ok "$f01_left" 0; then
    pass "teardown clean: no containers, volumes or network left (checked by label, name, image ancestor, used volume names, new dangling volumes, the F01 and F08a flows' names)"
  else
    log "FAILED: teardown left containers=$left stray-containers=$stray labelled-volumes=$vols used-volumes=$used new-dangling-volumes=$nd network=$net f01-f08-leftovers=$f01_left"
    [ -z "$newdangling" ] || log "new dangling volumes (NOT removed, inspect them yourself): $(printf '%s' "$newdangling" | tr '\n' ' ')"
    exit 1
  fi
else
  trap - EXIT
  log "E2E_KEEP=1: stack left up"
fi
log "OK: all checks passed"
