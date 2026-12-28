#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Smoke run of the M2 topology (topology.sh): it starts the DHT stand-in and the
# six nodes, checks them, and removes everything. Needs Docker and nothing else
# of the harness; it builds the node and cli images from this tree (the digest
# check of f01_images_prepare applies).
#
#   E2E_M2_PREFIX=pigeon-m2-smoke E2E_IMAGE=pigeon-node:m2-e2e \
#   E2E_CLI_IMAGE=pigeon-cli:m2-e2e E2E_ARTIFACTS=<scratch folder> \
#     bash e2e/flows/_m2_common/smoke.sh
#
#   TS1 the seven containers are healthy.
#   TS2 the lockdown checks of e2e/harness/checks.sh pass on each node (user,
#       capabilities, security options, mounts, no shared volume).
#   TS3 the capture holds TCP packets to a node (f01_packets_to above zero).
#   TS4 teardown leaves no container, volume or network of the run.
#   TS5 the surface checks read the real --help of both images: a command and an
#       option that exist pass, one that does not is red at SURFACE-<name>.
#
# Environment: E2E_M2_PREFIX (default pigeon-m2: `pigeon-`, then lower-case
# letters, digits and hyphens, 30 characters at most), E2E_SKIP_BUILD=1,
# E2E_ALLOW_STALE_IMAGES=1, E2E_IMAGE, E2E_CLI_IMAGE, E2E_ARTIFACTS, E2E_RUN_ID,
# E2E_CAPTURE_GRACE, as in e2e/flows/f01_create_identity/solo.sh.
# Exit code: 0 all checks passed, 1 a check failed, 2 setup problem.
set -eu

ROOT=$(cd "$(dirname "$0")/../../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; this run hands them its
# own prefix, so a run of the topology and a run of F01 cannot collide.
E2E_F01_PREFIX="${E2E_M2_PREFIX:-pigeon-m2}"
export E2E_F01_PREFIX
# shellcheck source=../../harness/checks.sh
. e2e/harness/checks.sh
# shellcheck source=../../harness/canary.sh
. e2e/harness/canary.sh
# shellcheck source=../../harness/selftest_gate.sh
. e2e/harness/selftest_gate.sh
# shellcheck source=../../harness/listen.sh
. e2e/harness/listen.sh
# shellcheck source=../f01_create_identity/parse.sh
. e2e/flows/f01_create_identity/parse.sh
# shellcheck source=../f01_create_identity/flow.sh
. e2e/flows/f01_create_identity/flow.sh
# shellcheck source=../../harness/stale.sh
. e2e/harness/stale.sh
# shellcheck source=contract.sh
. e2e/flows/_m2_common/contract.sh
# shellcheck source=topology.sh
. e2e/flows/_m2_common/topology.sh

MODE=real
FAILS=0
log() { echo "e2e: $*" >&2; }
die() { echo "e2e: $*" >&2; exit 2; }
pass() { echo "e2e: PASS $*" >&2; }
fail() { echo "e2e: FAIL $*" >&2; FAILS=$((FAILS + 1)); }

harness_selftest_gate
f01_selftests
e2e/flows/_m2_common/selftest.sh || die "M2 red-test self-test failed"
f01_prefix_ok "$F01_PREFIX" || die "M2: E2E_M2_PREFIX='$F01_PREFIX' is not usable (reason above)"

docker info >/dev/null || die "cannot talk to the Docker daemon (reason above)"
RUN_ID="${E2E_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-${F01_PREFIX#pigeon-}}"
E2E_ARTIFACTS="${E2E_ARTIFACTS:-e2e/artifacts}"
ART="$E2E_ARTIFACTS/$RUN_ID"
mkdir -p "$E2E_ARTIFACTS"
mkdir "$ART" || die "cannot create $ART (does a run of that id exist? set E2E_RUN_ID)"

# A set -u abort reaches this trap as 0 in some shells: never re-raise that
# (trap_exit_status in checks.sh). Every normal end clears the trap first. The
# nodes go first: the network cannot be removed while one is on it.
teardown() {
  rc=$?
  rc=$(trap_exit_status "$rc")
  m2_cleanup_extra || true
  f01_cleanup || true
  stale_sweep - "$F01_PREFIX" || log "M2: the sweep left resources (reason above)"
  exit "$rc"
}
trap teardown EXIT
trap 'exit 130' INT TERM

stale_sweep - "$F01_PREFIX" || die "M2: could not remove what an earlier run left (reason above)"
m2_preflight
f01_images_prepare
F01_DIR="$ART/m2"
mkdir "$F01_DIR" || die "M2: cannot create $F01_DIR (a run of the same id exists? set E2E_RUN_ID)"
F01_TMP=$(mktemp -d "${TMPDIR:-/tmp}/e2e-m2.XXXXXX") || die "M2: mktemp failed (reason above)"
m2_topology_up

# TS1: the seven containers are healthy.
ts1_count=0
for ts1_short in dht $(m2_node_names); do
  ts1_c=$(m2_container "$ts1_short")
  if m2_healthy "$ts1_c"; then ts1_count=$((ts1_count + 1)); else fail "TS1: $ts1_c is not healthy"; fi
done
if [ "$ts1_count" -eq 7 ]; then pass "TS1: seven containers healthy"; else fail "TS1: $ts1_count of 7 containers healthy"; fi

# TS2: the lockdown checks on each node, and no volume shared between them.
M2_VOLS=""
for ts2_short in dht $(m2_node_names); do m2_check_lockdown "$(m2_container "$ts2_short")"; done
if ck_no_shared_volumes "$M2_VOLS"; then pass "TS2: no volume shared between the seven containers"; else fail "TS2: a volume is shared between containers (or none collected): $M2_VOLS"; fi

# TS5: the surface checks against the real binaries.
for ts5_case in "cli create-identity 0" "cli no-such-command-xyz 1" "node health 0" "node --peer 0" "node --no-such-option 1"; do
  # shellcheck disable=SC2086 # three words
  set -- $ts5_case
  ts5_rc=0
  ( "m2_assert_$1_has" smoke "$2" ) >/dev/null 2>"$F01_DIR/ts5-$1-$2.err" || ts5_rc=$?
  if [ "$ts5_rc" -ne "$3" ]; then fail "TS5: m2_assert_$1_has $2 exited $ts5_rc, expected $3 (stderr in $F01_DIR/ts5-$1-$2.err)"; continue; fi
  if [ "$3" -eq 1 ]; then
    ts5_last=$(tail -n 1 "$F01_DIR/ts5-$1-$2.err")
    if m2_is_red 1 "$ts5_last"; then pass "TS5: $1 '$2' is missing: red at '$ts5_last'"; else fail "TS5: the run is not red: '$ts5_last'"; fi
  else
    pass "TS5: the $1 lists '$2'"
  fi
done

# TS3: the capture holds TCP packets to a node (F01_NODE, the stand-in).
f01_stop_capture
ts3_ip=$(docker inspect -f '{{(index .NetworkSettings.Networks "'"$F01_NETWORK"'").IPAddress}}' "$F01_NODE") || ts3_ip=""
ts3_packets=$(f01_packets_to "$(cat "$F01_DIR/pcap-tcp.txt")" "$ts3_ip" "$F01_PORT") || ts3_packets=0
if [ -n "$F01_PCAP" ] && [ "$ts3_packets" -gt 0 ]; then pass "TS3: the capture holds $ts3_packets TCP packets to $ts3_ip:$F01_PORT"
else fail "TS3: the capture holds no TCP packet to $ts3_ip:$F01_PORT (pcap '$F01_PCAP')"; fi

# TS4: teardown leaves nothing of the run.
m2_cleanup_extra || fail "TS4: cleanup could not remove the nodes (reason above)"
f01_cleanup || fail "TS4: cleanup could not remove everything the run created (reason above)"
ts4_left=$(m2_leftover_count) || ts4_left=unknown
if [ "$ts4_left" = 0 ]; then pass "TS4: no container, volume or network of the run is left"
else fail "TS4: $ts4_left resource(s) of the run are left"; fi
trap - EXIT
if [ "$FAILS" -gt 0 ]; then
  log "M2 smoke: $FAILS check(s) failed; artifacts in $ART"
  exit 1
fi
log "M2 smoke: all checks passed; artifacts in $ART"
