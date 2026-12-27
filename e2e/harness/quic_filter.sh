#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Shows what the firewall rule for QUIC of docs/guide/node.md stops and what it
# lets through, on the real node image with the real pigeon-cli as the member. The rule
# text is cut out of the guide at every run, so the guide is what is tested.
#
#   E2E_ARTIFACTS=<a folder outside the tree> e2e/harness/quic_filter.sh
#
# Environment: E2E_QUIC_FILTER_PREFIX=pigeon-quic-filter (name prefix of everything the
# run makes), E2E_NFTABLES_IMAGE, E2E_IMAGE, E2E_CLI_IMAGE, E2E_SKIP_BUILD and
# E2E_RUN_ID (e2e/README.md).
#
# The rule is loaded in the network namespace of the node, by a sidecar that shares
# it; no rule of the host is read or changed. The floods come from loopback addresses of
# that namespace, which pass the same hook as the packets of the network.
#
# Exit code: 0 every case passed, 1 a case failed, 2 a setup problem.
set -eu

ROOT=$(cd "$(dirname "$0")/../.." && pwd -P)
cd "$ROOT"
# The F01 functions name everything after E2E_F01_PREFIX; this run hands them its own prefix.
E2E_F01_PREFIX="${E2E_QUIC_FILTER_PREFIX:-pigeon-quic-filter}"
export E2E_F01_PREFIX
# shellcheck source=../flows/_m2_common/helpers.sh
. e2e/flows/_m2_common/helpers.sh
m2_load

QF_IMAGE="${E2E_NFTABLES_IMAGE:-pigeon-e2e-nftables:e2e}"
QF_SIDECAR=$F01_PREFIX-filter
QF_ALONE=$F01_PREFIX-alone
QF_SHARE=$F01_PREFIX-share
QF_NODE=$(m2_container pub1)
# The limits of the rule, which the cases hold it to.
SOURCE_RATE=50
SOURCE_BURST=100
# The longest text of a message; a run that sends one takes about 70 packets.
MESSAGE_BYTES=60000
MESSAGES=80
FAILS=0
log() { echo "e2e: $*" >&2; }
die() { echo "e2e: $*" >&2; exit 2; }
pass() { echo "e2e: PASS $*" >&2; }
fail() { echo "e2e: FAIL $*" >&2; FAILS=$((FAILS + 1)); }

# ---- the rule ---------------------------------------------------------------------

# qf_rule_of_guide <file>: the one fenced block of the guide that holds the table.
qf_rule_of_guide() {
  awk '
    /^```/ {
      if (inside && index(block, "table inet pigeon_quic {")) { n++; rule = block }
      inside = !inside; block = ""; next
    }
    inside { block = block $0 "\n" }
    END { if (n != 1) exit 1; printf "%s", rule }' "$1"
}

# qf_variant <name> <sed expression>: the rule with one thing changed, for the controls.
qf_variant() {
  sed "$2" "$F01_DIR/rule.nft" >"$F01_DIR/$1.nft"
  if cmp -s "$F01_DIR/rule.nft" "$F01_DIR/$1.nft"; then die "the control $1 changes nothing in the rule"; fi
}

# qf_load <container> <rule file>: the rule in the namespace of the container, with
# every counter at 0. The two lines before it make the load work with and without an
# older table.
qf_load() {
  { printf 'table inet pigeon_quic {}\ndelete table inet pigeon_quic\n'; cat "$2"; } \
    | docker exec -i "$1" nft -f - || die "nft refused $2 (reason above)"
}

# qf_count <container> <counter> [table]: the packets of a counter.
qf_count() {
  qc_text=$(docker exec "$1" nft list counter inet "${3:-pigeon_quic}" "$2") || die "cannot read the counter $2 (reason above)"
  printf '%s\n' "$qc_text" | awk '$1 == "packets" { print $2; n++ } END { exit n != 1 }' || die "the counter $2 has another form: $qc_text"
}

# qf_drops: every drop counter of the node, in one line.
qf_drops() {
  echo "$(qf_count "$QF_SIDECAR" fragments) $(qf_count "$QF_SIDECAR" over_source_rate) $(qf_count "$QF_SIDECAR" over_port_rate)"
}

qf_packets() { docker exec "$QF_SIDECAR" python3 /usr/local/bin/quic_packets.py "$@"; }
qf_flood_start() { docker exec -d "$QF_SIDECAR" python3 /usr/local/bin/quic_packets.py flood "$@"; }

# qf_rises <counter>: the counter of the node goes up within 5 s.
qf_rises() {
  qr_before=$(qf_count "$QF_SIDECAR" "$1")
  f01_wait_for "$1 to rise" 5 qf_above "$1" "$qr_before"
}
qf_above() { [ "$(qf_count "$QF_SIDECAR" "$1")" -gt "$2" ]; }

# ---- the member -------------------------------------------------------------------

# qf_cli <run> <profile> <message> <command> [argument]...: one run of pigeon-cli
# against the QUIC address of the node; sets F01_RC.
qf_cli() {
  qi_run=$1; qi_profile=$2; qi_message=$3; qi_command=$4; shift 4
  m2_cli QUIC-filter "$F01_PASSWORD" "$QF_SHARE" "$F01_NETWORK" "$qi_run" "$qi_profile" "$qi_message" \
    "$qi_command" --node "$QF_QUIC_ADDR" --network "$F01_SERVED_HEX" "$@"
}

# qf_need <run>: the run of the set-up ended well.
qf_need() {
  if [ "$F01_RC" -ne 0 ]; then cat "$F01_DIR/$1/stderr" >&2; die "the set-up run $1 exited $F01_RC"; fi
}

# qf_put_ready: accounts a and b, and a holds the write grant of the mailbox of b, so
# that every later message of a is a Put (the route of the skeleton flow, steps 2 to 4b).
qf_put_ready() {
  for qp_who in a b; do
    f01_create "$F01_DIR/create-$qp_who" "$F01_SERVED_HEX" "$qp_who.db"
    qf_need "create-$qp_who"
  done
  # Nothing waits for b yet: the run writes its card and ends at its timeout.
  qf_cli card-b b.db "" receive --card-out /share/b.card --timeout-secs 1
  qf_cli first a.db first send --to /share/b.card --card-out /share/a.card; qf_need first
  qf_cli first-read b.db first receive --card-out /share/b2.card --expect-stdin --timeout-secs 60; qf_need first-read
  qf_cli answer b.db answer send --to /share/a.card; qf_need answer
  qf_cli answer-read a.db answer receive --card-out /share/a2.card --expect-stdin --expect-sender /share/b.card --timeout-secs 60
  qf_need answer-read
}

# qf_put <run>: one message of a, as large as a message gets. 0 when it went by Put.
qf_put() {
  qf_cli "$1" a.db "$QF_MESSAGE" send --to /share/b.card
  if [ "$F01_RC" -eq 0 ] && grep -q -F 'route="put"' "$F01_DIR/$1/stderr"; then return 0; fi
  cat "$F01_DIR/$1/stderr" >&2
  return 1
}

# qf_connects: the connections that the node has logged.
qf_connects() {
  docker logs "$QF_NODE" 2>&1 | grep -c -F ' pigeon_node::node: connected peer_id='
}

# ---- the cases --------------------------------------------------------------------

# qf_one_source <packets> <argument of quic_packets.py>...: that many Initials from one
# source against a fresh rule. 0 when each was counted as an Initial, as one whole
# packet, and only the share of one source passed.
qf_one_source() {
  qo_sent=$1; shift
  qf_load "$QF_SIDECAR" "$QF_RULE"
  qo_start=$(date +%s)
  qf_packets "$@" >"$F01_DIR/one-source.txt" || die "the packets were not sent"
  qo_seconds=$(($(date +%s) - qo_start + 1))
  qf_one_source_figures "$qo_sent"
  [ "$qo_seen" -eq "$qo_sent" ] || return 1
  [ "$(qf_count "$QF_SIDECAR" fragments)" -eq 0 ] || return 1
  [ "$qo_dropped" -gt 0 ] || return 1
  [ $((qo_seen - qo_dropped)) -le $((SOURCE_BURST + SOURCE_RATE * qo_seconds)) ]
}
qf_one_source_figures() {
  qo_seen=$(qf_count "$QF_SIDECAR" initials)
  qo_dropped=$(qf_count "$QF_SIDECAR" over_source_rate)
  QF_FIGURES="$1 sent, $qo_seen Initials seen, $qo_dropped dropped"
}

# qf_unmatched: the control of E2. With the changed rule each of the packets passes
# uncounted: the figures say so, not the failure of a check.
qf_unmatched() {
  qf_load "$QF_SIDECAR" "$QF_RULE"
  qf_packets flood 83 1 1000 0 >"$F01_DIR/unmatched.txt" || die "the packets were not sent"
  qu_sent=$(sed -n 's/^sent=\([0-9]*\) .*/\1/p' "$F01_DIR/unmatched.txt")
  qf_one_source_figures "$qu_sent"
  [ "$qu_sent" -eq 1000 ] || return 1
  [ "$qo_seen" -eq 0 ] || return 1
  [ "$qo_dropped" -eq 0 ]
}

# qf_member: the member sends its messages on connections that the rule never touches.
qf_member() {
  qf_load "$QF_SIDECAR" "$QF_RULE"
  qm_connects=$(qf_connects); qm_all=$(qf_count "$QF_SIDECAR" to_port quic_filter_probe)
  qm_n=0
  while [ "$qm_n" -lt "$MESSAGES" ]; do
    qm_n=$((qm_n + 1))
    qf_put "put-$qm_n" || return 1
  done
  qm_connects=$(($(qf_connects) - qm_connects))
  qm_initials=$(qf_count "$QF_SIDECAR" initials)
  qm_other=$(($(qf_count "$QF_SIDECAR" to_port quic_filter_probe) - qm_all - qm_initials))
  qm_drops=$(qf_drops)
  QF_FIGURES="$MESSAGES messages: $qm_other other packets, $qm_initials Initials for $qm_connects connections, drops $qm_drops"
  [ "$qm_drops" = "0 0 0" ] || return 1
  [ "$qm_other" -gt 5000 ] || return 1
  # A connection takes 2 Initials for its opening message and at most 3 more.
  [ "$qm_initials" -ge $((2 * qm_connects)) ] || return 1
  [ "$qm_connects" -gt 0 ] || return 1
  [ "$qm_initials" -le $((5 * qm_connects)) ]
}

# qf_second_source: the member goes on connecting and sending over QUIC while another
# source floods from before its first message to after its last.
qf_second_source() {
  qf_load "$QF_SIDECAR" "$QF_RULE"
  qf_flood_start c3 1 60000 1000
  qf_rises over_source_rate || return 1
  qs_n=0
  while [ "$qs_n" -lt 3 ]; do
    qs_n=$((qs_n + 1))
    qf_put "flooded-put-$qs_n" || return 1
  done
  qf_rises over_source_rate || return 1
  QF_FIGURES="$qs_n messages went by QUIC during the flood, $(qf_count "$QF_SIDECAR" over_source_rate) Initials of the flood dropped"
}

# qf_fragments <arrived> <dropped>: of 300 Initials whose first fragment is the bare UDP
# header, so many arrive and of so many the first fragment is dropped. In a namespace of
# its own: Docker loads address translation into that of the node, which puts fragments
# together before the rule sees them.
qf_fragments() {
  qf_load "$QF_ALONE" "$QF_RULE"
  qg_out=$(docker exec "$QF_ALONE" python3 /usr/local/bin/quic_packets.py fragments 300) || die "the fragments were not sent"
  qg_dropped=$(qf_count "$QF_ALONE" fragments)
  QF_FIGURES="300 fragmented Initials: $qg_out, $qg_dropped first fragments dropped"
  [ "$qg_out" = "arrived=$1" ] || return 1
  [ "$qg_dropped" -eq "$2" ]
}

# qf_many_sources: 250 sources, each under its own limit, are over the limit in all;
# a new account is made over TCP from start to end of that flood.
qf_many_sources() {
  qf_load "$QF_SIDECAR" "$QF_RULE"
  qf_flood_start c3 250 600000 10000
  qf_rises over_port_rate || return 1
  F01_ADDR=$QF_TCP_ADDR
  f01_create "$F01_DIR/create-flooded" "$F01_SERVED_HEX" c.db
  F01_ADDR=$QF_QUIC_ADDR
  if [ "$F01_RC" -ne 0 ]; then cat "$F01_DIR/create-flooded/stderr" >&2; return 1; fi
  qf_rises over_port_rate || return 1
  QF_FIGURES="$(qf_count "$QF_SIDECAR" over_port_rate) Initials over the limit in all, $(qf_count "$QF_SIDECAR" over_source_rate) over that of a source, and an account was made over TCP"
}

# qf_flood_over: no flood of an earlier case runs.
qf_flood_over() {
  if docker exec "$QF_SIDECAR" pkill -f quic_packets.py; then sleep 1; fi
}

# qf_case <name> <rule file> <function> [argument]...: one case with the rule of the file.
qf_case() {
  qa_name=$1; QF_RULE=$2; shift 2
  QF_FIGURES="no figures"
  qa_got=pass
  "$@" || qa_got=fail
  qf_flood_over
  "$qa_got" "$qa_name ($QF_FIGURES)"
}

# ---- the run ----------------------------------------------------------------------

cleanup_run() {
  cr_rc=0
  {
    m2_cleanup_owned QUIC-filter "$QF_SIDECAR $QF_ALONE" "" || cr_rc=1
    m2_cleanup_extra || cr_rc=1
    m2_cleanup_owned QUIC-filter "" "$QF_SHARE" || cr_rc=1
    f01_cleanup || cr_rc=1
    stale_sweep - "$F01_PREFIX" || cr_rc=1
  } >>"$ART/teardown.log" 2>&1
  if [ "$cr_rc" -ne 0 ]; then log "the cleanup left resources of this run (see $ART/teardown.log)"; fi
  return "$cr_rc"
}
# A set -u abort reaches this trap as 0 in some shells (trap_exit_status in checks.sh).
teardown() {
  rc=$?
  rc=$(trap_exit_status "$rc")
  cleanup_run || rc=2
  exit "$rc"
}

# qf_sidecar <name> <network>: a container that loads rules and sends packets there.
qf_sidecar() {
  docker run -d --name "$1" --network "$2" --init --read-only \
    --cap-drop ALL --cap-add NET_ADMIN --cap-add NET_RAW --security-opt no-new-privileges:true \
    --pids-limit 64 --memory 256m "$QF_IMAGE" >"$F01_DIR/$1-run.log" 2>&1 \
    || { cat "$F01_DIR/$1-run.log" >&2; die "cannot start $1"; }
  f01_own "$1"
}

f01_prefix_ok "$F01_PREFIX" || die "E2E_QUIC_FILTER_PREFIX='$F01_PREFIX' is not usable (reason above)"
docker info >/dev/null || die "cannot talk to the Docker daemon (reason above)"
RUN_ID="${E2E_RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-${F01_PREFIX#pigeon-}}"
E2E_ARTIFACTS="${E2E_ARTIFACTS:-e2e/artifacts}"
ART="$E2E_ARTIFACTS/$RUN_ID"
mkdir -p "$E2E_ARTIFACTS"
mkdir "$ART" || die "cannot create $ART (does a run of that id exist? set E2E_RUN_ID)"
F01_DIR="$ART/quic-filter"
mkdir "$F01_DIR" || die "cannot create $F01_DIR"
qf_rule_of_guide docs/guide/node.md >"$F01_DIR/rule.nft" || die "docs/guide/node.md does not hold the rule exactly once"
qf_variant fixed-bit-only 's/& 0xb0 == 0x80/\& 0xf0 == 0xc0/'
qf_variant no-fragment-lines '/counter name fragments drop/d'

trap teardown EXIT
trap 'exit 130' INT TERM
stale_sweep - "$F01_PREFIX" || die "could not remove what an earlier run left (reason above)"
m2_preflight
f01_images_prepare
if [ "${E2E_SKIP_BUILD:-0}" != 1 ]; then
  docker build --progress=plain -t "$QF_IMAGE" e2e/nftables >"$ART/build-nftables.log" 2>&1 \
    || { tail -n 150 "$ART/build-nftables.log" >&2; die "the sidecar image build failed (last lines above)"; }
fi
docker network create --internal "$F01_NETWORK" >"$F01_DIR/network-create.log" 2>&1 \
  || { cat "$F01_DIR/network-create.log" >&2; die "cannot create the network"; }
f01_own "$F01_NETWORK"
for volume in "$(m2_volume pub1)" "$F01_PROFILE_VOLUME" "$QF_SHARE"; do m2_volume_create QUIC-filter "$volume"; done

m2_run_node "$QF_NODE" "$(m2_volume pub1)" --memory 1g \
  -e "PIGEON_LISTEN=/ip4/0.0.0.0/tcp/$F01_PORT,/ip4/0.0.0.0/udp/$F01_PORT/quic-v1" \
  -e PIGEON_ALLOW_NEW_IDENTITIES=true -e PIGEON_MAX_IDENTITIES=4 \
  -e PIGEON_MAILBOX_ADMISSION=open -e PIGEON_MAX_MAILBOXES=16 -e RUST_LOG=info,pigeon_node=debug
QF_TCP_ADDR=$M2_NODE_ADDR
QF_QUIC_ADDR=$(printf '%s\n' "$QF_TCP_ADDR" | sed "s,/tcp/$F01_PORT/,/udp/$F01_PORT/quic-v1/,")
# shellcheck disable=SC2034 # the F01 functions read this name (F01's flow.sh)
F01_ADDR=$QF_QUIC_ADDR
F01_PASSWORD=$(f01_random 'A-Za-z0-9' 24)
QF_MESSAGE=$(f01_random 'A-Za-z0-9' "$MESSAGE_BYTES")

qf_sidecar "$QF_SIDECAR" "container:$QF_NODE"
qf_sidecar "$QF_ALONE" none
# Counts every packet to the port, before the rule: the table of the test, not of the guide.
printf 'table inet quic_filter_probe {\n  counter to_port { }\n  chain prerouting {\n    type filter hook prerouting priority -310; policy accept;\n    udp dport %s counter name to_port\n  }\n}\n' "$F01_PORT" \
  | docker exec -i "$QF_SIDECAR" nft -f - || die "nft refused the counter of the test (reason above)"
qf_put_ready

GUIDE_RULE="$F01_DIR/rule.nft"
qf_case "E1 one source is held to its share" "$GUIDE_RULE" qf_one_source 1000 flood c3 1 1000 0
qf_case "E2 Initials with the fixed bit cleared are held to it too" "$GUIDE_RULE" qf_one_source 1000 flood 83 1 1000 0
qf_case "E3 the packets of a connected member never match" "$GUIDE_RULE" qf_member
qf_case "E4 a member connects and sends while another source floods" "$GUIDE_RULE" qf_second_source
qf_case "E5 fragments are dropped" "$GUIDE_RULE" qf_fragments 0 300
qf_case "E5 fragments that the host puts together are held to the share of their source" "$GUIDE_RULE" qf_one_source 300 fragments-unheard 300
qf_case "E6 many sources meet the limit in all, and TCP still works" "$GUIDE_RULE" qf_many_sources
qf_case "E7 control of E2: a match that wants the fixed bit set sees none of them" "$F01_DIR/fixed-bit-only.nft" qf_unmatched
qf_case "E7 control of E5: without the fragment lines all arrive" "$F01_DIR/no-fragment-lines.nft" qf_fragments 300 0

trap - EXIT
cleanup_run || exit 2
if [ "$FAILS" -gt 0 ]; then
  log "$FAILS of 9 cases failed; artifacts in $ART"
  exit 1
fi
log "9 cases passed; artifacts in $ART"
