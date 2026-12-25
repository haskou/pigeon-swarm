#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free self-test of the platform run: each pure function of checks.sh and verdicts.sh passes its good input and
# fails every silent-pass case, and `run.sh up` refuses before it starts anything (a stub `docker` records
# every call it gets).
#
#   e2e/platform/selftest.sh                exit 0 = every case behaves, 1 = a case is wrong
#   e2e/platform/selftest.sh --control      the planted-bug control: for each planted bug of checks-buggy.sh it
#                                           runs the cases of that bug's group with the bug in place.
#                                           Exit 1 = every planted bug was caught by its own group (the
#                                           expected result), 3 = a bug slipped through (names printed),
#                                           2 = setup
#   e2e/platform/selftest.sh --plant <bug>  one planted bug: exit 1 = caught, 0 = slipped through
set -u
HERE=$(cd "$(dirname "$0")" && pwd -P)
ROOT=$(cd "$HERE/../.." && pwd -P)
cd "$ROOT" || exit 2
MODE_RUN=normal
PLANT=""
case "${1:-}" in
  "") ;;
  --control) MODE_RUN=control ;;
  --plant) MODE_RUN=plant; PLANT=${2:-} ;;
  *) echo "usage: selftest.sh [--control | --plant <bug>]" >&2; exit 64 ;;
esac
# shellcheck source=../harness/checks.sh
. e2e/harness/checks.sh
# shellcheck source=../flows/f01_create_identity/parse.sh
. e2e/flows/f01_create_identity/parse.sh
# shellcheck source=checks.sh
. e2e/platform/checks.sh
# shellcheck source=verdicts.sh
. e2e/platform/verdicts.sh
# shellcheck source=checks-buggy.sh
. e2e/platform/checks-buggy.sh || { echo "selftest: cannot load checks-buggy.sh" >&2; exit 2; }
[ -n "${PLANTED:-}" ] || { echo "selftest: checks-buggy.sh defines no PLANTED bugs" >&2; exit 2; }
if [ "$MODE_RUN" = plant ]; then
  case " $PLANTED " in *" $PLANT "*) ;; *) echo "selftest: '$PLANT' is no planted bug (PLANTED: $PLANTED)" >&2; exit 2 ;; esac
fi

if [ "$MODE_RUN" = control ]; then
  missed=""
  for bug in $PLANTED; do
    rc=0
    sh "$HERE/selftest.sh" --plant "$bug" 2>"${TMPDIR:-/tmp}/platform-selftest-plant.$$" || rc=$?
    if [ "$rc" -eq 1 ]; then echo "selftest: control: bug in $bug caught" >&2
    else
      cat "${TMPDIR:-/tmp}/platform-selftest-plant.$$" >&2
      echo "selftest: control: bug in $bug NOT caught (exit $rc)" >&2
      missed="$missed $bug"
    fi
  done
  rm -f "${TMPDIR:-/tmp}/platform-selftest-plant.$$"
  if [ -n "$missed" ]; then echo "selftest: control FAILED TO CATCH:$missed (the cases of those groups are too weak)" >&2; exit 3; fi
  echo "selftest: control: all $(echo "$PLANTED" | wc -w | tr -d ' ') planted bugs caught; this failure is the expected result" >&2
  exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/tmp}/platform-selftest.XXXXXX") || { echo "selftest: mktemp failed (reason above)" >&2; exit 2; }
trap 'rm -rf "$WORK"' EXIT
PASSED=0
BAD=0
ACTIVE=1
G=""
# grp <name>: the cases below belong to this function. In a plant run only that group is evaluated, with its bug in place.
grp() {
  G=$1
  if [ "$MODE_RUN" = plant ]; then
    if [ "$1" = "$PLANT" ]; then ACTIVE=1; plant_bug "$1" || exit 2; else ACTIVE=0; fi
  fi
}
CASE_ERR="$WORK/case.err"
# bad <message>: one wrong case; what the function wrote to stderr is shown with it.
bad() {
  BAD=$((BAD + 1))
  echo "selftest: FAIL [$G] $1" >&2
  if [ -s "$CASE_ERR" ]; then sed 's/^/    stderr: /' "$CASE_ERR" >&2; fi
}
# The cases write their stderr to a file; it is shown when a case is wrong and kept out of the log otherwise (a refusal
# that works prints its reason).
expect_ok() { if [ "$ACTIVE" -eq 0 ]; then return 0; fi; n=$1; shift; if "$@" >/dev/null 2>"$CASE_ERR"; then PASSED=$((PASSED + 1)); else bad "$n: expected pass, got fail"; fi; }
expect_fail() { if [ "$ACTIVE" -eq 0 ]; then return 0; fi; n=$1; shift; if "$@" >/dev/null 2>"$CASE_ERR"; then bad "$n: expected fail, got pass (silent pass)"; else PASSED=$((PASSED + 1)); fi; }
# expect_out <name> <expected stdout> <cmd...>
expect_out() {
  if [ "$ACTIVE" -eq 0 ]; then return 0; fi
  n=$1; want=$2; shift 2
  got=$("$@" 2>"$CASE_ERR") || { bad "$n: the command failed"; return 0; }
  if [ "$got" = "$want" ]; then PASSED=$((PASSED + 1)); else bad "$n: got '$got', want '$want'"; fi
}
nl='
'

ID1=12D3KooWNJ1MP8TKE7x1gjTe6GwukydtJNJYg33iG2QSAe5A3kcq
ID2=12D3KooWAiMpHwR17m7MrLiSUT5XJJQ4mLB8f875NChpLfW15rZM
BIND=192.0.2.10
CLIENT=192.0.2.50
HOSTS="127.0.0.1${nl}$BIND"
SUBNETS="172.17.0.0/16${nl}10.231.78.0/24${nl}10.231.79.0/24"
EDGE=10.231.79.0/24
RELAYIP=10.231.79.2
CLIENTIP=10.231.79.3

grp pf_ipv4_ok
expect_ok   "plain" pf_ipv4_ok 192.0.2.10
expect_ok   "zero octet" pf_ipv4_ok 10.0.0.1
expect_fail "empty" pf_ipv4_ok ""
expect_fail "three octets" pf_ipv4_ok 10.0.1
expect_fail "five octets" pf_ipv4_ok 10.0.0.1.1
expect_fail "octet 256" pf_ipv4_ok 10.0.0.256
expect_fail "leading zero" pf_ipv4_ok 010.0.0.1
expect_fail "letters" pf_ipv4_ok 10.0.0.a
expect_fail "empty octet" pf_ipv4_ok 10..0.1
expect_fail "two lines" pf_ipv4_ok "10.0.0.1${nl}10.0.0.2"

grp pf_unicast_ok
expect_ok   "unicast" pf_unicast_ok 192.0.2.10
expect_ok   "223" pf_unicast_ok 223.1.1.1
expect_fail "0.0.0.0" pf_unicast_ok 0.0.0.0
expect_fail "0.x" pf_unicast_ok 0.1.2.3
expect_fail "loopback" pf_unicast_ok 127.0.0.1
expect_fail "multicast" pf_unicast_ok 224.0.0.1
expect_fail "broadcast" pf_unicast_ok 255.255.255.255
expect_fail "not an address" pf_unicast_ok x

grp pf_cidr_ok
expect_ok   "/24" pf_cidr_ok 10.231.78.0/24
expect_ok   "/32" pf_cidr_ok 10.1.1.1/32
expect_fail "no mask" pf_cidr_ok 10.231.78.0
expect_fail "mask 0" pf_cidr_ok 10.0.0.0/0
expect_fail "mask 33" pf_cidr_ok 10.0.0.0/33
expect_fail "empty mask" pf_cidr_ok 10.0.0.0/
expect_fail "two masks" pf_cidr_ok 10.0.0.0/8/8
expect_fail "bad address" pf_cidr_ok 10.0.0.256/24

grp pf_in_cidr
expect_ok   "inside" pf_in_cidr 10.231.79.3 10.231.79.0/24
expect_ok   "last" pf_in_cidr 10.231.79.255 10.231.79.0/24
expect_ok   "/16" pf_in_cidr 172.17.4.4 172.17.0.0/16
expect_fail "next block" pf_in_cidr 10.231.80.3 10.231.79.0/24
expect_fail "previous block" pf_in_cidr 10.231.78.255 10.231.79.0/24
expect_fail "other /16" pf_in_cidr 172.18.0.1 172.17.0.0/16
expect_fail "bad subnet" pf_in_cidr 10.0.0.1 10.0.0.0
expect_fail "bad address" pf_in_cidr x 10.0.0.0/8

grp pf_nth
expect_out  "second" 10.231.79.2 pf_nth 10.231.79.0/24 2
expect_out  "from an unaligned address" 10.231.79.1 pf_nth 10.231.79.77/24 1
expect_out  "carry into the next octet" 10.0.1.4 pf_nth 10.0.0.0/16 260
expect_fail "past the broadcast address" pf_nth 10.231.79.0/24 255
expect_fail "not a number" pf_nth 10.231.79.0/24 x

grp pf_gateway
expect_out  "edge gateway" 10.231.79.1 pf_gateway 10.231.79.0/24
expect_out  "other subnet" 172.17.0.1 pf_gateway 172.17.0.0/16
expect_fail "bad subnet" pf_gateway 10.0.0.1

grp pf_cidr_overlap
expect_ok   "equal" pf_cidr_overlap 10.231.78.0/24 10.231.78.0/24
expect_ok   "inner" pf_cidr_overlap 10.231.78.0/24 10.231.0.0/16
expect_ok   "outer" pf_cidr_overlap 10.0.0.0/8 10.231.78.0/24
expect_fail "neighbours" pf_cidr_overlap 10.231.78.0/24 10.231.79.0/24
expect_fail "far" pf_cidr_overlap 172.17.0.0/16 10.231.78.0/24
expect_fail "bad subnet" pf_cidr_overlap 10.231.78.0 10.231.78.0/24

grp pf_in_list
expect_ok   "present" pf_in_list 192.0.2.10 "$HOSTS"
expect_fail "absent" pf_in_list 192.0.2.11 "$HOSTS"
expect_fail "prefix of a line" pf_in_list 192.0.2.1 "$HOSTS"
expect_fail "empty item" pf_in_list "" "$HOSTS"
expect_fail "empty list" pf_in_list 192.0.2.10 ""

grp pf_host_addrs
IPOUT="1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever${nl}2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0\\       valid_lft forever"
expect_out  "two addresses" "127.0.0.1${nl}192.0.2.10" pf_host_addrs "$IPOUT"
expect_fail "empty" pf_host_addrs ""
expect_fail "no inet line" pf_host_addrs "2: eth0    link/ether aa:bb"
expect_fail "malformed address" pf_host_addrs "2: eth0    inet 192.0.2/24 scope global"

grp pf_docker_subnets
expect_out  "ipv4 lines" "172.17.0.0/16${nl}10.231.78.0/24" pf_docker_subnets "172.17.0.0/16${nl}${nl}10.231.78.0/24"
expect_out  "ipv6 skipped" "172.17.0.0/16" pf_docker_subnets "fd00::/64${nl}172.17.0.0/16"
expect_out  "host network has none" "" pf_docker_subnets ""
expect_fail "malformed" pf_docker_subnets "172.17.0.0/16${nl}garbage"
expect_fail "no mask" pf_docker_subnets "172.17.0.0"

grp pf_container_count
expect_out  "hardware 2" 4 pf_container_count 2 hardware
expect_out  "hardware 4" 6 pf_container_count 4 hardware
expect_out  "rehearsal 2" 6 pf_container_count 2 rehearsal
expect_out  "rehearsal 4" 8 pf_container_count 4 rehearsal
expect_fail "unknown mode" pf_container_count 2 other

grp pf_plan_ok
expect_ok   "default" pf_plan_ok 2 hardware
expect_ok   "rehearsal 4" pf_plan_ok 4 rehearsal
expect_ok   "hardware 1" pf_plan_ok 1 hardware
expect_fail "zero nodes" pf_plan_ok 0 hardware
expect_fail "five nodes" pf_plan_ok 5 hardware
expect_fail "not a number" pf_plan_ok x hardware
expect_fail "empty nodes" pf_plan_ok "" hardware
expect_fail "unknown mode" pf_plan_ok 2 lan
expect_fail "empty mode" pf_plan_ok 2 ""

grp pf_n6b_plan_ok
expect_ok   "rehearsal 2 holds the sink" pf_n6b_plan_ok 2 rehearsal
expect_ok   "rehearsal 3 holds the sink" pf_n6b_plan_ok 3 rehearsal
expect_fail "rehearsal 4 does not" pf_n6b_plan_ok 4 rehearsal
expect_fail "hardware has no client for it" pf_n6b_plan_ok 2 hardware
expect_fail "empty" pf_n6b_plan_ok "" ""

grp pf_port_base_ok
expect_ok   "default" pf_port_base_ok 47401 2
expect_ok   "lowest" pf_port_base_ok 1024 2
expect_ok   "highest" pf_port_base_ok 65531 2
expect_fail "privileged" pf_port_base_ok 80 2
expect_fail "1023" pf_port_base_ok 1023 2
expect_fail "sink port above 65535" pf_port_base_ok 65532 2
expect_fail "not a number" pf_port_base_ok x 2
expect_fail "empty" pf_port_base_ok "" 2

grp pf_ports
expect_out  "two nodes" "47401${nl}47402" pf_ports 47401 2
expect_out  "one node" "47401" pf_ports 47401 1
expect_out  "no node" "" pf_ports 47401 0

grp pf_listeners
expect_out  "hardware" "47401=node1:4001 47402=node2:4001" pf_listeners 47401 2 hardware
expect_out  "rehearsal adds the sink" "47401=node1:4001 47402=node2:4001 47405=sink:4001" pf_listeners 47401 2 rehearsal
expect_out  "one node" "47401=node1:4001" pf_listeners 47401 1 hardware

grp pf_ports_override
OVER=$(printf 'services:\n  relay:\n    ports:\n      - "192.0.2.10:47401:47401/tcp"\n      - "192.0.2.10:47402:47402/tcp"')
expect_out  "two ports" "$OVER" pf_ports_override 192.0.2.10 47401 2
expect_fail "wildcard bind" pf_ports_override 0.0.0.0 47401 2
expect_fail "empty bind" pf_ports_override "" 47401 2
expect_fail "loopback bind" pf_ports_override 127.0.0.1 47401 2

grp pf_up_refusal
expect_ok   "valid" pf_up_refusal pigeon-run 2 hardware "$BIND" "$CLIENT" 47401
expect_fail "0.0.0.0" pf_up_refusal pigeon-run 2 hardware 0.0.0.0 "$CLIENT" 47401
expect_fail "missing bind" pf_up_refusal pigeon-run 2 hardware "" "$CLIENT" 47401
expect_fail "loopback bind" pf_up_refusal pigeon-run 2 hardware 127.0.0.1 "$CLIENT" 47401
expect_fail "missing client" pf_up_refusal pigeon-run 2 hardware "$BIND" "" 47401
expect_fail "client 0.0.0.0" pf_up_refusal pigeon-run 2 hardware "$BIND" 0.0.0.0 47401
expect_fail "client is no address" pf_up_refusal pigeon-run 2 hardware "$BIND" any 47401
expect_fail "client range" pf_up_refusal pigeon-run 2 hardware "$BIND" 192.0.2.0/24 47401
expect_fail "prefix without pigeon-" pf_up_refusal run 2 hardware "$BIND" "$CLIENT" 47401
expect_fail "empty prefix" pf_up_refusal "" 2 hardware "$BIND" "$CLIENT" 47401
expect_fail "five nodes" pf_up_refusal pigeon-run 5 hardware "$BIND" "$CLIENT" 47401
expect_fail "unknown mode" pf_up_refusal pigeon-run 2 lan "$BIND" "$CLIENT" 47401
expect_fail "port base" pf_up_refusal pigeon-run 2 hardware "$BIND" "$CLIENT" 80

grp pf_bind_host_ok
expect_ok   "on an interface" pf_bind_host_ok "$BIND" "$HOSTS"
expect_fail "not on an interface" pf_bind_host_ok 192.0.2.99 "$HOSTS"
expect_fail "empty" pf_bind_host_ok "" "$HOSTS"
expect_fail "no interfaces known" pf_bind_host_ok "$BIND" ""

grp pf_client_host_refusal
expect_ok   "hardware: a LAN host" pf_client_host_refusal hardware "$CLIENT" "$HOSTS" "$SUBNETS" "$EDGE" "$RELAYIP" "$CLIENTIP"
expect_fail "hardware: a host interface" pf_client_host_refusal hardware "$BIND" "$HOSTS" "$SUBNETS" "$EDGE" "$RELAYIP" "$CLIENTIP"
expect_fail "hardware: the docker bridge gateway" pf_client_host_refusal hardware 172.17.0.1 "$HOSTS" "$SUBNETS" "$EDGE" "$RELAYIP" "$CLIENTIP"
expect_fail "hardware: a container address" pf_client_host_refusal hardware 172.17.0.5 "$HOSTS" "$SUBNETS" "$EDGE" "$RELAYIP" "$CLIENTIP"
expect_fail "hardware: the planned edge subnet" pf_client_host_refusal hardware 10.231.79.9 "$HOSTS" "$SUBNETS" "$EDGE" "$RELAYIP" "$CLIENTIP"
expect_ok   "rehearsal: the static client address" pf_client_host_refusal rehearsal "$CLIENTIP" "$HOSTS" "$SUBNETS" "$EDGE" "$RELAYIP" "$CLIENTIP"
expect_fail "rehearsal: the edge gateway" pf_client_host_refusal rehearsal 10.231.79.1 "$HOSTS" "$SUBNETS" "$EDGE" "$RELAYIP" "$CLIENTIP"
expect_fail "rehearsal: the relay itself" pf_client_host_refusal rehearsal "$RELAYIP" "$HOSTS" "$SUBNETS" "$EDGE" "$RELAYIP" "$CLIENTIP"
expect_fail "rehearsal: outside the edge subnet" pf_client_host_refusal rehearsal 10.231.80.3 "$HOSTS" "$SUBNETS" "$EDGE" "$RELAYIP" "$CLIENTIP"
expect_fail "rehearsal: another edge address" pf_client_host_refusal rehearsal 10.231.79.4 "$HOSTS" "$SUBNETS" "$EDGE" "$RELAYIP" "$CLIENTIP"
expect_fail "rehearsal: a LAN host" pf_client_host_refusal rehearsal "$CLIENT" "$HOSTS" "$SUBNETS" "$EDGE" "$RELAYIP" "$CLIENTIP"
expect_fail "unknown mode" pf_client_host_refusal lan "$CLIENT" "$HOSTS" "$SUBNETS" "$EDGE" "$RELAYIP" "$CLIENTIP"

grp pf_leftovers
NAMES="pigeon-run-node1${nl}pigeon-run_node1-data${nl}pigeon-run${nl}pigeon-run2-node1${nl}pigeon-runner${nl}other-pigeon-run-x${nl}pigeon-target-x"
expect_out  "the prefix and its two separators" "pigeon-run-node1${nl}pigeon-run_node1-data${nl}pigeon-run" pf_leftovers "$NAMES" pigeon-run
expect_out  "nothing of the prefix" "" pf_leftovers "pigeon-other-node1" pigeon-run
expect_out  "an empty prefix matches nothing" "" pf_leftovers "$NAMES" ""

grp pf_peer_id_ok
expect_ok   "node 1" pf_peer_id_ok "$ID1"
expect_ok   "node 2" pf_peer_id_ok "$ID2"
expect_fail "empty" pf_peer_id_ok ""
expect_fail "too short" pf_peer_id_ok "${ID1%?}"
expect_fail "too long" pf_peer_id_ok "${ID1}a"
expect_fail "wrong prefix" pf_peer_id_ok "12D3KooXNJ1MP8TKE7x1gjTe6GwukydtJNJYg33iG2QSAe5A3kcq"
expect_fail "character 0" pf_peer_id_ok "12D3KooW0J1MP8TKE7x1gjTe6GwukydtJNJYg33iG2QSAe5A3kcq"
expect_fail "character l" pf_peer_id_ok "12D3KooWlJ1MP8TKE7x1gjTe6GwukydtJNJYg33iG2QSAe5A3kcq"
expect_fail "a space" pf_peer_id_ok "12D3KooWNJ1MP8TKE7x1gjTe6GwukydtJNJYg33iG2QSAe5A3kc "

grp pf_peer_id_from_logs
expect_out  "one line" "$ID1" pf_peer_id_from_logs "LISTEN /ip4/10.231.78.2/tcp/4001/p2p/$ID1"
expect_out  "two lines, one id" "$ID1" pf_peer_id_from_logs "LISTEN /ip4/10.231.78.2/tcp/4001/p2p/$ID1${nl}LISTEN /ip4/127.0.0.1/tcp/4001/p2p/$ID1"
expect_fail "empty" pf_peer_id_from_logs ""
expect_fail "two ids" pf_peer_id_from_logs "LISTEN /ip4/10.231.78.2/tcp/4001/p2p/$ID1${nl}LISTEN /ip4/127.0.0.1/tcp/4001/p2p/$ID2"
expect_fail "a line that is no LISTEN" pf_peer_id_from_logs "LISTEN /ip4/10.231.78.2/tcp/4001/p2p/$ID1${nl}started"
expect_fail "no peer id" pf_peer_id_from_logs "LISTEN /ip4/10.231.78.2/tcp/4001"
expect_fail "invalid id" pf_peer_id_from_logs "LISTEN /ip4/10.231.78.2/tcp/4001/p2p/notanid"
expect_fail "compose prefix" pf_peer_id_from_logs "node1  | LISTEN /ip4/10.231.78.2/tcp/4001/p2p/$ID1"

grp pf_wrong_peer_id
WRONG=$(pf_wrong_peer_id "$ID1" || true)
expect_ok   "still a peer id" pf_peer_id_ok "$WRONG"
expect_fail "differs from the id" test "$WRONG" = "$ID1"
expect_out  "an id ending in a" "${ID2%?}b" pf_wrong_peer_id "${ID2%?}a"
expect_fail "not an id" pf_wrong_peer_id nope

grp pf_address_line
expect_out  "line" "/ip4/$BIND/tcp/47401/p2p/$ID1" pf_address_line "$BIND" 47401 "$ID1"
expect_fail "wildcard" pf_address_line 0.0.0.0 47401 "$ID1"
expect_fail "port" pf_address_line "$BIND" x "$ID1"
expect_fail "empty port" pf_address_line "$BIND" "" "$ID1"
expect_fail "peer id" pf_address_line "$BIND" 47401 nope

grp pf_address_file_ok
FILE="/ip4/$BIND/tcp/47401/p2p/$ID1${nl}/ip4/$BIND/tcp/47402/p2p/$ID2"
expect_ok   "two nodes" pf_address_file_ok "$FILE" "$BIND" 47401 2
expect_ok   "one node" pf_address_file_ok "/ip4/$BIND/tcp/47401/p2p/$ID1" "$BIND" 47401 1
expect_fail "empty" pf_address_file_ok "" "$BIND" 47401 2
expect_fail "a line missing" pf_address_file_ok "/ip4/$BIND/tcp/47401/p2p/$ID1" "$BIND" 47401 2
expect_fail "a line too many" pf_address_file_ok "${FILE}${nl}/ip4/$BIND/tcp/47403/p2p/$ID1" "$BIND" 47401 2
expect_fail "the same id twice" pf_address_file_ok "/ip4/$BIND/tcp/47401/p2p/$ID1${nl}/ip4/$BIND/tcp/47402/p2p/$ID1" "$BIND" 47401 2
expect_fail "another address" pf_address_file_ok "/ip4/192.0.2.11/tcp/47401/p2p/$ID1${nl}/ip4/$BIND/tcp/47402/p2p/$ID2" "$BIND" 47401 2
expect_fail "port out of order" pf_address_file_ok "/ip4/$BIND/tcp/47402/p2p/$ID1${nl}/ip4/$BIND/tcp/47401/p2p/$ID2" "$BIND" 47401 2
expect_fail "trailing text" pf_address_file_ok "/ip4/$BIND/tcp/47401/p2p/${ID1}x${nl}/ip4/$BIND/tcp/47402/p2p/$ID2" "$BIND" 47401 2
expect_fail "zero nodes" pf_address_file_ok "" "$BIND" 47401 0

grp ck_dockerfile_pinned
DF_GOOD="FROM alpine:3.23@sha256:21f3e19bafab57a9ff7aa9dd571dac72f868370472c10f450cc0416cc1aca553${nl}RUN apk add --no-cache socat=1.8.1.3-r0${nl}COPY a b"
expect_ok   "the shape" ck_dockerfile_pinned "$DF_GOOD"
expect_ok   "continued apk line" ck_dockerfile_pinned "FROM a@sha256:21f3e19bafab57a9ff7aa9dd571dac72f868370472c10f450cc0416cc1aca553${nl}RUN apk add --no-cache tcpdump=4.99.5-r1 \\${nl} && install -d /x"
expect_fail "empty" ck_dockerfile_pinned ""
expect_fail "base by tag" ck_dockerfile_pinned "FROM alpine:3.23${nl}RUN apk add --no-cache socat=1.8.1.3-r0"
expect_fail "short digest" ck_dockerfile_pinned "FROM alpine@sha256:21f3${nl}RUN apk add --no-cache socat=1.8.1.3-r0"
expect_fail "package without a version" ck_dockerfile_pinned "FROM alpine:3.23@sha256:21f3e19bafab57a9ff7aa9dd571dac72f868370472c10f450cc0416cc1aca553${nl}RUN apk add --no-cache socat"
expect_fail "second package without a version" ck_dockerfile_pinned "FROM alpine:3.23@sha256:21f3e19bafab57a9ff7aa9dd571dac72f868370472c10f450cc0416cc1aca553${nl}RUN apk add --no-cache socat=1.8.1.3-r0 \\${nl}   curl"
expect_fail "range version" ck_dockerfile_pinned "FROM alpine:3.23@sha256:21f3e19bafab57a9ff7aa9dd571dac72f868370472c10f450cc0416cc1aca553${nl}RUN apk add --no-cache socat>1.8"
expect_fail "a second base by tag" ck_dockerfile_pinned "$DF_GOOD${nl}FROM busybox"
expect_fail "no package at all" ck_dockerfile_pinned "FROM alpine:3.23@sha256:21f3e19bafab57a9ff7aa9dd571dac72f868370472c10f450cc0416cc1aca553"
expect_fail "digest only in a comment" ck_dockerfile_pinned "# FROM a@sha256:21f3e19bafab57a9ff7aa9dd571dac72f868370472c10f450cc0416cc1aca553${nl}RUN apk add socat=1.8.1.3-r0"

# ------------------------------------------------------------ verdicts ----

grp pf_dial_fields
expect_out  "eof" "eof 0 51" pf_dial_fields "DIAL eof 0 51"
expect_out  "data" "data 16 51" pf_dial_fields "DIAL data 16 51"
expect_fail "empty" pf_dial_fields ""
expect_fail "two lines" pf_dial_fields "DIAL eof 0 51${nl}DIAL eof 0 51"
expect_fail "a log line before" pf_dial_fields "socat: x${nl}DIAL eof 0 51"
expect_fail "unknown state" pf_dial_fields "DIAL error 0 0"
expect_fail "missing field" pf_dial_fields "DIAL eof 0"
expect_fail "non-numeric bytes" pf_dial_fields "DIAL eof x 51"
expect_fail "negative time" pf_dial_fields "DIAL eof 0 -1"

grp ck_dial_refused_by_range
expect_ok   "closed with no byte" ck_dial_refused_by_range "DIAL eof 0 51"
expect_ok   "at 2 s" ck_dial_refused_by_range "DIAL eof 0 200"
expect_fail "after 2.01 s" ck_dial_refused_by_range "DIAL eof 0 201"
expect_fail "a byte came" ck_dial_refused_by_range "DIAL eof 3 51"
expect_fail "served" ck_dial_refused_by_range "DIAL data 16 51"
expect_fail "kept open" ck_dial_refused_by_range "DIAL open 0 300"
expect_fail "refused connection" ck_dial_refused_by_range "DIAL refused 0 1"
expect_fail "empty" ck_dial_refused_by_range ""

grp ck_dial_no_listener
expect_ok   "refused" ck_dial_no_listener "DIAL refused 0 1"
expect_ok   "no answer" ck_dial_no_listener "DIAL timeout 0 300"
expect_fail "accepted and closed" ck_dial_no_listener "DIAL eof 0 51"
expect_fail "served" ck_dial_no_listener "DIAL data 5 10"
expect_fail "empty" ck_dial_no_listener ""

grp ck_dial_not_connected
expect_ok   "refused" ck_dial_not_connected "DIAL refused 0 1"
expect_ok   "no route" ck_dial_not_connected "DIAL unreach 0 1"
expect_ok   "no answer" ck_dial_not_connected "DIAL timeout 0 300"
expect_fail "accepted and closed" ck_dial_not_connected "DIAL eof 0 51"
expect_fail "kept open" ck_dial_not_connected "DIAL open 0 300"
expect_fail "served" ck_dial_not_connected "DIAL data 5 10"
expect_fail "probe error" ck_dial_not_connected ""

LOG_BEFORE="socat[6] N accepting connection from AF=2 10.231.79.3:50000 on AF=2 10.231.79.2:47401${nl}socat[46] N opening connection to AF=2 10.231.78.2:4001"
LOG_AFTER="${LOG_BEFORE}${nl}socat[6] N accepting connection from AF=2 192.0.2.10:48566 on AF=2 10.231.79.2:47401${nl}socat[6] W refusing connection from AF=2 192.0.2.10:48566 due to range option"

grp pf_refusals_from
expect_out  "none" 0 pf_refusals_from "$LOG_BEFORE" 192.0.2.10
expect_out  "one" 1 pf_refusals_from "$LOG_AFTER" 192.0.2.10
expect_out  "another source" 0 pf_refusals_from "$LOG_AFTER" 192.0.2.1
expect_out  "a longer address" 0 pf_refusals_from "$LOG_AFTER" 2.10
expect_out  "empty log" 0 pf_refusals_from "" 192.0.2.10

grp pf_upstream_opens
expect_out  "one" 1 pf_upstream_opens "$LOG_BEFORE"
expect_out  "none" 0 pf_upstream_opens "socat[6] N listening on AF=2 0.0.0.0:47401"
expect_out  "empty" 0 pf_upstream_opens ""

grp ck_refusal_seen
expect_ok   "a new refusal and no upstream" ck_refusal_seen "$LOG_BEFORE" "$LOG_AFTER" 192.0.2.10
expect_fail "no new refusal" ck_refusal_seen "$LOG_AFTER" "$LOG_AFTER" 192.0.2.10
expect_fail "refusal of another source" ck_refusal_seen "$LOG_BEFORE" "$LOG_AFTER" 192.0.2.11
expect_fail "an upstream was opened" ck_refusal_seen "$LOG_BEFORE" "${LOG_AFTER}${nl}socat[47] N opening connection to AF=2 10.231.78.2:4001" 192.0.2.10
expect_fail "empty log after" ck_refusal_seen "$LOG_BEFORE" "" 192.0.2.10
expect_fail "no source" ck_refusal_seen "$LOG_BEFORE" "$LOG_AFTER" ""

NETSTAT="Active Internet connections (only servers)${nl}Proto Recv-Q Send-Q Local Address           Foreign Address         State${nl}tcp        0      0 192.0.2.10:47401        0.0.0.0:*               LISTEN${nl}tcp        0      0 192.0.2.10:47402        0.0.0.0:*               LISTEN${nl}tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN${nl}udp        0      0 0.0.0.0:68              0.0.0.0:*"
NETSTAT_NONE="Active Internet connections (only servers)${nl}Proto Recv-Q Send-Q Local Address           Foreign Address         State${nl}tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN"

grp pf_listener_rows
expect_out  "the rows of the ports" "tcp 192.0.2.10:47401 LISTEN" pf_listener_rows "$NETSTAT" 47401
expect_out  "no row" "" pf_listener_rows "$NETSTAT_NONE" 47401
expect_fail "not a netstat listing" pf_listener_rows "tcp 0 0 192.0.2.10:47401 0.0.0.0:* LISTEN" 47401
expect_fail "empty" pf_listener_rows "" 47401

grp ck_listeners_ok
expect_ok   "two ports on the bind address" ck_listeners_ok "$NETSTAT" 192.0.2.10 47401 47402
expect_fail "empty" ck_listeners_ok "" 192.0.2.10 47401
expect_fail "a port that nothing listens on" ck_listeners_ok "$NETSTAT_NONE" 192.0.2.10 47401
expect_fail "wrong bind address" ck_listeners_ok "$NETSTAT" 192.0.2.11 47401
expect_fail "wildcard listener" ck_listeners_ok "${NETSTAT}${nl}tcp        0      0 0.0.0.0:47403           0.0.0.0:*               LISTEN" 192.0.2.10 47401 47402 47403
expect_fail "extra IPv6 listener" ck_listeners_ok "${NETSTAT}${nl}tcp6       0      0 :::47401                :::*                    LISTEN" 192.0.2.10 47401 47402
expect_fail "extra UDP listener" ck_listeners_ok "${NETSTAT}${nl}udp        0      0 192.0.2.10:47401        0.0.0.0:*" 192.0.2.10 47401 47402
expect_fail "no ports" ck_listeners_ok "$NETSTAT" 192.0.2.10

grp ck_ports_closed
expect_ok   "closed" ck_ports_closed "$NETSTAT_NONE" 47401 47402
expect_fail "a TCP listener" ck_ports_closed "$NETSTAT" 47401
expect_fail "a UDP listener" ck_ports_closed "${NETSTAT_NONE}${nl}udp        0      0 0.0.0.0:47401           0.0.0.0:*" 47401
expect_fail "an IPv6 listener" ck_ports_closed "${NETSTAT_NONE}${nl}tcp6       0      0 :::47402                :::*                    LISTEN" 47401 47402
expect_fail "empty" ck_ports_closed "" 47401
expect_fail "no ports" ck_ports_closed "$NETSTAT_NONE"

grp ck_n6a_ok
N6A="N6A HELD $PLATFORM_CAP${nl}N6A NEXT-WAIT 0${nl}N6A NEXT-SERVED 8 10"
expect_ok   "cap and release" ck_n6a_ok "$N6A"
expect_ok   "served at 2 s" ck_n6a_ok "N6A HELD $PLATFORM_CAP${nl}N6A NEXT-WAIT 0${nl}N6A NEXT-SERVED 8 200"
expect_fail "empty" ck_n6a_ok ""
expect_fail "one below the cap" ck_n6a_ok "N6A HELD $((PLATFORM_CAP - 1))${nl}N6A NEXT-WAIT 0${nl}N6A NEXT-SERVED 8 10"
expect_fail "one above the cap" ck_n6a_ok "N6A HELD $((PLATFORM_CAP + 1))${nl}N6A NEXT-WAIT 0${nl}N6A NEXT-SERVED 8 10"
expect_fail "the next one was served at once" ck_n6a_ok "N6A HELD $PLATFORM_CAP${nl}N6A NEXT-WAIT 8${nl}N6A NEXT-SERVED 8 10"
expect_fail "never served" ck_n6a_ok "N6A HELD $PLATFORM_CAP${nl}N6A NEXT-WAIT 0${nl}N6A NEXT-SERVED 0 6000"
expect_fail "served late" ck_n6a_ok "N6A HELD $PLATFORM_CAP${nl}N6A NEXT-WAIT 0${nl}N6A NEXT-SERVED 8 201"
expect_fail "a line missing" ck_n6a_ok "N6A HELD $PLATFORM_CAP${nl}N6A NEXT-SERVED 8 10"
expect_fail "an extra line" ck_n6a_ok "${N6A}${nl}N6A HELD $PLATFORM_CAP"

grp ck_n6b_ok
N6B="N6B IDLE-CLOSED 12044${nl}N6B KEEPALIVE-OPEN 18529"
expect_ok   "closed at 120 s, alive at 185 s" ck_n6b_ok "$N6B"
expect_ok   "closed at 115 s" ck_n6b_ok "N6B IDLE-CLOSED 11500${nl}N6B KEEPALIVE-OPEN 18529"
expect_ok   "closed at 125 s" ck_n6b_ok "N6B IDLE-CLOSED 12500${nl}N6B KEEPALIVE-OPEN 18529"
expect_fail "closed at 114 s" ck_n6b_ok "N6B IDLE-CLOSED 11499${nl}N6B KEEPALIVE-OPEN 18529"
expect_fail "closed at 126 s" ck_n6b_ok "N6B IDLE-CLOSED 12501${nl}N6B KEEPALIVE-OPEN 18529"
expect_fail "closed at once" ck_n6b_ok "N6B IDLE-CLOSED 100${nl}N6B KEEPALIVE-OPEN 18529"
expect_fail "never closed" ck_n6b_ok "N6B IDLE-CLOSED never${nl}N6B KEEPALIVE-OPEN 18529"
expect_fail "the kept-alive one closed" ck_n6b_ok "N6B IDLE-CLOSED 12044${nl}N6B KEEPALIVE-OPEN never"
expect_fail "checked too early" ck_n6b_ok "N6B IDLE-CLOSED 12044${nl}N6B KEEPALIVE-OPEN 18499"
expect_fail "empty" ck_n6b_ok ""
expect_fail "an extra line" ck_n6b_ok "${N6B}${nl}N6B IDLE-CLOSED 12044"

grp ck_limits_ok
expect_ok   "pinned" ck_limits_ok 128 134217728
expect_fail "pids" ck_limits_ok 129 134217728
expect_fail "unlimited pids" ck_limits_ok 0 134217728
expect_fail "memory" ck_limits_ok 128 268435456
expect_fail "no memory limit" ck_limits_ok 128 0
expect_fail "empty" ck_limits_ok "" ""

grp ck_published_ok
ROWS="47401/tcp $BIND 47401${nl}47402/tcp $BIND 47402"
expect_ok   "one port per node" ck_published_ok "$ROWS" "$BIND" 47401 47402
expect_ok   "in another order" ck_published_ok "47402/tcp $BIND 47402${nl}47401/tcp $BIND 47401" "$BIND" 47401 47402
expect_fail "empty" ck_published_ok "" "$BIND" 47401
expect_fail "wildcard bind" ck_published_ok "47401/tcp 0.0.0.0 47401${nl}47402/tcp $BIND 47402" "$BIND" 47401 47402
expect_fail "another host port" ck_published_ok "47401/tcp $BIND 40000${nl}47402/tcp $BIND 47402" "$BIND" 47401 47402
expect_fail "a port missing" ck_published_ok "47401/tcp $BIND 47401" "$BIND" 47401 47402
expect_fail "an extra port" ck_published_ok "${ROWS}${nl}47405/tcp $BIND 47405" "$BIND" 47401 47402
expect_fail "UDP" ck_published_ok "47401/udp $BIND 47401${nl}47402/tcp $BIND 47402" "$BIND" 47401 47402
expect_fail "IPv6 twin" ck_published_ok "${ROWS}${nl}47401/tcp :: 47401" "$BIND" 47401 47402

grp ck_networks_are
expect_ok   "both" ck_networks_are "p-edge p-int " p-edge p-int
expect_ok   "in another order" ck_networks_are "p-int p-edge" p-edge p-int
expect_fail "edge only" ck_networks_are "p-edge" p-edge p-int
expect_fail "a third network" ck_networks_are "p-edge p-int bridge" p-edge p-int
expect_fail "another network" ck_networks_are "p-edge other" p-edge p-int
expect_fail "empty" ck_networks_are "" p-edge p-int
expect_fail "nothing expected" ck_networks_are "p-edge"

grp ck_capture_ok
PCAP="IP 10.231.78.3.40000 > 10.231.78.2.4001: Flags [S], seq 1, length 0${nl}IP 10.231.78.3.40002 > 10.231.78.4.4001: Flags [S], seq 1, length 0"
expect_ok   "packets to both nodes" ck_capture_ok "$PCAP" 4001 10.231.78.2 10.231.78.4
expect_fail "a node without packets" ck_capture_ok "$PCAP" 4001 10.231.78.2 10.231.78.5
expect_fail "packets from the node only" ck_capture_ok "IP 10.231.78.2.4001 > 10.231.78.3.40000: Flags [S.], length 0" 4001 10.231.78.2
expect_fail "another port" ck_capture_ok "$PCAP" 4002 10.231.78.2
expect_fail "port 40010 is not 4001" ck_capture_ok "IP 10.231.78.3.1 > 10.231.78.2.40010: Flags [S]" 4001 10.231.78.2
expect_fail "empty capture" ck_capture_ok "" 4001 10.231.78.2
expect_fail "no addresses" ck_capture_ok "$PCAP" 4001
expect_fail "bad address" ck_capture_ok "$PCAP" 4001 x

grp ck_relay_args_ok
# The processes of the relay as `docker top -eo args` lists them: the hard stop, the shell of the script, one socat per
# listener and a fork of each socat that serves a connection (same argv), then sleep.
sa() { printf 'socat -d -d -T %s TCP4-LISTEN:%s,reuseaddr,fork,max-children=%s,backlog=%s%s TCP4:%s\n' "${4:-120}" "$1" "${3:-$PLATFORM_CAP}" "${5:-4}" "${6-,range=$CLIENT/32}" "$2"; }
RA_HEAD="COMMAND${nl}timeout 28800 /usr/local/bin/relay.sh serve${nl}/bin/sh /usr/local/bin/relay.sh serve"
RA_L1=$(sa 47401 node1:4001)
RA_L2=$(sa 47402 node2:4001)
RA_GOOD="${RA_HEAD}${nl}${RA_L1}${nl}${RA_L2}${nl}${RA_L1}${nl}sleep 1"
# shellcheck disable=SC2329 # called through expect_ok
ra() { ck_relay_args_ok "$1" 28800 120 "$PLATFORM_CAP" 4 "$CLIENT" "47401=node1:4001 47402=node2:4001"; }
expect_ok   "both listeners, a fork folded in" ra "$RA_GOOD"
expect_ok   "no fork" ra "${RA_HEAD}${nl}${RA_L1}${nl}${RA_L2}"
expect_fail "empty" ra ""
expect_fail "a listener missing" ra "${RA_HEAD}${nl}${RA_L1}"
expect_fail "an extra listener" ra "${RA_GOOD}${nl}$(sa 47403 node3:4001)"
expect_fail "the second listener has another cap" ra "${RA_HEAD}${nl}${RA_L1}${nl}$(sa 47402 node2:4001 60)"
expect_fail "the second listener has another idle timeout" ra "${RA_HEAD}${nl}${RA_L1}${nl}$(sa 47402 node2:4001 "$PLATFORM_CAP" 600)"
expect_fail "the second listener has another backlog" ra "${RA_HEAD}${nl}${RA_L1}${nl}$(sa 47402 node2:4001 "$PLATFORM_CAP" 120 400)"
expect_fail "the second listener has no range" ra "${RA_HEAD}${nl}${RA_L1}${nl}$(sa 47402 node2:4001 "$PLATFORM_CAP" 120 4 '')"
expect_fail "the second listener has a /24 range" ra "${RA_HEAD}${nl}${RA_L1}${nl}$(sa 47402 node2:4001 "$PLATFORM_CAP" 120 4 ",range=192.0.2.0/24")"
expect_fail "the second listener allows another client" ra "${RA_HEAD}${nl}${RA_L1}${nl}$(sa 47402 node2:4001 "$PLATFORM_CAP" 120 4 ",range=192.0.2.51/32")"
expect_fail "the second listener has another upstream" ra "${RA_HEAD}${nl}${RA_L1}${nl}$(sa 47402 node9:4001)"
expect_fail "a listener on another port" ra "${RA_HEAD}${nl}${RA_L1}${nl}$(sa 47499 node2:4001)"
expect_fail "a socat by path with other options" ra "${RA_GOOD}${nl}/usr/bin/socat TCP4-LISTEN:47402 TCP4:node2:4001"
expect_fail "no hard stop" ra "COMMAND${nl}/bin/sh /usr/local/bin/relay.sh serve${nl}${RA_L1}${nl}${RA_L2}"
expect_fail "another hard stop" ra "COMMAND${nl}timeout 99999 /usr/local/bin/relay.sh serve${nl}${RA_L1}${nl}${RA_L2}"
expect_fail "two hard stops" ra "${RA_GOOD}${nl}timeout 28800 /usr/local/bin/relay.sh serve"
expect_fail "no values to compare with" ck_relay_args_ok "$RA_GOOD" 28800 120 "$PLATFORM_CAP" 4 "" "47401=node1:4001"
expect_fail "no listeners to compare with" ck_relay_args_ok "$RA_GOOD" 28800 120 "$PLATFORM_CAP" 4 "$CLIENT" ""

# relaysh_mutated <sed script>: a copy of relay.sh with the script applied; RELAYSH names it.
# shellcheck disable=SC2329 # called by plant_bug of checks-buggy.sh
relaysh_mutated() {
  sed "$1" "$ROOT/e2e/platform/relay/relay.sh" >"$WORK/relay-mutated.sh"
  if cmp -s "$ROOT/e2e/platform/relay/relay.sh" "$WORK/relay-mutated.sh"; then echo "selftest: the planted edit '$1' changed nothing in relay.sh" >&2; exit 2; fi
  RELAYSH="$WORK/relay-mutated.sh"
}
RELAYSH="$ROOT/e2e/platform/relay/relay.sh"
# relay_client_says <client> <text>: relay.sh with that client and no listeners stops, and its message holds the text.
# With a client that passes the check the next refusal is the empty listener list.
# shellcheck disable=SC2329 # called through expect_ok
relay_client_says() {
  rcs_err=$(env -i PATH="$PATH" RELAY_CLIENT_IP="$1" RELAY_CAP="$PLATFORM_CAP" RELAY_BACKLOG=4 RELAY_IDLE_SECS=120 RELAY_LISTENERS= sh "$RELAYSH" health 2>&1 >/dev/null) || true
  printf '%s\n' "$rcs_err" | grep -F -q -- "$2"
}

grp relay_client_zero
expect_ok   "a plain client passes the address check" relay_client_says 192.0.2.50 "RELAY_LISTENERS is empty"
expect_ok   "an octet 0 alone is fine" relay_client_says 192.0.0.50 "RELAY_LISTENERS is empty"
expect_ok   "a leading zero is refused" relay_client_says 010.0.0.1 "RELAY_CLIENT_IP"
expect_ok   "a leading zero in the last octet" relay_client_says 192.0.2.050 "RELAY_CLIENT_IP"
expect_ok   "the wildcard is refused" relay_client_says 0.0.0.0 "RELAY_CLIENT_IP"
expect_ok   "a range is refused" relay_client_says 192.0.2.0/24 "RELAY_CLIENT_IP"
expect_ok   "an octet above 255" relay_client_says 192.0.2.256 "RELAY_CLIENT_IP"
expect_ok   "an empty client" relay_client_says "" "RELAY_CLIENT_IP"

# ------------------------------------------------------- run.sh and `up` ----
# `run.sh up` with a stub `docker` first in the path: it refuses before it asks Docker for anything that creates
# or starts something, and the stub records every call. A planted bug of this part is a copy of run.sh with
# one call of its refusal left out.
STUB="$WORK/stub"
mkdir -p "$STUB"
cat >"$STUB/docker" <<'STUBEOF'
#!/bin/sh
# Stand-in for docker: records its arguments and answers what `run.sh up` asks before it creates anything.
echo "$*" >>"$STUB_LOG"
case "$1 $2" in
  "info "*|"compose version"|"build "*|"volume ls") exit 0 ;;
  "image inspect") exit 1 ;;
  "ps -a") if [ -n "${STUB_NAMES:-}" ]; then echo "$STUB_NAMES"; fi; exit 0 ;;
  "network ls") case "$*" in *" -q"*) echo net1 ;; esac; exit 0 ;;
  "network inspect") echo "172.17.0.0/16"; exit 0 ;;
  "run --rm") case "$*" in *"--entrypoint ip"*) echo "2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global eth0"; echo "1: lo    inet 127.0.0.1/8 scope host lo" ;; esac; exit 0 ;;
esac
exit 0
STUBEOF
chmod +x "$STUB/docker"

RUNSH="$ROOT/e2e/platform/run.sh"
# runsh_mutated <name> <sed script>: a tree whose entries link to this repository except e2e/platform/run.sh, which is
# this one with the sed script applied. Sets RUNSH to it.
# shellcheck disable=SC2329 # called by plant_bug of checks-buggy.sh
runsh_mutated() {
  rm_tree="$WORK/tree-$1"
  mkdir -p "$rm_tree/e2e/platform"
  for rm_entry in "$ROOT"/*; do
    if [ "$(basename "$rm_entry")" != e2e ]; then ln -sfn "$rm_entry" "$rm_tree/$(basename "$rm_entry")"; fi
  done
  for rm_entry in "$ROOT"/e2e/*; do
    if [ "$(basename "$rm_entry")" != platform ]; then ln -sfn "$rm_entry" "$rm_tree/e2e/$(basename "$rm_entry")"; fi
  done
  for rm_entry in "$ROOT"/e2e/platform/*; do
    if [ "$(basename "$rm_entry")" != run.sh ]; then ln -sfn "$rm_entry" "$rm_tree/e2e/platform/$(basename "$rm_entry")"; fi
  done
  sed "$2" "$ROOT/e2e/platform/run.sh" >"$rm_tree/e2e/platform/run.sh"
  if cmp -s "$ROOT/e2e/platform/run.sh" "$rm_tree/e2e/platform/run.sh"; then echo "selftest: the planted edit '$2' changed nothing in run.sh" >&2; exit 2; fi
  chmod +x "$rm_tree/e2e/platform/run.sh"
  RUNSH="$rm_tree/e2e/platform/run.sh"
}

# up_case <expected exit> <expected stderr text or -> <nodocker|none|compose> <up arguments...>: one run of `up`.
#   nodocker  the stub saw no call at all (the refusal came before Docker was asked)
#   none      no call that creates, starts or removes anything, and no `run` but the interface listing
#   compose   the run got as far as `docker compose ... up --no-start`
# CASE_NAMES, when set, is what `docker ps -a` lists.
CASE_NAMES=""
# shellcheck disable=SC2329 # called through expect_ok
up_case() {
  uc_rc=$1; uc_text=$2; uc_calls=$3
  shift 3
  : >"$WORK/stub.log"
  uc_got=0
  PATH="$STUB:$PATH" STUB_LOG="$WORK/stub.log" STUB_NAMES="$CASE_NAMES" E2E_ARTIFACTS="$WORK/art" "$RUNSH" up "$@" >"$WORK/up.out" 2>"$WORK/up.err" </dev/null || uc_got=$?
  if [ "$uc_got" -ne "$uc_rc" ]; then echo "exit $uc_got, expected $uc_rc: $(tr '\n' '|' <"$WORK/up.err")" >&2; return 1; fi
  if [ "$uc_text" != - ]; then
    grep -F -q -- "$uc_text" "$WORK/up.err" || { echo "stderr lacks '$uc_text': $(tr '\n' '|' <"$WORK/up.err")" >&2; return 1; }
  fi
  case "$uc_calls" in
    nodocker)
      if [ -s "$WORK/stub.log" ]; then echo "Docker was asked before the refusal: $(tr '\n' '|' <"$WORK/stub.log")" >&2; return 1; fi ;;
    none)
      if grep -E -q '^(compose -f|network create|volume create|create|start|rm|network rm|volume rm)' "$WORK/stub.log"; then echo "Docker was asked to create or remove something: $(tr '\n' '|' <"$WORK/stub.log")" >&2; return 1; fi
      if grep -E '^run' "$WORK/stub.log" | grep -v -F -q -- '--entrypoint ip'; then echo "Docker was asked to run a container: $(tr '\n' '|' <"$WORK/stub.log")" >&2; return 1; fi ;;
    compose)
      grep -F -q -- 'up --no-start' "$WORK/stub.log" || { echo "the run never reached compose: $(tr '\n' '|' <"$WORK/stub.log")" >&2; return 1; } ;;
  esac
  return 0
}

grp up_wiring_pure
expect_ok   "0.0.0.0 is refused before docker" up_case 2 "0.0.0.0" nodocker --prefix pigeon-run --lan-ip 0.0.0.0 --client-ip "$CLIENT"
expect_ok   "a missing client is refused before docker" up_case 2 "--client-ip is missing" nodocker --prefix pigeon-run --lan-ip "$BIND"
expect_ok   "client 0.0.0.0 is refused before docker" up_case 2 "--client-ip 0.0.0.0" nodocker --prefix pigeon-run --lan-ip "$BIND" --client-ip 0.0.0.0
expect_ok   "five nodes are refused before docker" up_case 2 "--nodes 5" nodocker --prefix pigeon-run --lan-ip "$BIND" --client-ip "$CLIENT" --nodes 5
expect_ok   "a name that is no run prefix" up_case 2 "pigeon-" nodocker --prefix other --lan-ip "$BIND" --client-ip "$CLIENT"

grp up_wiring_bind
expect_ok   "a bind address that no interface holds" up_case 2 "is not an address of a host interface" none --prefix pigeon-run --lan-ip 192.0.2.99 --client-ip "$CLIENT"

grp up_wiring_client
expect_ok   "a client that is a host interface" up_case 2 "address of a host interface" none --prefix pigeon-run --lan-ip "$BIND" --client-ip "$BIND"
expect_ok   "a client inside a docker network" up_case 2 "inside the Docker network" none --prefix pigeon-run --lan-ip "$BIND" --client-ip 172.17.0.5
expect_ok   "rehearsal with a LAN client" up_case 2 "is outside the fixed edge subnet" none --prefix pigeon-run --lan-ip "$BIND" --client-ip "$CLIENT" --mode rehearsal

grp up_wiring_names
CASE_NAMES=pigeon-run-node1
expect_ok   "names of the prefix exist" up_case 2 "names of the prefix exist" none --prefix pigeon-run --lan-ip "$BIND" --client-ip "$CLIENT"
CASE_NAMES=""

grp up_accepts
expect_ok   "a LAN client passes every refusal and reaches compose" up_case 2 - compose --prefix pigeon-run --lan-ip "$BIND" --client-ip "$CLIENT"
expect_ok   "the static client of the rehearsal passes too" up_case 2 - compose --prefix pigeon-run --lan-ip "$BIND" --client-ip "$CLIENTIP" --mode rehearsal --nodes 3

# The capture image of a run: `up` builds it under the run's own tag with `docker build`, never through `docker
# compose build`, which labels the image with the compose project (and every container started from an image
# inherits its labels).
grp up_capture_tag
# shellcheck disable=SC2329 # called through expect_ok
capture_tag_case() {
  up_case 2 - compose --prefix pigeon-run --lan-ip "$BIND" --client-ip "$CLIENT" || return 1
  grep -F -q -- '-t pigeon-run-capture:e2e e2e/tcpdump' "$WORK/stub.log" || { echo "no plain build of the capture image under the prefix tag: $(tr '\n' '|' <"$WORK/stub.log")" >&2; return 1; }
  if grep -E -q '^compose .* build( |$)' "$WORK/stub.log"; then echo "compose built an image: $(tr '\n' '|' <"$WORK/stub.log")" >&2; return 1; fi
  return 0
}
expect_ok   "the capture image is built by docker build under the prefix tag, not by compose" capture_tag_case

# `down` against a stub daemon that keeps the containers in a file, as `name|compose project label`, and answers
# the filters that stale_sweep and down_leftovers use (label=K=V, name=^X). A container started from the shared
# capture tag carries the compose project label of the run that built the tag, whatever its name is.
DAEMON="$WORK/daemon"
mkdir -p "$DAEMON"
cat >"$DAEMON/docker" <<'DAEMONEOF'
#!/bin/sh
# Stand-in for the daemon: one file of containers, `name|compose project`.
echo "$*" >>"$STUB_LOG"
case "$1" in
  info) exit 0 ;;
  compose) exit 0 ;;
  inspect) exit 1 ;;
  ps)
    flt=""
    while [ "$#" -gt 0 ]; do
      if [ "$1" = --filter ]; then flt=$2; shift; fi
      shift
    done
    while IFS='|' read -r name project; do
      case "$flt" in
        "") echo "$name" ;;
        label=com.docker.compose.project=*) if [ "$project" = "${flt#label=com.docker.compose.project=}" ]; then echo "$name"; fi ;;
        name=^*) case "$name" in "${flt#name=^}"*) echo "$name" ;; esac ;;
      esac
    done <"$STUB_STATE"
    exit 0 ;;
  rm)
    shift
    for victim in "$@"; do
      case "$victim" in -*) ;; *) grep -v "^$victim|" "$STUB_STATE" >"$STUB_STATE.new" || true; mv "$STUB_STATE.new" "$STUB_STATE" ;; esac
    done
    exit 0 ;;
esac
exit 0
DAEMONEOF
chmod +x "$DAEMON/docker"

# down_case <exit> <state file text> <names that must be left> <names that must be gone>
# shellcheck disable=SC2329 # called through expect_ok
down_case() {
  dc_rc=$1; dc_state=$2; dc_left=$3; dc_gone=$4
  printf '%s\n' "$dc_state" >"$WORK/state.txt"
  : >"$WORK/stub.log"
  dc_got=0
  PATH="$DAEMON:$PATH" STUB_LOG="$WORK/stub.log" STUB_STATE="$WORK/state.txt" E2E_ARTIFACTS="$WORK/art" "$RUNSH" down --prefix pigeon-run >"$WORK/down.out" 2>"$WORK/down.err" </dev/null || dc_got=$?
  if [ "$dc_got" -ne "$dc_rc" ]; then echo "exit $dc_got, expected $dc_rc: $(tr '\n' '|' <"$WORK/down.err")" >&2; return 1; fi
  for dc_n in $dc_left; do grep -q "^$dc_n|" "$WORK/state.txt" || { echo "down removed $dc_n, which is not a container of the run: $(tr '\n' '|' <"$WORK/down.err")" >&2; return 1; }; done
  for dc_n in $dc_gone; do if grep -q "^$dc_n|" "$WORK/state.txt"; then echo "down left $dc_n" >&2; return 1; fi; done
  return 0
}

grp down_foreign
OWN="pigeon-run-node1|pigeon-run${nl}pigeon-run-capture|pigeon-run${nl}pigeon-run-relay|pigeon-run"
OTHER="pigeon-other-node1|pigeon-other${nl}pigeon-other-capture|pigeon-run"
expect_ok   "a foreign container with the label of the run survives down; the run's own containers go" down_case 0 "$OWN${nl}$OTHER" "pigeon-other-node1 pigeon-other-capture" "pigeon-run-node1 pigeon-run-capture pigeon-run-relay"
expect_ok   "down of a run with no foreign container" down_case 0 "$OWN" "" "pigeon-run-node1 pigeon-run-capture pigeon-run-relay"
expect_ok   "a container of the run without the label goes too" down_case 0 "pigeon-run-node2|" "" "pigeon-run-node2"

# rc_is <expected exit> <cmd...>: the command exits with exactly that code; its stderr goes to the case file.
# shellcheck disable=SC2329 # called through expect_ok
rc_is() {
  ri_want=$1; shift
  ri_got=0
  "$@" >/dev/null 2>"$CASE_ERR" </dev/null || ri_got=$?
  [ "$ri_got" -eq "$ri_want" ]
}

grp run_usage
expect_ok   "no command is a usage error" rc_is 64 "$RUNSH"
expect_ok   "an unknown command" rc_is 64 "$RUNSH" frob
expect_ok   "an unknown argument" rc_is 64 "$RUNSH" up --frob
expect_ok   "a flag without its value" rc_is 64 "$RUNSH" up --prefix
expect_ok   "down needs a prefix" rc_is 64 "$RUNSH" down
expect_ok   "down refuses a prefix that is not a run prefix" rc_is 2 "$RUNSH" down --prefix other

# ----------------------------------------------------------- the files ----
# What the plan promises is also in the files that carry it. These groups have no planted twin: they read the
# real files, and the functions they use are proven by their own groups (and by the harness selftest).

grp files
# the scripts that run; selftest.sh and checks-buggy.sh hold the patterns they scan for
SHIPPED="e2e/platform/run.sh e2e/platform/check.sh e2e/platform/check-client.sh e2e/platform/checks.sh e2e/platform/verdicts.sh e2e/platform/probe.sh e2e/platform/relay/relay.sh"
expect_ok   "compose volumes are on the labelled anchor" ck_compose_volumes_anchored "$(cat e2e/platform/compose.yml)"
expect_ok   "the relay Dockerfile pins the base and the package" ck_dockerfile_pinned "$(cat e2e/platform/relay/Dockerfile)"
expect_ok   "the tcpdump Dockerfile (the shape of the relay's) pins them" ck_dockerfile_pinned "$(cat e2e/tcpdump/Dockerfile)"
# shellcheck disable=SC2086 # the list of files is split into words on purpose
expect_ok   "no AND-OR chain in the platform scripts" ck_no_andor_chains "$(cat $SHIPPED)"
expect_ok   "the image label key is the one of the flows" grep -q "^F01_LABEL_KEY=$PLATFORM_LABEL_KEY\$" e2e/flows/f01_create_identity/flow.sh
expect_ok   "the memory of the relay in bytes is the one in MiB" test "$PLATFORM_RELAY_MEM" = "$((PLATFORM_RELAY_MEM_BYTES / 1048576))m"
expect_ok   "the cap is the 14 connections of two apps and 2 more" test "$PLATFORM_CAP" -eq $((14 + 2))
expect_ok   "the relay has a pid for every connection of every listener" test "$PLATFORM_RELAY_PIDS" -ge $(((PLATFORM_MAX_NODES + 1) * (PLATFORM_CAP + 1) + 14))
expect_ok   "the sink has a pid for the cap, the next connection and itself" test "$PLATFORM_SINK_PIDS" -ge $((PLATFORM_CAP + 2))
# shellcheck disable=SC2016 # the text is a pattern, not an expansion
expect_ok   "the sink runs under its two limits" grep -F -q -- '--pids-limit "$PLATFORM_SINK_PIDS" --memory "$PLATFORM_SINK_MEM" --entrypoint socat' e2e/platform/check-client.sh
expect_ok   "compose publishes nothing itself" sh -c '! grep -q "^    ports:" e2e/platform/compose.yml'
# shellcheck disable=SC2086 # the list of files is split into words on purpose
expect_ok   "no platform file names the shared capture tag" sh -c '! grep -n -F "pigeon-e2e-tcpdump" "$@"' sh $SHIPPED e2e/platform/compose.yml
expect_ok   "compose never names the bind address in a ports line" sh -c '! grep -q "0\.0\.0\.0:" e2e/platform/compose.yml'
# shellcheck disable=SC2016 # the text is a pattern, not an expansion
expect_ok   "the relay runs under the hard stop" grep -q 'entrypoint: \["timeout", "\${PLATFORM_RUN_SECS:?}"' e2e/platform/compose.yml
# shellcheck disable=SC2016 # the text is a pattern, not an expansion
expect_ok   "the relay's range is one /32" grep -q 'range=\$RELAY_CLIENT_IP/32' e2e/platform/relay/relay.sh
# shellcheck disable=SC2086 # the list of files is split into words on purpose
expect_ok   "no platform script discards stderr" sh -c '! grep -n -E "2>[ ]*/dev/null" "$@"' sh $SHIPPED
# shellcheck disable=SC2086 # the list of files is split into words on purpose
expect_ok   "no LAN address in the platform files" sh -c '! grep -n -F "192.168." "$@"' sh $SHIPPED e2e/platform/compose.yml e2e/platform/relay/Dockerfile
expect_fail "the AND-OR scan sees a chain" ck_no_andor_chains "a && b || c"
expect_fail "the anchor scan sees a bare volume" ck_compose_volumes_anchored "$(printf 'x-volume: &volume\n  labels: ["x"]\nvolumes:\n  node1-data:\n')"

# The cases of the oracle (e2e/platform/oracle) have their own self-test; it runs here so that one command proves
# the whole of e2e/platform. It has no planted twin in this file: its own --control is the twin (exit 1 = every
# planted bug of the oracle was caught; 3 = one slipped).
grp oracle_hook
expect_ok   "the oracle self-test passes" rc_is 0 sh e2e/platform/oracle/selftest.sh
expect_ok   "the oracle control catches every planted bug (exit 1)" rc_is 1 sh e2e/platform/oracle/selftest.sh --control

if [ "$MODE_RUN" = plant ]; then
  if [ "$BAD" -gt 0 ]; then echo "selftest: the planted bug in $PLANT was caught by $BAD case(s)" >&2; exit 1; fi
  echo "selftest: the planted bug in $PLANT slipped through: no case of its group failed" >&2
  exit 0
fi
if [ "$BAD" -ne 0 ]; then echo "selftest: $BAD wrong case(s), $PASSED ok" >&2; exit 1; fi
echo "selftest: PASS $PASSED cases" >&2
exit 0
