#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Docker-free cases of the verdict of flow F35 (verdict.sh). The texts are lines
# that a real run printed, so a timeout and a closed port are the real near misses.
# run.sh runs it first.
#
#   e2e/flows/f35_hybrid_key_exchange/selftest.sh     must exit 0
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
# shellcheck source=verdict.sh
. "$HERE/verdict.sh"

CASES=0
FAILED=0
# expect <name> <wanted output> <command>...: the command prints exactly that.
expect() {
  ex_name=$1; ex_want=$2; shift 2
  ex_got=$("$@") || true
  CASES=$((CASES + 1))
  if [ "$ex_got" != "$ex_want" ]; then
    echo "selftest: FAIL $ex_name: expected '$ex_want', got '$ex_got'" >&2
    FAILED=$((FAILED + 1))
  fi
}
# status <command>...: prints the exit status of the command.
status() {
  st_rc=0
  "$@" >/dev/null 2>&1 || st_rc=$?
  echo "$st_rc"
}

PEER=12D3KooWG6D6aWtkqjq5KsUr6tDwqdApSUqjsmBrMRDz8DJDaZsv
NODE=12D3KooWDkoX75SH8uJxMS6bZnEWCi2nZRirSMXSZ2W6dwAuhYWa
DIAL="FAILED failed to dial: failed to dial $NODE: all dials failed"
NODE_LOG="2026-01-01T00:00:00.000000Z DEBUG pigeon_node::node: outgoing connection failed peer_id=Some(PeerId(\"$PEER\")) error=Failed to negotiate transport protocol(s):"
TCP_AT="(/ip4/172.18.0.2/tcp/4002/p2p/$PEER:"
QUIC_AT="(/ip4/172.18.0.2/udp/4002/quic-v1/p2p/$PEER:"
GO_LOG='level=debug msg="accept upgrade error" logger=upgrader'

DIAL_TCP="$DIAL * [/ip4/172.18.0.3/tcp/4001] failed to negotiate security protocol: remote error: tls: handshake failure"
DIAL_QUIC="$DIAL * [/ip4/172.18.0.4/udp/4001/quic-v1] CRYPTO_ERROR 0x128 (remote): peer is incompatible: NoKxGroupsInCommon"
LISTEN_TCP="LISTENING 4002
$GO_LOG err=\"failed to negotiate security protocol: tls: no key exchanges supported by both client and server\" local_multiaddr=/ip4/172.18.0.2/tcp/4002"
LISTEN_QUIC="LISTENING 4002
$NODE_LOG [$QUIC_AT : aborted by peer: the cryptographic handshake failed: error 40: aborted by peer: the cryptographic handshake failed: error 40)]"

expect refused-dial-tcp refused f35_verdict dial tcp "$DIAL_TCP"
expect refused-dial-quic refused f35_verdict dial quic "$DIAL_QUIC"
expect refused-listen-tcp refused f35_verdict listen tcp "$LISTEN_TCP"
expect refused-listen-quic refused f35_verdict listen quic "$LISTEN_QUIC"

expect connected-dial connected f35_verdict dial tcp "CONNECTED tcp $NODE"
expect connected-listen connected f35_verdict listen quic "LISTENING 4002
CONNECTED quic-v1 $NODE"
expect connected-after-a-refusal connected f35_verdict listen quic "$LISTEN_QUIC
CONNECTED quic-v1 $NODE"

# No connection and no refusal of the handshake.
expect timeout-dial neither f35_verdict dial quic "$DIAL * [/ip4/172.18.0.4/udp/4001/quic-v1] timeout: no recent network activity"
expect deadline-dial neither f35_verdict dial tcp "FAILED failed to dial: context deadline exceeded"
expect closed-port-dial neither f35_verdict dial tcp "$DIAL * [/ip4/172.18.0.3/tcp/4001] dial tcp4 172.18.0.3:4001: connect: connection refused"
expect no-route-dial neither f35_verdict dial tcp "$DIAL * [/ip4/172.18.0.3/tcp/4001] dial tcp4 172.18.0.3:4001: connect: no route to host"
expect other-alert-dial neither f35_verdict dial tcp "$DIAL * [/ip4/172.18.0.3/tcp/4001] failed to negotiate security protocol: remote error: tls: bad certificate"
expect other-code-dial neither f35_verdict dial quic "$DIAL * [/ip4/172.18.0.4/udp/4001/quic-v1] CRYPTO_ERROR 0x12a (remote): tls: bad certificate"
expect timeout-listen neither f35_verdict listen quic "$NODE_LOG [$QUIC_AT : Timeout has been reached)]"
expect handshake-timeout-listen neither f35_verdict listen quic "$NODE_LOG [$QUIC_AT : Handshake with the remote timed out.: Handshake with the remote timed out.)]"
expect closed-port-listen neither f35_verdict listen tcp "$NODE_LOG [$TCP_AT : Connection refused (os error 111): Connection refused (os error 111))]"
expect other-alert-listen neither f35_verdict listen quic "$NODE_LOG [$QUIC_AT : aborted by peer: the cryptographic handshake failed: error 42)]"
expect only-listening neither f35_verdict listen tcp "LISTENING 4002"
expect empty neither f35_verdict dial tcp ""
expect other-transport neither f35_verdict dial quic "$DIAL_TCP"
expect unknown-case 2 status f35_verdict dial udp ""

expect classical-refused 0 status f35_result classical refused
expect default-connected 0 status f35_result default connected
expect classical-connected "connected over a classical group" f35_result classical connected
expect classical-connected-fails 1 status f35_result classical connected
expect default-refused-fails 1 status f35_result default refused
expect classical-neither-fails 1 status f35_result classical neither
expect default-neither-fails 1 status f35_result default neither

CONNECTED_LOG="2026-01-01T00:00:00.000000Z  INFO pigeon_node::node: connected peer_id=$PEER"
expect node-connected 0 status f35_node_connected "$CONNECTED_LOG" "$PEER"
expect node-disconnected 1 status f35_node_connected "$(printf '%s' "$CONNECTED_LOG" | sed 's/: connected/: disconnected/')" "$PEER"
expect node-other-peer 1 status f35_node_connected "$CONNECTED_LOG" "$NODE"

if [ "$FAILED" -gt 0 ]; then echo "selftest: $FAILED of $CASES cases failed" >&2; exit 1; fi
echo "selftest: $CASES cases passed" >&2
