# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F35, the verdict on one case, from the text its two sides printed. Pure and
# docker-free (selftest.sh); sourced by run.sh. Functions only.
#
# A refusal is one exact text per case and nothing else: a dial that timed out, a
# closed port and a missing route also end without a connection, and none of them
# shows that the node refuses the group.

# f35_refusal_text <dial|listen> <tcp|quic>: the text of the handshake_failure alert
# (40, QUIC error 0x128) for the role of the Go peer. When it dials, the node sends
# the alert and the Go peer prints it. When it listens, the Go peer sends the alert:
# over QUIC the node logs its number; over TCP the node logs no reason, so the text
# is the error that Go returns where it sends the alert (crypto/tls,
# handshake_server_tls13.go).
f35_refusal_text() {
  case "$1 $2" in
    "dial tcp") echo 'failed to negotiate security protocol: remote error: tls: handshake failure' ;;
    "dial quic") echo 'CRYPTO_ERROR 0x128 (remote): peer is incompatible: NoKxGroupsInCommon' ;;
    "listen tcp") echo 'err="failed to negotiate security protocol: tls: no key exchanges supported by both client and server"' ;;
    "listen quic") echo 'aborted by peer: the cryptographic handshake failed: error 40)]' ;;
    *) echo "f35_refusal_text: no case '$1 $2'" >&2; return 2 ;;
  esac
}

# f35_verdict <dial|listen> <tcp|quic> <text>: prints `connected`, `refused` or
# `neither`. One connection outweighs any number of refusals.
f35_verdict() {
  f35v_refusal=$(f35_refusal_text "$1" "$2") || return 2
  if printf '%s\n' "$3" | grep -q '^CONNECTED '; then echo connected
  elif printf '%s\n' "$3" | grep -q -F -- "$f35v_refusal"; then echo refused
  else echo neither
  fi
}

# f35_result <classical|default> <verdict>: prints what the case showed. Returns 0
# only for a classical peer that was refused and a default peer that connected.
f35_result() {
  case "$1 $2" in
    "classical refused") echo "refused" ;;
    "default connected") echo "connected" ;;
    "classical connected") echo "connected over a classical group"; return 1 ;;
    "default refused") echo "refused with the hybrid group"; return 1 ;;
    *) echo "neither a connection nor the refusal of the handshake"; return 1 ;;
  esac
}

# f35_node_connected <node log> <peer id>: the node holds the connection too. In TLS
# 1.3 the client side is done before the server has checked its certificate.
f35_node_connected() {
  printf '%s\n' "$1" | grep -q -F -- " pigeon_node::node: connected peer_id=$2"
}
