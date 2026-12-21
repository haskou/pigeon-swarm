# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F26: the assertions A1 to A5 as pure functions. Each takes captured text
# and returns 0 (holds) or 1 (violated); none talks to Docker, so selftest.sh
# proves each one with a planted input that must pass and one that must fail.
# Sourced by flow.sh. POSIX sh only.
#
# The token (run.sh header): the node status file /data/node-status.txt holds
# the line `authenticated_peers=<n>`, with <n> the number of peers whose
# libp2p handshake authenticated the PeerId and whose Identify record verified.
# The whole line is matched: the field name and the value, never a part of a
# line.

# f26_a1_ok <status text>: the node that started with only the addresses of an
# invitation reports at least one authenticated peer.
f26_a1_ok() {
  fa1_n=$(m2_counter "${1:-}" authenticated_peers) || return 1
  [ "$fa1_n" -ge 1 ]
}

# f26_a2_ok <status text>: after the restart with the invitation removed and the
# bootstrap stopped, the node again reports at least one authenticated peer.
f26_a2_ok() {
  fa2_n=$(m2_counter "${1:-}" authenticated_peers) || return 1
  [ "$fa2_n" -ge 1 ]
}

# f26_a3_ok <status text>: control. The fresh node with neither invitation nor
# cache reports the field, and it is exactly 0 (an absent field is no zero).
f26_a3_ok() {
  fa3_n=$(m2_counter "${1:-}" authenticated_peers) || return 1
  [ "$fa3_n" -eq 0 ]
}

# f26_peer_id <multiaddr>: the PeerId after the last `/p2p/` of an address
# (letters and digits only, 38 to 64 characters). Exit 1 when there is none.
f26_peer_id() {
  case "${1:-}" in */p2p/*) ;; *) return 1 ;; esac
  fpi_id=${1##*/p2p/}
  case "$fpi_id" in ""|*[!A-Za-z0-9]*) return 1 ;; esac
  [ "${#fpi_id}" -ge 38 ] || return 1
  [ "${#fpi_id}" -le 64 ] || return 1
  printf '%s\n' "$fpi_id"
}

# f26_a4_ok <address before> <address after>: the node's PeerId is the same
# before and after the restart.
f26_a4_ok() {
  fa4_before=$(f26_peer_id "${1:-}") || return 1
  fa4_after=$(f26_peer_id "${2:-}") || return 1
  [ "$fa4_before" = "$fa4_after" ]
}

# f26_a5_inputs_ok <stand-in ip> <pub1 ip> <fresh node ip> <new node ips>: every address the
# capture is read with is there. The new node ran twice (before and after the restart), so it
# has exactly two addresses; an empty one would make the loops of A5 skip that node and pass on
# nothing.
f26_a5_inputs_ok() {
  [ -n "${1:-}" ] || return 1
  [ -n "${2:-}" ] || return 1
  [ -n "${3:-}" ] || return 1
  fa5i_count=0
  for fa5i_ip in ${4:-}; do
    : "$fa5i_ip"
    fa5i_count=$((fa5i_count + 1))
  done
  [ "$fa5i_count" -eq 2 ]
}

# f26_a5_ok <packets>: the packets of the capture between the stand-in and a node that was
# never given its address, as tcpdump printed them. The node holds no address of the stand-in,
# so any packet at all, a SYN or a UDP datagram, is a dial that must not happen; holds only when
# there is none.
f26_a5_ok() {
  fa5k_left=$(printf '%s' "${1:-}" | tr -d ' \t\r\n')
  [ -z "$fa5k_left" ]
}
