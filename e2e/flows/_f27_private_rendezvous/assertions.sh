# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F27: the assertions A1 to A3 as pure functions. Each takes captured text
# and returns 0 (holds) or 1 (violated); none talks to Docker, so selftest.sh
# proves each one with a planted input that must pass and one that must fail.
# Sourced by flow.sh. POSIX sh only.
#
# The tokens (red.sh header): the node status file /data/node-status.txt holds
#   rendezvous_peers=<id>,<id>,...   the PeerIds the node found through the
#                                    rendezvous point of its own private network
#                                    on the Kademlia stand-in (empty after `=`
#                                    when it found none)
#   public_providers=<id>,<id>,...   the PeerIds the node found as providers of
#                                    the public network on the same stand-in
# A field is one whole line, `name=value`, once; an id is 38 to 64 letters and
# digits; a list has no empty item. A name that only ends like a field name, a
# value that has more than the list, a second line or a broken item is no match.

# f27_list <status text> <field>: prints the items of the list of the one line
# `<field>=...`, one per line (nothing for an empty list). Exit 1 when the line
# is absent or appears twice, or an item is not an id.
f27_list() {
  printf '%s\n' "${1:-}" | LC_ALL=C awk -v field="${2:-}" '
    BEGIN { prefix = field "=" }
    index($0, prefix) == 1 { n++; line = substr($0, length(prefix) + 1) }
    END {
      if (n != 1) exit 1
      if (line == "") exit 0
      count = split(line, items, ",")
      for (i = 1; i <= count; i++) {
        if (items[i] !~ /^[A-Za-z0-9]+$/ || length(items[i]) < 38 || length(items[i]) > 64) bad = 1
        print items[i]
      }
      exit bad
    }'
}

# f27_has_item <list, one per line> <id>: the whole id is one item of the list.
f27_has_item() {
  [ -n "${2:-}" ] || return 1
  printf '%s\n' "${1:-}" | grep -x -F -q -- "${2:-}"
}

# f27_logs_hold_ip <logs> <ipv4>: the address occurs in the logs as a whole
# address (a digit or a dot before it, or a digit after it, makes it another one).
f27_logs_hold_ip() {
  flh_pattern=$(printf '%s' "${2:-}" | sed 's/\./\\./g')
  [ -n "${2:-}" ] || return 1
  printf '%s\n' "${1:-}" | grep -E -q -- "(^|[^0-9.])$flh_pattern([^0-9]|\$)"
}

# f27_a1_ok <status text of one private node> <id of the second> <id of the third>:
# the node found both other private nodes through the rendezvous point.
f27_a1_ok() {
  fa1_list=$(f27_list "${1:-}" rendezvous_peers) || return 1
  f27_has_item "$fa1_list" "${2:-}" && f27_has_item "$fa1_list" "${3:-}"
}

# f27_a2_ok <outsider status> <outsider logs> <ids of the private nodes, spaced>
# <their IPv4 addresses, spaced>: the positive control first (the outsider lists
# providers of the public network on the same stand-in, so it did reach it), then
# none of the private PeerIds in any list of the status or in the logs, and none
# of their addresses in the logs. An absent rendezvous_peers line is an empty
# list: an outsider cannot derive the rendezvous point at all.
f27_a2_ok() {
  [ -n "${3:-}" ] || return 1
  [ -n "${4:-}" ] || return 1
  fa2_providers=$(f27_list "${1:-}" public_providers) || return 1
  [ -n "$fa2_providers" ] || return 1
  if printf '%s\n' "${1:-}" | grep -q '^rendezvous_peers='; then
    fa2_own=$(f27_list "${1:-}" rendezvous_peers) || return 1
  else
    fa2_own=""
  fi
  for fa2_id in ${3:-}; do
    if f27_has_item "$fa2_providers" "$fa2_id" || f27_has_item "$fa2_own" "$fa2_id"; then return 1; fi
    if printf '%s\n' "${1:-}" | grep -q -F -- "$fa2_id"; then return 1; fi
    if printf '%s\n' "${2:-}" | grep -q -F -- "$fa2_id"; then return 1; fi
  done
  for fa2_ip in ${4:-}; do
    if f27_logs_hold_ip "${2:-}" "$fa2_ip"; then return 1; fi
  done
  return 0
}

# f27_a3_ok <status text of a private node, publication off> <ids of the other private nodes, spaced>:
# the node runs and reports its list (an absent line is no proof), and the list
# holds none of the others.
f27_a3_ok() {
  fa3_list=$(f27_list "${1:-}" rendezvous_peers) || return 1
  [ -n "${2:-}" ] || return 1
  for fa3_id in ${2:-}; do
    if f27_has_item "$fa3_list" "$fa3_id"; then return 1; fi
  done
  return 0
}
