# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# Flow F18: the assertions A1 to A4 as pure functions. Each takes captured text
# and returns 0 (holds) or 1 (violated); none talks to Docker, so selftest.sh
# proves each one with a planted input that must pass and one that must fail.
# Sourced by flow.sh. POSIX sh only.
#
# The token (red.sh header): `pigeon-cli list-networks` prints one whole line per
# network of the identity that the node serves or that the identity is in:
#   network=<hex id> status=available
#   network=<hex id> status=not-available-from-this-node reach=<multiaddr>
# The id is lower-case hex, the reach value starts with `/` and has no space. A
# line that starts with `network=` and has another shape makes the whole list
# unusable; a network listed twice does too. Other lines are ignored.

# f18_networks <list text>: prints the lines `network=...` as they are, one per
# line, and exit 1 when one is malformed or a network id appears twice.
f18_networks() {
  printf '%s\n' "${1:-}" | LC_ALL=C awk '
    index($0, "network=") == 1 {
      if ($0 !~ /^network=[0-9a-f]+ status=(available|not-available-from-this-node( reach=\/[^ ]+)?)$/) { bad = 1; next }
      split($1, id, "=")
      if (id[2] in seen) bad = 1
      seen[id[2]] = 1
      print
    }
    END { exit bad }'
}

# f18_line_of <list text> <network id>: the one line of that network ("" and exit 1 when it is not listed).
f18_line_of() {
  [ -n "${2:-}" ] || return 1
  fl_lines=$(f18_networks "${1:-}") || return 1
  fl_line=$(printf '%s\n' "$fl_lines" | awk -v id="network=$2" '$1 == id { print }')
  [ -n "$fl_line" ] || return 1
  printf '%s\n' "$fl_line"
}

# f18_is_available <list text> <network id>: the network is listed as available.
f18_is_available() {
  fia_line=$(f18_line_of "$1" "$2") || return 1
  [ "$fia_line" = "network=$2 status=available" ]
}

# f18_a1_ok <list text> <public id> <private id>: through the node in both
# networks an identity in both sees both as available.
f18_a1_ok() {
  f18_is_available "${1:-}" "${2:-}" || return 1
  f18_is_available "${1:-}" "${3:-}"
}

# f18_a2_ok <list text> <public id> <private id>: through a public-only node the
# same identity sees the public network as available and the private one as not
# available from this node, with a way to reach it.
f18_a2_ok() {
  f18_is_available "${1:-}" "${2:-}" || return 1
  fa2_line=$(f18_line_of "${1:-}" "${3:-}") || return 1
  case "$fa2_line" in
    "network=${3:-} status=not-available-from-this-node reach=/"*) return 0 ;;
  esac
  return 1
}

# f18_a3_ok <list text> <public id> <private id>: an identity that is not in the
# private network sees the public network and nothing of the private one: its id
# is in no line of the list, as a whole id.
f18_a3_ok() {
  f18_is_available "${1:-}" "${2:-}" || return 1
  [ -n "${3:-}" ] || return 1
  if printf '%s\n' "${1:-}" | LC_ALL=C awk -v id="${3:-}" '
    {
      rest = $0
      while ((at = index(rest, id)) > 0) {
        before = (at == 1) ? "" : substr(rest, at - 1, 1)
        after = substr(rest, at + length(id), 1)
        if (before !~ /[0-9a-f]/ && after !~ /[0-9a-f]/) found = 1
        rest = substr(rest, at + 1)
      }
    }
    END { exit !found }'; then
    return 1
  fi
  return 0
}

# f18_a4_ok <tcpdump -nn text> <public-only IPs, spaced> <private node IPs,
# spaced> <IP of the node in both networks> <IP of priv1> <private listen port>:
# the capture holds no TCP packet between a public-only node and a private
# listen port of a private node, and its control holds: it does hold TCP
# packets between the node in both networks and priv1 on that port, so the
# capture is not empty.
f18_a4_ok() {
  [ -n "${2:-}" ] || return 1
  [ -n "${3:-}" ] || return 1
  [ -n "${4:-}" ] || return 1
  [ -n "${5:-}" ] || return 1
  case "${6:-}" in ""|*[!0-9]*) return 1 ;; esac
  fa4_counts=$(printf '%s\n' "${1:-}" | LC_ALL=C awk -v pubs="${2:-}" -v privs="${3:-}" -v both="${4:-}" -v priv1="${5:-}" -v port="${6:-}" '
    function split_endpoint(text,    parts, count) {
      count = split(text, parts, ".")
      endpoint_port = parts[count]
      endpoint_ip = parts[1] "." parts[2] "." parts[3] "." parts[4]
    }
    BEGIN {
      count = split(pubs, list, " "); for (i = 1; i <= count; i++) is_pub[list[i]] = 1
      count = split(privs, list, " "); for (i = 1; i <= count; i++) is_priv[list[i]] = 1
    }
    match($0, / IP [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ > [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:/) {
      segment = substr($0, RSTART + 4, RLENGTH - 5)
      split(segment, ends, " > ")
      split_endpoint(ends[1]); src_ip = endpoint_ip; src_port = endpoint_port
      split_endpoint(ends[2]); dst_ip = endpoint_ip; dst_port = endpoint_port
      if ((src_ip in is_pub) && (dst_ip in is_priv) && dst_port == port) leaked++
      if ((dst_ip in is_pub) && (src_ip in is_priv) && src_port == port) leaked++
      if (src_ip == both && dst_ip == priv1 && dst_port == port) control++
      if (dst_ip == both && src_ip == priv1 && src_port == port) control++
    }
    END { printf "%d %d\n", leaked + 0, control + 0 }') || return 1
  fa4_leaked=${fa4_counts%% *}
  fa4_control=${fa4_counts##* }
  [ "$fa4_leaked" -eq 0 ] || return 1
  [ "$fa4_control" -gt 0 ]
}
