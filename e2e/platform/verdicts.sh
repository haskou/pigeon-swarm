# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# The verdicts of `run.sh check`: pure functions over the text that a probe, `netstat`,
# `docker inspect`, the relay log and `tcpdump -r` printed. Each fails on empty or
# malformed input, so a probe that read nothing proves nothing. Sourced after
# e2e/platform/checks.sh by run.sh, check.sh and selftest.sh; their planted-bug twins are in
# checks-buggy.sh. POSIX sh only.

# ------------------------------------------------------------------- dial ----

# pf_dial_fields <probe stdout>: "<state> <bytes> <centiseconds>" of the one `DIAL` line the probe
# printed (probe.sh). Anything else, several lines included, is an error.
pf_dial_fields() {
  printf '%s\n' "${1:-}" | awk '
    $1 != "DIAL" || NF != 4 { bad = 1 }
    $2 !~ /^(refused|unreach|timeout|eof|data|open)$/ || $3 !~ /^[0-9]+$/ || $4 !~ /^[0-9]+$/ { bad = 1 }
    { out = $2 " " $3 " " $4 }
    END { if (bad || NR != 1) exit 1; print out }'
}

# ck_dial_refused_by_range <probe stdout>: the relay took the connection and closed it with no byte within
# two seconds: the way socat refuses a source outside its range.
ck_dial_refused_by_range() {
  cd_f=$(pf_dial_fields "${1:-}") || return 1
  read -r cd_state cd_bytes cd_cs <<EOF
$cd_f
EOF
  [ "$cd_state" = eof ] && [ "$cd_bytes" -eq 0 ] && [ "$cd_cs" -le 200 ]
}

# ck_dial_no_listener <probe stdout>: nothing listens: connection refused, or no answer.
ck_dial_no_listener() {
  cd_f=$(pf_dial_fields "${1:-}") || return 1
  case "$cd_f" in
    refused\ *|timeout\ *) return 0 ;;
  esac
  return 1
}

# ck_dial_not_connected <probe stdout>: no connection came up: refused, no route or no answer.
ck_dial_not_connected() {
  cd_f=$(pf_dial_fields "${1:-}") || return 1
  case "$cd_f" in
    refused\ *|unreach\ *|timeout\ *) return 0 ;;
  esac
  return 1
}

# pf_refusals_from <relay log> <source address>: how many times the relay logged that it refused a
# connection from that source address (`refusing connection from AF=2 <address>:<port>`).
pf_refusals_from() {
  printf '%s\n' "${1:-}" | awk -v needle="refusing connection from AF=2 ${2:-}:" 'index($0, needle) { n++ } END { print n + 0 }'
}

# pf_upstream_opens <relay log>: how many times the relay opened a connection to a node.
pf_upstream_opens() {
  printf '%s\n' "${1:-}" | awk 'index($0, "opening connection to AF=2 ") { n++ } END { print n + 0 }'
}

# ck_refusal_seen <relay log before> <relay log after> <source address>: between the two logs the relay refused
# at least one connection from that address and opened no connection to a node.
ck_refusal_seen() {
  [ -n "${3:-}" ] || return 1
  [ -n "${2:-}" ] || return 1
  rs_before=$(pf_refusals_from "${1:-}" "$3")
  rs_after=$(pf_refusals_from "$2" "$3")
  [ "$rs_after" -gt "$rs_before" ] && [ "$(pf_upstream_opens "$2")" -eq "$(pf_upstream_opens "${1:-}")" ]
}

# ---------------------------------------------------------------- listeners ----

# pf_listener_rows <`netstat -tuln` text> <ports, whitespace separated>: `<proto> <local address> <state>` of
# every listener whose local port is one of the ports. The text must be a netstat listing (its
# header line), or it is an error: an empty text would read as "nothing listens".
pf_listener_rows() {
  printf '%s\n' "${1:-}" | awk -v ports="${2:-}" '
    BEGIN { n = split(ports, p, " "); for (i = 1; i <= n; i++) want[p[i]] = 1 }
    NR == 1 && $0 !~ /^Active Internet connections/ { bad = 1 }
    $1 ~ /^(tcp|udp)/ {
      port = $4; sub(/^.*:/, "", port)
      if (port in want) print $1, $4, $6
    }
    END { exit bad || NR < 2 }'
}

# ck_listeners_ok <netstat text> <bind address> <ports...>: every port has exactly one listener, TCP, on the
# bind address and that port; no UDP, no wildcard and no IPv6 listener on any of them.
ck_listeners_ok() {
  [ "$#" -ge 3 ] || return 1
  ls_text=$1; ls_bind=$2
  shift 2
  [ -n "$ls_bind" ] || return 1
  ls_rows=$(pf_listener_rows "$ls_text" "$*") || return 1
  ls_want=""
  for ls_port in "$@"; do ls_want="$ls_want
tcp $ls_bind:$ls_port LISTEN"; done
  [ "$(printf '%s\n' "$ls_rows" | LC_ALL=C sort)" = "$(printf '%s\n' "${ls_want#
}" | LC_ALL=C sort)" ]
}

# ck_ports_closed <netstat text> <ports...>: no listener, TCP or UDP, on any of the ports.
ck_ports_closed() {
  [ "$#" -ge 2 ] || return 1
  pc_text=$1
  shift
  pc_rows=$(pf_listener_rows "$pc_text" "$*") || return 1
  [ -z "$pc_rows" ]
}

# ------------------------------------------------------------- cap and idle ----

# ck_n6a_ok <probe stdout>: exactly PLATFORM_CAP connections held, a next one that gets no byte for ten seconds
# and is served within two seconds after one of the held ones closed.
ck_n6a_ok() {
  printf '%s\n' "${1:-}" | awk -v cap="$PLATFORM_CAP" '
    NR == 1 { if ($0 != ("N6A HELD " cap)) bad = 1; next }
    NR == 2 { if ($0 != "N6A NEXT-WAIT 0") bad = 1; next }
    NR == 3 {
      if (NF != 4 || $1 != "N6A" || $2 != "NEXT-SERVED" || $3 !~ /^[0-9]+$/ || $4 !~ /^[0-9]+$/) bad = 1
      else if ($3 + 0 < 1 || $4 + 0 > 200) bad = 1
      next
    }
    { bad = 1 }
    END { exit bad || NR != 3 }'
}

# ck_n6b_ok <probe stdout>: the connection with no traffic is closed by the relay at 120 s, within five
# seconds either way; the one with a byte every 60 s is still open at 185 s.
ck_n6b_ok() {
  printf '%s\n' "${1:-}" | awk -v idle="$PLATFORM_IDLE_SECS" '
    NR == 1 {
      if (NF != 3 || $1 != "N6B" || $2 != "IDLE-CLOSED" || $3 !~ /^[0-9]+$/) bad = 1
      else if ($3 + 0 < (idle - 5) * 100 || $3 + 0 > (idle + 5) * 100) bad = 1
      next
    }
    NR == 2 {
      if (NF != 3 || $1 != "N6B" || $2 != "KEEPALIVE-OPEN" || $3 !~ /^[0-9]+$/) bad = 1
      else if ($3 + 0 < 18500) bad = 1
      next
    }
    { bad = 1 }
    END { exit bad || NR != 2 }'
}

# ------------------------------------------------------------ shape and capture ----

# ck_relay_args_ok <`docker top -eo args` text> <hard stop secs> <idle secs> <cap> <backlog> <client> <listeners>: the
# processes of the running relay carry the options the run promises, not only the files that started it: exactly one
# `timeout <hard stop> /usr/local/bin/relay.sh serve`, and, once repeated forks are folded together, exactly one socat
# argv per listener (`<port>=<upstream>`), each with the idle timeout, the connection cap, the backlog and the range of
# the one client as a /32, and no other socat argv. A listener without `range`, with a wider range or another cap
# fails, and so does a missing or an extra listener.
ck_relay_args_ok() {
  ra_text=$1; ra_stop=$2; ra_idle=$3; ra_cap=$4; ra_backlog=$5; ra_client=$6; ra_listeners=$7
  if [ -z "$ra_text" ] || [ -z "$ra_stop" ] || [ -z "$ra_idle" ] || [ -z "$ra_cap" ] || [ -z "$ra_backlog" ] || [ -z "$ra_client" ] || [ -z "$ra_listeners" ]; then
    echo "ck_relay_args_ok: the process list and every expected value are required" >&2
    return 1
  fi
  ra_lines=$(printf '%s\n' "$ra_text" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')
  ra_timeouts=$(printf '%s\n' "$ra_lines" | grep -E '^timeout ' || true)
  if [ "$ra_timeouts" != "timeout $ra_stop /usr/local/bin/relay.sh serve" ]; then
    echo "relay args: expected exactly one 'timeout $ra_stop /usr/local/bin/relay.sh serve', got: $(printf '%s' "$ra_timeouts" | tr '\n' ';')" >&2
    return 1
  fi
  ra_want=""
  for ra_entry in $ra_listeners; do
    ra_want="$ra_want
socat -d -d -T $ra_idle TCP4-LISTEN:${ra_entry%%=*},reuseaddr,fork,max-children=$ra_cap,backlog=$ra_backlog,range=$ra_client/32 TCP4:${ra_entry#*=}"
  done
  ra_want=$(printf '%s\n' "$ra_want" | sed '/^$/d' | sort -u)
  ra_have=$(printf '%s\n' "$ra_lines" | grep -E '(^|/)socat( |$)' | sort -u || true)
  if [ "$ra_have" != "$ra_want" ]; then
    echo "relay args: the socat processes are not exactly the planned listeners" >&2
    echo "  expected: $(printf '%s' "$ra_want" | tr '\n' ';')" >&2
    echo "  running:  $(printf '%s' "$ra_have" | tr '\n' ';')" >&2
    return 1
  fi
}

# ck_limits_ok <PidsLimit> <Memory in bytes>: the limits the relay is pinned to.
ck_limits_ok() {
  [ "${1:-}" = "$PLATFORM_RELAY_PIDS" ] && [ "${2:-}" = "$PLATFORM_RELAY_MEM_BYTES" ]
}

# ck_published_ok <rows `<port>/<proto> <host ip> <host port>`> <bind address> <ports...>: the relay publishes exactly
# one TCP port per node, each on the bind address and the same port, and nothing else.
ck_published_ok() {
  [ "$#" -ge 3 ] || return 1
  pu_rows=$1; pu_bind=$2
  shift 2
  [ -n "$pu_bind" ] || return 1
  pu_want=""
  for pu_port in "$@"; do pu_want="$pu_want
$pu_port/tcp $pu_bind $pu_port"; done
  [ "$(printf '%s\n' "$pu_rows" | LC_ALL=C sort)" = "$(printf '%s\n' "${pu_want#
}" | LC_ALL=C sort)" ]
}

# ck_networks_are <networks, whitespace separated> <expected networks...>: exactly the expected set.
ck_networks_are() {
  [ "$#" -ge 2 ] || return 1
  na_have=$(printf '%s\n' "$1" | tr ' ' '\n' | sed '/^$/d' | LC_ALL=C sort)
  shift
  na_want=$(printf '%s\n' "$@" | LC_ALL=C sort)
  [ -n "$na_have" ] && [ "$na_have" = "$na_want" ]
}

# ck_capture_ok <`tcpdump -nn -r` text> <port> <addresses...>: the capture holds TCP packets addressed to
# every one of the node addresses, on that port (f01_packets_to).
ck_capture_ok() {
  [ "$#" -ge 3 ] || return 1
  cc_text=$1; cc_port=$2
  shift 2
  for cc_ip in "$@"; do
    cc_n=$(f01_packets_to "$cc_text" "$cc_ip" "$cc_port") || return 1
    [ "$cc_n" -gt 0 ] || return 1
  done
}
