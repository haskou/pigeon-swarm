#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# The probes of `run.sh check`. They run INSIDE a throwaway container of the relay image
# (socat and busybox; nothing else is pulled), started with its entrypoint changed to sh:
#
#   docker run ... --entrypoint sh <relay image> -c "$(cat e2e/platform/probe.sh)" probe <command> <args>
#
# Every command prints lines that checks.sh judges (ck_dial_*, ck_n6a_ok, ck_n6b_ok); the
# container's own verdict is never taken from its exit status. stderr stays visible.
#
#   dial <host> <port> <wait secs> <payload|->   one connection, one line:
#                                                DIAL <state> <bytes read> <centiseconds>
#       refused / unreach / timeout   no connection (ECONNREFUSED, no route, no answer)
#       eof     connected, the peer closed it with no byte
#       data    connected, the peer sent bytes (the number is the count)
#       open    connected, the peer sent nothing and kept it open for the whole wait
#   n6a <host> <port> <cap>                      <cap> held connections and one more
#   n6b <host> <port>                            an idle and a kept-alive connection (idle timeout)
#
# The payload is read by printf %b (no payload: `-`); the connection is held open for the
# wait either way, so a peer that closes is told from one that only stays silent.
set -u

# now: seconds since boot with two decimals; centis <from> <to>: the difference in hundredths.
now() { cut -d' ' -f1 /proc/uptime; }
centis() { awk -v a="$1" -v b="$2" 'BEGIN { printf "%d\n", (b - a) * 100 + 0.5 }'; }

# held <fifo> <payload|-> <secs>: what a client writes: the payload at once, then silence for
# <secs> with the pipe held open (a closed pipe would half-close the connection).
held() {
  { if [ "$2" != - ]; then printf '%b' "$2"; fi; sleep "$3"; } >"$1" &
}

dial() {
  d_host=$1; d_port=$2; d_wait=$3; d_payload=$4
  d_dir=$(mktemp -d) || { echo "probe: mktemp failed" >&2; return 1; }
  mkfifo "$d_dir/in"
  held "$d_dir/in" "$d_payload" "$d_wait"
  d_start=$(now)
  socat -d -d -T "$d_wait" - "TCP4:$d_host:$d_port,connect-timeout=3" <"$d_dir/in" >"$d_dir/out" 2>"$d_dir/err"
  d_end=$(now)
  d_bytes=$(wc -c <"$d_dir/out" | tr -d ' ')
  if grep -q 'Connection refused' "$d_dir/err"; then d_state=refused
  elif grep -q -E 'Network( is)? unreachable|No route to host' "$d_dir/err"; then d_state=unreach
  elif grep -q -E 'Connection timed out|connect-timeout' "$d_dir/err"; then d_state=timeout
  elif grep -q 'successfully connected' "$d_dir/err"; then
    if [ "$d_bytes" -gt 0 ]; then d_state=data
    elif grep -q -E 'socket 2 \(fd [0-9]+\) is at EOF' "$d_dir/err"; then d_state=eof
    else d_state=open; fi
  else
    cat "$d_dir/err" >&2
    d_state=error
  fi
  printf 'DIAL %s %s %s\n' "$d_state" "$d_bytes" "$(centis "$d_start" "$d_end")"
  rm -rf "$d_dir"
}

# client <dir> <name> <host> <port> <payload> <secs> <T>: a background connection that writes its payload
# and then holds; its stdout is <dir>/<name>.out and its stderr <dir>/<name>.err. Sets CLIENT_PID.
client() {
  mkfifo "$1/$2.in"
  held "$1/$2.in" "$5" "$6"
  socat -d -d -T "$7" - "TCP4:$3:$4,connect-timeout=3" <"$1/$2.in" >"$1/$2.out" 2>"$1/$2.err" &
  CLIENT_PID=$!
}

# size <file>: bytes.
size() { wc -c <"$1" | tr -d ' '; }

# n6a <host> <port> <cap>: as many connections to one listener as its cap each get an answer from the echo behind
# it; the next one gets none for ten seconds; when one of the held ones closes the next one is served.
n6a() {
  a_host=$1; a_port=$2; a_cap=$3
  a_dir=$(mktemp -d) || { echo "probe: mktemp failed" >&2; return 1; }
  a_pids=""
  a_i=1
  while [ "$a_i" -le "$a_cap" ]; do
    client "$a_dir" "c$a_i" "$a_host" "$a_port" "hold$a_i\\n" 60 300
    a_pids="$a_pids $CLIENT_PID"
    a_i=$((a_i + 1))
  done
  sleep 3
  a_held=0
  a_i=1
  while [ "$a_i" -le "$a_cap" ]; do
    if [ "$(size "$a_dir/c$a_i.out")" -gt 0 ]; then a_held=$((a_held + 1)); fi
    a_i=$((a_i + 1))
  done
  echo "N6A HELD $a_held"
  client "$a_dir" next "$a_host" "$a_port" 'next\n' 60 300
  sleep 10
  echo "N6A NEXT-WAIT $(size "$a_dir/next.out")"
  a_first=${a_pids# }; a_first=${a_first%% *}
  a_t0=$(now)
  kill "$a_first" || true
  a_n=0
  while [ "$(size "$a_dir/next.out")" -eq 0 ] && [ "$a_n" -lt 60 ]; do sleep 0.1; a_n=$((a_n + 1)); done
  echo "N6A NEXT-SERVED $(size "$a_dir/next.out") $(centis "$a_t0" "$(now)")"
  rm -rf "$a_dir"
}

# n6b <host> <port>: a connection that carries no byte after its first, and one that carries a byte every
# 60 seconds. The relay closes the idle one after its idle timeout; the other is still open at 185 s.
n6b() {
  b_host=$1; b_port=$2
  b_dir=$(mktemp -d) || { echo "probe: mktemp failed" >&2; return 1; }
  b_start=$(now)
  client "$b_dir" idle "$b_host" "$b_port" 'idle\n' 300 400
  mkfifo "$b_dir/live.in"
  {
    printf 'live\n'
    b_k=0
    while [ "$b_k" -lt 3 ]; do sleep 60; printf 'live\n'; b_k=$((b_k + 1)); done
    sleep 120
  } >"$b_dir/live.in" &
  socat -d -d -T 400 - "TCP4:$b_host:$b_port,connect-timeout=3" <"$b_dir/live.in" >"$b_dir/live.out" 2>"$b_dir/live.err" &
  b_closed=never
  while [ "$(centis "$b_start" "$(now)")" -lt 18500 ]; do
    if [ "$b_closed" = never ] && grep -q -E 'socket 2 \(fd [0-9]+\) is at EOF' "$b_dir/idle.err"; then b_closed=$(centis "$b_start" "$(now)"); fi
    sleep 0.5
  done
  echo "N6B IDLE-CLOSED $b_closed"
  if grep -q -E 'socket 2 \(fd [0-9]+\) is at EOF' "$b_dir/live.err"; then echo "N6B KEEPALIVE-OPEN never"; else echo "N6B KEEPALIVE-OPEN $(centis "$b_start" "$(now)")"; fi
  rm -rf "$b_dir"
}

case "${1:-}" in
  dial|n6a|n6b) cmd=$1; shift; "$cmd" "$@" ;;
  *) echo "probe: unknown command '${1:-}' (dial, n6a, n6b)" >&2; exit 64 ;;
esac
