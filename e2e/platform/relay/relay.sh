#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# shellcheck shell=sh
# The relay of a platform run, inside the relay image (e2e/platform/relay/Dockerfile).
#
#   relay.sh serve    one socat listener per entry of RELAY_LISTENERS; it runs until a
#                     listener dies (the container then stops) or it is stopped
#   relay.sh health   exit 0 only when every listener of RELAY_LISTENERS is in LISTEN
#                     state (read from netstat: a connection to the port would be a
#                     refused source and a line in the log)
#
# Why socat: the address allowlist is socat's `range=<client>/32` on a TCP4 listener
# (a standard tool; Docker's published-port rule alone cannot allowlist a source
# without a host firewall edit). TCP4 only: a TCP6 listener shows IPv4 peers as
# ::ffff:a.b.c.d and a /32 range would not match.
#
# Environment (compose.yml sets all of them; none has a default, so a missing value
# stops the relay instead of opening it):
#   RELAY_CLIENT_IP    the one allowed source address (dotted quad)
#   RELAY_LISTENERS    space separated `<listen port>=<upstream host>:<upstream port>`
#   RELAY_CAP          max-children of each listener: connections held at once
#   RELAY_BACKLOG      listen backlog of each listener
#   RELAY_IDLE_SECS    socat -T: a connection that carries no byte for this long is closed
set -eu

die() { echo "relay: $*" >&2; exit 2; }

number() {
  case "${2:-}" in
    ""|*[!0-9]*) die "$1 is not a number: '${2:-}'" ;;
  esac
}

# The range is `<client>/32` and nothing else: an empty value, a name, a range or a
# value that is not a dotted quad would widen it or fail late.
client_ip() {
  case "${RELAY_CLIENT_IP:-}" in
    ""|*[!0-9.]*|.*|*.|*..*|0.*|127.*) die "RELAY_CLIENT_IP is not a unicast IPv4 address: '${RELAY_CLIENT_IP:-}'" ;;
  esac
  old=$IFS; IFS=.
  # shellcheck disable=SC2086 # split on dots on purpose
  set -- $RELAY_CLIENT_IP
  IFS=$old
  [ "$#" -eq 4 ] || die "RELAY_CLIENT_IP is not a dotted quad: '$RELAY_CLIENT_IP'"
  for octet in "$@"; do
    [ "${#octet}" -le 3 ] || die "RELAY_CLIENT_IP has an octet that is too long: '$RELAY_CLIENT_IP'"
    case "$octet" in
      0?*) die "RELAY_CLIENT_IP has an octet with a leading zero (it may be read as octal): '$RELAY_CLIENT_IP'" ;;
    esac
    [ "$octet" -le 255 ] || die "RELAY_CLIENT_IP has an octet above 255: '$RELAY_CLIENT_IP'"
  done
}

listeners() {
  [ -n "${RELAY_LISTENERS:-}" ] || die "RELAY_LISTENERS is empty"
  for entry in $RELAY_LISTENERS; do
    case "$entry" in
      *=*:*) ;;
      *) die "RELAY_LISTENERS entry '$entry' is not <port>=<host>:<port>" ;;
    esac
    number "listen port of '$entry'" "${entry%%=*}"
    number "upstream port of '$entry'" "${entry##*:}"
    case "${entry#*=}" in
      *[!a-z0-9.:-]*) die "upstream of '$entry' has a character outside [a-z0-9.:-]" ;;
    esac
  done
}

settings() {
  number RELAY_CAP "${RELAY_CAP:-}"
  number RELAY_BACKLOG "${RELAY_BACKLOG:-}"
  number RELAY_IDLE_SECS "${RELAY_IDLE_SECS:-}"
  client_ip
  listeners
}

# stop: end every listener; one that is gone already is no error of the stop.
stop() {
  # shellcheck disable=SC2086 # the pids are words on purpose
  kill $pids || true
  exit 143
}

serve() {
  settings
  pids=""
  for entry in $RELAY_LISTENERS; do
    socat -d -d -T "$RELAY_IDLE_SECS" \
      "TCP4-LISTEN:${entry%%=*},reuseaddr,fork,max-children=$RELAY_CAP,backlog=$RELAY_BACKLOG,range=$RELAY_CLIENT_IP/32" \
      "TCP4:${entry#*=}" &
    pids="$pids $!"
    echo "relay: listening on ${entry%%=*} -> ${entry#*=}, allowed source $RELAY_CLIENT_IP/32, cap $RELAY_CAP, idle ${RELAY_IDLE_SECS}s" >&2
  done
  trap stop TERM INT
  while :; do
    for pid in $pids; do
      kill -0 "$pid" || die "a listener (pid $pid) stopped: the relay stops with it"
    done
    sleep 1
  done
}

health() {
  settings
  listening=$(netstat -ltn)
  for entry in $RELAY_LISTENERS; do
    printf '%s\n' "$listening" | grep -q -E "^tcp +[0-9]+ +[0-9]+ +0\.0\.0\.0:${entry%%=*} +0\.0\.0\.0:\* +LISTEN" \
      || die "port ${entry%%=*} is not listening"
  done
}

case "${1:-}" in
  serve) serve ;;
  health) health ;;
  *) echo "usage: relay.sh serve|health" >&2; exit 64 ;;
esac
